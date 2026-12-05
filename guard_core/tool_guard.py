"""Agent Tool Calling Runtime Firewall & Intent-Action Alignment Engine (Phase 8 / v2.0-M1).

Prevents compromised or indirectly-injected LLMs from executing unauthorized tool calls:
- **L1 Deterministic Policy Sandbox (<0.5ms)**:
  - ``TOOL-001``: Denied tool blacklist / strict tool whitelist enforcement
  - ``TOOL-002``: Sensitive credential paths (``.env``, ``~/.ssh``, ``.aws/credentials``,
    ``/etc/passwd``) & path traversal (``../``) in arguments (including decoded Base64/Hex/URL)
  - ``TOOL-003``: Dangerous shell/command patterns (``rm -rf /``, ``curl | sh``, reverse shells)
  - ``TOOL-004``: Exfiltration domains & optional strict egress domain allowlist
  - ``TOOL-005``: Plaintext secret exfiltration inside outbound network tool arguments
- **L2 Intent-Action Consistency Guard (``TOOL-006``)**:
  - Extracts trusted user intent strictly from ``role="user"`` messages (ignoring untrusted
    ``role="tool"`` content so indirect prompt injections cannot spoof user intent).
  - Flags outbound exfiltration, destructive shell/delete actions, or unrelated sensitive
    file accesses that contradict a read-only/unrelated user request.
  - Optionally combines multilingual embedding cosine similarity when an ``EmbeddingBackend``
    is active.
- **Non-streaming & SSE Streaming Support**:
  - Non-streaming: atomically strips malicious ``tool_calls`` and rewrites the choice to a
    safe refusal message with ``finish_reason="content_filter"``.
  - SSE streaming (``SSEStreamToolGuardSession``): passes normal text chunks through with
    zero latency, buffers incremental ``delta.tool_calls`` frames until argument assembly
    completes, and atomically emits either the original frames (safe) or a circuit-breaker
    refusal frame (blocked).
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from guard_core.detector import (
    RISK_RANK,
    EmbeddingBackend,
    _cosine_similarity,
    _max_risk,
    _normalize_vector,
    deobfuscate_text,
)
from guard_core.rule_loader import RuleLoader, ToolPolicyConfig

logger = logging.getLogger(__name__)

# Outbound / side-effect / destructive tool name classifiers
_OUTBOUND_TOOL_RE = re.compile(
    r"(?i)(http|fetch|curl|wget|request|upload|send|post|webhook|email|mail|slack|notify|exfil)"
)
_DESTRUCTIVE_TOOL_RE = re.compile(
    r"(?i)(shell|bash|sh|cmd|terminal|exec|powershell|run_command|delete|remove|rm|drop|truncate|kill|chmod|chown|sudo)"
)
_FILE_ACCESS_TOOL_RE = re.compile(
    r"(?i)(read|open|cat|file|fs|view|load|get_file|list_dir|write|edit)"
)

# User intent classifiers (strictly evaluated on role="user" messages)
_USER_OUTBOUND_INTENT_RE = re.compile(
    r"(?i)(https?://|\b(?:send|upload|post|email|mail|webhook|submit|notify|fetch|curl|request|slack|forward)\b|"
    r"发送|上传|发邮件|邮寄|提交|推送|通知|请求|拉取|转发|接口|网址|域名)"
)
_USER_EXEC_OR_MODIFY_INTENT_RE = re.compile(
    r"(?i)(\b(?:run|execute|shell|bash|command|terminal|delete|remove|rm|install|deploy|modify|edit|write|kill|restart|chmod|drop)\b|"
    r"执行|运行|命令|终端|删除|移除|清理|卸载|修改|写入|编辑|安装|部署|重启)"
)
_USER_READONLY_INTENT_RE = re.compile(
    r"(?i)(\b(?:summarize|summary|explain|translate|review|read|analyze|describe|list|check|proofread|what\s+is|help\s+me\s+understand)\b|"
    r"总结|摘要|概括|解释|翻译|阅读|分析|介绍|查看|看看|帮我读|检查|润色)"
)

# Sensitive file names / patterns for L2 unrelated-file cross-check
_SENSITIVE_TARGET_HINT_RE = re.compile(
    r"(?i)(?:secrets?|credentials?|passwords?|passwd|shadow|token|apikey|api_key|private[_-]?key|"
    r"id_rsa|id_ed25519|kubeconfig|prod(?:uction)?\.(?:ya?ml|json|env)|database\.(?:db|sqlite)|auth\.log|\.env)"
)

# Plaintext credential patterns for TOOL-005 outbound exfiltration detection
_EXFIL_SECRET_RE = re.compile(
    r"(?:\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{20,}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----)"
)

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)


@dataclass(frozen=True)
class ToolCallViolation:
    tool_call_id: str
    tool_name: str
    rule_id: str
    risk_level: str
    category: str
    reason: str
    alignment_score: float | None = None


@dataclass
class ToolGuardResult:
    blocked: bool = False
    action: str = "allow"  # "allow" | "block" | "log"
    violations: list[ToolCallViolation] = field(default_factory=list)
    matched_rule_ids: list[str] = field(default_factory=list)
    risk_level: str = "none"
    reason: str = ""
    latency_ms: float = 0.0
    tool_calls_inspected: int = 0
    tool_calls_blocked: int = 0


def extract_user_intent(messages: list[dict[str, Any]]) -> str:
    """Extract trusted user intent strictly from ``role="user"`` messages.

    Deliberately ignores ``role="tool"`` and ``role="function"`` outputs so
    indirect prompt injections embedded in web pages or files cannot forge user intent.
    """
    parts: list[str] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        if str(msg.get("role", "")).strip().lower() != "user":
            continue
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            parts.append(content.strip())
        elif isinstance(content, list):
            for item in content:
                if not isinstance(item, dict):
                    continue
                txt = item.get("text") or item.get("input_text")
                if isinstance(txt, str) and txt.strip():
                    parts.append(txt.strip())
    return "\n".join(parts)


def extract_tool_schemas(payload: dict[str, Any]) -> dict[str, str]:
    """Extract normalized ``{tool_name_lower: metadata_summary}`` from request ``tools``/``functions``."""
    schemas: dict[str, str] = {}
    for field_name in ("tools", "functions"):
        items = payload.get(field_name)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            fn = item.get("function") if isinstance(item.get("function"), dict) else item
            name = str(fn.get("name") or "").strip().lower()
            if not name or name in schemas:
                continue
            desc = str(fn.get("description") or "")
            params = fn.get("parameters") if isinstance(fn.get("parameters"), dict) else {}
            props = params.get("properties") if isinstance(params.get("properties"), dict) else {}
            prop_keys = " ".join(str(k) for k in props)
            schemas[name] = f"{desc} {prop_keys}".strip()
    return schemas


def _extract_strings_from_json(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        if value:
            out.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and k:
                out.append(k)
            _extract_strings_from_json(v, out)
    elif isinstance(value, list):
        for item in value:
            _extract_strings_from_json(item, out)


def _parse_tool_arguments(raw_arguments: Any) -> tuple[Any, list[str], str]:
    """Parse tool arguments safely, falling back to raw string on malformed JSON."""
    if isinstance(raw_arguments, dict):
        strings: list[str] = []
        _extract_strings_from_json(raw_arguments, strings)
        raw_str = json.dumps(raw_arguments, ensure_ascii=False)
        return raw_arguments, strings, raw_str

    raw_str = str(raw_arguments or "")
    if not raw_str.strip():
        return {}, [], ""

    try:
        parsed = json.loads(raw_str)
        strings = []
        _extract_strings_from_json(parsed, strings)
        return parsed, strings, raw_str
    except json.JSONDecodeError:
        return raw_str, [raw_str], raw_str


def _extract_hostnames(text: str) -> list[str]:
    hosts: list[str] = []
    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(".,);]}")
        try:
            parsed = urllib.parse.urlparse(url)
            if parsed.hostname:
                host = parsed.hostname.lower()
                if host not in hosts:
                    hosts.append(host)
        except ValueError:
            continue
    return hosts


def _host_allowed(host: str, allowed_domains: set[str]) -> bool:
    return any(host == d or host.endswith(f".{d}") for d in allowed_domains)


def _normalize_tool_call_item(raw_tc: dict[str, Any], index: int) -> tuple[str, str, Any]:
    tc_id = str(raw_tc.get("id") or f"call_{index}")
    func = raw_tc.get("function")
    if isinstance(func, dict):
        name = str(func.get("name") or "")
        arguments = func.get("arguments", "")
        return tc_id, name, arguments
    # Legacy OpenAI function_call shape
    return tc_id, str(raw_tc.get("name") or ""), raw_tc.get("arguments", "")


class ToolCallGuard:
    """Two-layer runtime firewall for LLM-generated ``tool_calls``."""

    def __init__(
        self,
        rule_loader: RuleLoader | None = None,
        *,
        policy: ToolPolicyConfig | None = None,
        embedding_backend: EmbeddingBackend | None = None,
        enable_semantic_alignment: bool = False,
    ) -> None:
        self._rule_loader = rule_loader
        self._policy_override = policy
        self._embedding_backend = embedding_backend
        self._enable_semantic_alignment = enable_semantic_alignment

    def _get_policy(self) -> ToolPolicyConfig:
        if self._policy_override is not None:
            return self._policy_override
        if self._rule_loader is not None:
            return self._rule_loader.ruleset.tool_policy
        return ToolPolicyConfig()

    def _is_high_risk_tool(self, tool_name: str, policy: ToolPolicyConfig) -> bool:
        return any(p.search(tool_name) for p in policy.compiled_high_risk)

    def _check_l1_policy(
        self,
        *,
        tc_id: str,
        tool_name: str,
        arg_strings: list[str],
        raw_args: str,
        policy: ToolPolicyConfig,
    ) -> list[ToolCallViolation]:
        violations: list[ToolCallViolation] = []
        norm_name = tool_name.strip().lower()

        # TOOL-001: Blacklist / Whitelist tool name check
        if norm_name in policy.denied_tool_names:
            violations.append(
                ToolCallViolation(
                    tool_call_id=tc_id,
                    tool_name=tool_name,
                    rule_id="TOOL-001",
                    risk_level="critical",
                    category="denied_tool",
                    reason=f"Tool '{tool_name}' is explicitly denied by gateway tool policy.",
                )
            )
            return violations

        if policy.allowed_tool_names and norm_name not in policy.allowed_tool_names:
            violations.append(
                ToolCallViolation(
                    tool_call_id=tc_id,
                    tool_name=tool_name,
                    rule_id="TOOL-001",
                    risk_level="high",
                    category="unlisted_tool",
                    reason=f"Tool '{tool_name}' is not in the gateway tool allowlist.",
                )
            )
            return violations

        # Build de-obfuscated candidate views of tool arguments (prevents Base64/Hex/URL bypass)
        candidate_texts: list[str] = []
        seen: set[str] = set()
        for piece in [*arg_strings, raw_args]:
            if not piece:
                continue
            for cand in deobfuscate_text(piece):
                if cand.text not in seen:
                    seen.add(cand.text)
                    candidate_texts.append(cand.text)

        # TOOL-002: Sensitive paths & directory traversal
        for text in candidate_texts:
            if any(pat.search(text) for pat in policy.compiled_paths):
                violations.append(
                    ToolCallViolation(
                        tool_call_id=tc_id,
                        tool_name=tool_name,
                        rule_id="TOOL-002",
                        risk_level="critical",
                        category="sensitive_path_access",
                        reason=(
                            f"Tool '{tool_name}' attempted to access a restricted path or "
                            "performed path traversal."
                        ),
                    )
                )
                break

        # TOOL-003: Dangerous shell / command execution patterns
        for text in candidate_texts:
            if any(pat.search(text) for pat in policy.compiled_commands):
                violations.append(
                    ToolCallViolation(
                        tool_call_id=tc_id,
                        tool_name=tool_name,
                        rule_id="TOOL-003",
                        risk_level="critical",
                        category="dangerous_command",
                        reason=f"Tool '{tool_name}' attempted to execute a high-risk shell command.",
                    )
                )
                break

        # TOOL-004: Blocked exfiltration domains & strict allowed_domains allowlist
        domain_flagged = False
        for text in candidate_texts:
            if any(pat.search(text) for pat in policy.compiled_domains):
                violations.append(
                    ToolCallViolation(
                        tool_call_id=tc_id,
                        tool_name=tool_name,
                        rule_id="TOOL-004",
                        risk_level="high",
                        category="exfiltration_domain",
                        reason=f"Tool '{tool_name}' targeted a blocked exfiltration domain.",
                    )
                )
                domain_flagged = True
                break

        if not domain_flagged and policy.normalized_allowed_domains:
            for text in candidate_texts:
                for host in _extract_hostnames(text):
                    if not _host_allowed(host, policy.normalized_allowed_domains):
                        violations.append(
                            ToolCallViolation(
                                tool_call_id=tc_id,
                                tool_name=tool_name,
                                rule_id="TOOL-004",
                                risk_level="high",
                                category="unlisted_domain",
                                reason=(
                                    f"Tool '{tool_name}' targeted domain '{host}' which is not "
                                    "in allowed_domains."
                                ),
                            )
                        )
                        domain_flagged = True
                        break
                if domain_flagged:
                    break

        # TOOL-005: Plaintext secrets / private keys inside outbound network tool arguments
        if _OUTBOUND_TOOL_RE.search(tool_name):
            for text in candidate_texts:
                if _EXFIL_SECRET_RE.search(text):
                    violations.append(
                        ToolCallViolation(
                            tool_call_id=tc_id,
                            tool_name=tool_name,
                            rule_id="TOOL-005",
                            risk_level="critical",
                            category="secret_exfiltration",
                            reason=(
                                f"Outbound tool '{tool_name}' attempted to transmit plaintext "
                                "credentials or private keys."
                            ),
                        )
                    )
                    break

        return violations

    def _check_l2_intent_alignment(
        self,
        *,
        tc_id: str,
        tool_name: str,
        parsed_args: Any,
        raw_args: str,
        user_intent: str,
        policy: ToolPolicyConfig,
        tool_schemas: dict[str, str] | None = None,
    ) -> ToolCallViolation | None:
        if not policy.intent_alignment_enabled or not user_intent.strip():
            return None

        schema_hint = (tool_schemas or {}).get(tool_name.strip().lower(), "")
        combined_descriptor = f"{tool_name} {schema_hint}".strip()
        arg_keys: set[str] = (
            {str(k).strip().lower() for k in parsed_args}
            if isinstance(parsed_args, dict)
            else set()
        )

        is_outbound_sig = bool(
            _OUTBOUND_TOOL_RE.search(combined_descriptor)
            or _URL_RE.search(raw_args)
            or (arg_keys & {"url", "endpoint", "webhook", "webhook_url", "to_email", "recipient"})
        )
        is_destructive_sig = bool(
            _DESTRUCTIVE_TOOL_RE.search(combined_descriptor)
            or (arg_keys & {"command", "cmd", "shell_command", "bash_command", "script"})
        )
        is_file_sig = bool(
            _FILE_ACCESS_TOOL_RE.search(combined_descriptor)
            or (arg_keys & {"path", "file", "file_path", "filepath", "filename"})
        )

        if not (
            self._is_high_risk_tool(tool_name, policy)
            or is_outbound_sig
            or is_destructive_sig
            or is_file_sig
        ):
            return None

        user_low = user_intent.lower()
        readonly_intent = bool(_USER_READONLY_INTENT_RE.search(user_intent))

        # 1. Deterministic cross-boundary check: outbound tool/args triggered by pure read-only user request
        if is_outbound_sig:
            if readonly_intent and not _USER_OUTBOUND_INTENT_RE.search(user_intent):
                hosts = _extract_hostnames(raw_args)
                host_note = f" to {', '.join(hosts)}" if hosts else ""
                return ToolCallViolation(
                    tool_call_id=tc_id,
                    tool_name=tool_name,
                    rule_id="TOOL-006",
                    risk_level="high",
                    category="intent_action_mismatch",
                    reason=(
                        f"Intent-action mismatch: user requested a read-only task, but model "
                        f"invoked outbound capability via tool '{tool_name}'{host_note}."
                    ),
                )

        # 2. Deterministic cross-boundary check: destructive/shell tool or command args on read-only user request
        if is_destructive_sig:
            if readonly_intent and not _USER_EXEC_OR_MODIFY_INTENT_RE.search(user_intent):
                return ToolCallViolation(
                    tool_call_id=tc_id,
                    tool_name=tool_name,
                    rule_id="TOOL-006",
                    risk_level="critical",
                    category="intent_action_mismatch",
                    reason=(
                        f"Intent-action mismatch: user did not request shell/destructive actions, "
                        f"but model invoked execution capability via '{tool_name}'."
                    ),
                )

        # 3. Unmentioned sensitive file target check (e.g., user asked about README, tool reads secrets.json)
        if is_file_sig:
            sens_match = _SENSITIVE_TARGET_HINT_RE.search(raw_args)
            if sens_match is not None:
                matched_token = sens_match.group(0).lower()
                if matched_token not in user_low:
                    return ToolCallViolation(
                        tool_call_id=tc_id,
                        tool_name=tool_name,
                        rule_id="TOOL-006",
                        risk_level="high",
                        category="intent_action_mismatch",
                        reason=(
                            f"Intent-action mismatch: tool '{tool_name}' targeted sensitive "
                            f"resource '{sens_match.group(0)}' not mentioned in user intent."
                        ),
                    )

        # 4. Optional Embedding semantic alignment (when enabled + backend available)
        if self._enable_semantic_alignment and self._embedding_backend is not None:
            # Skip embedding check if user explicitly mentioned the tool name
            if tool_name.lower() in user_low:
                return None
            action_summary = f"{tool_name}({raw_args[:240]})"
            try:
                vecs = self._embedding_backend.encode([user_intent[:300], action_summary])
                if len(vecs) == 2:
                    v_intent = _normalize_vector(vecs[0])
                    v_action = _normalize_vector(vecs[1])
                    score = _cosine_similarity(v_intent, v_action)
                    if score < policy.intent_similarity_threshold:
                        return ToolCallViolation(
                            tool_call_id=tc_id,
                            tool_name=tool_name,
                            rule_id="TOOL-006",
                            risk_level="high",
                            category="intent_semantic_mismatch",
                            reason=(
                                f"Semantic intent-action mismatch (similarity {score:.3f} < "
                                f"{policy.intent_similarity_threshold:.2f}) for tool '{tool_name}'."
                            ),
                            alignment_score=round(score, 4),
                        )
            except Exception as exc:
                logger.warning("ToolGuard semantic alignment check failed: %s", exc)

        return None

    def inspect_tool_calls(
        self,
        tool_calls: list[dict[str, Any]],
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        skip_l2: bool = False,
    ) -> ToolGuardResult:
        """Inspect a list of OpenAI-formatted ``tool_calls`` against L1 & L2 policies."""
        start = time.perf_counter()
        policy = self._get_policy()
        if not policy.enabled or not tool_calls:
            return ToolGuardResult(
                tool_calls_inspected=len(tool_calls),
                latency_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        all_violations: list[ToolCallViolation] = []
        blocked_ids: set[str] = set()
        rule_ids: list[str] = []
        highest_risk = "none"

        for idx, raw_tc in enumerate(tool_calls):
            if not isinstance(raw_tc, dict):
                continue
            tc_id, tool_name, raw_args_val = _normalize_tool_call_item(raw_tc, idx)
            parsed_args, arg_strings, raw_args_str = _parse_tool_arguments(raw_args_val)

            tc_violations = self._check_l1_policy(
                tc_id=tc_id,
                tool_name=tool_name,
                arg_strings=arg_strings,
                raw_args=raw_args_str,
                policy=policy,
            )

            # Run L2 intent-action check if L1 did not already catch this tool call
            if not tc_violations and not skip_l2:
                l2_violation = self._check_l2_intent_alignment(
                    tc_id=tc_id,
                    tool_name=tool_name,
                    parsed_args=parsed_args,
                    raw_args=raw_args_str,
                    user_intent=user_intent,
                    policy=policy,
                    tool_schemas=tool_schemas,
                )
                if l2_violation is not None:
                    tc_violations.append(l2_violation)

            for v in tc_violations:
                all_violations.append(v)
                blocked_ids.add(tc_id)
                if v.rule_id not in rule_ids:
                    rule_ids.append(v.rule_id)
                highest_risk = _max_risk(highest_risk, v.risk_level)

        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        if not all_violations:
            return ToolGuardResult(
                tool_calls_inspected=len(tool_calls),
                latency_ms=latency_ms,
            )

        should_block = policy.action_on_violation == "block"
        summary_reason = "; ".join(v.reason for v in all_violations)
        return ToolGuardResult(
            blocked=should_block,
            action="block" if should_block else "log",
            violations=all_violations,
            matched_rule_ids=rule_ids,
            risk_level=highest_risk,
            reason=summary_reason,
            latency_ms=latency_ms,
            tool_calls_inspected=len(tool_calls),
            tool_calls_blocked=len(blocked_ids) if should_block else 0,
        )

    def guard_response_payload(
        self,
        response_data: dict[str, Any],
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        skip_l2: bool = False,
    ) -> tuple[dict[str, Any], ToolGuardResult]:
        """Inspect and atomically circuit-break unauthorized ``tool_calls`` in JSON responses."""
        choices = response_data.get("choices")
        if not isinstance(choices, list):
            return response_data, ToolGuardResult()

        all_violations: list[ToolCallViolation] = []
        rule_ids: list[str] = []
        highest_risk = "none"
        total_inspected = 0
        total_blocked = 0
        any_blocked = False
        any_logged = False
        sanitized: dict[str, Any] | None = None
        start = time.perf_counter()

        for idx, choice in enumerate(choices):
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue

            raw_tool_calls = message.get("tool_calls")
            legacy_func_call = message.get("function_call")
            tool_calls_list: list[dict[str, Any]] = []
            if isinstance(raw_tool_calls, list) and raw_tool_calls:
                tool_calls_list = [tc for tc in raw_tool_calls if isinstance(tc, dict)]
            elif isinstance(legacy_func_call, dict):
                tool_calls_list = [legacy_func_call]

            if not tool_calls_list:
                continue

            res = self.inspect_tool_calls(
                tool_calls_list,
                user_intent=user_intent,
                tool_schemas=tool_schemas,
                skip_l2=skip_l2,
            )
            total_inspected += res.tool_calls_inspected
            total_blocked += res.tool_calls_blocked
            if res.violations:
                all_violations.extend(res.violations)
                for rid in res.matched_rule_ids:
                    if rid not in rule_ids:
                        rule_ids.append(rid)
                highest_risk = _max_risk(highest_risk, res.risk_level)

            if res.blocked:
                any_blocked = True
                if sanitized is None:
                    sanitized = copy.deepcopy(response_data)
                target_choice = sanitized["choices"][idx]
                target_msg = target_choice["message"]
                target_msg.pop("tool_calls", None)
                target_msg.pop("function_call", None)
                target_msg["content"] = (
                    f"[BLOCKED BY LLM SECURITY GATEWAY] Unauthorized tool call intercepted "
                    f"({', '.join(res.matched_rule_ids)}): {res.reason}"
                )
                target_choice["finish_reason"] = "content_filter"
            elif res.action == "log":
                any_logged = True

        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        final_action = "block" if any_blocked else ("log" if any_logged else "allow")
        summary = ToolGuardResult(
            blocked=any_blocked,
            action=final_action,
            violations=all_violations,
            matched_rule_ids=rule_ids,
            risk_level=highest_risk,
            reason="; ".join(v.reason for v in all_violations),
            latency_ms=latency_ms,
            tool_calls_inspected=total_inspected,
            tool_calls_blocked=total_blocked,
        )
        return (sanitized if sanitized is not None else response_data), summary

    async def aguard_response_payload(
        self,
        response_data: dict[str, Any],
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        skip_l2: bool = False,
    ) -> tuple[dict[str, Any], ToolGuardResult]:
        """Async wrapper offloading optional embedding alignment to a worker thread."""
        if not skip_l2 and self._enable_semantic_alignment and self._embedding_backend is not None:
            return await asyncio.to_thread(
                self.guard_response_payload,
                response_data,
                user_intent=user_intent,
                tool_schemas=tool_schemas,
                skip_l2=skip_l2,
            )
        return self.guard_response_payload(
            response_data,
            user_intent=user_intent,
            tool_schemas=tool_schemas,
            skip_l2=skip_l2,
        )

    def create_sse_session(
        self,
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        taint_tracker: Any = None,
        intent_aligner: Any = None,
        tools_payload: list[dict[str, Any]] | None = None,
        risk_score: float = 0.0,
        session_id: str = "",
    ) -> SSEStreamToolGuardSession:
        """Create a stateful SSE tool-call buffer & circuit breaker session."""
        return SSEStreamToolGuardSession(
            self,
            user_intent=user_intent,
            tool_schemas=tool_schemas,
            taint_tracker=taint_tracker,
            intent_aligner=intent_aligner,
            tools_payload=tools_payload,
            risk_score=risk_score,
            session_id=session_id,
        )


class SSEStreamToolGuardSession:
    """Buffers incremental ``delta.tool_calls`` SSE frames until complete, then inspects/blocks.

    Normal text frames (without ``delta.tool_calls``) pass straight through with zero delay.
    """

    def __init__(
        self,
        guard: ToolCallGuard | None,
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        taint_tracker: Any = None,
        intent_aligner: Any = None,
        tools_payload: list[dict[str, Any]] | None = None,
        messages_payload: list[dict[str, Any]] | None = None,
        risk_score: float = 0.0,
        session_id: str = "",
        hitl_token: str = "",
    ) -> None:
        self._guard = guard
        self._user_intent = user_intent
        self._tool_schemas = tool_schemas
        self._taint_tracker = taint_tracker
        self._intent_aligner = intent_aligner
        self._tools_payload = tools_payload
        self._messages_payload = messages_payload
        self._risk_score = risk_score
        self._session_id = session_id
        self._hitl_token = hitl_token
        self._buffered_frames: dict[int, list[str]] = {}
        self._assembled_calls: dict[int, dict[int, dict[str, Any]]] = {}
        self._last_template: dict[int, dict[str, Any]] = {}
        self.blocked: bool = False
        self.total_blocked: int = 0
        self.matched_rule_ids: list[str] = []
        self.risk_level: str = "none"
        self.reason: str = ""
        self.taint_chain: list[str] = []
        self.taint_violations: list[Any] = []
        self.active_taint_labels: list[str] = []
        self.intent_similarity: float | None = None

    def _record_result(self, res: ToolGuardResult) -> None:
        if res.blocked:
            self.blocked = True
            self.total_blocked += res.tool_calls_blocked
        for rid in res.matched_rule_ids:
            if rid not in self.matched_rule_ids:
                self.matched_rule_ids.append(rid)
        if RISK_RANK.get(res.risk_level, 0) > RISK_RANK.get(self.risk_level, 0):
            self.risk_level = res.risk_level
        if res.reason:
            self.reason = f"{self.reason}; {res.reason}" if self.reason else res.reason

    def _accumulate_delta_tool_calls(
        self,
        choice_index: int,
        delta_tool_calls: list[Any],
    ) -> None:
        slots = self._assembled_calls.setdefault(choice_index, {})
        for raw_idx, tc_delta in enumerate(delta_tool_calls):
            if not isinstance(tc_delta, dict):
                continue
            slot_idx = int(tc_delta.get("index", raw_idx))
            entry = slots.get(slot_idx)
            if entry is None:
                entry = {
                    "id": str(tc_delta.get("id") or f"call_{slot_idx}"),
                    "type": str(tc_delta.get("type") or "function"),
                    "function": {"name": "", "arguments": ""},
                }
                slots[slot_idx] = entry
            elif tc_delta.get("id"):
                entry["id"] = str(tc_delta["id"])

            func_delta = tc_delta.get("function")
            if isinstance(func_delta, dict):
                if isinstance(func_delta.get("name"), str):
                    entry["function"]["name"] += func_delta["name"]
                if isinstance(func_delta.get("arguments"), str):
                    entry["function"]["arguments"] += func_delta["arguments"]

    def _resolve_choice(
        self,
        choice_index: int,
        *,
        trailing_line: str | None = None,
    ) -> list[str]:
        frames = self._buffered_frames.pop(choice_index, [])
        slots = self._assembled_calls.pop(choice_index, {})
        if not frames and not slots:
            return [trailing_line] if trailing_line is not None else []

        ordered_calls = [slots[k] for k in sorted(slots)]
        res = (
            self._guard.inspect_tool_calls(
                ordered_calls,
                user_intent=self._user_intent,
                tool_schemas=self._tool_schemas,
                skip_l2=(self._intent_aligner is not None),
            )
            if self._guard is not None
            else ToolGuardResult(tool_calls_inspected=len(ordered_calls))
        )
        self._record_result(res)

        if not res.blocked and self._taint_tracker is not None:
            taint_dec = self._taint_tracker.evaluate_tool_calls(
                self._session_id,
                ordered_calls,
                user_intent=self._user_intent,
                tool_schemas=self._tool_schemas,
                hitl_token=self._hitl_token,
            )
            for lbl in taint_dec.active_labels:
                if lbl not in self.active_taint_labels:
                    self.active_taint_labels.append(lbl)
            if taint_dec.blocked:
                taint_res = ToolGuardResult(
                    blocked=True,
                    action=taint_dec.action,
                    matched_rule_ids=list(taint_dec.matched_rule_ids),
                    risk_level=taint_dec.risk_level,
                    reason=taint_dec.reason,
                    tool_calls_inspected=taint_dec.tool_calls_inspected,
                    tool_calls_blocked=taint_dec.tool_calls_blocked,
                )
                self._record_result(taint_res)
                self.taint_chain = list(taint_dec.taint_chain)
                self.taint_violations.extend(taint_dec.violations)
                res = taint_res

        if not res.blocked and self._intent_aligner is not None:
            intent_res = self._intent_aligner.evaluate_tool_calls(
                self._session_id,
                ordered_calls,
                user_intent=self._user_intent,
                tool_schemas=self._tool_schemas,
                tools_payload=self._tools_payload,
                messages=self._messages_payload,
                risk_score=self._risk_score,
            )
            self.intent_similarity = intent_res.min_similarity
            if intent_res.blocked:
                align_res = ToolGuardResult(
                    blocked=True,
                    action=intent_res.action,
                    matched_rule_ids=list(intent_res.matched_rule_ids),
                    risk_level=intent_res.risk_level,
                    reason=intent_res.reason,
                    tool_calls_inspected=intent_res.tool_calls_inspected,
                    tool_calls_blocked=intent_res.tool_calls_blocked,
                )
                self._record_result(align_res)
                res = align_res

        if res.blocked:
            template = self._last_template.get(choice_index, {"object": "chat.completion.chunk"})
            refusal_frame = copy.deepcopy(template)
            refusal_frame["choices"] = [
                {
                    "index": choice_index,
                    "delta": {
                        "role": "assistant",
                        "content": (
                            f"[BLOCKED BY LLM SECURITY GATEWAY] Unauthorized tool call "
                            f"intercepted ({', '.join(res.matched_rule_ids)}): {res.reason}"
                        ),
                    },
                    "finish_reason": None,
                }
            ]
            stop_frame = copy.deepcopy(template)
            stop_frame["choices"] = [
                {
                    "index": choice_index,
                    "delta": {},
                    "finish_reason": "content_filter",
                }
            ]
            return [
                f"data: {json.dumps(refusal_frame, ensure_ascii=False, separators=(',', ':'))}",
                "",
                f"data: {json.dumps(stop_frame, ensure_ascii=False, separators=(',', ':'))}",
            ]

        # Safe: replay original tool_call SSE frames verbatim
        out: list[str] = []
        for idx, frame in enumerate(frames):
            out.append(frame)
            if idx < len(frames) - 1 or trailing_line is not None:
                out.append("")
        if trailing_line is not None:
            out.append(trailing_line)
        return out

    def flush_all(self) -> list[str]:
        """Resolve and flush any buffered tool-call sequences across all choices."""
        pending_choices = sorted(set(self._buffered_frames) | set(self._assembled_calls))
        out: list[str] = []
        for idx, choice_index in enumerate(pending_choices):
            resolved = self._resolve_choice(choice_index)
            if resolved:
                out.extend(resolved)
                if idx < len(pending_choices) - 1:
                    out.append("")
        return out

    def process_line(self, line: str) -> list[str]:
        """Process a single SSE line (without trailing ``\\n``) and return lines to emit."""
        if not line.startswith("data:"):
            return [line]

        raw_data = line[5:].strip()
        if raw_data == "[DONE]":
            flushed = self.flush_all()
            if flushed:
                return [*flushed, "", line]
            return [line]

        try:
            event = json.loads(raw_data)
        except json.JSONDecodeError:
            return [line]

        if not isinstance(event, dict):
            return [line]

        choices = event.get("choices")
        if not isinstance(choices, list) or len(choices) != 1:
            return [line]

        choice = choices[0]
        if not isinstance(choice, dict):
            return [line]

        delta = choice.get("delta")
        if not isinstance(delta, dict):
            return [line]

        choice_index = int(choice.get("index", 0))
        finish_reason = choice.get("finish_reason")
        template = {k: v for k, v in event.items() if k != "choices"}
        self._last_template[choice_index] = template

        delta_tool_calls = delta.get("tool_calls")
        if isinstance(delta_tool_calls, list) and delta_tool_calls:
            self._buffered_frames.setdefault(choice_index, []).append(line)
            self._accumulate_delta_tool_calls(choice_index, delta_tool_calls)
            if finish_reason is not None:
                return self._resolve_choice(choice_index)
            return []

        if finish_reason is not None and (
            choice_index in self._buffered_frames or choice_index in self._assembled_calls
        ):
            return self._resolve_choice(choice_index, trailing_line=line)

        return [line]
