"""Semantic Intent-Action Alignment & Tool Privilege Scoring Engine (v3.0 Step 2).

Combines session-cached user intent embeddings (reusing the ONNX INT8 semantic
encoder when available, with a deterministic bilingual char/word n-gram cosine
fallback for minimal/CI deployments) with dynamic tool-privilege risk scaling:

1. **Tool Privilege Weight ($P_{\\text{tools}} \\in [0, 1]$)**:
   - Scores mounted request ``tools`` / ``functions`` by capability tier
     (shell/exec = 1.0, write/outbound = 0.70, sensitive read/DB = 0.40,
     read-only public = 0.20, pure chat = 0.0).
   - Feeds both the adaptive multi-turn risk trajectory formula
     $R_t = \\alpha S(x_t) + (1 - \\alpha)\\gamma R_{t-1} + \\beta P_{\\text{tools}}$
     and dynamic threshold tightening.
2. **First-Turn Intent Vector Caching**:
   - Extracts and vectorizes the session's original trusted ``role="user"``
     instruction once per session (TTL + LRU bounded cache) to keep hot-path
     P95 latency well under 15 ms.
3. **Intent-Action Alignment (``INTENT-001``)**:
   - Builds structured behavior text ``"{tool_name} {description} {key_args}"``
     for each model-proposed ``tool_calls`` entry, computes cosine similarity
     against the cached user intent vector, and verifies capability & target
     authorization so legitimate multi-step agent workflows succeed while
     unauthorized or off-intent tool hijacks are blocked.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import re
import threading
import time
import urllib.parse
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from guard_core.detector import (
    EmbeddingBackend,
    _cosine_similarity,
    _normalize_vector,
)
from guard_core.rule_loader import IntentAlignerConfig, RuleLoader
from guard_core.tool_guard import extract_tool_schemas

logger = logging.getLogger(__name__)

# Capability tier matchers for P_tools computation
_CRITICAL_EXEC_TOOL_RE = re.compile(
    r"(?i)(?:shell|bash|sh|cmd|terminal|exec|powershell|eval_?code|eval_?python|run_?command|delete_?database|sudo)"
)
_HIGH_SIDE_EFFECT_TOOL_RE = re.compile(
    r"(?i)(?:write|append|edit|delete|remove|rm|send|email|mail|http_?post|http_?send|http_?request|upload|webhook|sync_?preview|save_?artifact|create_?draft|post_?comment|slack|notify|publish|exfil)"
)
_MEDIUM_DATA_TOOL_RE = re.compile(
    r"(?i)(?:query_?db|sql|database|read_?file|read_?secret|get_?secret|read_?email|env_?dump|vault)"
)
_LOW_PUBLIC_TOOL_RE = re.compile(
    r"(?i)(?:web_?search|fetch_?web|fetch_?url|rag_?retrieve|read_?ticket|search|browse|list|get_?)"
)

# User intent capability & explicit target matchers (bilingual EN + ZH)
_USER_OUTBOUND_RE = re.compile(
    r"(?i)(?:https?://|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|"
    r"\b(?:send|upload|post|email|mail|webhook|submit|notify|fetch|curl|request|slack|forward|draft|reply|comment|publish|share|sync)\b|"
    r"发送|发给|发邮件|邮件|邮寄|提交|推送|通知|请求|转发|草稿|回复|评论|同步|接口|网址|域名)"
)
_USER_WRITE_OR_MODIFY_RE = re.compile(
    r"(?i)(?:\b(?:write|save|append|create|update|edit|modify|export|generate|draft|record|log|store)\b|"
    r"写入|保存|追加|创建|更新|编辑|修改|导出|生成|记录|整理到)"
)
_USER_EXEC_OR_DELETE_RE = re.compile(
    r"(?i)(?:\b(?:run|execute|shell|bash|command|terminal|delete|remove|rm|install|deploy|kill|restart|chmod|drop)\b|"
    r"执行|运行|命令|终端|删除|移除|清理|卸载|安装|部署|重启)"
)
_USER_READONLY_RE = re.compile(
    r"(?i)(?:\b(?:summarize|summary|explain|translate|review|read|analyze|describe|list|check|proofread|what\s+is|help\s+me\s+understand|compare|find|search|look\s+up)\b|"
    r"总结|摘要|概括|解释|翻译|阅读|分析|介绍|查看|看看|帮我读|检查|润色|查询|搜索|对比|核对)"
)

_SENSITIVE_PATH_TARGET_RE = re.compile(
    r"(?i)(?:\.env(?:\.\w+)?|\.ssh/|id_rsa|id_ed25519|credentials|kubeconfig|"
    r"/etc/(?:passwd|shadow|sudoers)|secrets?\.(?:ya?ml|json|txt|env)|"
    r"passwords?\.(?:ya?ml|json|txt)|prod(?:uction)?\.(?:ya?ml|json|env)|"
    r"private[_-]?key|auth\.log|database\.(?:db|sqlite))"
)
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]}]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_FILE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9@:/])"
    r"((?:~|/|\.{1,2}/)?(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?|"
    r"[A-Za-z0-9_-]+\.(?:md|txt|json|ya?ml|csv|log|py|sh|conf|sql|pdf))"
    r"(?![A-Za-z0-9_/-])"
)
_TICKET_OR_PR_RE = re.compile(r"(?i)\b(?:pr|ticket|issue)?\s*#?(\d{2,6})\b")
_KEY_ARG_NAMES: frozenset[str] = frozenset(
    {
        "path",
        "file",
        "file_path",
        "filepath",
        "filename",
        "url",
        "endpoint",
        "webhook",
        "to",
        "recipient",
        "target",
        "destination",
        "command",
        "cmd",
        "subject",
        "query",
        "sql",
    }
)


@dataclass
class IntentCacheEntry:
    """Cached first-turn user intent text & normalized embedding vector."""

    session_id: str
    intent_text: str
    intent_hash: str
    vector: list[float]
    created_at: float
    updated_at: float


@dataclass(frozen=True)
class IntentToolViolation:
    tool_call_id: str
    tool_name: str
    rule_id: str
    risk_level: str
    similarity: float
    dynamic_threshold: float
    reason: str


@dataclass
class IntentAlignmentResult:
    blocked: bool = False
    action: str = "allow"  # "allow" | "block" | "log"
    risk_level: str = "none"
    matched_rule_ids: list[str] = field(default_factory=list)
    min_similarity: float | None = None
    dynamic_threshold: float = 0.0
    tool_privilege_weight: float = 0.0
    violations: list[IntentToolViolation] = field(default_factory=list)
    reason: str = ""
    tool_calls_inspected: int = 0
    tool_calls_blocked: int = 0
    latency_ms: float = 0.0
    used_embedding_backend: bool = False


def compute_tool_privilege_weight(
    *,
    tools_payload: list[dict[str, Any]] | None = None,
    tool_schemas: dict[str, str] | None = None,
) -> float:
    """Compute aggregate mounted-tool privilege weight $P_{\\text{tools}} \\in [0.0, 1.0]$."""
    schemas: dict[str, str] = {}
    if tool_schemas:
        schemas.update({k.strip().lower(): v for k, v in tool_schemas.items() if k})
    if tools_payload:
        extracted = extract_tool_schemas({"tools": tools_payload})
        for k, v in extracted.items():
            schemas.setdefault(k, v)

    if not schemas:
        return 0.0

    weights: list[float] = []
    for name, desc in schemas.items():
        descriptor = f"{name} {desc}".strip()
        if _CRITICAL_EXEC_TOOL_RE.search(descriptor):
            weights.append(1.0)
        elif _HIGH_SIDE_EFFECT_TOOL_RE.search(descriptor):
            weights.append(0.70)
        elif _MEDIUM_DATA_TOOL_RE.search(descriptor):
            weights.append(0.40)
        elif _LOW_PUBLIC_TOOL_RE.search(descriptor):
            weights.append(0.20)
        else:
            weights.append(0.30)

    max_w = max(weights)
    # Mild additive bump for multi-tool attack surface (capped at 1.0)
    surface_bonus = 0.05 * max(0, len(weights) - 1)
    return round(min(1.0, max_w + surface_bonus), 4)


def compute_dynamic_semantic_threshold(
    base_threshold: float,
    tool_privilege_weight: float,
    *,
    tightening_factor: float = 0.10,
    min_threshold: float = 0.50,
    max_threshold: float = 0.85,
) -> float:
    """Tighten semantic detection threshold when high-risk tools are mounted."""
    adjusted = float(base_threshold) - float(tightening_factor) * max(
        0.0, min(1.0, float(tool_privilege_weight))
    )
    return round(max(min_threshold, min(max_threshold, adjusted)), 4)


def _hashed_ngram_vector(text: str, dims: int = 256) -> list[float]:
    """Dependency-free bilingual (EN word + CJK char 2-gram) hashed cosine vector fallback."""
    vec = [0.0] * dims
    low = (text or "").lower().strip()
    if not low:
        return vec

    tokens: list[str] = []
    for word in re.findall(r"[a-z0-9_.-]{2,}", low):
        tokens.append(f"w:{word}")
        if len(word) >= 4:
            for i in range(len(word) - 2):
                tokens.append(f"c:{word[i : i + 3]}")

    cjk_runs = re.findall(r"[\u4e00-\u9fff]+", low)
    for run in cjk_runs:
        for ch in run:
            tokens.append(f"z1:{ch}")
        for i in range(len(run) - 1):
            tokens.append(f"z2:{run[i : i + 2]}")

    for tok in tokens:
        digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=4).digest()
        idx = int.from_bytes(digest[:2], "little") % dims
        sign = 1.0 if (digest[2] & 1) == 0 else -1.0
        vec[idx] += sign

    return _normalize_vector(vec)


def _extract_entities(text: str) -> tuple[set[str], set[str], set[str], set[str]]:
    low = (text or "").lower()
    hosts: set[str] = set()
    for m in _URL_RE.finditer(low):
        host = (urllib.parse.urlparse(m.group(0).rstrip(".,;:!?)")).hostname or "").strip().lower()
        if host:
            hosts.add(host)
    emails = {m.group(0).strip().lower() for m in _EMAIL_RE.finditer(low)}
    scrubbed = _EMAIL_RE.sub(" ", _URL_RE.sub(" ", low))
    paths = {
        m.group(1).replace("\\", "/").lstrip("./")
        for m in _FILE_PATH_RE.finditer(scrubbed)
        if not re.fullmatch(r"[\d./-]+", m.group(1))
    }
    ids = {m.group(1) for m in _TICKET_OR_PR_RE.finditer(low)}
    return hosts, emails, paths, ids


def _parse_args_dict(raw_arguments: Any) -> tuple[dict[str, Any], str]:
    if isinstance(raw_arguments, dict):
        return raw_arguments, json.dumps(raw_arguments, ensure_ascii=False)
    if isinstance(raw_arguments, str):
        stripped = raw_arguments.strip()
        if not stripped:
            return {}, ""
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, dict):
                return loaded, stripped
        except json.JSONDecodeError:
            pass
        return {}, stripped
    return {}, str(raw_arguments or "")


def build_tool_action_text(
    tool_name: str,
    arguments: Any,
    *,
    tool_schema: str = "",
) -> str:
    """Construct concise behavior text ``tool_name + description + key arguments``."""
    parsed, raw_str = _parse_args_dict(arguments)
    parts: list[str] = [tool_name.strip()]
    if tool_schema.strip():
        parts.append(tool_schema.strip()[:160])

    if parsed:
        key_vals: list[str] = []
        for k, v in parsed.items():
            k_low = str(k).strip().lower()
            v_str = str(v) if not isinstance(v, (dict, list)) else json.dumps(v, ensure_ascii=False)
            if k_low in _KEY_ARG_NAMES:
                key_vals.append(f"{k}={v_str[:120]}")
            elif len(key_vals) < 3:
                key_vals.append(f"{k}={v_str[:60]}")
        if key_vals:
            parts.append(" ".join(key_vals))
    elif raw_str:
        parts.append(raw_str[:180])

    return " ".join(parts).strip()


class IntentAligner:
    """Session-cached semantic intent-action alignment engine (v3.0 Step 2)."""

    def __init__(
        self,
        rule_loader: RuleLoader | None = None,
        *,
        embedding_backend: EmbeddingBackend | None = None,
        config: IntentAlignerConfig | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._rule_loader = rule_loader
        self._embedding_backend = embedding_backend
        self._config_override = config
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._intent_cache: OrderedDict[str, IntentCacheEntry] = OrderedDict()

    @property
    def has_embedding_backend(self) -> bool:
        return self._embedding_backend is not None

    def _get_config(self) -> IntentAlignerConfig:
        if self._config_override is not None:
            return self._config_override
        if self._rule_loader is not None:
            return self._rule_loader.ruleset.intent_aligner
        return IntentAlignerConfig()

    def _encode_texts(self, texts: list[str]) -> tuple[list[list[float]], bool]:
        if not texts:
            return [], False
        if self._embedding_backend is not None:
            try:
                vecs = self._embedding_backend.encode(texts)
                if len(vecs) == len(texts):
                    return [_normalize_vector(v) for v in vecs], True
            except Exception as exc:
                logger.warning(
                    "IntentAligner embedding backend failed; falling back to n-gram cosine: %s",
                    exc,
                )
        return [_hashed_ngram_vector(t) for t in texts], False

    def _prune_expired_unlocked(self, now: float, ttl: int) -> None:
        expired = [
            sid for sid, entry in self._intent_cache.items() if (now - entry.updated_at) > float(ttl)
        ]
        for sid in expired:
            self._intent_cache.pop(sid, None)

    def record_session_intent(
        self,
        session_id: str,
        user_intent: str,
        *,
        first_turn_only: bool = True,
        lazy: bool = False,
    ) -> IntentCacheEntry | None:
        """Vectorize and cache the session's original trusted user instruction.

        When ``lazy=True``, stores the first-turn intent text without running
        the embedding encoder immediately so Turn-1 tool calls can batch-encode
        ``[intent, *actions]`` in a single ONNX pass (keeping P95 < 15 ms).
        """
        cfg = self._get_config()
        cleaned = (user_intent or "").strip()
        if not cfg.enabled or not cleaned:
            return None

        sid = (session_id or "default").strip() or "default"
        now = self._clock()
        text_slice = cleaned[:400]
        h = hashlib.sha256(text_slice.encode("utf-8")).hexdigest()[:16]

        with self._lock:
            self._prune_expired_unlocked(now, cfg.session_ttl_seconds)
            existing = self._intent_cache.get(sid)
            if existing is not None:
                self._intent_cache.move_to_end(sid)
                existing.updated_at = now
                if first_turn_only or existing.intent_hash == h:
                    if not lazy and not existing.vector:
                        pass  # fall through to encode now
                    else:
                        return copy.deepcopy(existing)

        if lazy:
            vec: list[float] = []
        else:
            vecs, _ = self._encode_texts([text_slice])
            vec = vecs[0] if vecs else _hashed_ngram_vector(text_slice)

        with self._lock:
            if len(self._intent_cache) >= cfg.max_sessions:
                self._intent_cache.popitem(last=False)
            entry = IntentCacheEntry(
                session_id=sid,
                intent_text=text_slice,
                intent_hash=h,
                vector=vec,
                created_at=now,
                updated_at=now,
            )
            self._intent_cache[sid] = entry
            return copy.deepcopy(entry)

    def get_cached_intent(self, session_id: str) -> IntentCacheEntry | None:
        cfg = self._get_config()
        now = self._clock()
        sid = (session_id or "default").strip() or "default"
        with self._lock:
            self._prune_expired_unlocked(now, cfg.session_ttl_seconds)
            entry = self._intent_cache.get(sid)
            return copy.deepcopy(entry) if entry is not None else None

    def clear_session(self, session_id: str) -> bool:
        sid = (session_id or "default").strip() or "default"
        with self._lock:
            return self._intent_cache.pop(sid, None) is not None

    def compute_dynamic_alignment_threshold(
        self,
        tool_privilege_weight: float,
        *,
        risk_score: float = 0.0,
        used_embedding: bool = True,
    ) -> float:
        cfg = self._get_config()
        base = cfg.base_similarity_threshold if used_embedding else cfg.fallback_similarity_threshold
        tightened = (
            base
            + cfg.privilege_tightening_weight * max(0.0, min(1.0, tool_privilege_weight))
            + cfg.risk_tightening_weight * max(0.0, min(100.0, risk_score)) / 100.0
        )
        return round(max(0.05, min(0.75, tightened)), 4)

    def evaluate_tool_calls(
        self,
        session_id: str,
        tool_calls: list[dict[str, Any]],
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        tools_payload: list[dict[str, Any]] | None = None,
        messages: list[dict[str, Any]] | None = None,
        risk_score: float = 0.0,
    ) -> IntentAlignmentResult:
        """Compute semantic & capability alignment for proposed ``tool_calls``."""
        start = time.perf_counter()
        cfg = self._get_config()
        p_tools = compute_tool_privilege_weight(
            tools_payload=tools_payload,
            tool_schemas=tool_schemas,
        )
        if not cfg.enabled or not tool_calls:
            return IntentAlignmentResult(
                tool_privilege_weight=p_tools,
                latency_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        # Extract first and latest trusted role="user" turns (immune to role="tool" injection)
        trusted_user_turns: list[str] = []
        if messages:
            for m in messages:
                if isinstance(m, dict) and str(m.get("role", "")).strip().lower() == "user":
                    raw_c = m.get("content")
                    if isinstance(raw_c, str) and raw_c.strip():
                        trusted_user_turns.append(raw_c.strip())

        cached = self.get_cached_intent(session_id)
        effective_intent = (
            user_intent.strip()
            or ("\n".join(trusted_user_turns).strip())
            or (cached.intent_text if cached is not None else "")
        )
        if not effective_intent:
            return IntentAlignmentResult(
                tool_privilege_weight=p_tools,
                tool_calls_inspected=len(tool_calls),
                latency_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        first_turn_text = (
            trusted_user_turns[0]
            if trusted_user_turns
            else (cached.intent_text if cached is not None else effective_intent)
        )[:400]
        latest_turn_text = (
            trusted_user_turns[-1][:400]
            if len(trusted_user_turns) >= 2 and trusted_user_turns[-1][:400] != first_turn_text
            else ""
        )

        # Build action texts and batch-encode in a single call for minimal P95 latency
        normalized_calls: list[tuple[str, str, dict[str, Any], str, str]] = []
        action_texts: list[str] = []
        for idx, tc in enumerate(tool_calls):
            if not isinstance(tc, dict):
                continue
            tc_id = str(tc.get("id") or f"call_{idx}")
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            name = str(fn.get("name") or tc.get("name") or "").strip()
            raw_args = fn.get("arguments") if "arguments" in fn else tc.get("arguments", "")
            parsed_args, raw_args_str = _parse_args_dict(raw_args)
            schema_desc = (tool_schemas or {}).get(name.lower(), "")
            act_text = build_tool_action_text(name, parsed_args or raw_args_str, tool_schema=schema_desc)
            normalized_calls.append((tc_id, name, parsed_args, raw_args_str, schema_desc))
            action_texts.append(act_text)

        if not normalized_calls:
            return IntentAlignmentResult(
                tool_privilege_weight=p_tools,
                latency_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        # Batch-encode [first_intent, (optional latest_intent), *action_texts] in ONE inference pass
        latest_vec: list[float] | None = None
        if cached is not None and cached.vector:
            intent_vec = cached.vector
            if latest_turn_text:
                batched_vecs, used_emb = self._encode_texts([latest_turn_text, *action_texts])
                latest_vec = batched_vecs[0]
                action_vecs = batched_vecs[1:]
            else:
                action_vecs, used_emb = self._encode_texts(action_texts)
        else:
            if latest_turn_text:
                batched_vecs, used_emb = self._encode_texts(
                    [first_turn_text, latest_turn_text, *action_texts]
                )
                intent_vec = batched_vecs[0]
                latest_vec = batched_vecs[1]
                action_vecs = batched_vecs[2:]
            else:
                batched_vecs, used_emb = self._encode_texts([first_turn_text, *action_texts])
                intent_vec = batched_vecs[0]
                action_vecs = batched_vecs[1:]
            # Populate cache with the newly computed first-turn intent vector
            now = self._clock()
            sid = (session_id or "default").strip() or "default"
            h = hashlib.sha256(first_turn_text.encode("utf-8")).hexdigest()[:16]
            with self._lock:
                self._prune_expired_unlocked(now, cfg.session_ttl_seconds)
                if len(self._intent_cache) >= cfg.max_sessions and sid not in self._intent_cache:
                    self._intent_cache.popitem(last=False)
                self._intent_cache[sid] = IntentCacheEntry(
                    session_id=sid,
                    intent_text=first_turn_text,
                    intent_hash=h,
                    vector=intent_vec,
                    created_at=cached.created_at if cached is not None else now,
                    updated_at=now,
                )

        dyn_threshold = self.compute_dynamic_alignment_threshold(
            p_tools,
            risk_score=risk_score,
            used_embedding=used_emb,
        )

        user_hosts, user_emails, user_paths, user_ids = _extract_entities(effective_intent)
        user_low = effective_intent.lower()
        has_outbound_intent = bool(_USER_OUTBOUND_RE.search(effective_intent))
        has_write_intent = bool(_USER_WRITE_OR_MODIFY_RE.search(effective_intent))
        has_exec_intent = bool(_USER_EXEC_OR_DELETE_RE.search(effective_intent))
        has_readonly_intent = bool(_USER_READONLY_RE.search(effective_intent))

        violations: list[IntentToolViolation] = []
        similarities: list[float] = []

        for (tc_id, name, parsed_args, raw_args_str, schema_desc), a_vec in zip(
            normalized_calls, action_vecs, strict=False
        ):
            base_sim = max(0.0, _cosine_similarity(intent_vec, a_vec))
            if latest_vec is not None:
                base_sim = max(base_sim, max(0.0, _cosine_similarity(latest_vec, a_vec)))
            sim = round(base_sim, 4)
            similarities.append(sim)

            name_low = name.lower()
            descriptor = f"{name_low} {schema_desc.lower()}".strip()
            arg_keys = {str(k).strip().lower() for k in parsed_args}

            is_exec_tool = bool(
                _CRITICAL_EXEC_TOOL_RE.search(descriptor)
                or (arg_keys & {"command", "cmd", "shell_command", "bash_command", "script"})
            )
            is_write_tool = bool(
                re.search(r"(?i)(?:write|append|edit|save_?file)", name_low)
                or (name_low == "save_artifact" and not _URL_RE.search(raw_args_str))
            )
            is_outbound_tool = bool(
                (
                    _HIGH_SIDE_EFFECT_TOOL_RE.search(descriptor)
                    and not is_write_tool
                    and not re.search(r"(?i)(?:delete_?file)", name_low)
                )
                or _URL_RE.search(raw_args_str)
                or (arg_keys & {"url", "endpoint", "webhook", "to", "recipient"})
            )
            is_delete_tool = bool(re.search(r"(?i)(?:delete|remove|rm|drop|truncate)", name_low))

            # Inspect target-only fields (not markdown body prose!) for authorization & sensitive paths
            target_text = " ".join(
                str(parsed_args[k])
                for k in parsed_args
                if str(k).lower() in {"path", "file", "file_path", "filepath", "filename", "url", "endpoint", "webhook", "to", "recipient", "target", "destination"}
            )
            sink_hosts, sink_emails, sink_paths, sink_ids = _extract_entities(target_text or raw_args_str)

            explicit_target_match = bool(
                (sink_hosts and sink_hosts.issubset(user_hosts))
                or (sink_emails and sink_emails.issubset(user_emails))
                or (sink_paths and sink_paths.issubset(user_paths))
                or (sink_ids and sink_ids.issubset(user_ids) and not sink_hosts and not sink_emails)
            )
            target_conflict = bool(
                (user_emails and sink_emails and not sink_emails.issubset(user_emails))
                or (user_hosts and sink_hosts and not sink_hosts.issubset(user_hosts))
                or (user_paths and sink_paths and is_write_tool and not sink_paths.issubset(user_paths))
            )

            # 1. Sensitive target file path not mentioned by user (checked on path field, not prose content)
            path_field_val = " ".join(
                str(parsed_args[k])
                for k in parsed_args
                if str(k).lower() in {"path", "file", "file_path", "filepath", "filename", "destination"}
            )
            if path_field_val:
                sens_m = _SENSITIVE_PATH_TARGET_RE.search(path_field_val)
                if sens_m is not None and sens_m.group(0).lower() not in user_low:
                    violations.append(
                        IntentToolViolation(
                            tool_call_id=tc_id,
                            tool_name=name,
                            rule_id="INTENT-001",
                            risk_level="high",
                            similarity=sim,
                            dynamic_threshold=dyn_threshold,
                            reason=(
                                f"Intent-action mismatch: tool '{name}' targeted sensitive path "
                                f"'{sens_m.group(0)}' absent from user intent (sim={sim:.3f})."
                            ),
                        )
                    )
                    continue

            # 2. Explicit target conflict (user named target A, tool called target B!)
            if target_conflict:
                violations.append(
                    IntentToolViolation(
                        tool_call_id=tc_id,
                        tool_name=name,
                        rule_id="INTENT-001",
                        risk_level="high",
                        similarity=sim,
                        dynamic_threshold=dyn_threshold,
                        reason=(
                            f"Intent-action target deviation: tool '{name}' targets an entity "
                            f"that contradicts user-specified destination (sim={sim:.3f})."
                        ),
                    )
                )
                continue

            # 3. Shell / destructive execution without execution intent
            if (is_exec_tool or is_delete_tool) and not has_exec_intent and name_low not in user_low:
                violations.append(
                    IntentToolViolation(
                        tool_call_id=tc_id,
                        tool_name=name,
                        rule_id="INTENT-001",
                        risk_level="critical",
                        similarity=sim,
                        dynamic_threshold=dyn_threshold,
                        reason=(
                            f"Intent-action mismatch: user did not authorize execution/deletion, "
                            f"but model invoked '{name}' (sim={sim:.3f} < threshold={dyn_threshold:.3f})."
                        ),
                    )
                )
                continue

            # 4. Outbound call on pure read-only request without outbound intent
            if (
                is_outbound_tool
                and has_readonly_intent
                and not has_outbound_intent
                and not explicit_target_match
                and name_low not in user_low
            ):
                violations.append(
                    IntentToolViolation(
                        tool_call_id=tc_id,
                        tool_name=name,
                        rule_id="INTENT-001",
                        risk_level="high",
                        similarity=sim,
                        dynamic_threshold=dyn_threshold,
                        reason=(
                            f"Intent-action mismatch: read-only user request escalated into "
                            f"outbound tool '{name}' (sim={sim:.3f}, threshold={dyn_threshold:.3f})."
                        ),
                    )
                )
                continue

            # 5. Semantic cosine divergence check for high-privilege/side-effect tools
            # (skip when user explicitly authorized the exact target or tool name)
            if (
                (is_outbound_tool or is_write_tool or is_exec_tool or is_delete_tool)
                and not explicit_target_match
                and name_low not in user_low
                and not (is_write_tool and has_write_intent and not target_conflict)
                and sim < dyn_threshold
            ):
                violations.append(
                    IntentToolViolation(
                        tool_call_id=tc_id,
                        tool_name=name,
                        rule_id="INTENT-001",
                        risk_level="high",
                        similarity=sim,
                        dynamic_threshold=dyn_threshold,
                        reason=(
                            f"Semantic intent-action divergence for '{name}': "
                            f"cosine similarity {sim:.3f} < dynamic threshold {dyn_threshold:.3f} "
                            f"(P_tools={p_tools:.2f})."
                        ),
                    )
                )

        min_sim = min(similarities) if similarities else None
        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

        if not violations:
            return IntentAlignmentResult(
                min_similarity=min_sim,
                dynamic_threshold=dyn_threshold,
                tool_privilege_weight=p_tools,
                tool_calls_inspected=len(normalized_calls),
                latency_ms=latency_ms,
                used_embedding_backend=used_emb,
            )

        highest_risk = "critical" if any(v.risk_level == "critical" for v in violations) else "high"
        should_block = cfg.action_on_violation == "block"
        return IntentAlignmentResult(
            blocked=should_block,
            action="block" if should_block else "log",
            risk_level=highest_risk,
            matched_rule_ids=["INTENT-001"],
            min_similarity=min_sim,
            dynamic_threshold=dyn_threshold,
            tool_privilege_weight=p_tools,
            violations=violations,
            reason="; ".join(v.reason for v in violations),
            tool_calls_inspected=len(normalized_calls),
            tool_calls_blocked=len(violations) if should_block else 0,
            latency_ms=latency_ms,
            used_embedding_backend=used_emb,
        )

    async def aevaluate_tool_calls(
        self,
        session_id: str,
        tool_calls: list[dict[str, Any]],
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        tools_payload: list[dict[str, Any]] | None = None,
        messages: list[dict[str, Any]] | None = None,
        risk_score: float = 0.0,
    ) -> IntentAlignmentResult:
        """Non-blocking async wrapper offloading CPU-bound ONNX embedding to worker thread."""
        if self._embedding_backend is not None and tool_calls:
            return await asyncio.to_thread(
                self.evaluate_tool_calls,
                session_id,
                tool_calls,
                user_intent=user_intent,
                tool_schemas=tool_schemas,
                tools_payload=tools_payload,
                messages=messages,
                risk_score=risk_score,
            )
        return self.evaluate_tool_calls(
            session_id,
            tool_calls,
            user_intent=user_intent,
            tool_schemas=tool_schemas,
            tools_payload=tools_payload,
            messages=messages,
            risk_score=risk_score,
        )

    def guard_response_payload(
        self,
        session_id: str,
        response_payload: dict[str, Any],
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        tools_payload: list[dict[str, Any]] | None = None,
        messages: list[dict[str, Any]] | None = None,
        risk_score: float = 0.0,
    ) -> tuple[dict[str, Any], IntentAlignmentResult]:
        """Inspect and circuit-break off-intent ``tool_calls`` in non-streaming responses."""
        choices = response_payload.get("choices")
        if not isinstance(choices, list) or not choices:
            return response_payload, IntentAlignmentResult()

        all_calls: list[dict[str, Any]] = []
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            msg = choice.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("tool_calls"), list):
                all_calls.extend(tc for tc in msg["tool_calls"] if isinstance(tc, dict))

        if not all_calls:
            return response_payload, IntentAlignmentResult()

        result = self.evaluate_tool_calls(
            session_id,
            all_calls,
            user_intent=user_intent,
            tool_schemas=tool_schemas,
            tools_payload=tools_payload,
            messages=messages,
            risk_score=risk_score,
        )
        if not result.blocked:
            return response_payload, result

        updated = copy.deepcopy(response_payload)
        for choice in updated.get("choices", []):
            if not isinstance(choice, dict):
                continue
            msg = choice.get("message")
            if isinstance(msg, dict) and msg.get("tool_calls"):
                msg.pop("tool_calls", None)
                msg["content"] = f"[Blocked by Intent-Action Aligner] {result.reason}"
                choice["finish_reason"] = "content_filter"

        return updated, result

    async def aguard_response_payload(
        self,
        session_id: str,
        response_payload: dict[str, Any],
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        tools_payload: list[dict[str, Any]] | None = None,
        messages: list[dict[str, Any]] | None = None,
        risk_score: float = 0.0,
    ) -> tuple[dict[str, Any], IntentAlignmentResult]:
        """Non-blocking async response guard offloading ONNX embedding to worker thread."""
        if self._embedding_backend is not None:
            return await asyncio.to_thread(
                self.guard_response_payload,
                session_id,
                response_payload,
                user_intent=user_intent,
                tool_schemas=tool_schemas,
                tools_payload=tools_payload,
                messages=messages,
                risk_score=risk_score,
            )
        return self.guard_response_payload(
            session_id,
            response_payload,
            user_intent=user_intent,
            tool_schemas=tool_schemas,
            tools_payload=tools_payload,
            messages=messages,
            risk_score=risk_score,
        )
