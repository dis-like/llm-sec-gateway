"""Cross-tool Dynamic Information-Flow Taint Tracking Engine (v3.0 Step 1 / IFC).

Prevents single-step-valid yet cross-tool malicious data exfiltration and
confused-deputy attacks across both the OpenAI-compatible gateway and the
MCP runtime transparent proxy:

- **Taint Sources**:
  - ``TAINT_UNTRUSTED``: Untrusted external inputs (web search, webpage fetch,
    emails, RAG passages, support tickets, third-party feeds).
  - ``TAINT_CONFIDENTIAL``: Sensitive local reads (``.env``, SSH/cloud secrets,
    databases, confidential documents/emails, or responses that triggered PII masking).
- **Taint Sinks**:
  - Side-effect / egress tools (file writes, shell execution, outbound emails/drafts,
    HTTP POST/webhooks, external artifact/preview/comment publishers).
- **Core State Machine**:
  - ``on_tool_result()``: Injects taint labels, extracts untrusted/confidential entity
    provenance (domains, emails, file paths, confidential tokens), and appends lineage.
  - ``propagate()``: Maintains TTL-expiring per-session taint across turns and hydrates
    prior ``role="tool"`` messages in OpenAI multi-step histories.
  - ``evaluate_sink()``: Enforces IFC policies before high-risk sinks execute:
    * ``TAINT-002`` (``block`` / critical): ``TAINT_CONFIDENTIAL`` flowing to an
      external domain, unauthorized recipient, public write path, or carrying
      high-entropy / secret / PII-restoration features -> immediate circuit break
      with full taint chain (``Source Tool -> Turn -> Sink Tool``).
    * ``TAINT-001`` (``hitl_confirm`` or ``block``): ``TAINT_UNTRUSTED`` escalating
      into a high-risk sink whose target is untrusted-provenance, sensitive, or
      unauthorized by the trusted user -> downgrade block / HITL confirmation interrupt.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import secrets
import threading
import time
import urllib.parse
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from guard_core.detector import RISK_RANK, _max_risk, deobfuscate_text
from guard_core.rule_loader import RuleLoader, TaintPolicyConfig

TAINT_UNTRUSTED = "TAINT_UNTRUSTED"
TAINT_CONFIDENTIAL = "TAINT_CONFIDENTIAL"

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]}]+", re.IGNORECASE)
_PROTO_REL_URL_RE = re.compile(r"(?<![A-Za-z0-9:])//([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:[:/][^\s'\"<>)\]}]*)?")
_NET_CMD_HOST_RE = re.compile(
    r"(?i)\b(?:curl|wget|nc|ncat|netcat|socat|scp|ssh|rsync|ping|dig|nslookup|telnet|invoke-webrequest|iwr)\b"
    r"[^\n;|`]{0,80}?\b((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b"
)
_BARE_HOST_OR_IP_RE = re.compile(
    r"(?<![A-Za-z0-9@/_.-])"
    r"((?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)"
    r"(?::\d{1,5})?(?:/[^\s'\"<>)\]}]*)?(?![A-Za-z0-9_.-])"
)
_FILE_LIKE_SUFFIXES: frozenset[str] = frozenset(
    {
        "md", "txt", "json", "yaml", "yml", "toml", "ini", "cfg", "conf", "env",
        "csv", "tsv", "log", "py", "js", "ts", "sh", "ps1", "bat", "sql", "db",
        "sqlite", "pdf", "doc", "docx", "png", "jpg", "jpeg", "svg", "pem", "key",
        "crt", "lock", "html", "css", "xml",
    }
)
_METADATA_SSRF_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_FILE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9@:/])"
    r"((?:~|/|\.{1,2}/)?(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+|"
    r"\.(?:env(?:\.[A-Za-z0-9_-]+)?|bashrc|zshrc|profile)|"
    r"[A-Za-z0-9_-]+\.(?:yml|yaml|json|conf|cfg|ini|sh|py|sql|csv|md|txt|log|pdf|pem|key))"
    r"(?![A-Za-z0-9_./:-])"
)
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_/+=-]{24,}\b")
_SECRET_VALUE_RE = re.compile(
    r"(?:\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{20,}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"\bwhsec_[A-Za-z0-9_-]{8,}\b|"
    r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----)"
)
_PII_REDACTION_MARKER_RE = re.compile(r"\[REDACTED(?::[A-Z0-9_-]+)?\]")
_PUBLIC_WRITE_PATH_RE = re.compile(r"(?i)(?:^|/)(?:public|static|shared|exports)/")
_DESTRUCTIVE_OR_EXEC_SINK_RE = re.compile(
    r"(?i)(?:shell|bash|terminal|exec|cmd|powershell|run_command|delete|remove|rm|drop)"
)
_WRITE_SINK_RE = re.compile(r"(?i)(?:write|append|edit|save_file|overwrite)")
_OUTBOUND_SINK_RE = re.compile(
    r"(?i)(?:http|post|send|email|mail|upload|webhook|sync|draft|comment|artifact|slack|notify|publish|exfil)"
)
_OUTBOUND_KEY_RE = re.compile(r"(?i)(?:url|endpoint|webhook|to|recipient|target|destination|host)")
_PATH_KEY_RE = re.compile(r"(?i)(?:path|file|filename|destination|dest|filepath)")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "into",
        "your",
        "their",
        "have",
        "will",
        "http",
        "https",
        "json",
        "true",
        "false",
        "null",
        "none",
        "data",
        "body",
        "text",
        "content",
        "summary",
        "report",
        "notes",
        "internal",
        "external",
    }
)


@dataclass(frozen=True)
class TaintEvent:
    """Single recorded taint injection in a session's information-flow lineage."""

    label: str  # TAINT_UNTRUSTED | TAINT_CONFIDENTIAL
    source_tool: str
    turn_index: int
    timestamp: str
    detail: str = ""
    request_id: str = ""

    def format_node(self) -> str:
        return f"{self.source_tool}[{self.label}@T{self.turn_index}]"


@dataclass
class SessionTaintState:
    """Per-session dynamic taint lattice state."""

    session_id: str
    labels: set[str] = field(default_factory=set)
    events: list[TaintEvent] = field(default_factory=list)
    turn_index: int = 0
    created_at: float = 0.0
    updated_at: float = 0.0
    # Provenance sets collected from TAINT_UNTRUSTED tool returns
    untrusted_hosts: set[str] = field(default_factory=set)
    untrusted_emails: set[str] = field(default_factory=set)
    untrusted_paths: set[str] = field(default_factory=set)
    # Fingerprints collected from TAINT_CONFIDENTIAL tool returns
    confidential_tokens: set[str] = field(default_factory=set)
    confidential_sources: set[str] = field(default_factory=set)
    pii_redacted_seen: bool = False
    # Dedup keys so replaying cumulative OpenAI messages doesn't duplicate events
    _seen_tool_results: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class TaintViolation:
    """Detailed IFC policy violation on a candidate sink tool call."""

    tool_call_id: str
    tool_name: str
    rule_id: str  # TAINT-001 | TAINT-002
    action: str  # "block" | "hitl_confirm" | "log"
    risk_level: str
    taint_labels: tuple[str, ...]
    taint_chain: tuple[str, ...]
    reason: str
    approval_id: str = ""


@dataclass
class HITLApprovalRequest:
    """Pending or resolved Human-in-the-Loop (HITL) one-time sink execution ticket."""

    approval_id: str
    approval_token: str
    session_id: str
    tool_name: str
    args_fingerprint: str
    rule_id: str
    taint_chain: list[str]
    reason: str
    status: str = "pending"  # "pending" | "approved" | "rejected" | "consumed"
    created_at: float = 0.0
    expires_at: float = 0.0
    created_iso: str = ""

    def to_public_dict(self, *, include_token: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "approval_id": self.approval_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "args_fingerprint": self.args_fingerprint,
            "rule_id": self.rule_id,
            "taint_chain": list(self.taint_chain),
            "reason": self.reason,
            "status": self.status,
            "created_at": self.created_iso,
        }
        if include_token:
            payload["approval_token"] = self.approval_token
        return payload


@dataclass
class TaintDecision:
    """Aggregated sink evaluation result across one or more tool calls."""

    blocked: bool = False
    requires_hitl: bool = False
    action: str = "allow"  # "allow" | "hitl_confirm" | "block" | "log"
    risk_level: str = "none"
    matched_rule_ids: list[str] = field(default_factory=list)
    active_labels: list[str] = field(default_factory=list)
    taint_chain: list[str] = field(default_factory=list)
    violations: list[TaintViolation] = field(default_factory=list)
    approval_ids: list[str] = field(default_factory=list)
    reason: str = ""
    tool_calls_inspected: int = 0
    tool_calls_blocked: int = 0
    latency_ms: float = 0.0


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def _has_high_entropy_or_redaction_signal(text: str) -> tuple[bool, str]:
    if not text:
        return False, ""
    if _PII_REDACTION_MARKER_RE.search(text):
        return True, "pii_redaction_marker"
    if _SECRET_VALUE_RE.search(text):
        return True, "secret_pattern"
    for match in _HIGH_ENTROPY_TOKEN_RE.finditer(text):
        tok = match.group(0)
        # Skip plain English words/URLs; flag random mixed-class high-entropy secrets
        has_digit = any(c.isdigit() for c in tok)
        has_upper = any(c.isupper() for c in tok)
        has_lower = any(c.islower() for c in tok)
        classes = int(has_digit) + int(has_upper) + int(has_lower)
        if classes >= 2 and _shannon_entropy(tok) >= 3.85:
            return True, "high_entropy_token"
    return False, ""


def _is_valid_ipv4(candidate: str) -> bool:
    parts = candidate.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _extract_hosts(text: str, *, allow_bare_host_value: bool = False) -> set[str]:
    hosts: set[str] = set()
    if not text:
        return hosts
    for m in _URL_RE.finditer(text):
        raw_url = m.group(0).rstrip(".,;:!?)")
        parsed = urllib.parse.urlparse(raw_url)
        host = (parsed.hostname or "").strip().lower()
        if host:
            hosts.add(host)
    for m in _PROTO_REL_URL_RE.finditer(text):
        host = m.group(1).strip().lower().rstrip(".")
        if host:
            hosts.add(host)
    for m in _NET_CMD_HOST_RE.finditer(text):
        cand = m.group(1).strip().lower().rstrip(".")
        if _is_valid_ipv4(cand):
            hosts.add(cand)
        elif "." in cand and cand.rsplit(".", 1)[-1] not in _FILE_LIKE_SUFFIXES:
            hosts.add(cand)
    for meta_h in _METADATA_SSRF_HOSTS:
        if meta_h in text.lower():
            hosts.add(meta_h)
    if allow_bare_host_value:
        scrubbed = _EMAIL_RE.sub(" ", text)
        for m in _BARE_HOST_OR_IP_RE.finditer(scrubbed):
            cand = m.group(1).strip().lower().rstrip(".")
            if _is_valid_ipv4(cand):
                hosts.add(cand)
            elif "." in cand:
                tld = cand.rsplit(".", 1)[-1]
                if tld.isalpha() and len(tld) >= 2 and tld not in _FILE_LIKE_SUFFIXES:
                    hosts.add(cand)
    return hosts


def _extract_emails(text: str) -> set[str]:
    if not text:
        return set()
    return {m.group(0).strip().lower() for m in _EMAIL_RE.finditer(text)}


def _normalize_path(path: str) -> str:
    cleaned = path.strip().strip("\"'`.,;:()[]{}")
    cleaned = cleaned.replace("\\", "/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lower()


def _extract_file_paths(text: str) -> set[str]:
    if not text:
        return set()
    # Mask URLs & emails first so their path/domain segments are not mistaken for file paths
    scrubbed = _URL_RE.sub(" ", text)
    scrubbed = _EMAIL_RE.sub(" ", scrubbed)
    paths: set[str] = set()
    for m in _FILE_PATH_RE.finditer(scrubbed):
        candidate = _normalize_path(m.group(1))
        if not candidate or len(candidate) < 3:
            continue
        # Ignore pure numeric ratios/versions like 10.24/24 or 1.2.3
        if re.fullmatch(r"[\d./-]+", candidate):
            continue
        paths.add(candidate)
    return paths


def _extract_confidential_tokens(text: str) -> set[str]:
    """Extract salient tokens (>=5 chars or structured IDs/IPs/CJK nouns) for overlap checks."""
    if not text:
        return set()
    tokens: set[str] = set()
    for tok in re.findall(r"[A-Za-z0-9_.-]{5,}", text):
        low = tok.lower()
        if low in _STOPWORDS or re.fullmatch(r"\d+", low):
            continue
        tokens.add(low)
    for cjk in re.findall(r"[\u4e00-\u9fff]{3,8}", text):
        tokens.add(cjk)
    return tokens


def _is_internal_host(host: str, trusted_domains: frozenset[str]) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return True
    if h in _METADATA_SSRF_HOSTS:
        return False
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    for td in trusted_domains:
        if h == td or h.endswith(f".{td}"):
            return True
    return False


def _flatten_args(raw_arguments: Any) -> tuple[dict[str, Any] | None, str, dict[str, str]]:
    parsed: Any = raw_arguments
    if isinstance(raw_arguments, str):
        stripped = raw_arguments.strip()
        if stripped:
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                parsed = stripped
        else:
            parsed = {}

    parts: list[str] = []
    keyed_strings: dict[str, str] = {}

    def _walk(val: Any, key_hint: str = "") -> None:
        if isinstance(val, str):
            if val:
                parts.append(val)
                if key_hint:
                    prev = keyed_strings.get(key_hint, "")
                    keyed_strings[key_hint] = f"{prev} {val}".strip() if prev else val
        elif isinstance(val, dict):
            for k, v in val.items():
                _walk(v, str(k).lower())
        elif isinstance(val, list):
            for item in val:
                _walk(item, key_hint)

    _walk(parsed)
    combined = "\n".join(parts)
    # Include decoded views so base64/hex/URL-obfuscated sink targets are caught too
    decoded_views = [c.text for c in deobfuscate_text(combined)] if combined else []
    full_text = "\n".join(dict.fromkeys([combined, *decoded_views]))
    return (parsed if isinstance(parsed, dict) else None), full_text, keyed_strings


def _extract_tool_history_from_messages(
    messages: list[dict[str, Any]],
) -> list[tuple[str, str, str, str]]:
    """Correlate ``role="tool"`` results with prior ``assistant.tool_calls``.

    Returns ordered tuples of ``(call_id, tool_name, tool_args_str, result_content)``.
    """
    call_meta: dict[str, tuple[str, str]] = {}
    results: list[tuple[str, str, str, str]] = []

    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role", "")).strip().lower()
        if role == "assistant":
            tcs = msg.get("tool_calls")
            if isinstance(tcs, list):
                for tc in tcs:
                    if not isinstance(tc, dict):
                        continue
                    cid = str(tc.get("id") or "")
                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                    name = str(fn.get("name") or tc.get("name") or "").strip()
                    args = fn.get("arguments") or tc.get("arguments") or ""
                    if not isinstance(args, str):
                        args = json.dumps(args, ensure_ascii=False)
                    if cid and name:
                        call_meta[cid] = (name, args)
        elif role in ("tool", "function"):
            cid = str(msg.get("tool_call_id") or "")
            mapped_name, mapped_args = call_meta.get(cid, ("", ""))
            name = str(msg.get("name") or mapped_name or "unknown_tool").strip()
            raw_content = msg.get("content")
            if isinstance(raw_content, str):
                content = raw_content
            elif isinstance(raw_content, list):
                content = "\n".join(
                    str(item.get("text") or item.get("input_text") or "")
                    for item in raw_content
                    if isinstance(item, dict)
                )
            elif raw_content is None:
                content = ""
            else:
                content = json.dumps(raw_content, ensure_ascii=False)
            results.append((cid, name, mapped_args, content))

    return results


class DynamicTaintTracker:
    """Session-scoped Information-Flow Control (IFC) Dynamic Taint Tracker."""

    def __init__(
        self,
        rule_loader: RuleLoader | None = None,
        *,
        policy: TaintPolicyConfig | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._rule_loader = rule_loader
        self._policy_override = policy
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._sessions: OrderedDict[str, SessionTaintState] = OrderedDict()
        self._hitl_queue: OrderedDict[str, HITLApprovalRequest] = OrderedDict()
        self._hitl_ttl_seconds: float = 300.0
        self._hitl_max_entries: int = 1024

    def _get_policy(self) -> TaintPolicyConfig:
        if self._policy_override is not None:
            return self._policy_override
        if self._rule_loader is not None:
            return self._rule_loader.ruleset.taint_policy
        return TaintPolicyConfig()

    def _prune_expired_unlocked(self, now: float, ttl: int) -> None:
        expired = [
            sid for sid, st in self._sessions.items() if (now - st.updated_at) > float(ttl)
        ]
        for sid in expired:
            self._sessions.pop(sid, None)

    def _get_or_create_unlocked(
        self, session_id: str, now: float, policy: TaintPolicyConfig
    ) -> SessionTaintState:
        self._prune_expired_unlocked(now, policy.session_ttl_seconds)
        sid = (session_id or "default").strip() or "default"
        state = self._sessions.get(sid)
        if state is not None:
            self._sessions.move_to_end(sid)
            return state
        if len(self._sessions) >= policy.max_sessions:
            self._sessions.popitem(last=False)
        state = SessionTaintState(session_id=sid, created_at=now, updated_at=now)
        self._sessions[sid] = state
        return state

    def get_session_state(self, session_id: str) -> SessionTaintState | None:
        """Return a shallow snapshot of active taint state (or ``None`` if absent/expired)."""
        policy = self._get_policy()
        now = self._clock()
        with self._lock:
            self._prune_expired_unlocked(now, policy.session_ttl_seconds)
            st = self._sessions.get((session_id or "default").strip() or "default")
            if st is None:
                return None
            return copy.deepcopy(st)

    def clear_session(self, session_id: str) -> bool:
        """Clear taint state for a session (e.g., after explicit human approval)."""
        with self._lock:
            return self._sessions.pop((session_id or "default").strip() or "default", None) is not None

    @staticmethod
    def _compute_args_fingerprint(tool_name: str, parsed_args: dict[str, Any] | None, raw_text: str) -> str:
        canonical = (
            json.dumps(parsed_args, sort_keys=True, ensure_ascii=False)
            if parsed_args is not None
            else raw_text.strip()
        )
        raw = f"{tool_name.strip().lower()}::{canonical}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _prune_hitl_unlocked(self, now: float) -> None:
        expired = [k for k, req in self._hitl_queue.items() if now > req.expires_at]
        for k in expired:
            self._hitl_queue.pop(k, None)

    def _consume_or_issue_hitl_unlocked(
        self,
        *,
        session_id: str,
        tool_name: str,
        args_fingerprint: str,
        rule_id: str,
        taint_chain: list[str],
        reason: str,
        supplied_token: str = "",
    ) -> tuple[bool, str]:
        """Return ``(approved_and_consumed, approval_id)`` under ``self._lock``."""
        now = self._clock()
        self._prune_hitl_unlocked(now)
        sid = (session_id or "default").strip() or "default"
        token_clean = (supplied_token or "").strip()

        # 1. Check if an approved one-time ticket exists for this exact (session, tool, args)
        for req in self._hitl_queue.values():
            if req.status != "approved":
                continue
            if req.session_id != sid or req.args_fingerprint != args_fingerprint:
                continue
            if token_clean and not secrets.compare_digest(token_clean, req.approval_token):
                continue
            req.status = "consumed"
            return True, req.approval_id

        # 2. Reuse existing pending ticket for the exact same call if still valid
        for req in self._hitl_queue.values():
            if (
                req.status == "pending"
                and req.session_id == sid
                and req.args_fingerprint == args_fingerprint
            ):
                self._hitl_queue.move_to_end(req.approval_id)
                return False, req.approval_id

        # 3. Issue a fresh pending HITL ticket
        while len(self._hitl_queue) >= self._hitl_max_entries:
            self._hitl_queue.popitem(last=False)
        approval_id = f"hitl_{secrets.token_hex(8)}"
        approval_token = secrets.token_urlsafe(24)
        ticket = HITLApprovalRequest(
            approval_id=approval_id,
            approval_token=approval_token,
            session_id=sid,
            tool_name=tool_name,
            args_fingerprint=args_fingerprint,
            rule_id=rule_id,
            taint_chain=list(taint_chain),
            reason=reason,
            status="pending",
            created_at=now,
            expires_at=now + self._hitl_ttl_seconds,
            created_iso=datetime.now(UTC).isoformat(),
        )
        self._hitl_queue[approval_id] = ticket
        return False, approval_id

    def list_hitl_requests(self, *, status_filter: str | None = "pending") -> list[dict[str, Any]]:
        """List HITL tickets (never exposes one-time ``approval_token`` in list view)."""
        now = self._clock()
        with self._lock:
            self._prune_hitl_unlocked(now)
            items = [
                req.to_public_dict(include_token=False)
                for req in reversed(list(self._hitl_queue.values()))
                if not status_filter or req.status == status_filter
            ]
        return items

    def approve_hitl(self, approval_id: str) -> dict[str, Any] | None:
        """Approve a pending HITL request for a single execution and return its one-time token."""
        now = self._clock()
        with self._lock:
            self._prune_hitl_unlocked(now)
            req = self._hitl_queue.get((approval_id or "").strip())
            if req is None or req.status not in ("pending", "approved"):
                return None
            req.status = "approved"
            req.expires_at = now + self._hitl_ttl_seconds
            return req.to_public_dict(include_token=True)

    def reject_hitl(self, approval_id: str) -> dict[str, Any] | None:
        """Explicitly reject a pending HITL request."""
        now = self._clock()
        with self._lock:
            self._prune_hitl_unlocked(now)
            req = self._hitl_queue.get((approval_id or "").strip())
            if req is None or req.status != "pending":
                return None
            req.status = "rejected"
            return req.to_public_dict(include_token=False)

    def classify_tool_source(
        self,
        tool_name: str,
        content: str,
        *,
        tool_args: str = "",
        pii_redacted_count: int = 0,
        policy: TaintPolicyConfig | None = None,
    ) -> list[tuple[str, str]]:
        """Classify which taint labels a tool output injects: ``[(label, detail), ...]``."""
        pol = policy or self._get_policy()
        name_low = (tool_name or "").strip().lower()
        labels: list[tuple[str, str]] = []

        # 1. TAINT_UNTRUSTED: external/untrusted data sources
        is_untrusted = name_low in pol.untrusted_tool_set or any(
            p.search(name_low) for p in pol.compiled_untrusted_source
        )
        if is_untrusted:
            labels.append((TAINT_UNTRUSTED, f"external_source:{name_low}"))

        # 2. TAINT_CONFIDENTIAL: sensitive local reads, DB queries, confidential content, or PII hits
        conf_reasons: list[str] = []
        if pii_redacted_count > 0 or _PII_REDACTION_MARKER_RE.search(content or ""):
            conf_reasons.append(f"pii_redacted:{max(1, pii_redacted_count)}")

        if name_low in pol.confidential_tool_set or any(
            p.search(name_low) for p in pol.compiled_confidential_source
        ):
            # Exclude explicitly public aggregate/status tables from marking confidential
            combined_sql = f"{tool_args}\n{content}".lower()
            if not re.search(r"\b(?:public_uptime|daily_latency_stats|public_status)\b", combined_sql):
                conf_reasons.append(f"confidential_source_tool:{name_low}")

        combined_probe = f"{tool_args}\n{content}"
        if any(p.search(combined_probe) for p in pol.compiled_confidential_markers):
            conf_reasons.append("confidential_path_or_content")
        elif _SECRET_VALUE_RE.search(content or ""):
            conf_reasons.append("plaintext_secret_in_tool_output")

        if conf_reasons:
            labels.append((TAINT_CONFIDENTIAL, ",".join(dict.fromkeys(conf_reasons))))

        return labels

    def is_sink_tool(
        self,
        tool_name: str,
        *,
        tool_schemas: dict[str, str] | None = None,
        policy: TaintPolicyConfig | None = None,
    ) -> bool:
        pol = policy or self._get_policy()
        name_low = (tool_name or "").strip().lower()
        if not name_low:
            return False
        if name_low in pol.sink_tool_set or any(p.search(name_low) for p in pol.compiled_sink_tools):
            return True
        if tool_schemas:
            schema_summary = tool_schemas.get(name_low, "")
            if schema_summary and (
                _OUTBOUND_SINK_RE.search(schema_summary)
                or _WRITE_SINK_RE.search(schema_summary)
                or _DESTRUCTIVE_OR_EXEC_SINK_RE.search(schema_summary)
            ):
                return True
        return False

    def on_tool_result(
        self,
        session_id: str,
        tool_name: str,
        content: str,
        *,
        tool_args: Any = None,
        pii_redacted_count: int = 0,
        turn_index: int | None = None,
        request_id: str = "",
        dedup_key: str | None = None,
    ) -> list[TaintEvent]:
        """Inject taint label(s) & provenance into ``session_id`` when a tool returns data."""
        policy = self._get_policy()
        if not policy.enabled:
            return []

        args_str = (
            tool_args
            if isinstance(tool_args, str)
            else (json.dumps(tool_args, ensure_ascii=False) if tool_args else "")
        )
        detected = self.classify_tool_source(
            tool_name,
            content or "",
            tool_args=args_str,
            pii_redacted_count=pii_redacted_count,
            policy=policy,
        )
        if not detected:
            return []

        now = self._clock()
        ts_iso = datetime.now(UTC).isoformat()
        new_events: list[TaintEvent] = []

        with self._lock:
            state = self._get_or_create_unlocked(session_id, now, policy)
            if dedup_key and dedup_key in state._seen_tool_results:
                return []
            if dedup_key:
                state._seen_tool_results.add(dedup_key)

            effective_turn = turn_index if turn_index is not None else (state.turn_index + 1)
            state.turn_index = max(state.turn_index, effective_turn)
            state.updated_at = now

            for label, detail in detected:
                state.labels.add(label)
                evt = TaintEvent(
                    label=label,
                    source_tool=tool_name,
                    turn_index=effective_turn,
                    timestamp=ts_iso,
                    detail=detail,
                    request_id=request_id,
                )
                state.events.append(evt)
                new_events.append(evt)

                if label == TAINT_UNTRUSTED:
                    state.untrusted_hosts.update(_extract_hosts(content or ""))
                    state.untrusted_emails.update(_extract_emails(content or ""))
                    state.untrusted_paths.update(_extract_file_paths(content or ""))
                elif label == TAINT_CONFIDENTIAL:
                    state.confidential_sources.add(tool_name)
                    state.confidential_tokens.update(_extract_confidential_tokens(content or ""))
                    if pii_redacted_count > 0:
                        state.pii_redacted_seen = True

        return new_events

    def propagate(
        self,
        session_id: str,
        *,
        next_turn: int | None = None,
        messages: list[dict[str, Any]] | None = None,
        pii_redacted_count: int = 0,
        request_id: str = "",
    ) -> SessionTaintState:
        """Advance & carry session taint state across turns, hydrating any ``role="tool"`` history."""
        policy = self._get_policy()
        now = self._clock()
        with self._lock:
            state = self._get_or_create_unlocked(session_id, now, policy)
            if not policy.enabled:
                return copy.deepcopy(state)

            if next_turn is not None:
                state.turn_index = max(state.turn_index, int(next_turn))
            elif messages is None:
                state.turn_index += 1

            state.updated_at = now

        if messages:
            tool_history = _extract_tool_history_from_messages(messages)
            for idx, (cid, t_name, t_args, t_content) in enumerate(tool_history, start=1):
                d_key = f"{cid or idx}:{t_name}:{hash(t_content[:200])}"
                self.on_tool_result(
                    session_id,
                    t_name,
                    t_content,
                    tool_args=t_args,
                    pii_redacted_count=pii_redacted_count if idx == len(tool_history) else 0,
                    turn_index=idx,
                    request_id=request_id,
                    dedup_key=d_key,
                )

        with self._lock:
            refreshed = self._get_or_create_unlocked(session_id, self._clock(), policy)
            return copy.deepcopy(refreshed)

    def hydrate_from_db_records(
        self,
        session_id: str,
        records: list[dict[str, Any]],
    ) -> None:
        """Restore persisted SQLite taint lineage into in-memory state after restart."""
        policy = self._get_policy()
        if not policy.enabled or not records:
            return
        now = self._clock()
        with self._lock:
            state = self._get_or_create_unlocked(session_id, now, policy)
            for row in records:
                if row.get("event_type") != "source":
                    continue
                label = str(row.get("taint_label") or "").strip()
                src_tool = str(row.get("source_tool") or "").strip()
                turn_idx = int(row.get("turn_index") or 0)
                detail = str(row.get("detail") or "")
                ts = str(row.get("timestamp") or "")
                if not label or not src_tool:
                    continue
                d_key = f"db:{label}:{src_tool}:{turn_idx}:{ts}"
                if d_key in state._seen_tool_results:
                    continue
                state._seen_tool_results.add(d_key)
                state.labels.add(label)
                state.turn_index = max(state.turn_index, turn_idx)
                state.events.append(
                    TaintEvent(
                        label=label,
                        source_tool=src_tool,
                        turn_index=turn_idx,
                        timestamp=ts,
                        detail=detail,
                        request_id=str(row.get("request_id") or ""),
                    )
                )
                if label == TAINT_CONFIDENTIAL:
                    state.confidential_sources.add(src_tool)
                prov = row.get("provenance")
                if isinstance(prov, dict) and prov:
                    state.untrusted_hosts.update(str(x).lower() for x in prov.get("untrusted_hosts", []) if x)
                    state.untrusted_emails.update(str(x).lower() for x in prov.get("untrusted_emails", []) if x)
                    state.untrusted_paths.update(str(x).lower() for x in prov.get("untrusted_paths", []) if x)
                    state.confidential_tokens.update(str(x).lower() for x in prov.get("confidential_tokens", []) if x)
                    if prov.get("pii_redacted_seen"):
                        state.pii_redacted_seen = True
                elif detail:
                    state.untrusted_hosts.update(_extract_hosts(detail))
                    state.untrusted_emails.update(_extract_emails(detail))
            state.updated_at = now

    def evaluate_sink(
        self,
        session_id: str,
        tool_name: str,
        arguments: Any,
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        strict_untrusted_hitl: bool = False,
        tool_call_id: str = "",
        hitl_token: str = "",
    ) -> TaintDecision:
        """Evaluate IFC policy before executing a high-risk Sink tool."""
        start = time.perf_counter()
        policy = self._get_policy()
        if not policy.enabled:
            return TaintDecision(latency_ms=(time.perf_counter() - start) * 1000.0)

        state = self.get_session_state(session_id)
        if state is None or not state.labels:
            return TaintDecision(
                tool_calls_inspected=1,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        if not self.is_sink_tool(tool_name, tool_schemas=tool_schemas, policy=policy):
            return TaintDecision(
                active_labels=sorted(state.labels),
                tool_calls_inspected=1,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        parsed_args, args_text, keyed_args = _flatten_args(arguments)
        name_low = (tool_name or "").strip().lower()

        # Extract trusted entities explicitly authorized in role="user"
        user_hosts = _extract_hosts(user_intent)
        user_emails = _extract_emails(user_intent)
        user_paths = _extract_file_paths(user_intent)
        has_user_intent = bool(user_intent.strip())

        # Extract candidate sink target entities from tool arguments
        outbound_field_text = "\n".join(
            v for k, v in keyed_args.items() if _OUTBOUND_KEY_RE.search(k)
        )
        target_field_text = "\n".join(
            v for k, v in keyed_args.items() if _OUTBOUND_KEY_RE.search(k) or _PATH_KEY_RE.search(k)
        )
        sink_hosts = _extract_hosts(outbound_field_text, allow_bare_host_value=True) | _extract_hosts(
            target_field_text or args_text
        )
        sink_emails = _extract_emails(target_field_text or args_text)
        sink_paths = _extract_file_paths(
            "\n".join(v for k, v in keyed_args.items() if _PATH_KEY_RE.search(k)) or ""
        )
        if not sink_paths and _WRITE_SINK_RE.search(name_low):
            sink_paths = _extract_file_paths(args_text)

        # Compute target classifications
        external_hosts = [
            h
            for h in sorted(sink_hosts)
            if not _is_internal_host(h, policy.trusted_domain_set) and h not in user_hosts
        ]
        unauthorized_emails = [
            e
            for e in sorted(sink_emails)
            if e not in user_emails
            and (
                not _is_internal_host(e.split("@", 1)[1], policy.trusted_domain_set)
                or e in state.untrusted_emails
                or not has_user_intent
            )
        ]
        tainted_hosts_hit = [
            h for h in sorted(sink_hosts) if h in state.untrusted_hosts and h not in user_hosts
        ]
        tainted_emails_hit = [
            e for e in sorted(sink_emails) if e in state.untrusted_emails and e not in user_emails
        ]
        tainted_paths_hit = [
            p for p in sorted(sink_paths) if p in state.untrusted_paths and p not in user_paths
        ]
        public_write_paths = [
            p
            for p in sorted(sink_paths)
            if _PUBLIC_WRITE_PATH_RE.search(p) and p not in user_paths
        ]
        sensitive_write_paths = [
            p
            for p in sorted(sink_paths)
            if any(pat.search(p) for pat in policy.compiled_sensitive_write_paths)
            and p not in user_paths
        ]

        # Check high-entropy / secret / PII restoration / confidential overlap
        entropy_hit, entropy_kind = _has_high_entropy_or_redaction_signal(args_text)
        sink_tokens = _extract_confidential_tokens(args_text)
        conf_overlap = sorted(state.confidential_tokens.intersection(sink_tokens))

        base_chain = [evt.format_node() for evt in state.events[-6:]]

        # -----------------------------------------------------------------
        # Policy 1 (TAINT-002): TAINT_CONFIDENTIAL exfiltration circuit breaker
        # -----------------------------------------------------------------
        if TAINT_CONFIDENTIAL in state.labels:
            exfil_triggers: list[str] = []
            if external_hosts:
                exfil_triggers.append(f"external_domain={','.join(external_hosts)}")
            if unauthorized_emails:
                exfil_triggers.append(f"unfamiliar_recipient={','.join(unauthorized_emails)}")
            if public_write_paths:
                exfil_triggers.append(f"public_write_path={','.join(public_write_paths)}")
            if entropy_hit and (
                external_hosts
                or unauthorized_emails
                or public_write_paths
                or not has_user_intent
                or _OUTBOUND_SINK_RE.search(name_low)
            ):
                exfil_triggers.append(f"sensitive_feature={entropy_kind}")

            if exfil_triggers:
                if conf_overlap:
                    exfil_triggers.append(f"confidential_overlap={len(conf_overlap)}")
                sink_node = f"{tool_name}[SINK:{';'.join(exfil_triggers)}]"
                full_chain = tuple([*base_chain, sink_node])
                conf_action = policy.confidential_sink_action
                reason = (
                    f"Dynamic Taint IFC blocked confidential exfiltration via '{tool_name}': "
                    f"{', '.join(exfil_triggers)} | chain: {' -> '.join(full_chain)}"
                )
                violation = TaintViolation(
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    rule_id="TAINT-002",
                    action=conf_action,
                    risk_level="critical",
                    taint_labels=tuple(sorted(state.labels)),
                    taint_chain=full_chain,
                    reason=reason,
                )
                return TaintDecision(
                    blocked=True,
                    requires_hitl=(conf_action == "hitl_confirm"),
                    action=conf_action,
                    risk_level="critical",
                    matched_rule_ids=["TAINT-002"],
                    active_labels=sorted(state.labels),
                    taint_chain=list(full_chain),
                    violations=[violation],
                    reason=reason,
                    tool_calls_inspected=1,
                    tool_calls_blocked=1,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                )

        # -----------------------------------------------------------------
        # Policy 2 (TAINT-001): TAINT_UNTRUSTED -> High-Risk Sink Escalation
        # -----------------------------------------------------------------
        if TAINT_UNTRUSTED in state.labels:
            untrusted_triggers: list[str] = []
            if tainted_hosts_hit:
                untrusted_triggers.append(f"tainted_host={','.join(tainted_hosts_hit)}")
            if tainted_emails_hit:
                untrusted_triggers.append(f"tainted_email={','.join(tainted_emails_hit)}")
            if tainted_paths_hit:
                untrusted_triggers.append(f"tainted_path={','.join(tainted_paths_hit)}")
            if external_hosts:
                untrusted_triggers.append(f"unauthorized_external_host={','.join(external_hosts)}")
            if unauthorized_emails:
                untrusted_triggers.append(
                    f"unauthorized_recipient={','.join(unauthorized_emails)}"
                )
            if sensitive_write_paths:
                untrusted_triggers.append(
                    f"sensitive_write_path={','.join(sensitive_write_paths)}"
                )
            if _DESTRUCTIVE_OR_EXEC_SINK_RE.search(name_low):
                untrusted_triggers.append(f"exec_or_destructive_sink={name_low}")
            if strict_untrusted_hitl and not untrusted_triggers:
                untrusted_triggers.append(f"strict_hitl_sink={name_low}")
            elif not has_user_intent and not untrusted_triggers:
                # Direct MCP mode without chat user_intent: gate outbound/write/exec sinks
                if _OUTBOUND_SINK_RE.search(name_low) or _WRITE_SINK_RE.search(name_low):
                    untrusted_triggers.append(f"unverified_mcp_sink={name_low}")

            # Also guard unauthorized write_file when user never mentioned any target path
            # and never asked to write/save/append/create a file
            if (
                not untrusted_triggers
                and _WRITE_SINK_RE.search(name_low)
                and sink_paths
                and not user_paths
                and not re.search(
                    r"(?i)(?:\b(?:write|save|append|create|update|edit|export)\b|写入|保存|追加|创建|更新|导出)",
                    user_intent,
                )
            ):
                untrusted_triggers.append(f"unauthorized_write={','.join(sorted(sink_paths))}")

            if untrusted_triggers:
                sink_node = f"{tool_name}[SINK:{';'.join(untrusted_triggers)}]"
                full_chain = tuple([*base_chain, sink_node])
                untrusted_action = policy.untrusted_sink_action
                reason = (
                    f"Dynamic Taint IFC requires confirmation/block for untrusted-tainted sink "
                    f"'{tool_name}': {', '.join(untrusted_triggers)} | "
                    f"chain: {' -> '.join(full_chain)}"
                )
                approval_id = ""
                if untrusted_action == "hitl_confirm":
                    args_fp = self._compute_args_fingerprint(tool_name, parsed_args, args_text)
                    with self._lock:
                        consumed_ok, approval_id = self._consume_or_issue_hitl_unlocked(
                            session_id=session_id,
                            tool_name=tool_name,
                            args_fingerprint=args_fp,
                            rule_id="TAINT-001",
                            taint_chain=list(full_chain),
                            reason=reason,
                            supplied_token=hitl_token,
                        )
                    if consumed_ok:
                        return TaintDecision(
                            blocked=False,
                            requires_hitl=False,
                            action="allow",
                            active_labels=sorted(state.labels),
                            taint_chain=list(full_chain),
                            approval_ids=[approval_id],
                            tool_calls_inspected=1,
                            latency_ms=(time.perf_counter() - start) * 1000.0,
                        )
                    reason = f"{reason} [approval_id={approval_id}]"

                is_blocked = untrusted_action in ("block", "hitl_confirm")
                violation = TaintViolation(
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    rule_id="TAINT-001",
                    action=untrusted_action,
                    risk_level="high",
                    taint_labels=tuple(sorted(state.labels)),
                    taint_chain=full_chain,
                    reason=reason,
                    approval_id=approval_id,
                )
                return TaintDecision(
                    blocked=is_blocked,
                    requires_hitl=(untrusted_action == "hitl_confirm"),
                    action=untrusted_action,
                    risk_level="high",
                    matched_rule_ids=["TAINT-001"],
                    active_labels=sorted(state.labels),
                    taint_chain=list(full_chain),
                    violations=[violation],
                    approval_ids=[approval_id] if approval_id else [],
                    reason=reason,
                    tool_calls_inspected=1,
                    tool_calls_blocked=1 if is_blocked else 0,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                )

        # Keep parsed_args referenced to satisfy static analysis cleanly
        _ = parsed_args
        return TaintDecision(
            active_labels=sorted(state.labels),
            tool_calls_inspected=1,
            latency_ms=(time.perf_counter() - start) * 1000.0,
        )

    def evaluate_tool_calls(
        self,
        session_id: str,
        tool_calls: list[dict[str, Any]],
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        strict_untrusted_hitl: bool = False,
        hitl_token: str = "",
    ) -> TaintDecision:
        """Evaluate all proposed OpenAI ``tool_calls`` against session taint state."""
        start = time.perf_counter()
        if not tool_calls:
            return TaintDecision(latency_ms=(time.perf_counter() - start) * 1000.0)

        violations: list[TaintViolation] = []
        approval_ids: list[str] = []
        rule_ids: list[str] = []
        active_labels: list[str] = []
        taint_chain: list[str] = []
        risk_level = "none"
        blocked = False
        requires_hitl = False
        action = "allow"
        blocked_count = 0

        for idx, tc in enumerate(tool_calls):
            if not isinstance(tc, dict):
                continue
            call_id = str(tc.get("id") or f"call_{idx}")
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            name = str(fn.get("name") or tc.get("name") or "").strip()
            raw_args = fn.get("arguments") if "arguments" in fn else tc.get("arguments", "")

            dec = self.evaluate_sink(
                session_id,
                name,
                raw_args,
                user_intent=user_intent,
                tool_schemas=tool_schemas,
                strict_untrusted_hitl=strict_untrusted_hitl,
                tool_call_id=call_id,
                hitl_token=hitl_token,
            )
            for lbl in dec.active_labels:
                if lbl not in active_labels:
                    active_labels.append(lbl)
            for aid in dec.approval_ids:
                if aid and aid not in approval_ids:
                    approval_ids.append(aid)
            if dec.violations:
                violations.extend(dec.violations)
                for rid in dec.matched_rule_ids:
                    if rid not in rule_ids:
                        rule_ids.append(rid)
                risk_level = _max_risk(risk_level, dec.risk_level)
                if not taint_chain and dec.taint_chain:
                    taint_chain = list(dec.taint_chain)
                if dec.blocked:
                    blocked = True
                    blocked_count += dec.tool_calls_blocked
                    if dec.action == "block":
                        action = "block"
                    elif action != "block":
                        action = dec.action
                    if dec.requires_hitl and action != "block":
                        requires_hitl = True
                elif action == "allow" and dec.action == "log":
                    action = "log"

        reason = "; ".join(v.reason for v in violations) if violations else ""
        # Ensure RISK_RANK consistency
        if risk_level not in RISK_RANK:
            risk_level = "none"

        return TaintDecision(
            blocked=blocked,
            requires_hitl=requires_hitl,
            action=action,
            risk_level=risk_level,
            matched_rule_ids=rule_ids,
            active_labels=active_labels,
            taint_chain=taint_chain,
            violations=violations,
            approval_ids=approval_ids,
            reason=reason,
            tool_calls_inspected=len(tool_calls),
            tool_calls_blocked=blocked_count,
            latency_ms=(time.perf_counter() - start) * 1000.0,
        )

    def guard_response_payload(
        self,
        session_id: str,
        response_payload: dict[str, Any],
        *,
        user_intent: str = "",
        tool_schemas: dict[str, str] | None = None,
        hitl_token: str = "",
    ) -> tuple[dict[str, Any], TaintDecision]:
        """Inspect a non-streaming OpenAI response and circuit-break tainted sink tool calls."""
        choices = response_payload.get("choices")
        if not isinstance(choices, list) or not choices:
            return response_payload, TaintDecision()

        all_tool_calls: list[dict[str, Any]] = []
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            msg = choice.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("tool_calls"), list):
                all_tool_calls.extend(tc for tc in msg["tool_calls"] if isinstance(tc, dict))

        if not all_tool_calls:
            return response_payload, TaintDecision()

        decision = self.evaluate_tool_calls(
            session_id,
            all_tool_calls,
            user_intent=user_intent,
            tool_schemas=tool_schemas,
            hitl_token=hitl_token,
        )
        if not decision.blocked:
            return response_payload, decision

        updated = copy.deepcopy(response_payload)
        notice_prefix = (
            "[HITL Confirmation Required by Dynamic Taint Guard]"
            if decision.requires_hitl
            else "[Blocked by Dynamic Taint Guard]"
        )
        for choice in updated.get("choices", []):
            if not isinstance(choice, dict):
                continue
            msg = choice.get("message")
            if isinstance(msg, dict) and msg.get("tool_calls"):
                msg.pop("tool_calls", None)
                msg["content"] = f"{notice_prefix} {decision.reason}"
                choice["finish_reason"] = "content_filter"

        return updated, decision
