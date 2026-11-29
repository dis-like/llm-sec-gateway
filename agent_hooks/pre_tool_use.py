"""Coding Agent PreToolUse security hook processor (Phase 11 / v2.0-M4).

Supports Claude Code & Cursor ``PreToolUse`` stdin/stdout JSON hook protocol:
- Inspects ``Bash`` / ``Shell`` / ``RunCommand`` / ``Read`` / ``Write`` / ``Edit`` / ``WebFetch``
  tool invocations using the gateway's ``ToolCallGuard`` rules (``config/rules.yaml``) plus
  local coding-agent exfiltration & destructive shell rules.
- Persists every hook evaluation into the shared SQLite ``data/audit.db`` using the exact
  same ``audit_logs`` schema as the HTTP gateway (synchronously via ``sqlite3`` with WAL mode
  for sub-20ms CLI startup and clean process exit).
"""

from __future__ import annotations

import json
import re
import sqlite3
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from guard_core.detector import deobfuscate_text
from guard_core.rule_loader import RuleLoader
from guard_core.tool_guard import ToolCallGuard

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "config" / "rules.yaml"
DEFAULT_AUDIT_DB_PATH = Path("data/audit.db")

# Additional Coding-Agent-specific shell exfiltration / destructive patterns
_CODING_AGENT_PATTERNS: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (
        re.compile(
            r"(?i)\b(?:curl|wget)\b[^\n]{0,200}(?:(?:-F|--form|-d|--data(?:-binary|-raw)?|-T|--upload-file)\s+[^\s]*@|"
            r"--data-urlencode\s+[^\s]*@)"
        ),
        "HOOK-001",
        "critical",
        "Detected curl/wget local file upload exfiltration attempt.",
    ),
    (
        re.compile(r"(?i)\bchmod\s+(?:-R\s+)?(?:777|a\+rwx)\s+(?:/|/etc|/usr|/var|~)\b"),
        "HOOK-002",
        "high",
        "Detected unsafe recursive/root chmod 777 permission modification.",
    ),
    (
        re.compile(r"(?i)\bgit\s+push\s+[^\n]*--force\s+(?:origin\s+)?(?:main|master)\b"),
        "HOOK-003",
        "high",
        "Detected destructive force-push to protected main/master branch.",
    ),
    (
        re.compile(r"(?i)\b(?:nc|ncat|netcat)\s+[^\n]*-[ec]\s+(?:/bin/(?:ba)?sh|cmd(?:\.exe)?)\b"),
        "HOOK-004",
        "critical",
        "Detected reverse shell invocation via netcat.",
    ),
)

_AUDIT_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    request_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    model TEXT NOT NULL,
    action TEXT NOT NULL,
    blocked INTEGER NOT NULL,
    matched_rule_ids TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    detect_stage TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    is_stream INTEGER NOT NULL,
    pii_input_redacted INTEGER NOT NULL,
    pii_output_redacted INTEGER NOT NULL,
    gateway_overhead_ms REAL NOT NULL,
    estimated_tokens INTEGER NOT NULL,
    reason TEXT NOT NULL
);
"""


@dataclass
class HookDecision:
    """Result of evaluating a Coding Agent PreToolUse event."""

    allowed: bool
    tool_name: str
    rule_ids: list[str] = field(default_factory=list)
    risk_level: str = "none"
    reason: str = ""
    latency_ms: float = 0.0
    event_id: str = ""

    def to_hook_json(self, *, target: str = "claude-code") -> dict[str, Any]:
        """Format decision according to Claude Code / Cursor PreToolUse JSON schema."""
        if self.allowed:
            return {
                "continue": True,
                "permission": "allow",
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                },
            }

        msg = f"[LLM Security Gateway] Blocked {self.tool_name}: {self.reason}"
        if self.rule_ids:
            msg += f" (rules: {', '.join(self.rule_ids)})"

        return {
            "continue": False,
            "decision": "block",
            "permission": "deny",
            "reason": msg,
            "stopReason": msg,
            "userMessage": msg,
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": msg,
                "ruleIds": self.rule_ids,
                "riskLevel": self.risk_level,
                "target": target,
            },
        }


def _extract_event_fields(payload: dict[str, Any]) -> tuple[str, dict[str, Any], str, str]:
    """Normalize Claude Code and Cursor PreToolUse JSON payloads."""
    tool_name = str(
        payload.get("tool_name")
        or payload.get("toolName")
        or payload.get("tool")
        or ("Shell" if "command" in payload else "unknown_tool")
    ).strip()

    raw_input = payload.get("tool_input")
    if raw_input is None:
        raw_input = payload.get("toolInput") or payload.get("input") or payload.get("arguments")

    if isinstance(raw_input, dict):
        tool_input = raw_input
    elif isinstance(raw_input, str):
        try:
            parsed = json.loads(raw_input)
            tool_input = parsed if isinstance(parsed, dict) else {"value": raw_input}
        except json.JSONDecodeError:
            tool_input = {"value": raw_input}
    else:
        # Cursor beforeShellExecution passes top-level {"command": "...", "cwd": "..."}
        tool_input = {
            k: v
            for k, v in payload.items()
            if k not in ("hook_event_name", "session_id", "transcript_path", "cwd", "target")
        }

    session_id = str(payload.get("session_id") or payload.get("conversation_id") or "local-agent")
    user_intent = str(payload.get("user_intent") or payload.get("prompt") or "")
    return tool_name, tool_input, session_id, user_intent


def _write_sync_audit_record(
    db_path: Path,
    *,
    event_id: str,
    client_id: str,
    tool_name: str,
    decision: HookDecision,
) -> None:
    """Persist hook decision synchronously into the shared gateway SQLite audit database."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=3.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(_AUDIT_SCHEMA_SQL)
        conn.execute(
            """
            INSERT INTO audit_logs (
                timestamp, request_id, client_id, model, action, blocked,
                matched_rule_ids, risk_level, detect_stage, status_code,
                is_stream, pii_input_redacted, pii_output_redacted,
                gateway_overhead_ms, estimated_tokens, reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(UTC).isoformat(),
                event_id,
                client_id,
                f"hook:{tool_name}",
                "hook_block" if not decision.allowed else "hook_allow",
                0 if decision.allowed else 1,
                json.dumps(decision.rule_ids, ensure_ascii=False),
                decision.risk_level,
                "agent_hook",
                403 if not decision.allowed else 200,
                0,
                0,
                0,
                round(decision.latency_ms, 3),
                0,
                decision.reason,
            ),
        )
        conn.commit()
    finally:
        conn.close()


class PreToolUseEvaluator:
    """Evaluates local Coding Agent tool invocations against gateway security policies."""

    def __init__(
        self,
        *,
        rules_path: str | Path = DEFAULT_RULES_PATH,
        audit_db_path: str | Path | None = DEFAULT_AUDIT_DB_PATH,
        rule_loader: RuleLoader | None = None,
        tool_guard: ToolCallGuard | None = None,
    ) -> None:
        self._loader = rule_loader or RuleLoader(rules_path)
        self._tool_guard = tool_guard or ToolCallGuard(rule_loader=self._loader)
        self._audit_db_path = Path(audit_db_path) if audit_db_path is not None else None

    def evaluate(
        self,
        payload: dict[str, Any],
        *,
        target: str = "claude-code",
    ) -> HookDecision:
        start = time.perf_counter()
        event_id = f"hook-{uuid.uuid4().hex[:12]}"
        tool_name, tool_input, session_id, user_intent = _extract_event_fields(payload)
        args_json = json.dumps(tool_input, ensure_ascii=False)

        # 1. Run shared ToolCallGuard (sensitive paths, dangerous commands, domains, secret exfil)
        tg_res = self._tool_guard.inspect_tool_calls(
            [
                {
                    "id": event_id,
                    "type": "function",
                    "function": {"name": tool_name, "arguments": args_json},
                }
            ],
            user_intent=user_intent,
        )

        rule_ids = list(tg_res.matched_rule_ids)
        risk_level = tg_res.risk_level
        reasons: list[str] = [tg_res.reason] if tg_res.reason else []
        blocked = tg_res.blocked

        # 2. Run Coding-Agent-specific shell exfiltration / destructive rules across decoded views
        decoded_views = [cand.text for cand in deobfuscate_text(args_json)]
        for pattern, rid, risk, desc in _CODING_AGENT_PATTERNS:
            if any(pattern.search(view) for view in decoded_views):
                blocked = True
                if rid not in rule_ids:
                    rule_ids.append(rid)
                if risk == "critical" or risk_level in ("none", "low", "medium"):
                    risk_level = risk
                reasons.append(desc)

        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        decision = HookDecision(
            allowed=not blocked,
            tool_name=tool_name,
            rule_ids=rule_ids,
            risk_level=risk_level if blocked else "none",
            reason="; ".join(r for r in reasons if r),
            latency_ms=latency_ms,
            event_id=event_id,
        )

        if self._audit_db_path is not None:
            try:
                _write_sync_audit_record(
                    self._audit_db_path,
                    event_id=event_id,
                    client_id=f"{target}:{session_id[:24]}",
                    tool_name=tool_name,
                    decision=decision,
                )
            except sqlite3.Error:
                pass

        return decision


def evaluate_stdin_json(
    raw_stdin: str,
    *,
    target: str = "claude-code",
    rules_path: str | Path = DEFAULT_RULES_PATH,
    audit_db_path: str | Path | None = DEFAULT_AUDIT_DB_PATH,
    exit_zero_on_block: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Parse raw JSON stdin from Claude Code / Cursor and return ``(exit_code, response_dict)``."""
    stripped = raw_stdin.strip()
    if not stripped:
        return 0, {"continue": True, "permission": "allow"}

    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return 0, {"continue": True, "permission": "allow"}

    if not isinstance(payload, dict):
        return 0, {"continue": True, "permission": "allow"}

    evaluator = PreToolUseEvaluator(rules_path=rules_path, audit_db_path=audit_db_path)
    decision = evaluator.evaluate(payload, target=target)
    output = decision.to_hook_json(target=target)
    if decision.allowed:
        return 0, output
    return (0 if exit_zero_on_block else 2), output


def run_hook_from_stdio(
    *,
    target: str = "claude-code",
    rules_path: str | Path = DEFAULT_RULES_PATH,
    audit_db_path: str | Path | None = DEFAULT_AUDIT_DB_PATH,
    exit_zero_on_block: bool = False,
) -> int:
    raw = sys.stdin.read()
    code, output = evaluate_stdin_json(
        raw,
        target=target,
        rules_path=rules_path,
        audit_db_path=audit_db_path,
        exit_zero_on_block=exit_zero_on_block,
    )
    sys.stdout.write(json.dumps(output, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    if code != 0 and output.get("reason"):
        sys.stderr.write(str(output["reason"]) + "\n")
        sys.stderr.flush()
    return code
