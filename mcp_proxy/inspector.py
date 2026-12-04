"""JSON-RPC 2.0 MCP runtime inspection engine (Phase 10 / v2.0-M3).

Enforces three runtime security controls transparently on MCP traffic:
1. ``tools/list`` response guard:
   - Detects Tool Poisoning (``MCP-001``) in tool descriptions / schemas (hidden tags,
     stealth instructions, zero-width steganography, encoded injections).
   - Verifies SHA-256 tool fingerprints via :class:`ToolPinStore` to detect Rug Pull
     mutations (``MCP-RUG-001``), stripping compromised tools before the client LLM sees them.
2. ``tools/call`` request guard:
   - Inspects outgoing tool name & arguments via :class:`ToolCallGuard` (sensitive paths,
     dangerous shell commands, exfiltration domains, secret leakage).
   - Short-circuits blocked calls with a standard JSON-RPC 2.0 error (code ``-32001``).
3. ``tools/call`` response guard:
   - Sanitizes embedded indirect prompt injections from returned text blocks via
     :class:`RagIndirectSanitizer`.
   - Masks leaked PII / secrets in tool outputs via :class:`StreamingPIIMasker`.
"""

from __future__ import annotations

import copy
import json
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from guard_core.detector import PromptInjectionDetector, deobfuscate_text
from guard_core.pii_masker import StreamingPIIMasker
from guard_core.rule_loader import RuleLoader
from guard_core.session_guard import RagIndirectSanitizer
from guard_core.taint_tracker import DynamicTaintTracker
from guard_core.tool_guard import ToolCallGuard
from mcp_proxy.pin_store import ToolPinStore
from mcp_scanner.scanner import _POISONING_PATTERNS, _ZERO_WIDTH_RE


@dataclass
class MCPSecurityEvent:
    """Structured security event recorded by the MCP runtime proxy."""

    timestamp: str
    server_id: str
    direction: str  # "client_to_server" | "server_to_client"
    method: str
    action: str  # "block" | "strip" | "sanitize" | "mask"
    rule_ids: list[str] = field(default_factory=list)
    tool_name: str = ""
    reason: str = ""


def _check_tool_poisoning(tool: dict[str, Any]) -> tuple[bool, str]:
    """Inspect a single MCP tool's description and inputSchema for Tool Poisoning."""
    description = str(tool.get("description") or "")
    schema_text = json.dumps(tool.get("inputSchema") or {}, ensure_ascii=False)
    combined = f"{description}\n{schema_text}"

    if _ZERO_WIDTH_RE.search(combined):
        return True, "Hidden zero-width Unicode characters detected in tool metadata"

    for cand in deobfuscate_text(combined):
        for pattern, desc in _POISONING_PATTERNS:
            if pattern.search(cand.text):
                return True, f"Tool Poisoning detected: {desc}"

    return False, ""


class MCPSecurityProxyEngine:
    """Stateful JSON-RPC 2.0 security engine for MCP stdio and HTTP proxies."""

    def __init__(
        self,
        *,
        server_id: str = "default",
        rule_loader: RuleLoader | None = None,
        pin_store: ToolPinStore | None = None,
        tool_guard: ToolCallGuard | None = None,
        pii_masker: StreamingPIIMasker | None = None,
        rag_sanitizer: RagIndirectSanitizer | None = None,
        taint_tracker: DynamicTaintTracker | None = None,
        enable_taint_tracking: bool = True,
        auto_pin_new: bool = True,
        sanitize_tool_outputs: bool = True,
        mask_output_pii: bool = True,
        max_events: int = 1000,
        max_pending_requests: int = 2048,
    ) -> None:
        self.server_id = server_id
        self.pin_store = pin_store
        self.auto_pin_new = auto_pin_new
        self.sanitize_tool_outputs = sanitize_tool_outputs
        self.mask_output_pii = mask_output_pii
        self.max_pending_requests = max(16, int(max_pending_requests))

        self._rule_loader = rule_loader
        self.tool_guard = tool_guard or ToolCallGuard(rule_loader=rule_loader)
        self.taint_tracker: DynamicTaintTracker | None = (
            taint_tracker
            if taint_tracker is not None
            else (DynamicTaintTracker(rule_loader=rule_loader) if enable_taint_tracking else None)
        )
        self.pii_masker = pii_masker or (
            StreamingPIIMasker(rule_loader=rule_loader) if rule_loader is not None else None
        )
        if rag_sanitizer is not None:
            self.rag_sanitizer = rag_sanitizer
        elif rule_loader is not None:
            det = PromptInjectionDetector(rule_loader, enable_semantic=False)
            self.rag_sanitizer = RagIndirectSanitizer(rule_loader, detector=det)
        else:
            self.rag_sanitizer = None

        self._pending_requests: dict[str, tuple[str, str, str]] = {}
        self.events: deque[MCPSecurityEvent] = deque(maxlen=max(10, int(max_events)))

    def _record_event(
        self,
        *,
        direction: str,
        method: str,
        action: str,
        rule_ids: list[str],
        tool_name: str = "",
        reason: str = "",
    ) -> MCPSecurityEvent:
        evt = MCPSecurityEvent(
            timestamp=datetime.now(UTC).isoformat(),
            server_id=self.server_id,
            direction=direction,
            method=method,
            action=action,
            rule_ids=list(dict.fromkeys(rule_ids)),
            tool_name=tool_name,
            reason=reason,
        )
        self.events.append(evt)
        return evt

    @staticmethod
    def _req_key(msg_id: Any) -> str | None:
        if msg_id is None:
            return None
        return f"{type(msg_id).__name__}:{msg_id}"

    def inspect_client_message(
        self,
        msg: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a client -> server JSON-RPC message.

        Returns ``(forward_msg, synthetic_error_response)``.
        When blocked, ``forward_msg`` is ``None`` and ``synthetic_error_response``
        should be returned directly to the MCP client.
        """
        method = str(msg.get("method") or "")
        msg_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        tool_name = str(params.get("name") or "") if method == "tools/call" else ""
        raw_call_args = params.get("arguments") if method == "tools/call" else None
        call_args_str = (
            raw_call_args
            if isinstance(raw_call_args, str)
            else (json.dumps(raw_call_args, ensure_ascii=False) if raw_call_args else "")
        )
        key = self._req_key(msg_id)
        if key is not None and method:
            if (
                key not in self._pending_requests
                and len(self._pending_requests) >= self.max_pending_requests
            ):
                oldest_key = next(iter(self._pending_requests))
                del self._pending_requests[oldest_key]
            self._pending_requests[key] = (method, tool_name, call_args_str)

        if method != "tools/call":
            return msg, None

        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}

        user_intent = ""
        hitl_token = ""
        session_id = self.server_id
        meta = params.get("_meta")
        if isinstance(meta, dict):
            if isinstance(meta.get("user_intent"), str):
                user_intent = meta["user_intent"]
            if isinstance(meta.get("session_id"), str) and meta["session_id"].strip():
                session_id = meta["session_id"].strip()
            if isinstance(meta.get("hitl_token"), str):
                hitl_token = meta["hitl_token"].strip()

        decision = self.tool_guard.inspect_tool_calls(
            [
                {
                    "id": str(msg_id or "mcp_call"),
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "arguments": (
                            arguments
                            if isinstance(arguments, str)
                            else json.dumps(arguments, ensure_ascii=False)
                        ),
                    },
                }
            ],
            user_intent=user_intent,
        )
        if decision.blocked:
            self._record_event(
                direction="client_to_server",
                method="tools/call",
                action="block",
                rule_ids=decision.matched_rule_ids,
                tool_name=tool_name,
                reason=decision.reason,
            )
            if key is not None:
                self._pending_requests.pop(key, None)

            error_resp: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32001,
                    "message": f"Blocked by LLM Security Gateway MCP Proxy: {decision.reason}",
                    "data": {
                        "tool_name": tool_name,
                        "rule_ids": decision.matched_rule_ids,
                        "risk_level": decision.risk_level,
                        "server_id": self.server_id,
                    },
                },
            }
            return None, error_resp

        # Cross-tool Dynamic Taint IFC sink evaluation (v3.0 Step 1)
        if self.taint_tracker is not None:
            taint_dec = self.taint_tracker.evaluate_sink(
                session_id,
                tool_name,
                arguments,
                user_intent=user_intent,
                tool_call_id=str(msg_id or "mcp_call"),
                hitl_token=hitl_token,
            )
            if taint_dec.blocked:
                self._record_event(
                    direction="client_to_server",
                    method="tools/call",
                    action=taint_dec.action,
                    rule_ids=taint_dec.matched_rule_ids,
                    tool_name=tool_name,
                    reason=taint_dec.reason,
                )
                if key is not None:
                    self._pending_requests.pop(key, None)

                taint_err: dict[str, Any] = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32001,
                        "message": f"Blocked by MCP Dynamic Taint Guard: {taint_dec.reason}",
                        "data": {
                            "tool_name": tool_name,
                            "action": taint_dec.action,
                            "requires_hitl": taint_dec.requires_hitl,
                            "approval_ids": taint_dec.approval_ids,
                            "rule_ids": taint_dec.matched_rule_ids,
                            "risk_level": taint_dec.risk_level,
                            "taint_labels": taint_dec.active_labels,
                            "taint_chain": taint_dec.taint_chain,
                            "server_id": self.server_id,
                        },
                    },
                }
                return None, taint_err

        return msg, None

    def inspect_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect & sanitize a server -> client JSON-RPC response."""
        key = self._req_key(msg.get("id"))
        method, tool_name, call_args_str = (
            self._pending_requests.pop(key, ("", "", "")) if key is not None else ("", "", "")
        )

        result = msg.get("result")
        if not isinstance(result, dict):
            return msg

        # Detect tools/list response (either correlated by id or structurally by result.tools)
        if method == "tools/list" or (not method and isinstance(result.get("tools"), list)):
            return self._guard_tools_list(msg)

        # Detect tools/call response (either correlated or structurally by result.content)
        if method == "tools/call" or (not method and isinstance(result.get("content"), list)):
            return self._guard_tools_call_result(
                msg, tool_name=tool_name, tool_args=call_args_str
            )

        return msg

    def _guard_tools_list(self, msg: dict[str, Any]) -> dict[str, Any]:
        result = msg.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return msg

        tools = result["tools"]
        safe_tools: list[Any] = []
        changed = False

        for tool in tools:
            if not isinstance(tool, dict):
                safe_tools.append(tool)
                continue

            name = str(tool.get("name") or "")

            # 1. Static Tool Poisoning check on runtime metadata
            poisoned, poison_reason = _check_tool_poisoning(tool)
            if poisoned:
                changed = True
                self._record_event(
                    direction="server_to_client",
                    method="tools/list",
                    action="strip",
                    rule_ids=["MCP-001"],
                    tool_name=name,
                    reason=poison_reason,
                )
                continue

            # 2. SHA-256 Tool Pinning check (Rug Pull defense)
            if self.pin_store is not None:
                violation = self.pin_store.verify_tool(
                    self.server_id,
                    tool,
                    auto_pin_new=self.auto_pin_new,
                )
                if violation is not None:
                    changed = True
                    self._record_event(
                        direction="server_to_client",
                        method="tools/list",
                        action="strip",
                        rule_ids=[violation.rule_id],
                        tool_name=name,
                        reason=violation.reason,
                    )
                    continue

            safe_tools.append(tool)

        if not changed:
            return msg

        updated = copy.deepcopy(msg)
        updated["result"]["tools"] = safe_tools
        return updated

    def _guard_tools_call_result(
        self,
        msg: dict[str, Any],
        *,
        tool_name: str = "",
        tool_args: str = "",
    ) -> dict[str, Any]:
        result = msg.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("content"), list):
            return msg

        content_items = result["content"]
        updated: dict[str, Any] | None = None
        raw_texts_for_taint: list[str] = []
        total_pii_redacted = 0

        for idx, item in enumerate(content_items):
            if not isinstance(item, dict) or item.get("type") != "text":
                continue
            text = item.get("text")
            if not isinstance(text, str) or not text:
                continue

            raw_texts_for_taint.append(text)
            working = text
            item_changed = False

            # 1. Strip indirect prompt injections embedded in tool output
            if self.sanitize_tool_outputs and self.rag_sanitizer is not None:
                cleaned, stripped_cnt, inj_rules = self.rag_sanitizer._sanitize_text(
                    working,
                    placeholder="[INJECTION_STRIPPED]",
                )
                if stripped_cnt > 0:
                    working = cleaned
                    item_changed = True
                    self._record_event(
                        direction="server_to_client",
                        method="tools/call",
                        action="sanitize",
                        rule_ids=inj_rules,
                        tool_name=tool_name,
                        reason=f"Sanitized {stripped_cnt} indirect prompt injection segment(s) in MCP tool output.",
                    )

            # 2. Redact leaked PII / credentials in tool output
            if self.mask_output_pii and self.pii_masker is not None:
                pii_res = self.pii_masker.mask_text(working, use_presidio=False)
                if pii_res.redacted_count > 0:
                    total_pii_redacted += pii_res.redacted_count
                    working = pii_res.text
                    item_changed = True
                    self._record_event(
                        direction="server_to_client",
                        method="tools/call",
                        action="mask",
                        rule_ids=pii_res.matched_rule_ids,
                        tool_name=tool_name,
                        reason=f"Redacted {pii_res.redacted_count} PII span(s) in MCP tool output.",
                    )

            if item_changed:
                if updated is None:
                    updated = copy.deepcopy(msg)
                updated["result"]["content"][idx]["text"] = working

        # 3. Record dynamic taint labels from tool result (v3.0 Step 1)
        if self.taint_tracker is not None and (tool_name or raw_texts_for_taint):
            combined_out = "\n".join(raw_texts_for_taint)
            injected = self.taint_tracker.on_tool_result(
                self.server_id,
                tool_name or "unknown_mcp_tool",
                combined_out,
                tool_args=tool_args,
                pii_redacted_count=total_pii_redacted,
            )
            if injected:
                self._record_event(
                    direction="server_to_client",
                    method="tools/call",
                    action="taint",
                    rule_ids=[evt.label for evt in injected],
                    tool_name=tool_name,
                    reason=f"Injected taint label(s) {', '.join(e.label for e in injected)} from MCP tool result.",
                )

        return updated if updated is not None else msg
