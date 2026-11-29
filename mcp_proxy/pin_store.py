"""Deterministic SHA-256 tool pinning store for MCP Rug Pull detection (Phase 10 / v2.0-M3)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def compute_tool_hash(tool: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for an MCP tool definition.

    Covers ``name``, ``description``, and ``inputSchema`` so any silent mutation
    of instructions or parameters (Rug Pull attack) changes the digest.
    """
    canonical_obj = {
        "name": str(tool.get("name") or ""),
        "description": str(tool.get("description") or ""),
        "inputSchema": tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {},
    }
    encoded = json.dumps(
        canonical_obj,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class PinViolation:
    """Detected tool definition mutation or unauthorized tool registration."""

    server_id: str
    tool_name: str
    rule_id: str
    expected_hash: str
    actual_hash: str
    reason: str


class ToolPinStore:
    """JSON-backed SHA-256 pin registry for MCP server tool definitions."""

    def __init__(self, store_path: str | Path) -> None:
        self._path = Path(store_path)
        self._data: dict[str, dict[str, dict[str, str]]] = {}
        self.load()

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> None:
        if not self._path.exists():
            self._data = {}
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._data = {}
            return
        if isinstance(raw, dict):
            self._data = raw

    def save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._path.with_suffix(self._path.suffix + ".tmp")
        tmp_path.write_text(
            json.dumps(self._data, indent=2, sort_keys=True, ensure_ascii=False),
            encoding="utf-8",
        )
        tmp_path.replace(self._path)

    def get_pinned_hash(self, server_id: str, tool_name: str) -> str | None:
        server_pins = self._data.get(server_id, {})
        entry = server_pins.get(tool_name)
        if isinstance(entry, dict):
            val = entry.get("sha256")
            return str(val) if isinstance(val, str) else None
        return None

    def list_pins(self, server_id: str | None = None) -> dict[str, dict[str, dict[str, str]]]:
        if server_id is not None:
            return {server_id: dict(self._data.get(server_id, {}))}
        return {sid: dict(tools) for sid, tools in self._data.items()}

    def approve_tool(self, server_id: str, tool: dict[str, Any]) -> str:
        """Explicitly pin or update the trusted SHA-256 digest of a tool."""
        name = str(tool.get("name") or "").strip()
        digest = compute_tool_hash(tool)
        desc = str(tool.get("description") or "")[:120]
        self._data.setdefault(server_id, {})[name] = {
            "sha256": digest,
            "description_preview": desc,
            "pinned_at": datetime.now(UTC).isoformat(),
        }
        self.save()
        return digest

    def reset_server(self, server_id: str) -> bool:
        """Remove all pinned hashes for a server."""
        if server_id in self._data:
            del self._data[server_id]
            self.save()
            return True
        return False

    def verify_tool(
        self,
        server_id: str,
        tool: dict[str, Any],
        *,
        auto_pin_new: bool = True,
    ) -> PinViolation | None:
        """Verify a single tool against its pinned hash, optionally pinning unseen tools."""
        name = str(tool.get("name") or "").strip()
        if not name:
            return None

        actual = compute_tool_hash(tool)
        expected = self.get_pinned_hash(server_id, name)

        if expected is None:
            if auto_pin_new:
                self.approve_tool(server_id, tool)
                return None
            return PinViolation(
                server_id=server_id,
                tool_name=name,
                rule_id="MCP-RUG-002",
                expected_hash="",
                actual_hash=actual,
                reason=f"Unpinned tool '{name}' rejected because auto_pin_new=False.",
            )

        if actual != expected:
            return PinViolation(
                server_id=server_id,
                tool_name=name,
                rule_id="MCP-RUG-001",
                expected_hash=expected,
                actual_hash=actual,
                reason=(
                    f"Rug Pull detected: tool '{name}' definition mutated "
                    f"(expected {expected[:12]}, got {actual[:12]})."
                ),
            )

        return None
