"""MCP Server static analyzer for tool poisoning & unsafe primitives (Days 31-40).

Planned checks:
- Hidden instructions inside tool `description` fields (Tool Poisoning)
- Sensitive file path access (.env, ~/.ssh, credentials)
- Dangerous command execution patterns (subprocess, eval, exec, child_process)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class MCPFinding:
    file_path: str
    rule_id: str
    severity: str
    message: str


def scan_path(target: str | Path) -> list[MCPFinding]:
    """Stub MCP static scanner to be implemented in the Advanced Extension phase."""
    _ = target
    raise NotImplementedError("MCP static scanner will be implemented in the extension phase.")
