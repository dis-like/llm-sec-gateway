"""Phase 11 (v2.0-M4): Coding Agent local security audit Hook (Claude Code / Cursor)."""

from agent_hooks.installer import check_hook_status, install_hook, uninstall_hook
from agent_hooks.pre_tool_use import HookDecision, PreToolUseEvaluator, evaluate_stdin_json

__all__ = [
    "HookDecision",
    "PreToolUseEvaluator",
    "check_hook_status",
    "evaluate_stdin_json",
    "install_hook",
    "uninstall_hook",
]
