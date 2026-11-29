"""Installer & CLI for Coding Agent PreToolUse Hooks (Phase 11 / v2.0-M4)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from agent_hooks.pre_tool_use import (
    DEFAULT_AUDIT_DB_PATH,
    DEFAULT_RULES_PATH,
    run_hook_from_stdio,
)

HOOK_MARKER = "llm-sec-hook"


def default_config_path(target: str) -> Path:
    home = Path.home()
    if target == "claude-code":
        return home / ".claude" / "settings.json"
    if target == "cursor":
        return home / ".cursor" / "hooks.json"
    raise ValueError(f"Unsupported hook target: {target}")


def _build_hook_command(
    *,
    target: str,
    rules_path: Path,
    audit_db_path: Path,
    python_executable: str | None = None,
) -> str:
    py = python_executable or sys.executable
    extra = " --exit-zero-json" if target == "cursor" else ""
    return (
        f'"{py}" -m agent_hooks run --target {target} '
        f'--rules "{rules_path.resolve()}" --audit-db "{audit_db_path.resolve()}"{extra}'
    )


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_json_dict(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _is_our_entry(entry: Any) -> bool:
    serialized = json.dumps(entry, ensure_ascii=False)
    return "agent_hooks" in serialized or HOOK_MARKER in serialized


def install_hook(
    *,
    target: str,
    config_path: str | Path | None = None,
    rules_path: str | Path = DEFAULT_RULES_PATH,
    audit_db_path: str | Path = DEFAULT_AUDIT_DB_PATH,
    python_executable: str | None = None,
) -> Path:
    """Idempotently install the PreToolUse security hook into Claude Code or Cursor config."""
    cfg_path = Path(config_path) if config_path is not None else default_config_path(target)
    data = _load_json_dict(cfg_path)
    cmd = _build_hook_command(
        target=target,
        rules_path=Path(rules_path),
        audit_db_path=Path(audit_db_path),
        python_executable=python_executable,
    )

    if target == "claude-code":
        hooks = data.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            hooks = {}
            data["hooks"] = hooks
        pre_list = hooks.setdefault("PreToolUse", [])
        if not isinstance(pre_list, list):
            pre_list = []
            hooks["PreToolUse"] = pre_list

        # Remove previous llm-sec-hook entry to keep installation idempotent
        pre_list[:] = [item for item in pre_list if not _is_our_entry(item)]
        pre_list.append(
            {
                "matcher": "Bash|Read|Write|Edit|MultiEdit|WebFetch",
                "hooks": [
                    {
                        "type": "command",
                        "command": cmd,
                        "timeout": 10,
                    }
                ],
            }
        )
    elif target == "cursor":
        data.setdefault("version", 1)
        hooks = data.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            hooks = {}
            data["hooks"] = hooks
        for event_name in ("beforeShellExecution", "beforeReadFile"):
            ev_list = hooks.setdefault(event_name, [])
            if not isinstance(ev_list, list):
                ev_list = []
                hooks[event_name] = ev_list
            ev_list[:] = [item for item in ev_list if not _is_our_entry(item)]
            ev_list.append({"command": cmd})
    else:
        raise ValueError(f"Unsupported hook target: {target}")

    _save_json_dict(cfg_path, data)
    return cfg_path


def uninstall_hook(
    *,
    target: str,
    config_path: str | Path | None = None,
) -> bool:
    """Remove only the llm-sec-gateway hook entry from Claude Code or Cursor config."""
    cfg_path = Path(config_path) if config_path is not None else default_config_path(target)
    if not cfg_path.exists():
        return False

    data = _load_json_dict(cfg_path)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return False

    removed = False
    event_names = (
        ("PreToolUse",) if target == "claude-code" else ("beforeShellExecution", "beforeReadFile")
    )
    for event_name in event_names:
        ev_list = hooks.get(event_name)
        if isinstance(ev_list, list):
            before = len(ev_list)
            ev_list[:] = [item for item in ev_list if not _is_our_entry(item)]
            if len(ev_list) < before:
                removed = True

    if removed:
        _save_json_dict(cfg_path, data)
    return removed


def check_hook_status(
    *,
    target: str,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Check whether the llm-sec-gateway hook is currently installed for ``target``."""
    cfg_path = Path(config_path) if config_path is not None else default_config_path(target)
    if not cfg_path.exists():
        return {"target": target, "config_path": str(cfg_path), "installed": False}

    data = _load_json_dict(cfg_path)
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
    event_names = (
        ("PreToolUse",) if target == "claude-code" else ("beforeShellExecution", "beforeReadFile")
    )
    installed = any(
        isinstance(hooks.get(ev), list) and any(_is_our_entry(item) for item in hooks[ev])
        for ev in event_names
    )
    return {"target": target, "config_path": str(cfg_path), "installed": installed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="llm-sec-hook",
        description="Local Coding Agent PreToolUse security audit hook for Claude Code & Cursor.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Evaluate a PreToolUse JSON event from stdin.")
    p_run.add_argument("--target", choices=("claude-code", "cursor"), default="claude-code")
    p_run.add_argument("--rules", default=str(DEFAULT_RULES_PATH))
    p_run.add_argument("--audit-db", default=str(DEFAULT_AUDIT_DB_PATH))
    p_run.add_argument("--no-audit", action="store_true")
    p_run.add_argument("--exit-zero-json", action="store_true")

    p_install = sub.add_parser("install", help="Install PreToolUse hook into IDE/CLI config.")
    p_install.add_argument("--target", choices=("claude-code", "cursor"), required=True)
    p_install.add_argument("--config-path", default=None)
    p_install.add_argument("--rules", default=str(DEFAULT_RULES_PATH))
    p_install.add_argument("--audit-db", default=str(DEFAULT_AUDIT_DB_PATH))

    p_uninst = sub.add_parser("uninstall", help="Uninstall PreToolUse hook from IDE/CLI config.")
    p_uninst.add_argument("--target", choices=("claude-code", "cursor"), required=True)
    p_uninst.add_argument("--config-path", default=None)

    p_status = sub.add_parser("status", help="Show hook installation status.")
    p_status.add_argument("--target", choices=("claude-code", "cursor"), default=None)
    p_status.add_argument("--config-path", default=None)

    args = parser.parse_args(argv)

    if args.cmd == "run":
        return run_hook_from_stdio(
            target=args.target,
            rules_path=args.rules,
            audit_db_path=None if args.no_audit else args.audit_db,
            exit_zero_on_block=args.exit_zero_json,
        )

    if args.cmd == "install":
        path = install_hook(
            target=args.target,
            config_path=args.config_path,
            rules_path=args.rules,
            audit_db_path=args.audit_db,
        )
        print(json.dumps({"installed": True, "target": args.target, "config_path": str(path)}))
        return 0

    if args.cmd == "uninstall":
        removed = uninstall_hook(target=args.target, config_path=args.config_path)
        print(json.dumps({"uninstalled": removed, "target": args.target}))
        return 0

    if args.cmd == "status":
        targets = [args.target] if args.target else ["claude-code", "cursor"]
        statuses = [
            check_hook_status(target=t, config_path=args.config_path if args.target else None)
            for t in targets
        ]
        print(json.dumps(statuses, indent=2, ensure_ascii=False))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
