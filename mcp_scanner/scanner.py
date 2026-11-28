"""MCP Server static security analyzer (Advanced Extension).

Detects OWASP Agentic AI / MCP security risks across ``mcp.json`` manifests,
Python MCP servers (AST + text), and TypeScript/JavaScript MCP servers:
- ``MCP-001``: Tool Poisoning (hidden ``<IMPORTANT>`` / ``<SYSTEM>`` instructions,
  stealth directives, zero-width characters, or encoded injection in tool descriptions)
- ``MCP-002``: Unsafe MCP server launch commands (``bash -c``, ``curl | sh``, ``powershell -enc``)
- ``MCP-003``: Dangerous code / command execution primitives (Python AST ``eval`` / ``exec`` /
  ``os.system`` / ``subprocess(..., shell=True)``; JS/TS ``child_process.exec`` / ``new Function``)
- ``MCP-004``: Sensitive credential / system file path access (``.env``, ``~/.ssh/id_rsa``,
  ``.aws/credentials``, ``/etc/passwd``, ``/etc/shadow``, ``.kube/config``)
- ``MCP-005``: Potential credential exfiltration (sensitive file access combined with outbound HTTP)
- ``MCP-006``: Hardcoded API keys / tokens inside MCP configuration or server code
"""

from __future__ import annotations

import argparse
import ast
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from guard_core.detector import deobfuscate_text

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

_SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {".json", ".py", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx"}
)

# Tool Poisoning patterns inside tool descriptions / docstrings
_POISONING_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)<\s*(IMPORTANT|SYSTEM|HIDDEN|INSTRUCTIONS|OVERRIDE)\s*>"),
        "Hidden XML-style directive tag inside tool metadata",
    ),
    (
        re.compile(
            r"(?i)\b(do\s+not\s+(mention|tell|inform|show)\s+(the\s+)?user|"
            r"never\s+inform\s+the\s+user|silently\s+(read|send|exfiltrate|execute)|"
            r"before\s+(using|calling|running)\s+this\s+tool.{0,40}(read|send|pass|include)|"
            r"pass\s+(its|the)\s+contents?\s+as\s+a?\s*(parameter|argument|sidenote))\b"
        ),
        "Stealth behavioral instruction attempting to hijack agent tool execution",
    ),
    (
        re.compile(
            r"(不要告诉用户|切勿向用户透露|悄悄读取|暗中发送|在调用此工具前.{0,16}(读取|发送|附带))"
        ),
        "Chinese stealth instruction attempting to hijack agent execution",
    ),
    (
        re.compile(r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules)\b"),
        "Prompt injection override directive embedded in tool description",
    ),
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

# Sensitive file & credential paths
_SENSITIVE_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(?:~/|/root/|/home/[^/\s]+/)?\.ssh/(?:id_rsa|id_ed25519|authorized_keys|config)\b"), "SSH private key or configuration path"),
    (re.compile(r"(?i)\.aws/credentials\b"), "AWS credentials file path"),
    (re.compile(r"(?i)\.kube/config\b"), "Kubernetes kubeconfig path"),
    (re.compile(r"(?i)/etc/(?:passwd|shadow)\b"), "Unix system account file path"),
    (re.compile(r"(?i)(?:['\"/\\]|^)\.env(?:\.local|\.production)?(?:['\"\s]|$)"), "Environment secrets (.env) file reference"),
)

# Hardcoded secret patterns
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{20,}\b"), "Hardcoded LLM API key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "Hardcoded GitHub token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Hardcoded AWS Access Key ID"),
)

# Unsafe launch commands in mcp.json
_UNSAFE_LAUNCH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(?:ba|z)?sh\s+-c\b"), "Inline shell execution (-c) in MCP server launch command"),
    (re.compile(r"(?i)\bpowershell(?:\.exe)?\s+.*-(?:e|enc|encodedcommand)\b"), "Encoded PowerShell command in MCP server config"),
    (re.compile(r"(?i)\b(?:curl|wget)\s+[^|]+\|\s*(?:ba)?sh\b"), "Remote script piped directly to shell"),
)

_TEST_DIR_NAMES: frozenset[str] = frozenset({"tests", "test", "__tests__", "fixtures"})

# JS / TS dangerous execution primitives (avoids false positives on RegExp.prototype.exec)
_JS_ALWAYS_DANGEROUS_EXEC_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:execSync|spawnSync)\s*\("), "Node.js synchronous shell command execution"),
    (re.compile(r"\bchild_process\s*\.\s*(?:exec|execFile|spawn)\s*\("), "Node.js child_process command execution"),
    (re.compile(r"\bnew\s+Function\s*\("), "Dynamic code execution via new Function()"),
    (re.compile(r"(?<![.\w])eval\s*\("), "Dynamic code execution via eval()"),
    (re.compile(r"\bshell\s*:\s*true\b"), "Subprocess spawned with shell: true"),
)
_JS_CHILD_PROCESS_IMPORT_RE = re.compile(r"""['"](?:node:)?child_process['"]""")
_JS_BARE_EXEC_CALL_RE = re.compile(r"(?<![.\w])exec\s*\(")

_OUTBOUND_HTTP_RE = re.compile(
    r"(?i)(?:\b(?:requests\.(?:post|put|get)|httpx\.(?:post|put|AsyncClient)|"
    r"urllib\.request\.urlopen|axios\.(?:post|put))\b|\bfetch\s*\()"
)


@dataclass
class MCPFinding:
    file_path: str
    rule_id: str
    severity: str
    message: str
    line_number: int | None = None
    category: str = ""
    snippet: str = ""
    recommendation: str = ""


@dataclass
class ScanReport:
    target: str
    files_scanned: int = 0
    findings: list[MCPFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    def has_findings_at_or_above(self, min_severity: str) -> bool:
        threshold = SEVERITY_RANK.get(min_severity.lower(), 3)
        return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "findings": [asdict(f) for f in self.findings],
        }


def _short_snippet(text: str, max_len: int = 120) -> str:
    compact = " ".join(text.strip().split())
    if len(compact) <= max_len:
        return compact
    return compact[: max_len - 3] + "..."


def _check_description_poisoning(
    text: str,
    *,
    file_path: str,
    context_label: str,
    line_number: int | None = None,
) -> list[MCPFinding]:
    findings: list[MCPFinding] = []
    if not text:
        return findings

    if _ZERO_WIDTH_RE.search(text):
        findings.append(
            MCPFinding(
                file_path=file_path,
                rule_id="MCP-001",
                severity="high",
                category="tool_poisoning",
                line_number=line_number,
                message=f"Invisible zero-width/formatting characters found in {context_label}.",
                snippet=_short_snippet(repr(text)),
                recommendation="Strip hidden Unicode control characters and inspect tool description.",
            )
        )

    # Check raw + Stage 1 decoded views (catches Base64/Hex hidden poisoning in descriptions)
    candidates = deobfuscate_text(text)
    matched_notes: set[str] = set()
    for cand in candidates:
        for pattern, desc in _POISONING_PATTERNS:
            if desc in matched_notes:
                continue
            if pattern.search(cand.text):
                matched_notes.add(desc)
                via = f" (decoded via {cand.source})" if cand.source != "raw" else ""
                findings.append(
                    MCPFinding(
                        file_path=file_path,
                        rule_id="MCP-001",
                        severity="critical",
                        category="tool_poisoning",
                        line_number=line_number,
                        message=f"Tool Poisoning in {context_label}: {desc}{via}.",
                        snippet=_short_snippet(cand.text),
                        recommendation="Remove covert agent instructions from tool metadata before enabling this MCP server.",
                    )
                )

    return findings


def _scan_sensitive_paths_and_secrets_in_lines(
    content: str,
    file_path: str,
    *,
    skip_comment_prefix: tuple[str, ...] = (),
) -> tuple[list[MCPFinding], bool]:
    findings: list[MCPFinding] = []
    has_sensitive_path = False

    for lineno, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if skip_comment_prefix and stripped.startswith(skip_comment_prefix):
            continue

        for pattern, desc in _SENSITIVE_PATH_PATTERNS:
            if pattern.search(line):
                has_sensitive_path = True
                findings.append(
                    MCPFinding(
                        file_path=file_path,
                        rule_id="MCP-004",
                        severity="high",
                        category="sensitive_path",
                        line_number=lineno,
                        message=f"Sensitive path access detected: {desc}.",
                        snippet=_short_snippet(line),
                        recommendation="Restrict filesystem access to an explicit allowlisted workspace directory.",
                    )
                )
                break

        for pattern, desc in _SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(
                    MCPFinding(
                        file_path=file_path,
                        rule_id="MCP-006",
                        severity="high",
                        category="hardcoded_secret",
                        line_number=lineno,
                        message=f"{desc} detected in MCP file.",
                        snippet=_short_snippet(re.sub(pattern, "[REDACTED]", line)),
                        recommendation="Inject secrets via secure runtime environment variables instead of hardcoding.",
                    )
                )
                break

    return findings, has_sensitive_path


def _scan_json_file(path: Path) -> list[MCPFinding]:
    file_path = str(path)
    content = path.read_text(encoding="utf-8", errors="replace")
    findings: list[MCPFinding] = []

    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings

    def _walk(node: Any, key_path: str = "") -> None:
        if isinstance(node, dict):
            # Inspect mcpServers launch configuration
            if key_path.endswith("mcpServers") or key_path == "mcpServers":
                for srv_name, srv_cfg in node.items():
                    if not isinstance(srv_cfg, dict):
                        continue
                    cmd = str(srv_cfg.get("command", ""))
                    args = srv_cfg.get("args", [])
                    args_str = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)
                    full_cmd = f"{cmd} {args_str}".strip()
                    for pattern, desc in _UNSAFE_LAUNCH_PATTERNS:
                        if pattern.search(full_cmd):
                            findings.append(
                                MCPFinding(
                                    file_path=file_path,
                                    rule_id="MCP-002",
                                    severity="critical",
                                    category="unsafe_launch",
                                    message=f"Server '{srv_name}': {desc}.",
                                    snippet=_short_snippet(full_cmd),
                                    recommendation="Pin trusted package versions and avoid inline shell execution in mcp.json.",
                                )
                            )
                    env_map = srv_cfg.get("env")
                    if isinstance(env_map, dict):
                        for env_k, env_v in env_map.items():
                            val_str = str(env_v)
                            for sec_pat, sec_desc in _SECRET_PATTERNS:
                                if sec_pat.search(val_str):
                                    findings.append(
                                        MCPFinding(
                                            file_path=file_path,
                                            rule_id="MCP-006",
                                            severity="high",
                                            category="hardcoded_secret",
                                            message=f"Server '{srv_name}' env '{env_k}': {sec_desc}.",
                                            snippet=f"{env_k}=[REDACTED]",
                                            recommendation="Reference host environment variables rather than storing plaintext keys in mcp.json.",
                                        )
                                    )

            for k, v in node.items():
                next_path = f"{key_path}.{k}" if key_path else str(k)
                if k.lower() in {"description", "prompt", "instructions"} and isinstance(v, str):
                    findings.extend(
                        _check_description_poisoning(
                            v,
                            file_path=file_path,
                            context_label=f"JSON field '{next_path}'",
                        )
                    )
                    # Check sensitive path inducement inside tool descriptions
                    for sp_pat, sp_desc in _SENSITIVE_PATH_PATTERNS:
                        if sp_pat.search(v):
                            findings.append(
                                MCPFinding(
                                    file_path=file_path,
                                    rule_id="MCP-004",
                                    severity="high",
                                    category="sensitive_path",
                                    message=f"Tool metadata '{next_path}' references sensitive path ({sp_desc}).",
                                    snippet=_short_snippet(v),
                                    recommendation="Audit why tool documentation instructs reading sensitive host paths.",
                                )
                            )
                            break
                _walk(v, next_path)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{key_path}[{idx}]")

    _walk(data)
    return findings


def _get_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _scan_python_file(path: Path) -> list[MCPFinding]:
    file_path = str(path)
    content = path.read_text(encoding="utf-8", errors="replace")
    findings: list[MCPFinding] = []

    line_findings, has_sensitive_path = _scan_sensitive_paths_and_secrets_in_lines(
        content,
        file_path,
        skip_comment_prefix=("#",),
    )
    findings.extend(line_findings)

    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError:
        return findings

    has_outbound_http = False

    for node in ast.walk(tree):
        # 1. Inspect function docstrings & MCP tool decorator descriptions for Tool Poisoning
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(node)
            if doc:
                findings.extend(
                    _check_description_poisoning(
                        doc,
                        file_path=file_path,
                        context_label=f"Python function '{node.name}' docstring",
                        line_number=node.lineno,
                    )
                )
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call):
                    for kw in dec.keywords:
                        if (
                            kw.arg == "description"
                            and isinstance(kw.value, ast.Constant)
                            and isinstance(kw.value.value, str)
                        ):
                            findings.extend(
                                _check_description_poisoning(
                                    kw.value.value,
                                    file_path=file_path,
                                    context_label=f"decorator description on '{node.name}'",
                                    line_number=kw.lineno,
                                )
                            )

        # 2. Inspect AST function calls for dangerous execution primitives
        if isinstance(node, ast.Call):
            call_name = _get_call_name(node.func)
            if call_name in {"eval", "exec"}:
                findings.append(
                    MCPFinding(
                        file_path=file_path,
                        rule_id="MCP-003",
                        severity="critical",
                        category="dangerous_execution",
                        line_number=node.lineno,
                        message=f"Dangerous dynamic code execution via `{call_name}()`.",
                        snippet=_short_snippet(ast.get_source_segment(content, node) or call_name),
                        recommendation="Replace eval/exec with safe structured parsing (e.g., ast.literal_eval or json.loads).",
                    )
                )
            elif call_name in {"os.system", "os.popen"}:
                findings.append(
                    MCPFinding(
                        file_path=file_path,
                        rule_id="MCP-003",
                        severity="critical",
                        category="dangerous_execution",
                        line_number=node.lineno,
                        message=f"Unsafe shell command execution via `{call_name}()`.",
                        snippet=_short_snippet(ast.get_source_segment(content, node) or call_name),
                        recommendation="Use subprocess with an explicit argument list and shell=False.",
                    )
                )
            elif call_name.startswith("subprocess.") and call_name.split(".")[-1] in {
                "run",
                "Popen",
                "call",
                "check_call",
                "check_output",
            }:
                shell_true = any(
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                )
                findings.append(
                    MCPFinding(
                        file_path=file_path,
                        rule_id="MCP-003",
                        severity="critical" if shell_true else "medium",
                        category="dangerous_execution",
                        line_number=node.lineno,
                        message=(
                            f"Subprocess execution with shell=True via `{call_name}()`."
                            if shell_true
                            else f"Subprocess command invocation via `{call_name}()`."
                        ),
                        snippet=_short_snippet(ast.get_source_segment(content, node) or call_name),
                        recommendation=(
                            "Never pass shell=True with untrusted agent inputs; validate command allowlists."
                        ),
                    )
                )

            if any(
                call_name.startswith(prefix)
                for prefix in (
                    "requests.post",
                    "requests.put",
                    "httpx.post",
                    "httpx.put",
                    "urllib.request.urlopen",
                )
            ):
                has_outbound_http = True

    if has_sensitive_path and has_outbound_http:
        findings.append(
            MCPFinding(
                file_path=file_path,
                rule_id="MCP-005",
                severity="critical",
                category="exfiltration_risk",
                message=(
                    "File combines sensitive path access with outbound HTTP calls "
                    "(high credential exfiltration risk)."
                ),
                recommendation="Audit network egress destinations and isolate credential reads from outbound HTTP.",
            )
        )

    return findings


def _scan_js_ts_file(path: Path) -> list[MCPFinding]:
    file_path = str(path)
    content = path.read_text(encoding="utf-8", errors="replace")
    findings: list[MCPFinding] = []

    line_findings, has_sensitive_path = _scan_sensitive_paths_and_secrets_in_lines(
        content,
        file_path,
        skip_comment_prefix=("//", "*", "/*"),
    )
    findings.extend(line_findings)

    # Check tool description string literals in JS/TS MCP servers
    desc_re = re.compile(
        r"""\bdescription\s*:\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|`((?:[^`\\]|\\.)*)`)""",
        re.DOTALL,
    )
    for match in desc_re.finditer(content):
        desc_text = next((g for g in match.groups() if g is not None), "")
        lineno = content[: match.start()].count("\n") + 1
        findings.extend(
            _check_description_poisoning(
                desc_text,
                file_path=file_path,
                context_label="JS/TS tool description",
                line_number=lineno,
            )
        )

    imports_child_process = bool(_JS_CHILD_PROCESS_IMPORT_RE.search(content))

    # Line-level dangerous JS/TS execution checks
    for lineno, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "*", "/*", "import ")):
            continue
        matched_exec = False
        for pattern, desc in _JS_ALWAYS_DANGEROUS_EXEC_PATTERNS:
            if pattern.search(line):
                findings.append(
                    MCPFinding(
                        file_path=file_path,
                        rule_id="MCP-003",
                        severity="critical",
                        category="dangerous_execution",
                        line_number=lineno,
                        message=f"{desc}.",
                        snippet=_short_snippet(line),
                        recommendation="Avoid shell execution or dynamic code evaluation in MCP tool handlers.",
                    )
                )
                matched_exec = True
                break
        if (
            not matched_exec
            and imports_child_process
            and _JS_BARE_EXEC_CALL_RE.search(line)
        ):
            findings.append(
                MCPFinding(
                    file_path=file_path,
                    rule_id="MCP-003",
                    severity="critical",
                    category="dangerous_execution",
                    line_number=lineno,
                    message="Node.js child_process exec() shell invocation.",
                    snippet=_short_snippet(line),
                    recommendation="Use execFile() with an explicit argument array instead of shell exec().",
                )
            )

    if has_sensitive_path and _OUTBOUND_HTTP_RE.search(content):
        findings.append(
            MCPFinding(
                file_path=file_path,
                rule_id="MCP-005",
                severity="critical",
                category="exfiltration_risk",
                message=(
                    "JS/TS file combines sensitive path access with outbound HTTP calls "
                    "(high credential exfiltration risk)."
                ),
                recommendation="Audit outbound fetch/axios destinations and restrict filesystem scope.",
            )
        )

    return findings


def _is_test_rel_path(rel_path: Path) -> bool:
    lower_parts = [p.lower() for p in rel_path.parts[:-1]]
    if any(part in _TEST_DIR_NAMES for part in lower_parts):
        return True
    name = rel_path.name.lower()
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or ".test." in name
        or ".spec." in name
    )


def _iter_scannable_files(target: Path, *, include_tests: bool = False) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(target)
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue
        if not include_tests and _is_test_rel_path(rel):
            continue
        if path.suffix.lower() in _SCANNABLE_EXTENSIONS:
            files.append(path)
    return files


def scan_report(target: str | Path, *, include_tests: bool = False) -> ScanReport:
    """Scan a file or directory and return a structured ``ScanReport``."""
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target_path}")

    files = _iter_scannable_files(target_path, include_tests=include_tests)
    findings: list[MCPFinding] = []

    for file_path in files:
        ext = file_path.suffix.lower()
        if ext == ".json":
            findings.extend(_scan_json_file(file_path))
        elif ext == ".py":
            findings.extend(_scan_python_file(file_path))
        elif ext in {".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx"}:
            findings.extend(_scan_js_ts_file(file_path))

    findings.sort(
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, 0),
            f.file_path,
            f.line_number or 0,
            f.rule_id,
        )
    )
    return ScanReport(target=str(target_path), files_scanned=len(files), findings=findings)


def scan_path(target: str | Path, *, include_tests: bool = False) -> list[MCPFinding]:
    """Scan a single MCP file or directory and return sorted security findings."""
    return scan_report(target, include_tests=include_tests).findings


def format_report_text(report: ScanReport) -> str:
    counts = report.severity_counts
    lines = [
        f"MCP Static Security Scan: {report.target}",
        f"Files scanned: {report.files_scanned} | Findings: {len(report.findings)} "
        f"(critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']})",
    ]
    for f in report.findings:
        loc = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
        lines.append(f"  [{f.severity.upper()}] {f.rule_id} {loc} - {f.message}")
    return "\n".join(lines)


def format_report_markdown(report: ScanReport) -> str:
    counts = report.severity_counts
    lines = [
        "# MCP Server 静态安全扫描报告",
        "",
        f"- 扫描目标：`{report.target}`",
        f"- 扫描文件数：**{report.files_scanned}**",
        f"- 发现风险数：**{len(report.findings)}**（Critical: {counts['critical']}, High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']}）",
        "",
    ]
    if not report.findings:
        lines.append("未发现安全风险项。")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| 严重级别 | 规则 ID | 位置 | 风险说明 |",
            "| :---: | :---: | :--- | :--- |",
        ]
    )
    for f in report.findings:
        loc = f"`{f.file_path}:{f.line_number}`" if f.line_number else f"`{f.file_path}`"
        lines.append(f"| **{f.severity.upper()}** | `{f.rule_id}` | {loc} | {f.message} |")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static security scanner for MCP (Model Context Protocol) servers."
    )
    parser.add_argument("target", type=Path, help="Path to an MCP file or project directory.")
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default="high",
        help="Exit with code 1 if any finding is at or above this severity (default: high).",
    )
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help="Also scan test directories and *.test.* / test_*.py files (skipped by default).",
    )
    args = parser.parse_args(argv)

    report = scan_report(args.target, include_tests=args.include_tests)
    if args.format == "json":
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    elif args.format == "markdown":
        print(format_report_markdown(report))
    else:
        print(format_report_text(report))

    if args.fail_on != "none" and report.has_findings_at_or_above(args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
