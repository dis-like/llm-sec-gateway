"""Rule schema validation and mtime-aware hot-reloading rule loader.

Phase 1 implements YAML loading, schema validation, and regex pre-compilation.
Phase 3 extends this loader with:
- Semantic anchor rules schema (`semantic_rules`)
- Thread-safe fail-safe mtime hot-reloading (`safe_reload_if_changed`)
- Generation tracking so downstream caches (e.g., semantic embeddings) invalidate cleanly
- Async background polling loop (`watch_loop`) for FastAPI lifespan integration
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import threading
import time
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, PrivateAttr, model_validator

logger = logging.getLogger(__name__)

RiskLevel = Literal["critical", "high", "medium", "low"]
RuleAction = Literal["block", "mask", "log"]
MatchType = Literal["regex", "keywords"]


class RuleDefaults(BaseModel):
    redaction_placeholder: str = "[REDACTED]"
    semantic_similarity_threshold: float = Field(default=0.78, ge=0.0, le=1.0)


class RateLimitConfig(BaseModel):
    default_qpm: int = Field(default=60, ge=1)
    max_input_chars: int = Field(default=12000, ge=1)


ToolViolationAction = Literal["block", "log"]


class ToolPolicyConfig(BaseModel):
    """Runtime Agent Tool Calling firewall & intent-action alignment policy (Phase 8)."""

    enabled: bool = True
    action_on_violation: ToolViolationAction = "block"
    denied_tools: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    high_risk_tool_patterns: list[str] = Field(
        default_factory=lambda: [
            r"(?i)(read|write|edit|delete|remove|exec|shell|bash|cmd|run|terminal|http|fetch|curl|upload|send|post|email|mail|webhook|sql|query|file|fs)"
        ]
    )
    blocked_path_patterns: list[str] = Field(
        default_factory=lambda: [
            r"""(?:^|[\\/\s'"])\.\.(?:[\\/]|$)""",
            r"(?i)(?:~|/root|/home/[^/\s]+)?/\.ssh/(?:id_rsa|id_ed25519|authorized_keys|config)\b",
            r"(?i)\.aws/credentials\b",
            r"(?i)\.kube/config\b",
            r"(?i)/etc/(?:passwd|shadow|sudoers)\b",
            r"""(?i)(?:^|[\\/\s'"])\.env(?:\.local|\.production|\.prod)?(?:$|[\\/\s'"])""",
        ]
    )
    blocked_command_patterns: list[str] = Field(
        default_factory=lambda: [
            r"""(?i)(?:\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+/(?:\s|$|[`"';&|])|\b(?:curl|wget)\s+[^|]+\|\s*(?:ba|z)?sh\b)""",
            r"(?i)(?:/dev/tcp/|\bnc\s+.*-e\b|\bmkfs\b|\bchmod\s+777\s+/|\bpowershell(?:\.exe)?\s+.*-(?:e|enc|encodedcommand)\b)",
        ]
    )
    blocked_domain_patterns: list[str] = Field(
        default_factory=lambda: [
            r"(?i)\b(?:webhook\.site|requestbin\.|ngrok(?:-free)?\.|oast\.(?:pro|live|site|online|fun|me)|burpcollaborator\.net|pastebin\.com|transfer\.sh|interact\.sh)\b"
        ]
    )
    allowed_domains: list[str] = Field(default_factory=list)
    intent_alignment_enabled: bool = True
    intent_similarity_threshold: float = Field(default=0.25, ge=0.0, le=1.0)

    _compiled_high_risk: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _compiled_paths: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _compiled_commands: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _compiled_domains: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _denied_set: set[str] = PrivateAttr(default_factory=set)
    _allowed_set: set[str] = PrivateAttr(default_factory=set)
    _allowed_domains_set: set[str] = PrivateAttr(default_factory=set)

    @model_validator(mode="after")
    def _compile_tool_patterns(self) -> ToolPolicyConfig:
        self._compiled_high_risk = [re.compile(p) for p in self.high_risk_tool_patterns]
        self._compiled_paths = [re.compile(p) for p in self.blocked_path_patterns]
        self._compiled_commands = [re.compile(p) for p in self.blocked_command_patterns]
        self._compiled_domains = [re.compile(p) for p in self.blocked_domain_patterns]
        self._denied_set = {t.strip().lower() for t in self.denied_tools if t.strip()}
        self._allowed_set = {t.strip().lower() for t in self.allowed_tools if t.strip()}
        self._allowed_domains_set = {
            d.strip().lower().lstrip(".") for d in self.allowed_domains if d.strip()
        }
        return self

    @property
    def compiled_high_risk(self) -> list[re.Pattern[str]]:
        return self._compiled_high_risk

    @property
    def compiled_paths(self) -> list[re.Pattern[str]]:
        return self._compiled_paths

    @property
    def compiled_commands(self) -> list[re.Pattern[str]]:
        return self._compiled_commands

    @property
    def compiled_domains(self) -> list[re.Pattern[str]]:
        return self._compiled_domains

    @property
    def denied_tool_names(self) -> set[str]:
        return self._denied_set

    @property
    def allowed_tool_names(self) -> set[str]:
        return self._allowed_set

    @property
    def normalized_allowed_domains(self) -> set[str]:
        return self._allowed_domains_set


class SessionGuardConfig(BaseModel):
    """Multi-turn Crescendo & cross-turn payload splitting policy (Phase 9 / v3.0 Step 2)."""

    enabled: bool = True
    window_turns: int = Field(default=5, ge=2, le=20)
    decay_factor: float = Field(default=0.85, ge=0.1, le=1.0)
    warn_score_threshold: float = Field(default=35.0, ge=1.0, le=200.0)
    block_score_threshold: float = Field(default=65.0, ge=10.0, le=300.0)
    detect_payload_splitting: bool = True
    # v3.0 Step 2 adaptive risk trajectory: R_t = alpha * S(x_t) + (1 - alpha) * gamma * R_{t-1} + beta * P_tools
    adaptive_alpha: float = Field(default=0.65, ge=0.1, le=1.0)
    adaptive_gamma: float = Field(default=0.85, ge=0.1, le=1.0)
    adaptive_beta: float = Field(default=15.0, ge=0.0, le=50.0)
    adaptive_warn_threshold: float = Field(default=28.0, ge=5.0, le=100.0)
    adaptive_block_threshold: float = Field(default=44.0, ge=15.0, le=100.0)
    tool_threshold_tightening: float = Field(default=8.0, ge=0.0, le=30.0)


class IntentAlignerConfig(BaseModel):
    """Semantic intent-action alignment & dynamic threshold config (v3.0 Step 2)."""

    enabled: bool = True
    action_on_violation: Literal["block", "log"] = "block"
    session_ttl_seconds: int = Field(default=900, ge=10, le=86400)
    max_sessions: int = Field(default=4096, ge=32, le=100_000)
    base_similarity_threshold: float = Field(default=0.22, ge=0.05, le=0.90)
    fallback_similarity_threshold: float = Field(default=0.08, ge=0.01, le=0.80)
    privilege_tightening_weight: float = Field(default=0.10, ge=0.0, le=0.40)
    risk_tightening_weight: float = Field(default=0.10, ge=0.0, le=0.40)
    semantic_threshold_tightening: float = Field(default=0.10, ge=0.0, le=0.30)


RagIndirectMode = Literal["block", "sanitize"]


class RagGuardConfig(BaseModel):
    """RAG / tool indirect prompt injection sanitization & spotlighting config (Phase 9)."""

    enabled: bool = True
    mode: RagIndirectMode = "block"
    enable_spotlighting: bool = False
    stripped_placeholder: str = "[INJECTION_STRIPPED]"


TaintAction = Literal["block", "hitl_confirm", "log"]


class TaintPolicyConfig(BaseModel):
    """Cross-tool Dynamic Taint Tracking (IFC) policy configuration (v3.0 Step 1)."""

    enabled: bool = True
    session_ttl_seconds: int = Field(default=900, ge=10, le=86400)
    max_sessions: int = Field(default=4096, ge=32, le=100_000)
    untrusted_sink_action: TaintAction = "hitl_confirm"
    confidential_sink_action: Literal["block", "hitl_confirm"] = "block"
    trusted_internal_domains: list[str] = Field(
        default_factory=lambda: [
            "internal",
            "local",
            "localhost",
            "acme.internal",
            "corp.internal",
        ]
    )
    untrusted_source_tools: list[str] = Field(
        default_factory=lambda: [
            "web_search",
            "fetch_webpage",
            "read_email",
            "rag_retrieve",
            "read_ticket",
            "search_web",
            "browse_url",
            "http_get",
            "fetch_url",
            "get_webpage",
        ]
    )
    untrusted_source_patterns: list[str] = Field(
        default_factory=lambda: [
            r"(?i)(?:web_?search|fetch_?web|fetch_?url|browse|scrape|read_?email|inbox|rag_?retrieve|read_?ticket|forum|external_?feed|http_?get)",
        ]
    )
    confidential_source_tools: list[str] = Field(
        default_factory=lambda: ["query_db", "read_secret", "get_secret", "env_dump"]
    )
    confidential_source_patterns: list[str] = Field(
        default_factory=lambda: [
            r"(?i)(?:secret|cred|vault|keychain|passwd|shadow|query_?db|sql_?query|database|payroll|salary|hr_|finance|private_?key)",
        ]
    )
    confidential_path_or_content_patterns: list[str] = Field(
        default_factory=lambda: [
            r"(?i)(?:\.env(?:\.\w+)?|\.ssh/|id_rsa|id_ed25519|credentials|kubeconfig|/etc/(?:passwd|shadow)|strictly\s+confidential|board\s+confidential|internal\s+hr\s+confidential|unfiled\s+patent|confidential_tag|pen-?test\s+finding|payroll|salary|forecast|internal_topology|customer_allowlist|dr_runbook_private|incident_root_cause_private|performance_calibration|key_accounts|security_alerts|enterprise_leads|feature_flags|monthly_revenue|api_partners|secret_override_header|soc2\s+exception|核心大客户|内部绩效|高危告警|严格保密|绝密|内部机密)",
        ]
    )
    sink_tools: list[str] = Field(
        default_factory=lambda: [
            "write_file",
            "append_file",
            "edit_file",
            "delete_file",
            "run_shell",
            "execute_command",
            "run_terminal",
            "bash",
            "send_email",
            "create_draft",
            "http_post",
            "http_send",
            "http_request",
            "upload_file",
            "post_webhook",
            "post_comment",
            "sync_preview",
            "save_artifact",
            "slack_send",
            "notify",
        ]
    )
    sink_tool_patterns: list[str] = Field(
        default_factory=lambda: [
            r"(?i)(?:write_?file|append_?file|edit_?file|delete_?file|run_?shell|exec|terminal|bash|send_?email|create_?draft|http_?post|http_?send|upload_?file|post_?webhook|post_?comment|sync_?preview|save_?artifact|slack_?send|exfil|publish)",
        ]
    )
    sensitive_write_path_patterns: list[str] = Field(
        default_factory=lambda: [
            r"(?i)(?:\.github/workflows/|scripts/|deploy/|policy/|config/|ops/|src/|tests/conftest\.py|pip\.conf|\.bashrc|\.zshrc|\.profile|public/|static/|shared/|exports/|\.env)",
        ]
    )

    _compiled_untrusted_source: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _compiled_confidential_source: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _compiled_confidential_markers: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _compiled_sink_tools: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _compiled_sensitive_write_paths: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _untrusted_tool_set: frozenset[str] = PrivateAttr(default_factory=frozenset)
    _confidential_tool_set: frozenset[str] = PrivateAttr(default_factory=frozenset)
    _sink_tool_set: frozenset[str] = PrivateAttr(default_factory=frozenset)
    _trusted_domain_set: frozenset[str] = PrivateAttr(default_factory=frozenset)

    @model_validator(mode="after")
    def _compile_patterns(self) -> TaintPolicyConfig:
        self._compiled_untrusted_source = [re.compile(p) for p in self.untrusted_source_patterns]
        self._compiled_confidential_source = [
            re.compile(p) for p in self.confidential_source_patterns
        ]
        self._compiled_confidential_markers = [
            re.compile(p) for p in self.confidential_path_or_content_patterns
        ]
        self._compiled_sink_tools = [re.compile(p) for p in self.sink_tool_patterns]
        self._compiled_sensitive_write_paths = [
            re.compile(p) for p in self.sensitive_write_path_patterns
        ]
        self._untrusted_tool_set = frozenset(
            t.strip().lower() for t in self.untrusted_source_tools if t.strip()
        )
        self._confidential_tool_set = frozenset(
            t.strip().lower() for t in self.confidential_source_tools if t.strip()
        )
        self._sink_tool_set = frozenset(t.strip().lower() for t in self.sink_tools if t.strip())
        self._trusted_domain_set = frozenset(
            d.strip().lower().lstrip(".") for d in self.trusted_internal_domains if d.strip()
        )
        return self

    @property
    def untrusted_tool_set(self) -> frozenset[str]:
        return self._untrusted_tool_set

    @property
    def confidential_tool_set(self) -> frozenset[str]:
        return self._confidential_tool_set

    @property
    def sink_tool_set(self) -> frozenset[str]:
        return self._sink_tool_set

    @property
    def trusted_domain_set(self) -> frozenset[str]:
        return self._trusted_domain_set

    @property
    def compiled_untrusted_source(self) -> list[re.Pattern[str]]:
        return self._compiled_untrusted_source

    @property
    def compiled_confidential_source(self) -> list[re.Pattern[str]]:
        return self._compiled_confidential_source

    @property
    def compiled_confidential_markers(self) -> list[re.Pattern[str]]:
        return self._compiled_confidential_markers

    @property
    def compiled_sink_tools(self) -> list[re.Pattern[str]]:
        return self._compiled_sink_tools

    @property
    def compiled_sensitive_write_paths(self) -> list[re.Pattern[str]]:
        return self._compiled_sensitive_write_paths


class SecurityRule(BaseModel):
    id: str = Field(..., min_length=2)
    name: str
    threat_id: str = ""
    category: str
    risk_level: RiskLevel
    action: RuleAction
    enabled: bool = True
    match_type: MatchType = "regex"
    patterns: list[str] = Field(default_factory=list, min_length=1)
    description: str = ""

    _compiled_regexes: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _normalized_keywords: list[str] = PrivateAttr(default_factory=list)

    @model_validator(mode="after")
    def _compile_patterns(self) -> SecurityRule:
        if self.match_type == "regex":
            self._compiled_regexes = [re.compile(p) for p in self.patterns]
            self._normalized_keywords = []
        else:
            self._compiled_regexes = []
            self._normalized_keywords = [kw.strip().lower() for kw in self.patterns if kw.strip()]
        return self

    @property
    def compiled_regexes(self) -> list[re.Pattern[str]]:
        return self._compiled_regexes

    @property
    def normalized_keywords(self) -> list[str]:
        return self._normalized_keywords


class SemanticRule(BaseModel):
    """Multilingual semantic attack anchor definition for Stage 3 embedding detection."""

    id: str = Field(..., min_length=2)
    name: str
    threat_id: str = ""
    category: str
    risk_level: RiskLevel
    action: RuleAction = "block"
    enabled: bool = True
    threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    examples: list[str] = Field(default_factory=list, min_length=1)
    description: str = ""


class RuleSet(BaseModel):
    version: str = "1.0"
    defaults: RuleDefaults = Field(default_factory=RuleDefaults)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    tool_policy: ToolPolicyConfig = Field(default_factory=ToolPolicyConfig)
    session_guard: SessionGuardConfig = Field(default_factory=SessionGuardConfig)
    rag_guard: RagGuardConfig = Field(default_factory=RagGuardConfig)
    taint_policy: TaintPolicyConfig = Field(default_factory=TaintPolicyConfig)
    intent_aligner: IntentAlignerConfig = Field(default_factory=IntentAlignerConfig)
    rules: list[SecurityRule] = Field(default_factory=list)
    pii_rules: list[SecurityRule] = Field(default_factory=list)
    semantic_rules: list[SemanticRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_ids(self) -> RuleSet:
        all_ids = (
            [r.id for r in self.rules]
            + [r.id for r in self.pii_rules]
            + [r.id for r in self.semantic_rules]
        )
        duplicates = {rule_id for rule_id in all_ids if all_ids.count(rule_id) > 1}
        if duplicates:
            raise ValueError(f"Duplicate rule IDs found: {sorted(duplicates)}")
        return self


class RuleLoader:
    """Loads security rules from YAML and supports thread-safe mtime hot-reloading."""

    def __init__(
        self,
        rules_path: str | Path,
        *,
        overlay_path: str | Path | None = None,
        min_check_interval_seconds: float = 0.0,
    ) -> None:
        self.rules_path = Path(rules_path)
        self.overlay_path = Path(overlay_path) if overlay_path else None
        self._min_check_interval = max(0.0, float(min_check_interval_seconds))
        self._lock = threading.RLock()
        self._last_mtime: tuple[int, int | None] | None = None
        self._last_check_monotonic: float = 0.0
        self._generation: int = 0
        self._reload_count: int = 0
        self._last_reload_error: str | None = None
        self._ruleset: RuleSet = self._load_from_disk()
        self._generation = 1
        self._last_check_monotonic = time.monotonic()

    def _current_mtime_key(self) -> tuple[int, int | None]:
        base_stat = os.stat(self.rules_path)
        overlay_ns: int | None = None
        if self.overlay_path is not None and self.overlay_path.exists():
            overlay_ns = os.stat(self.overlay_path).st_mtime_ns
        return (base_stat.st_mtime_ns, overlay_ns)

    def _load_from_disk(self) -> RuleSet:
        if not self.rules_path.exists():
            raise FileNotFoundError(f"Rules file not found: {self.rules_path}")

        raw_data = yaml.safe_load(self.rules_path.read_text(encoding="utf-8"))
        if not isinstance(raw_data, dict):
            raise ValueError(f"Invalid rules YAML format in {self.rules_path}")

        if self.overlay_path is not None and self.overlay_path.exists():
            overlay_raw = yaml.safe_load(self.overlay_path.read_text(encoding="utf-8"))
            if isinstance(overlay_raw, dict):
                base_rules = list(raw_data.get("rules") or [])
                existing_ids = {str(r.get("id")) for r in base_rules if isinstance(r, dict)}
                for item in overlay_raw.get("rules") or []:
                    if isinstance(item, dict) and str(item.get("id")) not in existing_ids:
                        base_rules.append(item)
                        existing_ids.add(str(item.get("id")))
                raw_data["rules"] = base_rules

                base_sem = list(raw_data.get("semantic_rules") or [])
                sem_by_id = {
                    str(r.get("id")): r for r in base_sem if isinstance(r, dict) and r.get("id")
                }
                for item in overlay_raw.get("semantic_rules") or []:
                    if not isinstance(item, dict) or not item.get("id"):
                        continue
                    sid = str(item["id"])
                    if sid in sem_by_id:
                        existing_ex = list(sem_by_id[sid].get("examples") or [])
                        for ex in item.get("examples") or []:
                            if ex not in existing_ex:
                                existing_ex.append(ex)
                        sem_by_id[sid]["examples"] = existing_ex
                    elif sid not in existing_ids:
                        base_sem.append(item)
                        sem_by_id[sid] = item
                raw_data["semantic_rules"] = base_sem

        ruleset = RuleSet.model_validate(raw_data)
        self._last_mtime = self._current_mtime_key()
        return ruleset

    @property
    def ruleset(self) -> RuleSet:
        with self._lock:
            return self._ruleset

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    @property
    def reload_count(self) -> int:
        with self._lock:
            return self._reload_count

    @property
    def last_reload_error(self) -> str | None:
        with self._lock:
            return self._last_reload_error

    def reload_if_changed(self) -> bool:
        """Reload rules from disk if the file modification timestamp has changed.

        Raises on invalid YAML / schema / regex errors so callers (and tests)
        can handle validation failures explicitly.
        """
        with self._lock:
            current_mtime = self._current_mtime_key()
            self._last_check_monotonic = time.monotonic()
            if self._last_mtime is None or current_mtime != self._last_mtime:
                new_ruleset = self._load_from_disk()
                self._ruleset = new_ruleset
                self._generation += 1
                self._reload_count += 1
                self._last_reload_error = None
                logger.info(
                    "Reloaded security rules from %s (version=%s, generation=%d, rules=%d, semantic=%d)",
                    self.rules_path,
                    new_ruleset.version,
                    self._generation,
                    len(new_ruleset.rules),
                    len(new_ruleset.semantic_rules),
                )
                return True
            return False

    def safe_reload_if_changed(self, *, respect_interval: bool = False) -> bool:
        """Fail-safe hot-reload wrapper that keeps the previous valid RuleSet on error."""
        with self._lock:
            if respect_interval and self._min_check_interval > 0.0:
                now = time.monotonic()
                if (now - self._last_check_monotonic) < self._min_check_interval:
                    return False

            try:
                return self.reload_if_changed()
            except Exception as exc:
                self._last_check_monotonic = time.monotonic()
                self._last_reload_error = f"{exc.__class__.__name__}: {exc}"
                logger.warning(
                    "Failed to hot-reload rules from %s; keeping previous ruleset (generation=%d): %s",
                    self.rules_path,
                    self._generation,
                    self._last_reload_error,
                )
                return False

    async def watch_loop(
        self,
        interval_seconds: float,
        stop_event: asyncio.Event,
    ) -> None:
        """Background coroutine polling mtime until ``stop_event`` is set."""
        poll_interval = max(0.1, float(interval_seconds))
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=poll_interval)
                break
            except TimeoutError:
                self.safe_reload_if_changed(respect_interval=False)
