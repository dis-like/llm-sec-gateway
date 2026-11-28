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
        min_check_interval_seconds: float = 0.0,
    ) -> None:
        self.rules_path = Path(rules_path)
        self._min_check_interval = max(0.0, float(min_check_interval_seconds))
        self._lock = threading.RLock()
        self._last_mtime: float | None = None
        self._last_check_monotonic: float = 0.0
        self._generation: int = 0
        self._reload_count: int = 0
        self._last_reload_error: str | None = None
        self._ruleset: RuleSet = self._load_from_disk()
        self._generation = 1
        self._last_check_monotonic = time.monotonic()

    def _load_from_disk(self) -> RuleSet:
        if not self.rules_path.exists():
            raise FileNotFoundError(f"Rules file not found: {self.rules_path}")

        raw_data = yaml.safe_load(self.rules_path.read_text(encoding="utf-8"))
        if not isinstance(raw_data, dict):
            raise ValueError(f"Invalid rules YAML format in {self.rules_path}")

        ruleset = RuleSet.model_validate(raw_data)
        self._last_mtime = os.path.getmtime(self.rules_path)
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
            current_mtime = os.path.getmtime(self.rules_path)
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
