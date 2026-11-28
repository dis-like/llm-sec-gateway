"""Rule schema validation and mtime-aware rule loader.

Phase 1 implements YAML loading, schema validation, and regex pre-compilation.
Phase 3 extends this loader with background or on-demand mtime polling hot-reload.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, PrivateAttr, model_validator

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

    @model_validator(mode="after")
    def _compile_patterns(self) -> SecurityRule:
        if self.match_type == "regex":
            self._compiled_regexes = [re.compile(p) for p in self.patterns]
        else:
            self._compiled_regexes = []
        return self

    @property
    def compiled_regexes(self) -> list[re.Pattern[str]]:
        return self._compiled_regexes


class RuleSet(BaseModel):
    version: str = "1.0"
    defaults: RuleDefaults = Field(default_factory=RuleDefaults)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    rules: list[SecurityRule] = Field(default_factory=list)
    pii_rules: list[SecurityRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_ids(self) -> RuleSet:
        all_ids = [r.id for r in self.rules] + [r.id for r in self.pii_rules]
        duplicates = {rule_id for rule_id in all_ids if all_ids.count(rule_id) > 1}
        if duplicates:
            raise ValueError(f"Duplicate rule IDs found: {sorted(duplicates)}")
        return self


class RuleLoader:
    """Loads security rules from YAML and tracks file mtime for hot-reloading."""

    def __init__(self, rules_path: str | Path) -> None:
        self.rules_path = Path(rules_path)
        self._last_mtime: float | None = None
        self._ruleset: RuleSet = self._load_from_disk()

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
        return self._ruleset

    def reload_if_changed(self) -> bool:
        """Reload rules from disk if the file modification timestamp has changed."""
        current_mtime = os.path.getmtime(self.rules_path)
        if self._last_mtime is None or current_mtime != self._last_mtime:
            self._ruleset = self._load_from_disk()
            return True
        return False
