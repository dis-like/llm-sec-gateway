"""Three-stage prompt injection detection engine (Phase 3).

Planned funnel pipeline:
1. De-obfuscation & decoding (Base64 / Hex / Unicode normalization)
2. Millisecond regex & keyword hard matching via hot-reloaded rules.yaml
3. Lightweight multilingual semantic similarity (paraphrase-multilingual-MiniLM-L12-v2)
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class DetectionResult:
    blocked: bool = False
    action: str = "allow"
    matched_rule_ids: list[str] = field(default_factory=list)
    risk_level: str = "none"
    reason: str = ""
    latency_ms: float = 0.0


class PromptInjectionDetector:
    """Stub detector to be implemented in Phase 3."""

    def inspect(self, text: str) -> DetectionResult:
        raise NotImplementedError("PromptInjectionDetector will be implemented in Phase 3.")
