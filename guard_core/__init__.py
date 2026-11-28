"""Core security engines for llm-sec-gateway."""

from guard_core.detector import (
    DetectionResult,
    EmbeddingBackend,
    PromptInjectionDetector,
    SentenceTransformerBackend,
    deobfuscate_text,
    extract_inspectable_texts,
)
from guard_core.pii_masker import (
    EntitySpan,
    MicrosoftPresidioBackend,
    PIIMaskResult,
    PresidioBackend,
    PresidioUnavailableError,
    SSEStreamPIISession,
    StreamingPIIMasker,
    TextStreamPIISession,
    is_valid_cn_id,
)
from guard_core.rule_loader import RuleLoader, RuleSet, SecurityRule, SemanticRule

__all__ = [
    "DetectionResult",
    "EmbeddingBackend",
    "EntitySpan",
    "MicrosoftPresidioBackend",
    "PIIMaskResult",
    "PresidioBackend",
    "PresidioUnavailableError",
    "PromptInjectionDetector",
    "RuleLoader",
    "RuleSet",
    "SSEStreamPIISession",
    "SecurityRule",
    "SemanticRule",
    "SentenceTransformerBackend",
    "StreamingPIIMasker",
    "TextStreamPIISession",
    "deobfuscate_text",
    "extract_inspectable_texts",
    "is_valid_cn_id",
]
