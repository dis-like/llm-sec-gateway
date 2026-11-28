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
from guard_core.rate_limiter import (
    RateLimiter,
    RateLimitResult,
    calculate_payload_input_chars,
    extract_client_id,
    fingerprint_api_key,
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
    "RateLimitResult",
    "RateLimiter",
    "RuleLoader",
    "RuleSet",
    "SSEStreamPIISession",
    "SecurityRule",
    "SemanticRule",
    "SentenceTransformerBackend",
    "StreamingPIIMasker",
    "TextStreamPIISession",
    "calculate_payload_input_chars",
    "deobfuscate_text",
    "extract_client_id",
    "extract_inspectable_texts",
    "fingerprint_api_key",
    "is_valid_cn_id",
]
