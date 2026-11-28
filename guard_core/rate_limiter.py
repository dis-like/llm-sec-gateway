"""Per-API-Key rate limiting & input size guard (Phase 5).

Planned capabilities:
- Token bucket or sliding window QPM limiter per client API key
- Maximum input character length enforcement
- Standardized HTTP 429 response metadata
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class RateLimitResult:
    allowed: bool
    reason: str = ""
    retry_after_seconds: float = 0.0


class RateLimiter:
    """Stub rate limiter to be implemented in Phase 5."""

    def __init__(self, default_qpm: int = 60, max_input_chars: int = 12000) -> None:
        self.default_qpm = default_qpm
        self.max_input_chars = max_input_chars

    def check(self, api_key: str, input_chars: int) -> RateLimitResult:
        raise NotImplementedError("RateLimiter will be implemented in Phase 5.")
