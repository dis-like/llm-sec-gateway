"""Per-API-Key sliding-window rate limiter & input size guard (Phase 5).

Capabilities:
- Per-client sliding-window QPM (queries per minute) enforcement (TM-007 / RL-QPM)
- Maximum input character length enforcement across plain & multimodal messages (TM-008 / RL-LEN)
- Hot-reload integration with ``config/rules.yaml`` ``rate_limit`` section
- Privacy-preserving client API key fingerprinting for rate-limit & audit isolation
- Spoof-resistant IP fallback (``trust_proxy_headers=False`` by default at the gateway edge)
- Bounded client bucket table (``max_tracked_clients``) to prevent memory-exhaustion DoS
- Standardized HTTP 429 metadata (``Retry-After``, ``X-RateLimit-*``)
"""

from __future__ import annotations

import hashlib
import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from guard_core.rule_loader import RuleLoader


def fingerprint_api_key(raw_key: str) -> str:
    """Create a stable, privacy-preserving identifier for a client API key."""
    cleaned = raw_key.strip()
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]
    prefix = cleaned[:4] if len(cleaned) >= 4 else "key"
    return f"key:{prefix}...{digest}"


def extract_client_id(
    *,
    authorization: str | None = None,
    x_api_key: str | None = None,
    x_forwarded_for: str | None = None,
    client_host: str | None = None,
    trust_proxy_headers: bool = True,
) -> str:
    """Resolve a stable client identifier from request auth headers or IP fallback.

    Note: The gateway proxy explicitly passes ``trust_proxy_headers=cfg.trust_proxy_headers``
    (which defaults to ``False``) so untrusted direct clients cannot spoof ``X-Forwarded-For``.
    """
    if authorization:
        auth = authorization.strip()
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
            if token:
                return fingerprint_api_key(token)
        elif auth:
            return fingerprint_api_key(auth)

    if x_api_key and x_api_key.strip():
        return fingerprint_api_key(x_api_key)

    if trust_proxy_headers and x_forwarded_for and x_forwarded_for.strip():
        first_ip = x_forwarded_for.split(",")[0].strip()
        if first_ip:
            return f"ip:{first_ip}"

    return f"ip:{client_host or 'unknown'}"


def calculate_payload_input_chars(payload: dict[str, Any]) -> int:
    """Count total input characters across all messages (string & multimodal parts)."""
    messages = payload.get("messages")
    if not isinstance(messages, list):
        return 0

    total = 0
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if isinstance(content, str):
            total += len(content)
        elif isinstance(content, list):
            for part in content:
                if not isinstance(part, dict):
                    continue
                for key in ("text", "input_text"):
                    val = part.get(key)
                    if isinstance(val, str):
                        total += len(val)
    return total


@dataclass
class RateLimitResult:
    allowed: bool
    reason: str = ""
    retry_after_seconds: float = 0.0
    rule_id: str = ""
    code: str = ""
    limit: int = 0
    remaining: int = 0
    reset_seconds: float = 0.0


class RateLimiter:
    """Thread-safe per-client sliding-window QPM limiter and input length guard."""

    def __init__(
        self,
        default_qpm: int = 60,
        max_input_chars: int = 12000,
        *,
        window_seconds: float = 60.0,
        max_tracked_clients: int = 10000,
        rule_loader: RuleLoader | None = None,
        use_rules_qpm: bool = False,
        use_rules_max_chars: bool = False,
        key_qpm_overrides: dict[str, int] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.default_qpm = max(1, int(default_qpm))
        self.max_input_chars = max(1, int(max_input_chars))
        self.window_seconds = max(1.0, float(window_seconds))
        self.max_tracked_clients = max(16, int(max_tracked_clients))
        self._rule_loader = rule_loader
        self._use_rules_qpm = use_rules_qpm
        self._use_rules_max_chars = use_rules_max_chars
        self._key_qpm_overrides = dict(key_qpm_overrides or {})
        self._clock = clock

        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._last_gc_ts: float = self._clock()

    @property
    def tracked_clients_count(self) -> int:
        with self._lock:
            return len(self._buckets)

    def _effective_limits(self, api_key: str) -> tuple[int, int]:
        qpm = self.default_qpm
        max_chars = self.max_input_chars

        if self._rule_loader is not None:
            rl_cfg = self._rule_loader.ruleset.rate_limit
            if self._use_rules_qpm:
                qpm = rl_cfg.default_qpm
            if self._use_rules_max_chars:
                max_chars = rl_cfg.max_input_chars

        if api_key in self._key_qpm_overrides:
            qpm = max(1, int(self._key_qpm_overrides[api_key]))

        return qpm, max_chars

    def _maybe_gc_buckets(self, now: float, *, force: bool = False) -> None:
        if not force and (now - self._last_gc_ts) < self.window_seconds:
            return
        self._last_gc_ts = now
        cutoff = now - self.window_seconds
        stale_keys = [
            key
            for key, timestamps in self._buckets.items()
            if not timestamps or timestamps[-1] <= cutoff
        ]
        for key in stale_keys:
            self._buckets.pop(key, None)

    def _enforce_bucket_cap(self, now: float) -> None:
        if len(self._buckets) < self.max_tracked_clients:
            return
        self._maybe_gc_buckets(now, force=True)
        while len(self._buckets) >= self.max_tracked_clients:
            oldest_key = next(iter(self._buckets))
            self._buckets.pop(oldest_key, None)

    def check(self, api_key: str, input_chars: int) -> RateLimitResult:
        """Enforce max input size and per-key sliding-window QPM limit."""
        client_key = api_key or "anonymous"
        qpm, max_chars = self._effective_limits(client_key)

        # 1. Input length guard (TM-008 / RL-LEN) — checked before consuming QPM budget
        if input_chars > max_chars:
            return RateLimitResult(
                allowed=False,
                reason=(
                    f"Input length ({input_chars} chars) exceeds maximum allowed limit "
                    f"({max_chars} chars)."
                ),
                retry_after_seconds=0.0,
                rule_id="RL-LEN",
                code="input_length_exceeded",
                limit=qpm,
                remaining=0,
                reset_seconds=0.0,
            )

        now = self._clock()
        cutoff = now - self.window_seconds

        with self._lock:
            self._maybe_gc_buckets(now)
            bucket = self._buckets.get(client_key)
            if bucket is None:
                self._enforce_bucket_cap(now)
                bucket = deque()
                self._buckets[client_key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= qpm:
                oldest = bucket[0]
                retry_after = max(0.05, (oldest + self.window_seconds) - now)
                return RateLimitResult(
                    allowed=False,
                    reason=(
                        f"Rate limit exceeded for client ({qpm} requests per "
                        f"{int(self.window_seconds)}s). Please retry later."
                    ),
                    retry_after_seconds=round(retry_after, 3),
                    rule_id="RL-QPM",
                    code="rate_limit_exceeded",
                    limit=qpm,
                    remaining=0,
                    reset_seconds=round(retry_after, 3),
                )

            bucket.append(now)
            remaining = max(0, qpm - len(bucket))
            reset_seconds = max(0.0, (bucket[0] + self.window_seconds) - now)
            return RateLimitResult(
                allowed=True,
                limit=qpm,
                remaining=remaining,
                reset_seconds=round(reset_seconds, 3),
            )

    def build_headers(self, result: RateLimitResult) -> dict[str, str]:
        """Build standard rate-limit observability headers."""
        headers: dict[str, str] = {}
        if result.limit > 0:
            headers["X-RateLimit-Limit"] = str(result.limit)
            headers["X-RateLimit-Remaining"] = str(result.remaining)
            headers["X-RateLimit-Reset"] = str(math.ceil(result.reset_seconds))
        if not result.allowed and result.retry_after_seconds > 0:
            headers["Retry-After"] = str(max(1, math.ceil(result.retry_after_seconds)))
        return headers
