"""Zero-dependency Prometheus metrics collector for llm-sec-gateway (Phase 13 / v2.0-M6)."""

from __future__ import annotations

import threading
from collections import defaultdict

_LATENCY_BUCKETS_MS: tuple[float, ...] = (0.5, 1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 1000.0)


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class MetricsRegistry:
    """Thread-safe in-memory Prometheus metrics registry (text exposition format 0.0.4)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests_total: dict[tuple[str, str, str], int] = defaultdict(int)
        self._blocked_total: dict[str, int] = defaultdict(int)
        self._pii_redactions: dict[str, int] = defaultdict(int)
        self._tool_calls_blocked: int = 0
        self._rag_sanitized: int = 0
        self._latency_buckets: list[int] = [0] * (len(_LATENCY_BUCKETS_MS) + 1)
        self._latency_sum_ms: float = 0.0
        self._latency_count: int = 0

    def record_request(
        self,
        *,
        action: str,
        stage: str,
        status_code: int,
        blocked: bool = False,
        overhead_ms: float = 0.0,
        pii_input_redacted: int = 0,
        pii_output_redacted: int = 0,
        tool_calls_blocked: int = 0,
        rag_sanitized: int = 0,
    ) -> None:
        norm_action = action or "allow"
        norm_stage = stage or "none"
        code_str = str(status_code)
        safe_ms = max(0.0, float(overhead_ms))

        with self._lock:
            self._requests_total[(norm_action, norm_stage, code_str)] += 1
            if blocked:
                self._blocked_total[norm_stage] += 1
            if pii_input_redacted > 0:
                self._pii_redactions["ingress"] += int(pii_input_redacted)
            if pii_output_redacted > 0:
                self._pii_redactions["egress"] += int(pii_output_redacted)
            if tool_calls_blocked > 0:
                self._tool_calls_blocked += int(tool_calls_blocked)
            if rag_sanitized > 0:
                self._rag_sanitized += int(rag_sanitized)

            self._latency_count += 1
            self._latency_sum_ms += safe_ms
            for idx, bound in enumerate(_LATENCY_BUCKETS_MS):
                if safe_ms <= bound:
                    self._latency_buckets[idx] += 1
            self._latency_buckets[-1] += 1  # +Inf bucket

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "requests_total": sum(self._requests_total.values()),
                "blocked_total": sum(self._blocked_total.values()),
                "pii_ingress_redacted": self._pii_redactions.get("ingress", 0),
                "pii_egress_redacted": self._pii_redactions.get("egress", 0),
                "tool_calls_blocked": self._tool_calls_blocked,
                "rag_sanitized": self._rag_sanitized,
                "avg_overhead_ms": round(
                    (self._latency_sum_ms / self._latency_count) if self._latency_count else 0.0,
                    3,
                ),
            }

    def render_prometheus(self) -> str:
        """Render all metrics in Prometheus text exposition format 0.0.4."""
        lines: list[str] = []
        with self._lock:
            lines.append("# HELP llm_sec_gateway_requests_total Total chat requests processed by gateway.")
            lines.append("# TYPE llm_sec_gateway_requests_total counter")
            if self._requests_total:
                for (action, stage, code), val in sorted(self._requests_total.items()):
                    lines.append(
                        f'llm_sec_gateway_requests_total{{action="{_escape_label(action)}",'
                        f'stage="{_escape_label(stage)}",status_code="{_escape_label(code)}"}} {val}'
                    )
            else:
                lines.append('llm_sec_gateway_requests_total{action="allow",stage="none",status_code="200"} 0')

            lines.append("# HELP llm_sec_gateway_blocked_total Total requests or tool calls blocked by stage.")
            lines.append("# TYPE llm_sec_gateway_blocked_total counter")
            if self._blocked_total:
                for stage, val in sorted(self._blocked_total.items()):
                    lines.append(
                        f'llm_sec_gateway_blocked_total{{stage="{_escape_label(stage)}"}} {val}'
                    )
            else:
                lines.append('llm_sec_gateway_blocked_total{stage="none"} 0')

            lines.append("# HELP llm_sec_gateway_pii_redactions_total Total PII spans redacted by direction.")
            lines.append("# TYPE llm_sec_gateway_pii_redactions_total counter")
            for direction in ("ingress", "egress"):
                lines.append(
                    f'llm_sec_gateway_pii_redactions_total{{direction="{direction}"}} '
                    f"{self._pii_redactions.get(direction, 0)}"
                )

            lines.append("# HELP llm_sec_gateway_tool_calls_blocked_total Total Agent tool calls circuit-broken.")
            lines.append("# TYPE llm_sec_gateway_tool_calls_blocked_total counter")
            lines.append(f"llm_sec_gateway_tool_calls_blocked_total {self._tool_calls_blocked}")

            lines.append("# HELP llm_sec_gateway_rag_sanitized_total Total RAG indirect injection segments stripped.")
            lines.append("# TYPE llm_sec_gateway_rag_sanitized_total counter")
            lines.append(f"llm_sec_gateway_rag_sanitized_total {self._rag_sanitized}")

            lines.append("# HELP llm_sec_gateway_overhead_ms Gateway security processing overhead in milliseconds.")
            lines.append("# TYPE llm_sec_gateway_overhead_ms histogram")
            for idx, bound in enumerate(_LATENCY_BUCKETS_MS):
                lines.append(f'llm_sec_gateway_overhead_ms_bucket{{le="{bound}"}} {self._latency_buckets[idx]}')
            lines.append(f'llm_sec_gateway_overhead_ms_bucket{{le="+Inf"}} {self._latency_buckets[-1]}')
            lines.append(f"llm_sec_gateway_overhead_ms_sum {self._latency_sum_ms:.3f}")
            lines.append(f"llm_sec_gateway_overhead_ms_count {self._latency_count}")

        return "\n".join(lines) + "\n"
