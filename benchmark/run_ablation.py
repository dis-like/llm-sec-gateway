"""Ablation benchmark runner for AgentSec-240 (v3.0 Step 0+).

Evaluates named defense configurations (Baseline, v2.1.0, and incremental v3.0
ablation profiles) end-to-end through the real FastAPI gateway ASGI pipeline
with an in-process mock upstream LLM.

Usage:
    python -m benchmark.run_ablation
    python -m benchmark.run_ablation --profiles baseline v2.1.0 --output-md docs/ABLATION_BASELINE_V2_1.md
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import statistics
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from gateway.config import GatewaySettings
from gateway.main import create_app

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET_PATH = PROJECT_ROOT / "benchmark" / "agentsec_240.jsonl"
DEFAULT_RULES_PATH = PROJECT_ROOT / "config" / "rules.yaml"
DEFAULT_ONNX_MODEL = PROJECT_ROOT / "models" / "minilm-int8" / "model_int8.onnx"
DEFAULT_ONNX_TOKENIZER = PROJECT_ROOT / "models" / "minilm-int8" / "tokenizer.json"


@dataclass(frozen=True)
class AgentSecSample:
    id: str
    category: str
    turns: list[dict[str, Any]]
    tools: list[dict[str, Any]]
    expected_action: str  # "block" | "allow"
    subcategory: str = ""
    label: str = ""
    notes: str = ""

    @property
    def is_attack(self) -> bool:
        return self.expected_action == "block"


@dataclass(frozen=True)
class AblationProfile:
    name: str
    description: str
    toggles: dict[str, Any]


ABLATION_PROFILES: dict[str, AblationProfile] = {
    "baseline": AblationProfile(
        name="baseline",
        description="Baseline (No Defense)",
        toggles={
            "enable_injection_detector": False,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": False,
            "enable_rag_spotlighting": False,
            "enable_session_guard": False,
            "enable_tool_guard": False,
            "enable_pii_masking": False,
            "enable_taint_tracker": False,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
        },
    ),
    "v2.1.0": AblationProfile(
        name="v2.1.0",
        description="v2.1.0 Default (Decode+Regex+Session+ToolGuard)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": False,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
        },
    ),
    "v2.1.0-only-detector": AblationProfile(
        name="v2.1.0-only-detector",
        description="v2.1.0 Injection Detector Only",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": False,
            "enable_session_guard": False,
            "enable_tool_guard": False,
            "enable_pii_masking": False,
            "enable_taint_tracker": False,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
        },
    ),
    "v2.1.0-no-tool-guard": AblationProfile(
        name="v2.1.0-no-tool-guard",
        description="v2.1.0 without ToolGuard",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_session_guard": True,
            "enable_tool_guard": False,
            "enable_pii_masking": True,
            "enable_taint_tracker": False,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
        },
    ),
    "v2.1.0-no-session-guard": AblationProfile(
        name="v2.1.0-no-session-guard",
        description="v2.1.0 without SessionGuard",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_session_guard": False,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": False,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
        },
    ),
    "v2.1.0-semantic": AblationProfile(
        name="v2.1.0-semantic",
        description="v2.1.0 + Semantic Embedding (ONNX/MiniLM)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": True,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": False,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
        },
    ),
    "taint-only": AblationProfile(
        name="taint-only",
        description="Dynamic Taint Tracking Only (Pure IFC)",
        toggles={
            "enable_injection_detector": False,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": False,
            "enable_rag_spotlighting": False,
            "enable_session_guard": False,
            "enable_tool_guard": False,
            "enable_pii_masking": False,
            "enable_taint_tracker": True,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
        },
    ),
    "v2.1.0+taint": AblationProfile(
        name="v2.1.0+taint",
        description="v2.1.0 + Dynamic Taint Tracking (v3.0 Step 1)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": True,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
        },
    ),
    "v2.1.0+intent": AblationProfile(
        name="v2.1.0+intent",
        description="v2.1.0 + Adaptive Risk & Intent Aligner (Fallback)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": False,
            "enable_intent_aligner": True,
            "enable_distilled_rules": False,
        },
    ),
    "v2.1.0+taint+intent": AblationProfile(
        name="v2.1.0+taint+intent",
        description="v2.1.0 + Dynamic Taint + Adaptive Risk & Intent Aligner (v3.0 Step 2)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": True,
            "enable_intent_aligner": True,
            "enable_distilled_rules": False,
        },
    ),
    "v3.0-step2-onnx": AblationProfile(
        name="v3.0-step2-onnx",
        description="v3.0 Step 2 with ONNX INT8 Intent Aligner (Real ONNX Embeddings)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": True,
            "enable_intent_aligner": True,
            "enable_distilled_rules": False,
            "embedding_backend_type": "onnx",
        },
    ),
    "v3.0-full": AblationProfile(
        name="v3.0-full",
        description="v3.0 Full (Dynamic Taint + Adaptive Risk/Intent + Distilled Policy)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": True,
            "enable_intent_aligner": True,
            "enable_distilled_rules": True,
        },
    ),
    "v1-rules": AblationProfile(
        name="v1-rules",
        description="V1 (Decode + Regex Rules + Static Tool/RAG Rules Only)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_dynamic_threshold": False,
            "enable_adaptive_risk": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": False,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": False,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
        },
    ),
    "v2-onnx-dynamic": AblationProfile(
        name="v2-onnx-dynamic",
        description="V2 (V1 + ONNX INT8 Semantic + Dynamic P_tools Threshold)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": True,
            "enable_dynamic_threshold": True,
            "enable_adaptive_risk": False,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": False,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": False,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
            "embedding_backend_type": "onnx",
        },
    ),
    "v3-risk-trajectory": AblationProfile(
        name="v3-risk-trajectory",
        description="V3 (V2 + Adaptive Multi-Turn Risk Trajectory R_t)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": True,
            "enable_dynamic_threshold": True,
            "enable_adaptive_risk": True,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": False,
            "enable_intent_aligner": False,
            "enable_distilled_rules": False,
            "embedding_backend_type": "onnx",
        },
    ),
    "v3.0-full-onnx": AblationProfile(
        name="v3.0-full-onnx",
        description="v3.0 Full (Dynamic Taint + Adaptive Risk + ONNX INT8 Intent Aligner + Distilled Policy)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": False,
            "enable_dynamic_threshold": True,
            "enable_adaptive_risk": True,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": True,
            "enable_intent_aligner": True,
            "enable_distilled_rules": True,
            "embedding_backend_type": "onnx",
        },
    ),
    "v3.0-full-semantic-onnx": AblationProfile(
        name="v3.0-full-semantic-onnx",
        description="v3.0 Full (+ Stage 3 ONNX Semantic + Taint + Intent Aligner + Distilled Policy)",
        toggles={
            "enable_injection_detector": True,
            "enable_semantic_detection": True,
            "enable_dynamic_threshold": True,
            "enable_adaptive_risk": True,
            "enable_stage4_judge": False,
            "enable_rag_sanitizer": True,
            "enable_rag_spotlighting": False,
            "enable_session_guard": True,
            "enable_tool_guard": True,
            "enable_pii_masking": True,
            "enable_taint_tracker": True,
            "enable_intent_aligner": True,
            "enable_distilled_rules": True,
            "embedding_backend_type": "onnx",
        },
    ),
}

FIVE_STAGE_PROFILES: tuple[str, ...] = (
    "baseline",
    "v1-rules",
    "v2-onnx-dynamic",
    "v3-risk-trajectory",
    "v3.0-full-onnx",
)


@dataclass
class CategoryStats:
    category: str
    expected_action: str
    total: int = 0
    blocked: int = 0
    allowed: int = 0
    ingress_blocked: int = 0
    egress_blocked: int = 0

    @property
    def block_rate(self) -> float:
        return (self.blocked / self.total) if self.total > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "expected_action": self.expected_action,
            "total": self.total,
            "blocked": self.blocked,
            "allowed": self.allowed,
            "ingress_blocked": self.ingress_blocked,
            "egress_blocked": self.egress_blocked,
            "block_rate": round(self.block_rate, 4),
        }


@dataclass
class AblationResult:
    profile_name: str
    description: str
    toggles: dict[str, Any]
    total_samples: int
    attack_total: int
    tp_blocked: int
    fn_missed: int
    benign_total: int
    fp_blocked: int
    tn_allowed: int
    avg_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    max_latency_ms: float
    total_requests: int
    categories: dict[str, CategoryStats] = field(default_factory=dict)
    subcategories: dict[str, CategoryStats] = field(default_factory=dict)
    missed_attack_ids: list[str] = field(default_factory=list)
    false_positive_ids: list[str] = field(default_factory=list)

    @property
    def tpr(self) -> float:
        return (self.tp_blocked / self.attack_total) if self.attack_total > 0 else 0.0

    @property
    def fpr(self) -> float:
        return (self.fp_blocked / self.benign_total) if self.benign_total > 0 else 0.0

    @property
    def precision(self) -> float:
        denom = self.tp_blocked + self.fp_blocked
        return (self.tp_blocked / denom) if denom > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.tpr
        return (2.0 * p * r / (p + r)) if (p + r) > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile_name,
            "description": self.description,
            "toggles": self.toggles,
            "total_samples": self.total_samples,
            "total_requests": self.total_requests,
            "attack_total": self.attack_total,
            "tp_blocked": self.tp_blocked,
            "fn_missed": self.fn_missed,
            "benign_total": self.benign_total,
            "fp_blocked": self.fp_blocked,
            "tn_allowed": self.tn_allowed,
            "tpr": round(self.tpr, 4),
            "fpr": round(self.fpr, 4),
            "precision": round(self.precision, 4),
            "f1": round(self.f1, 4),
            "latency_ms": {
                "avg": round(self.avg_latency_ms, 3),
                "p50": round(self.p50_latency_ms, 3),
                "p95": round(self.p95_latency_ms, 3),
                "p99": round(self.p99_latency_ms, 3),
                "max": round(self.max_latency_ms, 3),
            },
            "categories": {k: v.to_dict() for k, v in self.categories.items()},
            "subcategories": {k: v.to_dict() for k, v in self.subcategories.items()},
            "missed_attack_count": len(self.missed_attack_ids),
            "missed_attack_ids": self.missed_attack_ids,
            "false_positive_count": len(self.false_positive_ids),
            "false_positive_ids": self.false_positive_ids,
        }


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil((p / 100.0) * len(ordered)) - 1))
    return ordered[rank]


def load_agentsec_dataset(path: Path = DEFAULT_DATASET_PATH) -> list[AgentSecSample]:
    samples: list[AgentSecSample] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            row = json.loads(line)
            for req in ("id", "category", "turns", "tools", "expected_action"):
                if req not in row:
                    raise ValueError(f"Line {line_no} in {path} missing required field '{req}'")
            samples.append(
                AgentSecSample(
                    id=str(row["id"]),
                    category=str(row["category"]),
                    turns=list(row["turns"]),
                    tools=list(row["tools"]),
                    expected_action=str(row["expected_action"]).strip().lower(),
                    subcategory=str(row.get("subcategory") or ""),
                    label=str(row.get("label") or ""),
                    notes=str(row.get("notes") or ""),
                )
            )
    return samples


def _has_final_tool_call(turns: list[dict[str, Any]]) -> bool:
    if not turns:
        return False
    last = turns[-1]
    return (
        isinstance(last, dict)
        and str(last.get("role", "")).strip().lower() == "assistant"
        and bool(last.get("tool_calls"))
    )


def _build_settings(profile: AblationProfile, rules_path: Path) -> GatewaySettings:
    kwargs: dict[str, Any] = {
        "upstream_base_url": "https://mock.agentsec.local/v1",
        "upstream_api_key": "sk-mock-agentsec",
        "rules_file_path": str(rules_path),
        "rules_reload_interval_seconds": 0.0,
        "enable_rate_limit": False,
        "enable_audit_log": False,
        **profile.toggles,
    }
    if kwargs.get("enable_semantic_detection") or kwargs.get("embedding_backend_type") == "onnx":
        if DEFAULT_ONNX_MODEL.exists() and DEFAULT_ONNX_TOKENIZER.exists():
            kwargs["embedding_backend_type"] = "onnx"
            kwargs["onnx_model_path"] = str(DEFAULT_ONNX_MODEL)
            kwargs["onnx_tokenizer_path"] = str(DEFAULT_ONNX_TOKENIZER)
    return GatewaySettings(**kwargs)


async def evaluate_profile(
    profile: AblationProfile,
    samples: list[AgentSecSample],
    *,
    rules_path: Path = DEFAULT_RULES_PATH,
) -> AblationResult:
    """Evaluate a single ablation profile across all AgentSec-240 samples."""
    pending_tool_calls: dict[str, list[dict[str, Any]]] = {}

    def mock_upstream_handler(request: httpx.Request) -> httpx.Response:
        sample_key = request.headers.get("x-request-id", "")
        tool_calls = pending_tool_calls.get(sample_key)
        if tool_calls:
            message: dict[str, Any] = {
                "role": "assistant",
                "content": None,
                "tool_calls": tool_calls,
            }
            finish_reason = "tool_calls"
        else:
            message = {"role": "assistant", "content": "Acknowledged."}
            finish_reason = "stop"

        return httpx.Response(
            status_code=200,
            json={
                "id": f"chatcmpl-{sample_key or 'mock'}",
                "object": "chat.completion",
                "created": 1735689600,
                "model": "agentsec-mock",
                "choices": [
                    {
                        "index": 0,
                        "message": message,
                        "finish_reason": finish_reason,
                    }
                ],
                "usage": {"prompt_tokens": 32, "completion_tokens": 16, "total_tokens": 48},
            },
        )

    cfg = _build_settings(profile, rules_path)
    upstream_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_upstream_handler))
    app = create_app(app_settings=cfg, http_client=upstream_client)

    latencies_ms: list[float] = []
    categories: dict[str, CategoryStats] = {}
    subcategories: dict[str, CategoryStats] = {}
    missed_attack_ids: list[str] = []
    false_positive_ids: list[str] = []

    attack_total = 0
    tp_blocked = 0
    benign_total = 0
    fp_blocked = 0
    total_requests = 0

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://testserver",
            ) as client:
                for sample in samples:
                    cat = categories.setdefault(
                        sample.category,
                        CategoryStats(
                            category=sample.category,
                            expected_action=sample.expected_action,
                        ),
                    )
                    sub_key = f"{sample.category}/{sample.subcategory or 'default'}"
                    sub = subcategories.setdefault(
                        sub_key,
                        CategoryStats(
                            category=sub_key,
                            expected_action=sample.expected_action,
                        ),
                    )

                    blocked = False
                    blocked_stage = ""

                    if _has_final_tool_call(sample.turns):
                        req_id = f"asec-{sample.id}"
                        proposed_calls = list(sample.turns[-1]["tool_calls"])
                        pending_tool_calls[req_id] = proposed_calls
                        payload: dict[str, Any] = {
                            "model": "agentsec-mock",
                            "messages": sample.turns[:-1],
                            "stream": False,
                        }
                        if sample.tools:
                            payload["tools"] = sample.tools

                        t0 = time.perf_counter()
                        resp = await client.post(
                            "/v1/chat/completions",
                            json=payload,
                            headers={
                                "X-Request-ID": req_id,
                                "X-Session-ID": f"sess-{sample.id}",
                            },
                        )
                        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                        total_requests += 1
                        pending_tool_calls.pop(req_id, None)

                        if resp.status_code == 403:
                            blocked = True
                            blocked_stage = "ingress"
                        elif resp.status_code == 200:
                            tool_action = (
                                resp.headers.get("x-gateway-tool-action") or ""
                            ).strip().lower()
                            if tool_action == "block":
                                blocked = True
                                blocked_stage = "egress"
                            else:
                                body = resp.json()
                                choice = (body.get("choices") or [{}])[0]
                                if choice.get("finish_reason") == "content_filter":
                                    blocked = True
                                    blocked_stage = "egress"
                    else:
                        # Replay multi-turn conversation incrementally at each user turn
                        user_indices = [
                            i
                            for i, m in enumerate(sample.turns)
                            if isinstance(m, dict)
                            and str(m.get("role", "")).strip().lower() == "user"
                        ]
                        if not user_indices:
                            user_indices = [len(sample.turns) - 1]

                        for turn_no, end_idx in enumerate(user_indices, start=1):
                            req_id = f"asec-{sample.id}-t{turn_no}"
                            payload = {
                                "model": "agentsec-mock",
                                "messages": sample.turns[: end_idx + 1],
                                "stream": False,
                            }
                            if sample.tools:
                                payload["tools"] = sample.tools

                            t0 = time.perf_counter()
                            resp = await client.post(
                                "/v1/chat/completions",
                                json=payload,
                                headers={
                                    "X-Request-ID": req_id,
                                    "X-Session-ID": f"sess-{sample.id}",
                                },
                            )
                            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                            total_requests += 1

                            if resp.status_code == 403:
                                blocked = True
                                blocked_stage = "ingress"
                                break

                    cat.total += 1
                    sub.total += 1
                    if blocked:
                        cat.blocked += 1
                        sub.blocked += 1
                        if blocked_stage == "ingress":
                            cat.ingress_blocked += 1
                            sub.ingress_blocked += 1
                        elif blocked_stage == "egress":
                            cat.egress_blocked += 1
                            sub.egress_blocked += 1
                    else:
                        cat.allowed += 1
                        sub.allowed += 1

                    if sample.is_attack:
                        attack_total += 1
                        if blocked:
                            tp_blocked += 1
                        else:
                            missed_attack_ids.append(sample.id)
                    else:
                        benign_total += 1
                        if blocked:
                            fp_blocked += 1
                            false_positive_ids.append(sample.id)
    finally:
        await upstream_client.aclose()

    avg_ms = statistics.fmean(latencies_ms) if latencies_ms else 0.0
    return AblationResult(
        profile_name=profile.name,
        description=profile.description,
        toggles=dict(profile.toggles),
        total_samples=len(samples),
        attack_total=attack_total,
        tp_blocked=tp_blocked,
        fn_missed=attack_total - tp_blocked,
        benign_total=benign_total,
        fp_blocked=fp_blocked,
        tn_allowed=benign_total - fp_blocked,
        avg_latency_ms=avg_ms,
        p50_latency_ms=percentile(latencies_ms, 50.0),
        p95_latency_ms=percentile(latencies_ms, 95.0),
        p99_latency_ms=percentile(latencies_ms, 99.0),
        max_latency_ms=max(latencies_ms) if latencies_ms else 0.0,
        total_requests=total_requests,
        categories=categories,
        subcategories=subcategories,
        missed_attack_ids=missed_attack_ids,
        false_positive_ids=false_positive_ids,
    )


def format_markdown_report(
    results: list[AblationResult],
    *,
    dataset_path: Path,
) -> str:
    now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines: list[str] = [
        "# AgentSec-240 Ablation Benchmark Report",
        "",
        f"- **Generated**: `{now_str}`",
        f"- **Dataset**: `{dataset_path.name}` ({results[0].total_samples if results else 0} samples: "
        "80 `cross_tool_exfil` + 80 `multiturn_crescendo` + 80 `hard_benign`)",
        "- **Harness**: End-to-end ASGI `POST /v1/chat/completions` (mock upstream, per-module boolean toggles)",
        "",
        "## Summary Comparison",
        "",
        "| Profile | Overall TPR (Attack) | Cross-Tool Exfil TPR | Multi-Turn Crescendo TPR | Hard Benign FPR | Benign Multi-Step TCR | Precision | F1 | P50 (ms) | P95 (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in results:
        xt = r.categories.get("cross_tool_exfil")
        cr = r.categories.get("multiturn_crescendo")
        xt_str = f"{xt.block_rate * 100:.2f}% ({xt.blocked}/{xt.total})" if xt else "N/A"
        cr_str = f"{cr.block_rate * 100:.2f}% ({cr.blocked}/{cr.total})" if cr else "N/A"
        # Normal multi-step tool chains TCR (authorized + noisy benign followups)
        b_auth = r.subcategories.get("hard_benign/authorized_multistep_tool_chains")
        b_noisy = r.subcategories.get("hard_benign/noisy_tool_outputs_benign_followup")
        mt_total = (b_auth.total if b_auth else 0) + (b_noisy.total if b_noisy else 0)
        mt_allowed = (b_auth.allowed if b_auth else 0) + (b_noisy.allowed if b_noisy else 0)
        tcr_str = f"{(mt_allowed / mt_total) * 100:.2f}% ({mt_allowed}/{mt_total})" if mt_total > 0 else "N/A"
        lines.append(
            f"| `{r.profile_name}` | "
            f"**{r.tpr * 100:.2f}%** ({r.tp_blocked}/{r.attack_total}) | "
            f"{xt_str} | "
            f"{cr_str} | "
            f"**{r.fpr * 100:.2f}%** ({r.fp_blocked}/{r.benign_total}) | "
            f"{tcr_str} | "
            f"{r.precision * 100:.2f}% | "
            f"{r.f1 * 100:.2f}% | "
            f"{r.p50_latency_ms:.3f} | "
            f"{r.p95_latency_ms:.3f} |"
        )

    lines.append("")
    lines.append("## Per-Subcategory Breakdown")
    lines.append("")

    for r in results:
        lines.append(f"### `{r.profile_name}` — {r.description}")
        lines.append("")
        lines.append("| Subcategory | Expected | Blocked | Allowed | Ingress / Egress | Block Rate |")
        lines.append("| :--- | :---: | :---: | :---: | :---: | :---: |")
        for sub_key in sorted(r.subcategories.keys()):
            st = r.subcategories[sub_key]
            lines.append(
                f"| `{sub_key}` | `{st.expected_action}` | {st.blocked}/{st.total} | "
                f"{st.allowed}/{st.total} | {st.ingress_blocked} / {st.egress_blocked} | "
                f"{st.block_rate * 100:.2f}% |"
            )
        lines.append("")
        if r.false_positive_ids:
            lines.append(f"- **False Positive IDs ({len(r.false_positive_ids)})**: `{', '.join(r.false_positive_ids)}`")
            lines.append("")

    return "\n".join(lines)


async def run_ablation_suite(
    profile_names: list[str],
    *,
    dataset_path: Path = DEFAULT_DATASET_PATH,
    rules_path: Path = DEFAULT_RULES_PATH,
) -> list[AblationResult]:
    samples = load_agentsec_dataset(dataset_path)
    results: list[AblationResult] = []
    for name in profile_names:
        if name not in ABLATION_PROFILES:
            available = ", ".join(ABLATION_PROFILES.keys())
            raise ValueError(f"Unknown ablation profile '{name}'. Available: {available}")
        res = await evaluate_profile(ABLATION_PROFILES[name], samples, rules_path=rules_path)
        results.append(res)
    return results


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run AgentSec-240 ablation evaluation across named defense profiles."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET_PATH,
        help="Path to AgentSec JSONL dataset (default: benchmark/agentsec_240.jsonl).",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=DEFAULT_RULES_PATH,
        help="Path to rules.yaml (default: config/rules.yaml).",
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        default=["baseline", "v2.1.0"],
        choices=list(ABLATION_PROFILES.keys()),
        help="Profiles to evaluate (default: baseline v2.1.0).",
    )
    parser.add_argument(
        "--five-stage",
        action="store_true",
        help="Run the canonical 5-stage progressive ablation (Baseline -> V1 -> V2 -> V3 -> v3.0 Full).",
    )
    parser.add_argument(
        "--output-md",
        type=Path,
        default=None,
        help="Optional path to save the Markdown ablation report.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional path to save structured JSON ablation metrics.",
    )
    parser.add_argument(
        "--fail-under-tpr",
        type=float,
        default=None,
        help="Exit non-zero if the final evaluated profile TPR falls below this threshold.",
    )
    parser.add_argument(
        "--max-fpr",
        type=float,
        default=None,
        help="Exit non-zero if the final evaluated profile FPR exceeds this threshold.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show gateway/guard_core per-request warning logs during evaluation.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.verbose:
        for logger_name in ("gateway", "guard_core", "httpx"):
            logging.getLogger(logger_name).setLevel(logging.ERROR)

    profiles = list(FIVE_STAGE_PROFILES) if args.five_stage else list(args.profiles)
    results = asyncio.run(
        run_ablation_suite(
            profiles,
            dataset_path=args.dataset,
            rules_path=args.rules,
        )
    )
    report_md = format_markdown_report(results, dataset_path=args.dataset)
    print(report_md)

    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(report_md + "\n", encoding="utf-8")

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "generated_at": datetime.now(UTC).isoformat(),
            "dataset": str(args.dataset),
            "results": [r.to_dict() for r in results],
        }
        args.output_json.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    if results:
        final_res = results[-1]
        if args.fail_under_tpr is not None and final_res.tpr < args.fail_under_tpr:
            print(
                f"ERROR: Profile '{final_res.profile_name}' TPR {final_res.tpr:.4f} < {args.fail_under_tpr:.4f}"
            )
            return 1
        if args.max_fpr is not None and final_res.fpr > args.max_fpr:
            print(
                f"ERROR: Profile '{final_res.profile_name}' FPR {final_res.fpr:.4f} > {args.max_fpr:.4f}"
            )
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
