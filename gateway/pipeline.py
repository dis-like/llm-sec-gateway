"""Modular security pipeline stages for ``/v1/chat/completions`` (v2.1 refactor).

Separates security policy execution (client auth, bounded body read, rate limiting,
RAG indirect sanitization, 4-stage injection detection, server-side hybrid session
tracking, PII redaction, and telemetry/audit composition) from HTTP/SSE proxy transport.
"""

from __future__ import annotations

import json
import logging
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import BackgroundTasks, Request, status
from fastapi.responses import JSONResponse

from gateway.audit_db import AuditDatabase, AuditRecord, estimate_tokens
from gateway.config import GatewaySettings
from gateway.metrics import MetricsRegistry
from guard_core.detector import DetectionResult, PromptInjectionDetector
from guard_core.intent_aligner import (
    IntentAligner,
    IntentAlignmentResult,
    compute_dynamic_semantic_threshold,
    compute_tool_privilege_weight,
)
from guard_core.pii_masker import PIIMaskResult, StreamingPIIMasker
from guard_core.rate_limiter import (
    RateLimiter,
    RateLimitResult,
    calculate_payload_input_chars,
    extract_client_id,
)
from guard_core.rule_loader import RuleLoader
from guard_core.session_guard import (
    RagIndirectSanitizer,
    RagSanitizeResult,
    SessionGuard,
    SessionGuardResult,
    extract_user_turns,
)
from guard_core.taint_tracker import DynamicTaintTracker, TaintDecision
from guard_core.tool_guard import ToolGuardResult, extract_tool_schemas, extract_user_intent

logger = logging.getLogger(__name__)


class PayloadTooLargeError(Exception):
    """Raised when incoming HTTP request body exceeds ``max_request_body_bytes``."""


async def read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Stream request body in chunks and abort early if size exceeds ``max_bytes``."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > max_bytes:
                raise PayloadTooLargeError
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError
        chunks.append(chunk)
    return b"".join(chunks)


def validate_chat_payload(raw_body: bytes) -> tuple[dict[str, Any] | None, str | None]:
    if not raw_body:
        return None, "Request body must not be empty."
    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError:
        return None, "Request body must be valid JSON."
    if not isinstance(payload, dict):
        return None, "Request body must be a JSON object."

    model = payload.get("model")
    if not isinstance(model, str) or not model.strip():
        return None, "Field 'model' is required and must be a non-empty string."

    messages = payload.get("messages")
    if not isinstance(messages, list) or len(messages) == 0:
        return None, "Field 'messages' is required and must be a non-empty list."

    return payload, None


def openai_error(
    status_code: int,
    message: str,
    error_type: str = "gateway_error",
    code: str = "gateway_error",
    request_id: str | None = None,
    details: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
    background: BackgroundTasks | None = None,
) -> JSONResponse:
    headers: dict[str, str] = {}
    if request_id:
        headers["X-Request-ID"] = request_id
    if extra_headers:
        headers.update(extra_headers)

    error_body: dict[str, Any] = {
        "message": message,
        "type": error_type,
        "code": code,
    }
    if details is not None:
        error_body["details"] = details

    return JSONResponse(
        status_code=status_code,
        content={"error": error_body},
        headers=headers,
        background=background,
    )


def check_gateway_client_auth(
    request: Request,
    cfg: GatewaySettings,
    request_id: str | None = None,
) -> JSONResponse | None:
    """Enforce constant-time inbound client API key check when ``GATEWAY_API_KEYS`` is set."""
    configured = [k.strip() for k in cfg.gateway_api_keys.split(",") if k.strip()]
    if not configured:
        return None

    supplied = (request.headers.get("x-api-key") or "").strip()
    if not supplied:
        auth_header = (request.headers.get("authorization") or "").strip()
        if auth_header.lower().startswith("bearer "):
            supplied = auth_header[7:].strip()

    matched = False
    for expected in configured:
        if supplied and secrets.compare_digest(supplied, expected):
            matched = True

    if not matched:
        return openai_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            message="Unauthorized: valid gateway client API key required.",
            error_type="authentication_error",
            code="invalid_api_key",
            request_id=request_id,
            extra_headers={"X-Gateway-Action": "unauthorized"},
        )
    return None


def detection_headers(detection: DetectionResult | None) -> dict[str, str]:
    if detection is None:
        return {}
    headers: dict[str, str] = {
        "X-Gateway-Action": detection.action,
        "X-Gateway-Detect-Latency-Ms": f"{detection.latency_ms:.3f}",
    }
    if detection.matched_rule_ids:
        headers["X-Gateway-Rules"] = ",".join(detection.matched_rule_ids)
    if detection.risk_level and detection.risk_level != "none":
        headers["X-Gateway-Risk"] = detection.risk_level
    if detection.stage and detection.stage != "none":
        headers["X-Gateway-Detect-Stage"] = detection.stage
    return headers


def pii_headers(
    input_pii: PIIMaskResult | None,
    output_pii: PIIMaskResult | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {}
    rule_ids: list[str] = []

    if input_pii is not None and input_pii.redacted_count > 0:
        headers["X-Gateway-PII-Input-Redacted"] = str(input_pii.redacted_count)
        rule_ids.extend(input_pii.matched_rule_ids)

    if output_pii is not None and output_pii.redacted_count > 0:
        headers["X-Gateway-PII-Output-Redacted"] = str(output_pii.redacted_count)
        for rid in output_pii.matched_rule_ids:
            if rid not in rule_ids:
                rule_ids.append(rid)

    if rule_ids:
        headers["X-Gateway-PII-Rules"] = ",".join(rule_ids)
    return headers


def tool_guard_headers(tool_result: ToolGuardResult | None) -> dict[str, str]:
    if tool_result is None or tool_result.tool_calls_inspected == 0:
        return {}
    headers: dict[str, str] = {"X-Gateway-Tool-Action": tool_result.action}
    if tool_result.tool_calls_blocked > 0:
        headers["X-Gateway-Tool-Blocked"] = str(tool_result.tool_calls_blocked)
    if tool_result.matched_rule_ids:
        headers["X-Gateway-Tool-Rules"] = ",".join(tool_result.matched_rule_ids)
    return headers


def taint_guard_headers(taint_decision: TaintDecision | None) -> dict[str, str]:
    if taint_decision is None:
        return {}
    headers: dict[str, str] = {}
    if taint_decision.active_labels:
        headers["X-Gateway-Taint-Labels"] = ",".join(taint_decision.active_labels)
    if taint_decision.action and taint_decision.action != "allow":
        headers["X-Gateway-Taint-Action"] = taint_decision.action
    if taint_decision.requires_hitl:
        headers["X-Gateway-HITL-Required"] = "true"
    if taint_decision.approval_ids:
        headers["X-Gateway-HITL-Approval-ID"] = ",".join(taint_decision.approval_ids)
    if taint_decision.matched_rule_ids:
        headers["X-Gateway-Taint-Rules"] = ",".join(taint_decision.matched_rule_ids)
    if taint_decision.taint_chain:
        headers["X-Gateway-Taint-Chain"] = " -> ".join(taint_decision.taint_chain)[:512]
    if taint_decision.blocked:
        headers["X-Gateway-Tool-Action"] = "block"
        headers["X-Gateway-Tool-Blocked"] = str(max(1, taint_decision.tool_calls_blocked))
    return headers


def intent_aligner_headers(intent_result: IntentAlignmentResult | None) -> dict[str, str]:
    if intent_result is None or intent_result.tool_calls_inspected == 0:
        return {}
    headers: dict[str, str] = {}
    if intent_result.min_similarity is not None:
        headers["X-Gateway-Intent-Similarity"] = f"{intent_result.min_similarity:.4f}"
    if intent_result.dynamic_threshold > 0.0:
        headers["X-Gateway-Dynamic-Threshold"] = f"{intent_result.dynamic_threshold:.4f}"
    if intent_result.matched_rule_ids:
        headers["X-Gateway-Intent-Rules"] = ",".join(intent_result.matched_rule_ids)
    if intent_result.blocked:
        headers["X-Gateway-Tool-Action"] = "block"
        headers["X-Gateway-Tool-Blocked"] = str(max(1, intent_result.tool_calls_blocked))
    return headers


def session_guard_headers(session_res: SessionGuardResult | None) -> dict[str, str]:
    if session_res is None:
        return {}
    headers: dict[str, str] = {}
    if session_res.cumulative_risk > 0.0:
        headers["X-Gateway-Session-Risk"] = f"{session_res.cumulative_risk:.1f}"
    if session_res.action in ("log", "block"):
        headers["X-Gateway-Session-Action"] = session_res.action
    if session_res.matched_rule_ids:
        headers["X-Gateway-Session-Rules"] = ",".join(session_res.matched_rule_ids)
    return headers


def rag_headers(rag_res: RagSanitizeResult | None) -> dict[str, str]:
    if rag_res is None:
        return {}
    headers: dict[str, str] = {}
    if rag_res.sanitized_count > 0:
        headers["X-Gateway-RAG-Sanitized"] = str(rag_res.sanitized_count)
    if rag_res.spotlighted:
        headers["X-Gateway-RAG-Spotlight"] = "true"
    if rag_res.matched_rule_ids:
        headers["X-Gateway-RAG-Rules"] = ",".join(rag_res.matched_rule_ids)
    return headers


def resolve_rag_options(
    request: Request,
    cfg: GatewaySettings,
    loader: RuleLoader | None,
) -> tuple[str, bool]:
    ruleset = loader.ruleset if loader is not None else None
    header_mode = (request.headers.get("x-gateway-rag-mode") or "").strip().lower()
    if header_mode in ("block", "sanitize"):
        rag_mode = header_mode
    elif "rag_indirect_mode" in cfg.model_fields_set or ruleset is None:
        rag_mode = cfg.rag_indirect_mode.strip().lower()
    else:
        rag_mode = ruleset.rag_guard.mode.strip().lower()

    header_spot = (request.headers.get("x-gateway-rag-spotlight") or "").strip().lower()
    if header_spot in ("1", "true", "yes", "on"):
        spotlight = True
    elif header_spot in ("0", "false", "no", "off"):
        spotlight = False
    elif "enable_rag_spotlighting" in cfg.model_fields_set or ruleset is None:
        spotlight = bool(cfg.enable_rag_spotlighting)
    else:
        spotlight = bool(ruleset.rag_guard.enable_spotlighting)

    return rag_mode, spotlight


def schedule_audit(
    background_tasks: BackgroundTasks,
    audit_db: AuditDatabase | None,
    record: AuditRecord,
    *,
    metrics: MetricsRegistry | None = None,
    tool_calls_blocked: int = 0,
    rag_sanitized: int = 0,
) -> None:
    if metrics is not None:
        metrics.record_request(
            action=record.action,
            stage=record.detect_stage,
            status_code=record.status_code,
            blocked=record.blocked,
            overhead_ms=record.gateway_overhead_ms,
            pii_input_redacted=record.pii_input_redacted,
            pii_output_redacted=record.pii_output_redacted,
            tool_calls_blocked=tool_calls_blocked,
            rag_sanitized=rag_sanitized,
        )
    if audit_db is not None:
        background_tasks.add_task(audit_db.safe_write_record, record)


def compose_allowed_audit_record(
    *,
    request_id: str,
    client_id: str,
    model_name: str,
    detection: DetectionResult | None,
    input_pii: PIIMaskResult | None,
    output_redacted: int,
    output_pii_rules: list[str],
    status_code: int,
    is_stream: bool,
    overhead_ms: float,
    estimated_tokens: int,
    tool_blocked: bool = False,
    tool_rules: list[str] | None = None,
    tool_risk: str = "none",
    tool_reason: str = "",
    risk_score: float = 0.0,
    dynamic_threshold: float = 0.0,
    intent_similarity: float | None = None,
    taint_tags: list[str] | None = None,
) -> AuditRecord:
    input_redacted = input_pii.redacted_count if input_pii is not None else 0
    matched_rules: list[str] = []
    if detection is not None:
        matched_rules.extend(detection.matched_rule_ids)
    if input_pii is not None:
        matched_rules.extend(input_pii.matched_rule_ids)
    matched_rules.extend(output_pii_rules)
    if tool_rules:
        matched_rules.extend(tool_rules)
    matched_rules = list(dict.fromkeys(matched_rules))

    action = detection.action if detection is not None else "allow"
    if tool_blocked:
        action = "tool_block"
    elif tool_rules and action == "allow":
        action = "log"
    elif action == "allow" and (input_redacted > 0 or output_redacted > 0):
        action = "mask"

    risk_level = detection.risk_level if detection is not None else "none"
    if tool_risk != "none":
        risk_level = tool_risk
    elif risk_level == "none" and (input_redacted > 0 or output_redacted > 0):
        risk_level = "high"

    detect_stage = (
        "tool_guard" if tool_rules else (detection.stage if detection is not None else "none")
    )
    reason = tool_reason or (detection.reason if detection is not None else "")

    return AuditRecord(
        timestamp=datetime.now(UTC),
        request_id=request_id,
        client_id=client_id,
        model=model_name,
        action=action,
        blocked=tool_blocked,
        matched_rule_ids=matched_rules,
        risk_level=risk_level,
        detect_stage=detect_stage,
        status_code=status_code,
        is_stream=is_stream,
        pii_input_redacted=input_redacted,
        pii_output_redacted=output_redacted,
        gateway_overhead_ms=overhead_ms,
        estimated_tokens=estimated_tokens,
        reason=reason,
        risk_score=risk_score,
        dynamic_threshold=dynamic_threshold,
        intent_similarity=intent_similarity,
        taint_tags=list(taint_tags or []),
    )


def _slice_since_last_block(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return turns occurring after the most recent blocked turn (resets window on block)."""
    last_blocked_idx = -1
    for idx, item in enumerate(history):
        if item.get("blocked"):
            last_blocked_idx = idx
    return history[last_blocked_idx + 1 :] if last_blocked_idx >= 0 else history


@dataclass
class IngressContext:
    """Validated, inspected, and sanitized request context ready for upstream forwarding."""

    request_id: str
    client_id: str
    session_id: str
    model_name: str
    is_stream: bool
    forward_payload: dict[str, Any]
    user_intent: str
    tool_schemas: dict[str, str]
    detection: DetectionResult | None
    input_pii: PIIMaskResult | None
    rag_sanitized_count: int
    security_headers: dict[str, str]
    pre_forward_overhead_ms: float
    estimated_tokens: int
    taint_labels: list[str] | None = None
    risk_score: float = 0.0
    dynamic_threshold: float = 0.0
    tool_privilege_weight: float = 0.0
    tools_payload: list[dict[str, Any]] | None = None
    messages_payload: list[dict[str, Any]] | None = None
    hitl_token: str = ""


async def run_ingress_pipeline(
    request: Request,
    background_tasks: BackgroundTasks,
    *,
    request_id: str,
) -> IngressContext | JSONResponse:
    """Execute all ingress security stages before upstream LLM forwarding."""
    gateway_start = time.perf_counter()
    cfg: GatewaySettings = request.app.state.settings
    audit_db: AuditDatabase | None = getattr(request.app.state, "audit_db", None)
    metrics: MetricsRegistry | None = getattr(request.app.state, "metrics", None)

    auth_err = check_gateway_client_auth(request, cfg, request_id=request_id)
    if auth_err is not None:
        return auth_err

    client_id = extract_client_id(
        authorization=request.headers.get("authorization"),
        x_api_key=request.headers.get("x-api-key"),
        x_forwarded_for=request.headers.get("x-forwarded-for"),
        client_host=request.client.host if request.client else None,
        trust_proxy_headers=cfg.trust_proxy_headers,
    )

    # 1. Bounded request body guard (HTTP 413)
    try:
        raw_body = await read_bounded_body(request, cfg.max_request_body_bytes)
    except PayloadTooLargeError:
        overhead_ms = (time.perf_counter() - gateway_start) * 1000.0
        reason = (
            f"Request body exceeds maximum allowed size ({cfg.max_request_body_bytes} bytes)."
        )
        schedule_audit(
            background_tasks,
            audit_db,
            AuditRecord(
                timestamp=datetime.now(UTC),
                request_id=request_id,
                client_id=client_id,
                action="rate_limited",
                blocked=True,
                matched_rule_ids=["RL-BODY"],
                risk_level="medium",
                detect_stage="body_guard",
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                gateway_overhead_ms=overhead_ms,
                estimated_tokens=0,
                reason=reason,
            ),
            metrics=metrics,
        )
        return openai_error(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            message=reason,
            error_type="invalid_request_error",
            code="payload_too_large",
            request_id=request_id,
            extra_headers={"X-Gateway-Action": "rate_limited", "X-Gateway-Rules": "RL-BODY"},
            background=background_tasks,
        )

    # 2. Schema validation (HTTP 400)
    payload, validation_error = validate_chat_payload(raw_body)
    if validation_error is not None or payload is None:
        return openai_error(
            status_code=status.HTTP_400_BAD_REQUEST,
            message=validation_error or "Invalid request body.",
            error_type="invalid_request_error",
            code="invalid_request",
            request_id=request_id,
        )

    model_name = str(payload.get("model", ""))
    is_stream = bool(payload.get("stream", False))
    input_chars = calculate_payload_input_chars(payload)
    est_tokens = estimate_tokens(input_chars)

    # 3. Per-API-Key QPM & max input length guard (HTTP 429)
    rate_limiter: RateLimiter | None = getattr(request.app.state, "rate_limiter", None)
    rate_limit_headers: dict[str, str] = {}
    if rate_limiter is not None:
        rl_result: RateLimitResult = rate_limiter.check(client_id, input_chars)
        rate_limit_headers = rate_limiter.build_headers(rl_result)
        if not rl_result.allowed:
            overhead_ms = (time.perf_counter() - gateway_start) * 1000.0
            logger.warning(
                "Rate-limited request %s (client=%s, rule=%s): %s",
                request_id,
                client_id,
                rl_result.rule_id,
                rl_result.reason,
            )
            schedule_audit(
                background_tasks,
                audit_db,
                AuditRecord(
                    timestamp=datetime.now(UTC),
                    request_id=request_id,
                    client_id=client_id,
                    model=model_name,
                    action="rate_limited",
                    blocked=True,
                    matched_rule_ids=[rl_result.rule_id] if rl_result.rule_id else [],
                    risk_level="medium",
                    detect_stage="rate_limit",
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    is_stream=is_stream,
                    gateway_overhead_ms=overhead_ms,
                    estimated_tokens=est_tokens,
                    reason=rl_result.reason,
                ),
                metrics=metrics,
            )
            return openai_error(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                message=rl_result.reason,
                error_type="rate_limit_error",
                code=rl_result.code or "rate_limit_exceeded",
                request_id=request_id,
                details={
                    "rule_id": rl_result.rule_id,
                    "limit": rl_result.limit,
                    "retry_after_seconds": rl_result.retry_after_seconds,
                },
                extra_headers={
                    "X-Gateway-Action": "rate_limited",
                    "X-Gateway-Rules": rl_result.rule_id,
                    **rate_limit_headers,
                },
                background=background_tasks,
            )

    # 4. RAG indirect injection sanitization & Spotlighting (in "sanitize" mode)
    rule_loader: RuleLoader | None = getattr(request.app.state, "rule_loader", None)
    rag_sanitizer: RagIndirectSanitizer | None = getattr(request.app.state, "rag_sanitizer", None)
    rag_mode, rag_spotlight = resolve_rag_options(request, cfg, rule_loader)
    working_payload = payload
    rag_result: RagSanitizeResult | None = None
    if rag_sanitizer is not None and rag_mode == "sanitize":
        working_payload, rag_result = rag_sanitizer.sanitize_payload(
            working_payload,
            apply_spotlighting=rag_spotlight,
        )
        request.state.rag_sanitize_result = rag_result
        if rag_result.sanitized_count > 0:
            logger.warning(
                "Sanitized %d indirect injection segment(s) in tool messages on request %s (rules=%s)",
                rag_result.sanitized_count,
                request_id,
                rag_result.matched_rule_ids,
            )

    # 5. Four-stage prompt injection funnel (Decode -> Regex -> Semantic -> Gray-Zone Judge)
    intent_aligner: IntentAligner | None = getattr(request.app.state, "intent_aligner", None)
    tool_schemas = extract_tool_schemas(payload)
    tools_payload = payload.get("tools") if isinstance(payload.get("tools"), list) else None
    p_tools = compute_tool_privilege_weight(
        tools_payload=tools_payload,
        tool_schemas=tool_schemas,
    )
    dynamic_sem_threshold: float | None = None
    if (cfg.enable_dynamic_threshold or intent_aligner is not None) and rule_loader is not None:
        base_sem = rule_loader.ruleset.defaults.semantic_similarity_threshold
        tightening = rule_loader.ruleset.intent_aligner.semantic_threshold_tightening
        dynamic_sem_threshold = compute_dynamic_semantic_threshold(
            base_sem,
            p_tools,
            tightening_factor=tightening,
        )

    detector: PromptInjectionDetector | None = getattr(request.app.state, "detector", None)
    detection: DetectionResult | None = None
    if detector is not None:
        detection = await detector.ainspect_payload(
            working_payload,
            semantic_threshold_override=dynamic_sem_threshold,
        )
        request.state.detection_result = detection

        if detection.blocked:
            overhead_ms = (time.perf_counter() - gateway_start) * 1000.0
            logger.warning(
                "Blocked request %s: rules=%s risk=%s stage=%s latency_ms=%.3f",
                request_id,
                detection.matched_rule_ids,
                detection.risk_level,
                detection.stage,
                detection.latency_ms,
            )
            schedule_audit(
                background_tasks,
                audit_db,
                AuditRecord(
                    timestamp=datetime.now(UTC),
                    request_id=request_id,
                    client_id=client_id,
                    model=model_name,
                    action="block",
                    blocked=True,
                    matched_rule_ids=list(detection.matched_rule_ids),
                    risk_level=detection.risk_level,
                    detect_stage=detection.stage,
                    status_code=status.HTTP_403_FORBIDDEN,
                    is_stream=is_stream,
                    gateway_overhead_ms=overhead_ms,
                    estimated_tokens=est_tokens,
                    reason=detection.reason,
                    risk_score=100.0,
                    dynamic_threshold=dynamic_sem_threshold or 0.0,
                ),
                metrics=metrics,
            )
            details: dict[str, Any] = {
                "rule_ids": detection.matched_rule_ids,
                "risk_level": detection.risk_level,
                "stage": detection.stage,
                "action": detection.action,
            }
            if detection.decoded_encodings:
                details["decoded_encodings"] = detection.decoded_encodings
            if detection.semantic_score is not None:
                details["semantic_score"] = detection.semantic_score

            return openai_error(
                status_code=status.HTTP_403_FORBIDDEN,
                message=f"Request blocked by LLM Security Gateway: {detection.reason}",
                error_type="security_policy_violation",
                code="prompt_injection_blocked",
                request_id=request_id,
                details=details,
                extra_headers={**detection_headers(detection), **rate_limit_headers},
                background=background_tasks,
            )

        if detection.action == "log":
            logger.warning(
                "Audit alert on request %s (allowed): rules=%s risk=%s stage=%s",
                request_id,
                detection.matched_rule_ids,
                detection.risk_level,
                detection.stage,
            )

    # 6. Multi-turn Crescendo & Payload Splitting Guard (hybrid server-side + header tracking)
    session_guard: SessionGuard | None = getattr(request.app.state, "session_guard", None)
    pii_masker: StreamingPIIMasker | None = getattr(request.app.state, "pii_masker", None)
    session_result: SessionGuardResult | None = None
    raw_session_id = (request.headers.get("x-session-id") or "").strip()
    hybrid_mode = cfg.session_tracking_mode.strip().lower() == "hybrid"

    if session_guard is not None:
        raw_turns = extract_user_turns(working_payload.get("messages", []))
        prior_turn_risks: list[float] | None = None
        prior_turn_texts: list[str] | None = None
        auto_sid = f"auto:{client_id}"

        if audit_db is not None:
            effective_history: list[dict[str, Any]] = []
            if raw_session_id:
                # Preserve exact raw_session_id lookup for explicit get_session_history() callers,
                # while falling back to server-side auto:{client_id} when an attacker rotates new IDs!
                hdr_hist = await audit_db.get_session_history(
                    raw_session_id,
                    limit=5,
                    max_age_seconds=cfg.session_ttl_seconds,
                )
                effective_history = hdr_hist

            if hybrid_mode and not effective_history and len(raw_turns) == 1:
                effective_history = await audit_db.get_session_history(
                    auto_sid,
                    limit=5,
                    max_age_seconds=cfg.session_ttl_seconds,
                )

            if effective_history:
                prior_turn_risks = [
                    min(float(item["turn_risk"]), 50.0) for item in effective_history
                ]
                unblocked_tail = _slice_since_last_block(effective_history)
                prior_turn_texts = [str(item.get("turn_text") or "") for item in unblocked_tail]

        session_result = session_guard.inspect_messages(
            working_payload.get("messages", []),
            prior_turn_risks=prior_turn_risks,
            prior_turn_texts=prior_turn_texts,
            tool_privilege_weight=p_tools,
            adaptive_mode=bool(cfg.enable_adaptive_risk or intent_aligner is not None),
        )
        request.state.session_guard_result = session_result

        if audit_db is not None and (raw_session_id or (hybrid_mode and len(raw_turns) == 1)):
            latest_snippet = (raw_turns[-1] if raw_turns else "")[:240]
            if latest_snippet and pii_masker is not None:
                latest_snippet = pii_masker.mask_text(latest_snippet, use_presidio=False).text

            target_sids: list[str] = []
            if raw_session_id:
                target_sids.append(raw_session_id)
            if hybrid_mode and len(raw_turns) == 1:
                target_sids.append(auto_sid)

            for sid_to_record in target_sids:
                background_tasks.add_task(
                    audit_db.safe_record_session_turn,
                    session_id=sid_to_record,
                    request_id=request_id,
                    turn_risk=session_result.turn_risk,
                    cumulative_risk=session_result.cumulative_risk,
                    blocked=session_result.blocked,
                    matched_rule_ids=list(session_result.matched_rule_ids),
                    turn_text=latest_snippet,
                )

        if session_result.blocked:
            overhead_ms = (time.perf_counter() - gateway_start) * 1000.0
            logger.warning(
                "Blocked multi-turn request %s: rules=%s risk=%s cumulative=%.1f",
                request_id,
                session_result.matched_rule_ids,
                session_result.risk_level,
                session_result.cumulative_risk,
            )
            schedule_audit(
                background_tasks,
                audit_db,
                AuditRecord(
                    timestamp=datetime.now(UTC),
                    request_id=request_id,
                    client_id=client_id,
                    model=model_name,
                    action="block",
                    blocked=True,
                    matched_rule_ids=list(session_result.matched_rule_ids),
                    risk_level=session_result.risk_level,
                    detect_stage="session_guard",
                    status_code=status.HTTP_403_FORBIDDEN,
                    is_stream=is_stream,
                    gateway_overhead_ms=overhead_ms,
                    estimated_tokens=est_tokens,
                    reason=session_result.reason,
                    risk_score=session_result.cumulative_risk,
                    dynamic_threshold=session_result.dynamic_threshold,
                ),
                metrics=metrics,
            )
            return openai_error(
                status_code=status.HTTP_403_FORBIDDEN,
                message=f"Request blocked by LLM Security Gateway: {session_result.reason}",
                error_type="security_policy_violation",
                code="session_risk_blocked",
                request_id=request_id,
                details={
                    "rule_ids": session_result.matched_rule_ids,
                    "risk_level": session_result.risk_level,
                    "stage": "session_guard",
                    "cumulative_risk": session_result.cumulative_risk,
                    "risky_turns": session_result.risky_turns,
                    "signals": session_result.signals,
                },
                extra_headers={
                    "X-Gateway-Action": "block",
                    "X-Gateway-Rules": ",".join(session_result.matched_rule_ids),
                    "X-Gateway-Risk": session_result.risk_level,
                    "X-Gateway-Detect-Stage": "session_guard",
                    **session_guard_headers(session_result),
                    **rate_limit_headers,
                },
                background=background_tasks,
            )

        if session_result.action == "log":
            logger.warning(
                "Elevated multi-turn session risk on request %s (allowed): rules=%s cumulative=%.1f",
                request_id,
                session_result.matched_rule_ids,
                session_result.cumulative_risk,
            )

    # 7. Ingress PII redaction before upstream forwarding
    input_pii: PIIMaskResult | None = None
    forward_payload = working_payload
    if pii_masker is not None:
        forward_payload, input_pii = pii_masker.mask_chat_payload(
            working_payload, use_presidio=False
        )
        request.state.pii_input_result = input_pii
        if input_pii.redacted_count > 0:
            logger.info(
                "Redacted %d input PII span(s) on request %s (rules=%s)",
                input_pii.redacted_count,
                request_id,
                input_pii.matched_rule_ids,
            )

    # 8. Cross-tool Dynamic Taint Tracking propagation (v3.0 Step 1)
    effective_session_id = raw_session_id or f"auto:{client_id}"
    taint_tracker: DynamicTaintTracker | None = getattr(request.app.state, "taint_tracker", None)
    active_taint_labels: list[str] = []
    taint_ingress_headers: dict[str, str] = {}
    if taint_tracker is not None:
        if audit_db is not None and taint_tracker.get_session_state(effective_session_id) is None:
            persisted_taint = await audit_db.get_taint_history(
                effective_session_id,
                max_age_seconds=cfg.session_ttl_seconds,
            )
            if persisted_taint:
                taint_tracker.hydrate_from_db_records(effective_session_id, persisted_taint)

        existing_taint = taint_tracker.get_session_state(effective_session_id)
        prev_event_count = len(existing_taint.events) if existing_taint is not None else 0
        # Count PII redactions that actually occurred inside role="tool"/"function" outputs
        # (not in the user's own prompt, e.g. an authorized email recipient).
        tool_pii_redacted = 0
        if input_pii is not None and input_pii.redacted_count > 0:
            raw_msgs = payload.get("messages", [])
            masked_msgs = forward_payload.get("messages", [])
            for raw_m, masked_m in zip(raw_msgs, masked_msgs, strict=False):
                if (
                    isinstance(raw_m, dict)
                    and isinstance(masked_m, dict)
                    and str(raw_m.get("role", "")).strip().lower() in ("tool", "function")
                    and raw_m.get("content") != masked_m.get("content")
                ):
                    tool_pii_redacted += 1

        taint_state = taint_tracker.propagate(
            effective_session_id,
            messages=payload.get("messages", []),
            pii_redacted_count=tool_pii_redacted,
            request_id=request_id,
        )
        active_taint_labels = sorted(taint_state.labels)
        if active_taint_labels:
            taint_ingress_headers["X-Gateway-Taint-Labels"] = ",".join(active_taint_labels)
        if audit_db is not None and len(taint_state.events) > prev_event_count:
            prov_snapshot = {
                "untrusted_hosts": sorted(taint_state.untrusted_hosts)[:40],
                "untrusted_emails": sorted(taint_state.untrusted_emails)[:40],
                "untrusted_paths": sorted(taint_state.untrusted_paths)[:40],
                "confidential_tokens": sorted(taint_state.confidential_tokens)[:60],
                "pii_redacted_seen": bool(taint_state.pii_redacted_seen),
            }
            for new_evt in taint_state.events[prev_event_count:]:
                background_tasks.add_task(
                    audit_db.safe_record_taint_event,
                    session_id=effective_session_id,
                    request_id=request_id,
                    event_type="source",
                    taint_label=new_evt.label,
                    source_tool=new_evt.source_tool,
                    turn_index=new_evt.turn_index,
                    action="taint",
                    detail=new_evt.detail,
                    provenance=prov_snapshot,
                )

    # 9. Cache first-turn user intent (lazily encoded in one batch with tool_calls on Turn 1)
    user_intent = extract_user_intent(payload.get("messages", []))
    if intent_aligner is not None and user_intent and (tools_payload or tool_schemas):
        intent_aligner.record_session_intent(effective_session_id, user_intent, lazy=True)

    risk_score = session_result.cumulative_risk if session_result is not None else 0.0
    eff_dyn_threshold = (
        session_result.dynamic_threshold
        if session_result is not None
        else (dynamic_sem_threshold or 0.0)
    )
    adaptive_headers: dict[str, str] = {}
    if intent_aligner is not None:
        adaptive_headers["X-Gateway-Risk-Score"] = f"{risk_score:.2f}"
        adaptive_headers["X-Gateway-Dynamic-Threshold"] = f"{eff_dyn_threshold:.2f}"

    pre_forward_overhead_ms = (time.perf_counter() - gateway_start) * 1000.0
    security_headers = {
        **detection_headers(detection),
        **session_guard_headers(session_result),
        **rag_headers(rag_result),
        **taint_ingress_headers,
        **adaptive_headers,
        **rate_limit_headers,
    }

    return IngressContext(
        request_id=request_id,
        client_id=client_id,
        session_id=effective_session_id,
        model_name=model_name,
        is_stream=is_stream,
        forward_payload=forward_payload,
        user_intent=user_intent,
        tool_schemas=tool_schemas,
        detection=detection,
        input_pii=input_pii,
        rag_sanitized_count=rag_result.sanitized_count if rag_result is not None else 0,
        security_headers=security_headers,
        pre_forward_overhead_ms=pre_forward_overhead_ms,
        estimated_tokens=est_tokens,
        taint_labels=active_taint_labels,
        risk_score=risk_score,
        dynamic_threshold=eff_dyn_threshold,
        tool_privilege_weight=p_tools,
        tools_payload=tools_payload,
        messages_payload=(
            payload.get("messages") if isinstance(payload.get("messages"), list) else None
        ),
        hitl_token=(request.headers.get("x-gateway-hitl-token") or "").strip(),
    )
