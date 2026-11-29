"""OpenAI-compatible asynchronous streaming reverse proxy (Phases 2–5).

Full security pipeline for ``POST /v1/chat/completions``:
1. Request validation (HTTP 400 on malformed JSON/schema)
2. Phase 5 (Rate Limit): Per-API-Key QPM & max input length guard (HTTP 429)
3. Phase 3 (Ingress Guard): Three-stage prompt injection detection (HTTP 403)
4. Phase 4 (Ingress PII): Input-side PII redaction before forwarding upstream
5. Phase 2 (Proxy): Async HTTPX forwarding (non-streaming JSON or SSE streaming)
6. Phase 4 (Egress PII): Non-streaming regex + Presidio / SSE sliding-window masking
7. Phase 5 (Audit): Zero-blocking ``BackgroundTasks`` persistence to ``aiosqlite``
"""

from __future__ import annotations

import json
import logging
import secrets
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
from fastapi import APIRouter, BackgroundTasks, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse

from gateway.audit_db import AuditDatabase, AuditRecord, estimate_tokens
from gateway.config import GatewaySettings
from gateway.metrics import MetricsRegistry
from guard_core.detector import DetectionResult, PromptInjectionDetector
from guard_core.pii_masker import PIIMaskResult, SSEStreamPIISession, StreamingPIIMasker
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
from guard_core.tool_guard import (
    SSEStreamToolGuardSession,
    ToolCallGuard,
    ToolGuardResult,
    extract_user_intent,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["OpenAI Compatible Proxy"])


def _openai_error(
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


def _detection_headers(detection: DetectionResult | None) -> dict[str, str]:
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


def _pii_headers(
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


def _tool_guard_headers(tool_result: ToolGuardResult | None) -> dict[str, str]:
    if tool_result is None or tool_result.tool_calls_inspected == 0:
        return {}
    headers: dict[str, str] = {"X-Gateway-Tool-Action": tool_result.action}
    if tool_result.tool_calls_blocked > 0:
        headers["X-Gateway-Tool-Blocked"] = str(tool_result.tool_calls_blocked)
    if tool_result.matched_rule_ids:
        headers["X-Gateway-Tool-Rules"] = ",".join(tool_result.matched_rule_ids)
    return headers


def _session_guard_headers(session_res: SessionGuardResult | None) -> dict[str, str]:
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


def _rag_headers(rag_res: RagSanitizeResult | None) -> dict[str, str]:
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


def _resolve_rag_options(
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


def _build_upstream_url(base_url: str, endpoint: str = "/chat/completions") -> str:
    return f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}"


def _build_upstream_headers(
    request: Request,
    cfg: GatewaySettings,
    *,
    is_stream: bool,
    request_id: str,
) -> dict[str, str]:
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream" if is_stream else "application/json",
        "X-Request-ID": request_id,
    }

    if cfg.upstream_api_key:
        headers["Authorization"] = f"Bearer {cfg.upstream_api_key}"
    else:
        incoming_auth = request.headers.get("authorization")
        if incoming_auth:
            headers["Authorization"] = incoming_auth

    return headers


class PayloadTooLargeError(Exception):
    """Raised when incoming HTTP request body exceeds ``max_request_body_bytes``."""


_PayloadTooLargeError = PayloadTooLargeError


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


_read_bounded_body = read_bounded_body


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
        return _openai_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            message="Unauthorized: valid gateway client API key required.",
            error_type="authentication_error",
            code="invalid_api_key",
            request_id=request_id,
            extra_headers={"X-Gateway-Action": "unauthorized"},
        )
    return None


def _validate_chat_payload(raw_body: bytes) -> tuple[dict[str, Any] | None, str | None]:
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


async def _sse_line_stream(
    upstream_resp: httpx.Response,
    *,
    sse_session: SSEStreamPIISession | None = None,
    tool_session: SSEStreamToolGuardSession | None = None,
    request_id: str = "",
) -> AsyncIterator[bytes]:
    """Yield SSE lines with optional sliding-window PII masking & tool-call circuit breaking."""
    suppress_next_blank = False

    try:
        async for line in upstream_resp.aiter_lines():
            if sse_session is None and tool_session is None:
                yield f"{line}\n".encode()
                continue

            if suppress_next_blank and line == "":
                suppress_next_blank = False
                continue

            stage_lines = sse_session.process_line(line) if sse_session is not None else [line]
            if not stage_lines:
                if line.startswith("data:"):
                    suppress_next_blank = True
                continue

            if tool_session is not None:
                final_lines: list[str] = []
                for s_line in stage_lines:
                    final_lines.extend(tool_session.process_line(s_line))
                emitted_lines = final_lines
            else:
                emitted_lines = stage_lines

            if not emitted_lines:
                if line.startswith("data:"):
                    suppress_next_blank = True
                continue

            suppress_next_blank = False
            for out_line in emitted_lines:
                yield f"{out_line}\n".encode()

        # Flush any buffered tail if upstream closed without sending [DONE]
        if sse_session is not None:
            remaining_frames = sse_session.flush_all()
            for frame in remaining_frames:
                yield f"{frame}\n\n".encode()
            if sse_session.total_redacted > 0:
                logger.info(
                    "Redacted %d PII span(s) in SSE stream %s (rules=%s)",
                    sse_session.total_redacted,
                    request_id,
                    sse_session.matched_rule_ids,
                )

        if tool_session is not None:
            remaining_tool_lines = tool_session.flush_all()
            for out_line in remaining_tool_lines:
                yield f"{out_line}\n".encode()
            if remaining_tool_lines:
                yield b"\n"
            if tool_session.blocked:
                logger.warning(
                    "Circuit-broke %d tool call(s) in SSE stream %s (rules=%s)",
                    tool_session.total_blocked,
                    request_id,
                    tool_session.matched_rule_ids,
                )
    finally:
        await upstream_resp.aclose()


def _schedule_audit(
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


@router.get("/v1/models")
async def list_models_proxy(request: Request) -> Response:
    """Pass-through OpenAI ``GET /v1/models`` so third-party UIs/SDKs can probe models."""
    request_id = request.headers.get("x-request-id") or f"gw-{uuid.uuid4().hex[:12]}"
    cfg: GatewaySettings = request.app.state.settings
    auth_err = check_gateway_client_auth(request, cfg, request_id=request_id)
    if auth_err is not None:
        return auth_err
    client: httpx.AsyncClient = request.app.state.http_client

    upstream_url = _build_upstream_url(cfg.upstream_base_url, "/models")
    upstream_headers = _build_upstream_headers(
        request,
        cfg,
        is_stream=False,
        request_id=request_id,
    )
    upstream_headers.pop("Content-Type", None)

    try:
        upstream_resp = await client.get(upstream_url, headers=upstream_headers)
    except httpx.TimeoutException:
        return _openai_error(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            message="Upstream LLM API timed out while listing models.",
            error_type="upstream_timeout",
            code="gateway_timeout",
            request_id=request_id,
        )
    except httpx.RequestError as exc:
        return _openai_error(
            status_code=status.HTTP_502_BAD_GATEWAY,
            message=f"Failed to reach upstream LLM API: {exc.__class__.__name__}.",
            error_type="upstream_connection_error",
            code="bad_gateway",
            request_id=request_id,
        )

    media_type = upstream_resp.headers.get("content-type", "application/json")
    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        media_type=media_type,
        headers={"X-Request-ID": request_id},
    )


@router.post("/v1/chat/completions")
async def chat_completions_proxy(
    request: Request,
    background_tasks: BackgroundTasks,
) -> Response:
    """Rate-limit, inspect, redact PII, proxy, and audit ``/v1/chat/completions``."""
    gateway_start = time.perf_counter()
    request_id = request.headers.get("x-request-id") or f"gw-{uuid.uuid4().hex[:12]}"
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

    try:
        raw_body = await _read_bounded_body(request, cfg.max_request_body_bytes)
    except _PayloadTooLargeError:
        overhead_ms = (time.perf_counter() - gateway_start) * 1000.0
        reason = (
            f"Request body exceeds maximum allowed size ({cfg.max_request_body_bytes} bytes)."
        )
        _schedule_audit(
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
        return _openai_error(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            message=reason,
            error_type="invalid_request_error",
            code="payload_too_large",
            request_id=request_id,
            extra_headers={"X-Gateway-Action": "rate_limited", "X-Gateway-Rules": "RL-BODY"},
            background=background_tasks,
        )

    payload, validation_error = _validate_chat_payload(raw_body)
    if validation_error is not None or payload is None:
        return _openai_error(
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

    rate_limiter: RateLimiter | None = getattr(request.app.state, "rate_limiter", None)

    # Phase 5: Per-API-Key QPM & max input length guard (HTTP 429)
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
            _schedule_audit(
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
            return _openai_error(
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

    # Phase 9 (RAG Indirect Sanitization / Spotlighting): strip tool injections in "sanitize" mode
    rule_loader: RuleLoader | None = getattr(request.app.state, "rule_loader", None)
    rag_sanitizer: RagIndirectSanitizer | None = getattr(request.app.state, "rag_sanitizer", None)
    rag_mode, rag_spotlight = _resolve_rag_options(request, cfg, rule_loader)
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

    # Phase 3: Three-stage prompt injection detection before forwarding upstream
    detector: PromptInjectionDetector | None = getattr(request.app.state, "detector", None)
    detection: DetectionResult | None = None
    if detector is not None:
        detection = await detector.ainspect_payload(working_payload)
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
            _schedule_audit(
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

            return _openai_error(
                status_code=status.HTTP_403_FORBIDDEN,
                message=f"Request blocked by LLM Security Gateway: {detection.reason}",
                error_type="security_policy_violation",
                code="prompt_injection_blocked",
                request_id=request_id,
                details=details,
                extra_headers={**_detection_headers(detection), **rate_limit_headers},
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

    # Phase 9 (Multi-turn SessionGuard): Crescendo risk accumulation & payload splitting detection
    session_guard: SessionGuard | None = getattr(request.app.state, "session_guard", None)
    pii_masker: StreamingPIIMasker | None = getattr(request.app.state, "pii_masker", None)
    session_result: SessionGuardResult | None = None
    session_id = (request.headers.get("x-session-id") or "").strip()
    if session_guard is not None:
        prior_turn_risks: list[float] | None = None
        prior_turn_texts: list[str] | None = None
        if session_id and audit_db is not None:
            history = await audit_db.get_session_history(session_id, limit=5)
            prior_turn_risks = [float(item["turn_risk"]) for item in history]
            prior_turn_texts = [str(item.get("turn_text") or "") for item in history]

        session_result = session_guard.inspect_messages(
            working_payload.get("messages", []),
            prior_turn_risks=prior_turn_risks,
            prior_turn_texts=prior_turn_texts,
        )
        request.state.session_guard_result = session_result

        if session_id and audit_db is not None:
            raw_turns = extract_user_turns(working_payload.get("messages", []))
            latest_snippet = (raw_turns[-1] if raw_turns else "")[:240]
            if latest_snippet and pii_masker is not None:
                latest_snippet = pii_masker.mask_text(latest_snippet, use_presidio=False).text
            background_tasks.add_task(
                audit_db.safe_record_session_turn,
                session_id=session_id,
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
            _schedule_audit(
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
                ),
                metrics=metrics,
            )
            return _openai_error(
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
                    **_session_guard_headers(session_result),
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

    # Phase 4 (Ingress): Redact PII in outgoing payload before sending to upstream LLM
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

    pre_forward_overhead_ms = (time.perf_counter() - gateway_start) * 1000.0
    tool_guard: ToolCallGuard | None = getattr(request.app.state, "tool_guard", None)
    user_intent = extract_user_intent(payload.get("messages", []))

    cfg = request.app.state.settings
    client: httpx.AsyncClient = request.app.state.http_client

    upstream_url = _build_upstream_url(cfg.upstream_base_url, "/chat/completions")
    upstream_headers = _build_upstream_headers(
        request,
        cfg,
        is_stream=is_stream,
        request_id=request_id,
    )
    security_headers = {
        **_detection_headers(detection),
        **_session_guard_headers(session_result),
        **_rag_headers(rag_result),
        **rate_limit_headers,
    }

    rag_sanitized_count = rag_result.sanitized_count if rag_result is not None else 0

    if is_stream:
        return await _forward_streaming(
            client=client,
            upstream_url=upstream_url,
            payload=forward_payload,
            headers=upstream_headers,
            request_id=request_id,
            security_headers={**security_headers, **_pii_headers(input_pii)},
            pii_masker=pii_masker,
            tool_guard=tool_guard,
            user_intent=user_intent,
            background_tasks=background_tasks,
            audit_db=audit_db,
            metrics=metrics,
            rag_sanitized_count=rag_sanitized_count,
            client_id=client_id,
            model_name=model_name,
            detection=detection,
            input_pii=input_pii,
            pre_forward_overhead_ms=pre_forward_overhead_ms,
            estimated_tokens=est_tokens,
        )

    return await _forward_non_streaming(
        client=client,
        upstream_url=upstream_url,
        payload=forward_payload,
        headers=upstream_headers,
        request_id=request_id,
        security_headers=security_headers,
        pii_masker=pii_masker,
        tool_guard=tool_guard,
        user_intent=user_intent,
        input_pii=input_pii,
        request=request,
        background_tasks=background_tasks,
        audit_db=audit_db,
        metrics=metrics,
        rag_sanitized_count=rag_sanitized_count,
        client_id=client_id,
        model_name=model_name,
        detection=detection,
        pre_forward_overhead_ms=pre_forward_overhead_ms,
        estimated_tokens=est_tokens,
    )


def _compose_allowed_audit_record(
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

    detect_stage = "tool_guard" if tool_rules else (detection.stage if detection is not None else "none")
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
    )


async def _forward_non_streaming(
    *,
    client: httpx.AsyncClient,
    upstream_url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    request_id: str,
    security_headers: dict[str, str],
    pii_masker: StreamingPIIMasker | None,
    tool_guard: ToolCallGuard | None,
    user_intent: str,
    input_pii: PIIMaskResult | None,
    request: Request,
    background_tasks: BackgroundTasks,
    audit_db: AuditDatabase | None,
    metrics: MetricsRegistry | None,
    rag_sanitized_count: int,
    client_id: str,
    model_name: str,
    detection: DetectionResult | None,
    pre_forward_overhead_ms: float,
    estimated_tokens: int,
) -> Response:
    try:
        upstream_resp = await client.post(
            upstream_url,
            json=payload,
            headers=headers,
        )
    except httpx.TimeoutException:
        _schedule_audit(
            background_tasks,
            audit_db,
            _compose_allowed_audit_record(
                request_id=request_id,
                client_id=client_id,
                model_name=model_name,
                detection=detection,
                input_pii=input_pii,
                output_redacted=0,
                output_pii_rules=[],
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                is_stream=False,
                overhead_ms=pre_forward_overhead_ms,
                estimated_tokens=estimated_tokens,
            ),
        )
        return _openai_error(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            message="Upstream LLM API timed out.",
            error_type="upstream_timeout",
            code="gateway_timeout",
            request_id=request_id,
            extra_headers={**security_headers, **_pii_headers(input_pii)},
            background=background_tasks,
        )
    except httpx.RequestError as exc:
        _schedule_audit(
            background_tasks,
            audit_db,
            _compose_allowed_audit_record(
                request_id=request_id,
                client_id=client_id,
                model_name=model_name,
                detection=detection,
                input_pii=input_pii,
                output_redacted=0,
                output_pii_rules=[],
                status_code=status.HTTP_502_BAD_GATEWAY,
                is_stream=False,
                overhead_ms=pre_forward_overhead_ms,
                estimated_tokens=estimated_tokens,
            ),
        )
        return _openai_error(
            status_code=status.HTTP_502_BAD_GATEWAY,
            message=f"Failed to reach upstream LLM API: {exc.__class__.__name__}.",
            error_type="upstream_connection_error",
            code="bad_gateway",
            request_id=request_id,
            extra_headers={**security_headers, **_pii_headers(input_pii)},
            background=background_tasks,
        )

    media_type = upstream_resp.headers.get("content-type", "application/json")
    content_bytes = upstream_resp.content
    output_pii: PIIMaskResult | None = None
    tool_result: ToolGuardResult | None = None
    egress_start = time.perf_counter()

    # Phase 8 (Egress Tool Guard) & Phase 4 (Egress PII) on 2xx JSON responses
    if (pii_masker is not None or tool_guard is not None) and 200 <= upstream_resp.status_code < 300:
        try:
            resp_json = upstream_resp.json()
        except ValueError:
            resp_json = None

        if isinstance(resp_json, dict):
            modified = False
            working_json = resp_json

            if tool_guard is not None:
                working_json, tool_result = await tool_guard.aguard_response_payload(
                    working_json,
                    user_intent=user_intent,
                )
                request.state.tool_guard_result = tool_result
                if tool_result.blocked:
                    modified = True
                    logger.warning(
                        "Circuit-broke %d tool call(s) on request %s (rules=%s, risk=%s)",
                        tool_result.tool_calls_blocked,
                        request_id,
                        tool_result.matched_rule_ids,
                        tool_result.risk_level,
                    )
                elif tool_result.action == "log":
                    logger.warning(
                        "ToolGuard audit alert on request %s (rules=%s)",
                        request_id,
                        tool_result.matched_rule_ids,
                    )

            if pii_masker is not None:
                working_json, output_pii = await pii_masker.amask_response_payload(
                    working_json,
                    use_presidio=True,
                )
                request.state.pii_output_result = output_pii
                if output_pii.redacted_count > 0:
                    modified = True
                    logger.info(
                        "Redacted %d output PII span(s) on request %s (rules=%s)",
                        output_pii.redacted_count,
                        request_id,
                        output_pii.matched_rule_ids,
                    )

            if modified:
                content_bytes = json.dumps(working_json, ensure_ascii=False).encode("utf-8")
                media_type = "application/json"

    egress_overhead_ms = (time.perf_counter() - egress_start) * 1000.0
    total_overhead_ms = pre_forward_overhead_ms + egress_overhead_ms

    _schedule_audit(
        background_tasks,
        audit_db,
        _compose_allowed_audit_record(
            request_id=request_id,
            client_id=client_id,
            model_name=model_name,
            detection=detection,
            input_pii=input_pii,
            output_redacted=output_pii.redacted_count if output_pii is not None else 0,
            output_pii_rules=output_pii.matched_rule_ids if output_pii is not None else [],
            status_code=upstream_resp.status_code,
            is_stream=False,
            overhead_ms=total_overhead_ms,
            estimated_tokens=estimated_tokens,
            tool_blocked=tool_result.blocked if tool_result is not None else False,
            tool_rules=tool_result.matched_rule_ids if tool_result is not None else None,
            tool_risk=tool_result.risk_level if tool_result is not None else "none",
            tool_reason=tool_result.reason if tool_result is not None else "",
        ),
        metrics=metrics,
        tool_calls_blocked=tool_result.tool_calls_blocked if tool_result is not None else 0,
        rag_sanitized=rag_sanitized_count,
    )

    response_headers = {
        "X-Request-ID": request_id,
        "X-Gateway-Mode": "non-stream",
        **security_headers,
        **_pii_headers(input_pii, output_pii),
        **_tool_guard_headers(tool_result),
    }
    return Response(
        content=content_bytes,
        status_code=upstream_resp.status_code,
        media_type=media_type,
        headers=response_headers,
        background=background_tasks,
    )


async def _forward_streaming(
    *,
    client: httpx.AsyncClient,
    upstream_url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    request_id: str,
    security_headers: dict[str, str],
    pii_masker: StreamingPIIMasker | None,
    tool_guard: ToolCallGuard | None,
    user_intent: str,
    background_tasks: BackgroundTasks,
    audit_db: AuditDatabase | None,
    metrics: MetricsRegistry | None,
    rag_sanitized_count: int,
    client_id: str,
    model_name: str,
    detection: DetectionResult | None,
    input_pii: PIIMaskResult | None,
    pre_forward_overhead_ms: float,
    estimated_tokens: int,
) -> Response:
    upstream_req = client.build_request(
        "POST",
        upstream_url,
        json=payload,
        headers=headers,
    )
    try:
        upstream_resp = await client.send(upstream_req, stream=True)
    except httpx.TimeoutException:
        _schedule_audit(
            background_tasks,
            audit_db,
            _compose_allowed_audit_record(
                request_id=request_id,
                client_id=client_id,
                model_name=model_name,
                detection=detection,
                input_pii=input_pii,
                output_redacted=0,
                output_pii_rules=[],
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                is_stream=True,
                overhead_ms=pre_forward_overhead_ms,
                estimated_tokens=estimated_tokens,
            ),
        )
        return _openai_error(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            message="Upstream LLM API timed out while establishing stream.",
            error_type="upstream_timeout",
            code="gateway_timeout",
            request_id=request_id,
            extra_headers=security_headers,
            background=background_tasks,
        )
    except httpx.RequestError as exc:
        _schedule_audit(
            background_tasks,
            audit_db,
            _compose_allowed_audit_record(
                request_id=request_id,
                client_id=client_id,
                model_name=model_name,
                detection=detection,
                input_pii=input_pii,
                output_redacted=0,
                output_pii_rules=[],
                status_code=status.HTTP_502_BAD_GATEWAY,
                is_stream=True,
                overhead_ms=pre_forward_overhead_ms,
                estimated_tokens=estimated_tokens,
            ),
        )
        return _openai_error(
            status_code=status.HTTP_502_BAD_GATEWAY,
            message=f"Failed to connect to upstream LLM API: {exc.__class__.__name__}.",
            error_type="upstream_connection_error",
            code="bad_gateway",
            request_id=request_id,
            extra_headers=security_headers,
            background=background_tasks,
        )

    if upstream_resp.status_code >= 400:
        try:
            error_body = await upstream_resp.aread()
        finally:
            await upstream_resp.aclose()

        _schedule_audit(
            background_tasks,
            audit_db,
            _compose_allowed_audit_record(
                request_id=request_id,
                client_id=client_id,
                model_name=model_name,
                detection=detection,
                input_pii=input_pii,
                output_redacted=0,
                output_pii_rules=[],
                status_code=upstream_resp.status_code,
                is_stream=True,
                overhead_ms=pre_forward_overhead_ms,
                estimated_tokens=estimated_tokens,
            ),
        )
        media_type = upstream_resp.headers.get("content-type", "application/json")
        return Response(
            content=error_body,
            status_code=upstream_resp.status_code,
            media_type=media_type,
            headers={
                "X-Request-ID": request_id,
                "X-Gateway-Mode": "stream-error",
                **security_headers,
            },
            background=background_tasks,
        )

    sse_session = pii_masker.create_sse_session() if pii_masker is not None else None
    tool_session = (
        tool_guard.create_sse_session(user_intent=user_intent) if tool_guard is not None else None
    )

    if audit_db is not None or metrics is not None:

        async def _persist_stream_audit() -> None:
            record = _compose_allowed_audit_record(
                request_id=request_id,
                client_id=client_id,
                model_name=model_name,
                detection=detection,
                input_pii=input_pii,
                output_redacted=sse_session.total_redacted if sse_session is not None else 0,
                output_pii_rules=sse_session.matched_rule_ids if sse_session is not None else [],
                status_code=upstream_resp.status_code,
                is_stream=True,
                overhead_ms=pre_forward_overhead_ms,
                estimated_tokens=estimated_tokens,
                tool_blocked=tool_session.blocked if tool_session is not None else False,
                tool_rules=tool_session.matched_rule_ids if tool_session is not None else None,
                tool_risk=tool_session.risk_level if tool_session is not None else "none",
                tool_reason=tool_session.reason if tool_session is not None else "",
            )
            if metrics is not None:
                metrics.record_request(
                    action=record.action,
                    stage=record.detect_stage,
                    status_code=record.status_code,
                    blocked=record.blocked,
                    overhead_ms=record.gateway_overhead_ms,
                    pii_input_redacted=record.pii_input_redacted,
                    pii_output_redacted=record.pii_output_redacted,
                    tool_calls_blocked=tool_session.total_blocked if tool_session is not None else 0,
                    rag_sanitized=rag_sanitized_count,
                )
            if audit_db is not None:
                await audit_db.safe_write_record(record)

        background_tasks.add_task(_persist_stream_audit)

    return StreamingResponse(
        _sse_line_stream(
            upstream_resp,
            sse_session=sse_session,
            tool_session=tool_session,
            request_id=request_id,
        ),
        status_code=upstream_resp.status_code,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "X-Request-ID": request_id,
            "X-Gateway-Mode": "stream",
            **security_headers,
        },
        background=background_tasks,
    )
