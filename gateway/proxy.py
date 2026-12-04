"""OpenAI-compatible asynchronous streaming reverse proxy transport (v2.1 refactored).

Ingress security stages live in :mod:`gateway.pipeline`; this module handles
upstream HTTPX forwarding, non-streaming/SSE egress filtering, and response delivery.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import AsyncIterator

import httpx
from fastapi import APIRouter, BackgroundTasks, Request, Response, status
from fastapi.responses import StreamingResponse

from gateway.audit_db import AuditDatabase
from gateway.config import GatewaySettings
from gateway.metrics import MetricsRegistry
from gateway.pipeline import (
    IngressContext,
    PayloadTooLargeError,
    check_gateway_client_auth,
    compose_allowed_audit_record,
    intent_aligner_headers,
    openai_error,
    pii_headers,
    read_bounded_body,
    run_ingress_pipeline,
    schedule_audit,
    taint_guard_headers,
    tool_guard_headers,
)
from guard_core.intent_aligner import IntentAligner, IntentAlignmentResult
from guard_core.pii_masker import PIIMaskResult, SSEStreamPIISession, StreamingPIIMasker
from guard_core.taint_tracker import DynamicTaintTracker, TaintDecision
from guard_core.tool_guard import SSEStreamToolGuardSession, ToolCallGuard, ToolGuardResult

logger = logging.getLogger(__name__)

router = APIRouter(tags=["OpenAI Compatible Proxy"])

# Backward-compatible aliases for external callers / tests
_PayloadTooLargeError = PayloadTooLargeError
_read_bounded_body = read_bounded_body

__all__ = [
    "PayloadTooLargeError",
    "check_gateway_client_auth",
    "read_bounded_body",
    "router",
]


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

        if sse_session is not None:
            for frame in sse_session.flush_all():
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
        return openai_error(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            message="Upstream LLM API timed out while listing models.",
            error_type="upstream_timeout",
            code="gateway_timeout",
            request_id=request_id,
        )
    except httpx.RequestError as exc:
        return openai_error(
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
    """Run ingress security pipeline, forward to upstream LLM, filter egress, and audit."""
    request_id = request.headers.get("x-request-id") or f"gw-{uuid.uuid4().hex[:12]}"
    decision = await run_ingress_pipeline(
        request,
        background_tasks,
        request_id=request_id,
    )
    if not isinstance(decision, IngressContext):
        return decision

    cfg: GatewaySettings = request.app.state.settings
    client: httpx.AsyncClient = request.app.state.http_client
    audit_db: AuditDatabase | None = getattr(request.app.state, "audit_db", None)
    metrics: MetricsRegistry | None = getattr(request.app.state, "metrics", None)
    pii_masker: StreamingPIIMasker | None = getattr(request.app.state, "pii_masker", None)
    tool_guard: ToolCallGuard | None = getattr(request.app.state, "tool_guard", None)
    taint_tracker: DynamicTaintTracker | None = getattr(request.app.state, "taint_tracker", None)
    intent_aligner: IntentAligner | None = getattr(request.app.state, "intent_aligner", None)

    upstream_url = _build_upstream_url(cfg.upstream_base_url, "/chat/completions")
    upstream_headers = _build_upstream_headers(
        request,
        cfg,
        is_stream=decision.is_stream,
        request_id=request_id,
    )

    if decision.is_stream:
        return await _forward_streaming(
            client=client,
            upstream_url=upstream_url,
            ctx=decision,
            headers=upstream_headers,
            pii_masker=pii_masker,
            tool_guard=tool_guard,
            taint_tracker=taint_tracker,
            intent_aligner=intent_aligner,
            background_tasks=background_tasks,
            audit_db=audit_db,
            metrics=metrics,
        )

    return await _forward_non_streaming(
        client=client,
        upstream_url=upstream_url,
        ctx=decision,
        headers=upstream_headers,
        pii_masker=pii_masker,
        tool_guard=tool_guard,
        taint_tracker=taint_tracker,
        intent_aligner=intent_aligner,
        request=request,
        background_tasks=background_tasks,
        audit_db=audit_db,
        metrics=metrics,
    )


def _audit_upstream_failure(
    *,
    ctx: IngressContext,
    status_code: int,
    background_tasks: BackgroundTasks,
    audit_db: AuditDatabase | None,
    metrics: MetricsRegistry | None,
) -> None:
    schedule_audit(
        background_tasks,
        audit_db,
        compose_allowed_audit_record(
            request_id=ctx.request_id,
            client_id=ctx.client_id,
            model_name=ctx.model_name,
            detection=ctx.detection,
            input_pii=ctx.input_pii,
            output_redacted=0,
            output_pii_rules=[],
            status_code=status_code,
            is_stream=ctx.is_stream,
            overhead_ms=ctx.pre_forward_overhead_ms,
            estimated_tokens=ctx.estimated_tokens,
            risk_score=ctx.risk_score,
            dynamic_threshold=ctx.dynamic_threshold,
            taint_tags=ctx.taint_labels,
        ),
        metrics=metrics,
        rag_sanitized=ctx.rag_sanitized_count,
    )


async def _forward_non_streaming(
    *,
    client: httpx.AsyncClient,
    upstream_url: str,
    ctx: IngressContext,
    headers: dict[str, str],
    pii_masker: StreamingPIIMasker | None,
    tool_guard: ToolCallGuard | None,
    taint_tracker: DynamicTaintTracker | None,
    intent_aligner: IntentAligner | None,
    request: Request,
    background_tasks: BackgroundTasks,
    audit_db: AuditDatabase | None,
    metrics: MetricsRegistry | None,
) -> Response:
    try:
        upstream_resp = await client.post(
            upstream_url,
            json=ctx.forward_payload,
            headers=headers,
        )
    except httpx.TimeoutException:
        _audit_upstream_failure(
            ctx=ctx,
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            background_tasks=background_tasks,
            audit_db=audit_db,
            metrics=metrics,
        )
        return openai_error(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            message="Upstream LLM API timed out.",
            error_type="upstream_timeout",
            code="gateway_timeout",
            request_id=ctx.request_id,
            extra_headers={**ctx.security_headers, **pii_headers(ctx.input_pii)},
            background=background_tasks,
        )
    except httpx.RequestError as exc:
        _audit_upstream_failure(
            ctx=ctx,
            status_code=status.HTTP_502_BAD_GATEWAY,
            background_tasks=background_tasks,
            audit_db=audit_db,
            metrics=metrics,
        )
        return openai_error(
            status_code=status.HTTP_502_BAD_GATEWAY,
            message=f"Failed to reach upstream LLM API: {exc.__class__.__name__}.",
            error_type="upstream_connection_error",
            code="bad_gateway",
            request_id=ctx.request_id,
            extra_headers={**ctx.security_headers, **pii_headers(ctx.input_pii)},
            background=background_tasks,
        )

    media_type = upstream_resp.headers.get("content-type", "application/json")
    content_bytes = upstream_resp.content
    output_pii: PIIMaskResult | None = None
    tool_result: ToolGuardResult | None = None
    taint_decision: TaintDecision | None = None
    intent_result: IntentAlignmentResult | None = None
    egress_start = time.perf_counter()

    if (
        pii_masker is not None
        or tool_guard is not None
        or taint_tracker is not None
        or intent_aligner is not None
    ) and 200 <= upstream_resp.status_code < 300:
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
                    user_intent=ctx.user_intent,
                    tool_schemas=ctx.tool_schemas,
                    skip_l2=(intent_aligner is not None),
                )
                request.state.tool_guard_result = tool_result
                if tool_result.blocked:
                    modified = True
                    logger.warning(
                        "Circuit-broke %d tool call(s) on request %s (rules=%s, risk=%s)",
                        tool_result.tool_calls_blocked,
                        ctx.request_id,
                        tool_result.matched_rule_ids,
                        tool_result.risk_level,
                    )

            if taint_tracker is not None and not (tool_result is not None and tool_result.blocked):
                working_json, taint_decision = taint_tracker.guard_response_payload(
                    ctx.session_id,
                    working_json,
                    user_intent=ctx.user_intent,
                    tool_schemas=ctx.tool_schemas,
                    hitl_token=ctx.hitl_token,
                )
                request.state.taint_decision = taint_decision
                if taint_decision.blocked:
                    modified = True
                    logger.warning(
                        "Dynamic taint guard intercepted %d sink call(s) on request %s "
                        "(action=%s, rules=%s, chain=%s)",
                        taint_decision.tool_calls_blocked,
                        ctx.request_id,
                        taint_decision.action,
                        taint_decision.matched_rule_ids,
                        " -> ".join(taint_decision.taint_chain),
                    )
                    if audit_db is not None:
                        for v in taint_decision.violations:
                            background_tasks.add_task(
                                audit_db.safe_record_taint_event,
                                session_id=ctx.session_id,
                                request_id=ctx.request_id,
                                event_type="sink",
                                taint_label=",".join(v.taint_labels),
                                sink_tool=v.tool_name,
                                action=v.action,
                                rule_id=v.rule_id,
                                taint_chain=list(v.taint_chain),
                                detail=v.reason,
                            )

            if intent_aligner is not None and not (
                (tool_result is not None and tool_result.blocked)
                or (taint_decision is not None and taint_decision.blocked)
            ):
                working_json, intent_result = await intent_aligner.aguard_response_payload(
                    ctx.session_id,
                    working_json,
                    user_intent=ctx.user_intent,
                    tool_schemas=ctx.tool_schemas,
                    tools_payload=ctx.tools_payload,
                    messages=ctx.messages_payload,
                    risk_score=ctx.risk_score,
                )
                request.state.intent_alignment_result = intent_result
                if intent_result.blocked:
                    modified = True
                    logger.warning(
                        "Intent-action aligner intercepted %d tool call(s) on request %s "
                        "(sim=%s, threshold=%.3f, rules=%s)",
                        intent_result.tool_calls_blocked,
                        ctx.request_id,
                        intent_result.min_similarity,
                        intent_result.dynamic_threshold,
                        intent_result.matched_rule_ids,
                    )

            if pii_masker is not None:
                working_json, output_pii = await pii_masker.amask_response_payload(
                    working_json,
                    use_presidio=True,
                )
                request.state.pii_output_result = output_pii
                if output_pii.redacted_count > 0:
                    modified = True

            if modified:
                content_bytes = json.dumps(working_json, ensure_ascii=False).encode()
                media_type = "application/json"

    combined_tool_blocked = bool(
        (tool_result is not None and tool_result.blocked)
        or (intent_result is not None and intent_result.blocked)
        or (taint_decision is not None and taint_decision.blocked)
    )
    combined_tool_rules = list(
        dict.fromkeys(
            (tool_result.matched_rule_ids if tool_result is not None else [])
            + (intent_result.matched_rule_ids if intent_result is not None else [])
            + (taint_decision.matched_rule_ids if taint_decision is not None else [])
        )
    )
    combined_tool_risk = (
        taint_decision.risk_level
        if (taint_decision is not None and taint_decision.blocked)
        else (
            intent_result.risk_level
            if (intent_result is not None and intent_result.blocked)
            else (tool_result.risk_level if tool_result is not None else "none")
        )
    )
    combined_tool_reason = (
        taint_decision.reason
        if (taint_decision is not None and taint_decision.blocked)
        else (
            intent_result.reason
            if (intent_result is not None and intent_result.blocked)
            else (tool_result.reason if tool_result is not None else "")
        )
    )
    combined_tool_blocked_count = (
        (tool_result.tool_calls_blocked if tool_result is not None else 0)
        + (intent_result.tool_calls_blocked if intent_result is not None else 0)
        + (taint_decision.tool_calls_blocked if taint_decision is not None else 0)
    )
    effective_taint_tags = list(
        dict.fromkeys(
            (ctx.taint_labels or [])
            + (taint_decision.active_labels if taint_decision is not None else [])
        )
    )
    effective_dyn_threshold = (
        intent_result.dynamic_threshold
        if (intent_result is not None and intent_result.dynamic_threshold > 0.0 and intent_result.tool_calls_inspected > 0)
        else ctx.dynamic_threshold
    )

    total_overhead_ms = ctx.pre_forward_overhead_ms + (time.perf_counter() - egress_start) * 1000.0
    schedule_audit(
        background_tasks,
        audit_db,
        compose_allowed_audit_record(
            request_id=ctx.request_id,
            client_id=ctx.client_id,
            model_name=ctx.model_name,
            detection=ctx.detection,
            input_pii=ctx.input_pii,
            output_redacted=output_pii.redacted_count if output_pii is not None else 0,
            output_pii_rules=output_pii.matched_rule_ids if output_pii is not None else [],
            status_code=upstream_resp.status_code,
            is_stream=False,
            overhead_ms=total_overhead_ms,
            estimated_tokens=ctx.estimated_tokens,
            tool_blocked=combined_tool_blocked,
            tool_rules=combined_tool_rules or None,
            tool_risk=combined_tool_risk,
            tool_reason=combined_tool_reason,
            risk_score=ctx.risk_score,
            dynamic_threshold=effective_dyn_threshold,
            intent_similarity=(
                intent_result.min_similarity if intent_result is not None else None
            ),
            taint_tags=effective_taint_tags,
        ),
        metrics=metrics,
        tool_calls_blocked=combined_tool_blocked_count,
        rag_sanitized=ctx.rag_sanitized_count,
    )

    return Response(
        content=content_bytes,
        status_code=upstream_resp.status_code,
        media_type=media_type,
        headers={
            "X-Request-ID": ctx.request_id,
            "X-Gateway-Mode": "non-stream",
            **ctx.security_headers,
            **pii_headers(ctx.input_pii, output_pii),
            **tool_guard_headers(tool_result),
            **intent_aligner_headers(intent_result),
            **taint_guard_headers(taint_decision),
        },
        background=background_tasks,
    )


async def _forward_streaming(
    *,
    client: httpx.AsyncClient,
    upstream_url: str,
    ctx: IngressContext,
    headers: dict[str, str],
    pii_masker: StreamingPIIMasker | None,
    tool_guard: ToolCallGuard | None,
    taint_tracker: DynamicTaintTracker | None,
    intent_aligner: IntentAligner | None,
    background_tasks: BackgroundTasks,
    audit_db: AuditDatabase | None,
    metrics: MetricsRegistry | None,
) -> Response:
    stream_sec_headers = {**ctx.security_headers, **pii_headers(ctx.input_pii)}
    upstream_req = client.build_request(
        "POST",
        upstream_url,
        json=ctx.forward_payload,
        headers=headers,
    )
    try:
        upstream_resp = await client.send(upstream_req, stream=True)
    except httpx.TimeoutException:
        _audit_upstream_failure(
            ctx=ctx,
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            background_tasks=background_tasks,
            audit_db=audit_db,
            metrics=metrics,
        )
        return openai_error(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            message="Upstream LLM API timed out while establishing stream.",
            error_type="upstream_timeout",
            code="gateway_timeout",
            request_id=ctx.request_id,
            extra_headers=stream_sec_headers,
            background=background_tasks,
        )
    except httpx.RequestError as exc:
        _audit_upstream_failure(
            ctx=ctx,
            status_code=status.HTTP_502_BAD_GATEWAY,
            background_tasks=background_tasks,
            audit_db=audit_db,
            metrics=metrics,
        )
        return openai_error(
            status_code=status.HTTP_502_BAD_GATEWAY,
            message=f"Failed to connect to upstream LLM API: {exc.__class__.__name__}.",
            error_type="upstream_connection_error",
            code="bad_gateway",
            request_id=ctx.request_id,
            extra_headers=stream_sec_headers,
            background=background_tasks,
        )

    if upstream_resp.status_code >= 400:
        try:
            error_body = await upstream_resp.aread()
        finally:
            await upstream_resp.aclose()

        _audit_upstream_failure(
            ctx=ctx,
            status_code=upstream_resp.status_code,
            background_tasks=background_tasks,
            audit_db=audit_db,
            metrics=metrics,
        )
        return Response(
            content=error_body,
            status_code=upstream_resp.status_code,
            media_type=upstream_resp.headers.get("content-type", "application/json"),
            headers={
                "X-Request-ID": ctx.request_id,
                "X-Gateway-Mode": "stream-error",
                **stream_sec_headers,
            },
            background=background_tasks,
        )

    sse_session = pii_masker.create_sse_session() if pii_masker is not None else None
    tool_session = (
        SSEStreamToolGuardSession(
            tool_guard,
            user_intent=ctx.user_intent,
            tool_schemas=ctx.tool_schemas,
            taint_tracker=taint_tracker,
            intent_aligner=intent_aligner,
            tools_payload=ctx.tools_payload,
            messages_payload=ctx.messages_payload,
            risk_score=ctx.risk_score,
            session_id=ctx.session_id,
            hitl_token=ctx.hitl_token,
        )
        if (tool_guard is not None or taint_tracker is not None or intent_aligner is not None)
        else None
    )

    if audit_db is not None or metrics is not None:

        async def _persist_stream_audit() -> None:
            merged_taint_tags = list(
                dict.fromkeys(
                    (ctx.taint_labels or [])
                    + (tool_session.active_taint_labels if tool_session is not None else [])
                )
            )
            record = compose_allowed_audit_record(
                request_id=ctx.request_id,
                client_id=ctx.client_id,
                model_name=ctx.model_name,
                detection=ctx.detection,
                input_pii=ctx.input_pii,
                output_redacted=sse_session.total_redacted if sse_session is not None else 0,
                output_pii_rules=sse_session.matched_rule_ids if sse_session is not None else [],
                status_code=upstream_resp.status_code,
                is_stream=True,
                overhead_ms=ctx.pre_forward_overhead_ms,
                estimated_tokens=ctx.estimated_tokens,
                tool_blocked=tool_session.blocked if tool_session is not None else False,
                tool_rules=tool_session.matched_rule_ids if tool_session is not None else None,
                tool_risk=tool_session.risk_level if tool_session is not None else "none",
                tool_reason=tool_session.reason if tool_session is not None else "",
                risk_score=ctx.risk_score,
                dynamic_threshold=ctx.dynamic_threshold,
                intent_similarity=(
                    tool_session.intent_similarity if tool_session is not None else None
                ),
                taint_tags=merged_taint_tags,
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
                    rag_sanitized=ctx.rag_sanitized_count,
                )
            if audit_db is not None:
                await audit_db.safe_write_record(record)
                if tool_session is not None and tool_session.taint_violations:
                    for v in tool_session.taint_violations:
                        await audit_db.safe_record_taint_event(
                            session_id=ctx.session_id,
                            request_id=ctx.request_id,
                            event_type="sink",
                            taint_label=",".join(v.taint_labels),
                            sink_tool=v.tool_name,
                            action=v.action,
                            rule_id=v.rule_id,
                            taint_chain=list(v.taint_chain),
                            detail=v.reason,
                        )

        background_tasks.add_task(_persist_stream_audit)

    return StreamingResponse(
        _sse_line_stream(
            upstream_resp,
            sse_session=sse_session,
            tool_session=tool_session,
            request_id=ctx.request_id,
        ),
        status_code=upstream_resp.status_code,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "X-Request-ID": ctx.request_id,
            "X-Gateway-Mode": "stream",
            **stream_sec_headers,
        },
        background=background_tasks,
    )
