"""OpenAI-compatible asynchronous streaming reverse proxy (Phase 2 + Phase 3).

Forwards ``POST /v1/chat/completions`` requests to an upstream OpenAI-compatible
LLM API (e.g., DeepSeek, Qwen/DashScope, OpenAI, Ollama) using a shared
``httpx.AsyncClient`` pool. Before forwarding, untrusted user/tool messages pass
through the Phase 3 three-stage prompt injection detector.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
from fastapi import APIRouter, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse

from gateway.config import GatewaySettings
from guard_core.detector import DetectionResult, PromptInjectionDetector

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


async def _sse_line_stream(upstream_resp: httpx.Response) -> AsyncIterator[bytes]:
    """Yield SSE lines without breaking UTF-8 boundaries and always close upstream."""
    try:
        async for line in upstream_resp.aiter_lines():
            yield f"{line}\n".encode()
    finally:
        await upstream_resp.aclose()


@router.post("/v1/chat/completions")
async def chat_completions_proxy(request: Request) -> Response:
    """Inspect and proxy OpenAI ``/v1/chat/completions`` requests (non-streaming & SSE)."""
    request_id = request.headers.get("x-request-id") or f"gw-{uuid.uuid4().hex[:12]}"
    raw_body = await request.body()

    payload, validation_error = _validate_chat_payload(raw_body)
    if validation_error is not None or payload is None:
        return _openai_error(
            status_code=status.HTTP_400_BAD_REQUEST,
            message=validation_error or "Invalid request body.",
            error_type="invalid_request_error",
            code="invalid_request",
            request_id=request_id,
        )

    # Phase 3: Three-stage prompt injection detection before forwarding upstream
    detector: PromptInjectionDetector | None = getattr(request.app.state, "detector", None)
    detection: DetectionResult | None = None
    if detector is not None:
        detection = await detector.ainspect_payload(payload)
        request.state.detection_result = detection

        if detection.blocked:
            logger.warning(
                "Blocked request %s: rules=%s risk=%s stage=%s latency_ms=%.3f",
                request_id,
                detection.matched_rule_ids,
                detection.risk_level,
                detection.stage,
                detection.latency_ms,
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
                extra_headers=_detection_headers(detection),
            )

        if detection.action == "log":
            logger.warning(
                "Audit alert on request %s (allowed): rules=%s risk=%s stage=%s",
                request_id,
                detection.matched_rule_ids,
                detection.risk_level,
                detection.stage,
            )

    cfg: GatewaySettings = request.app.state.settings
    client: httpx.AsyncClient = request.app.state.http_client

    is_stream = bool(payload.get("stream", False))
    upstream_url = _build_upstream_url(cfg.upstream_base_url, "/chat/completions")
    upstream_headers = _build_upstream_headers(
        request,
        cfg,
        is_stream=is_stream,
        request_id=request_id,
    )
    security_headers = _detection_headers(detection)

    if is_stream:
        return await _forward_streaming(
            client=client,
            upstream_url=upstream_url,
            payload=payload,
            headers=upstream_headers,
            request_id=request_id,
            security_headers=security_headers,
        )

    return await _forward_non_streaming(
        client=client,
        upstream_url=upstream_url,
        payload=payload,
        headers=upstream_headers,
        request_id=request_id,
        security_headers=security_headers,
    )


async def _forward_non_streaming(
    *,
    client: httpx.AsyncClient,
    upstream_url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    request_id: str,
    security_headers: dict[str, str],
) -> Response:
    try:
        upstream_resp = await client.post(
            upstream_url,
            json=payload,
            headers=headers,
        )
    except httpx.TimeoutException:
        return _openai_error(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            message="Upstream LLM API timed out.",
            error_type="upstream_timeout",
            code="gateway_timeout",
            request_id=request_id,
            extra_headers=security_headers,
        )
    except httpx.RequestError as exc:
        return _openai_error(
            status_code=status.HTTP_502_BAD_GATEWAY,
            message=f"Failed to reach upstream LLM API: {exc.__class__.__name__}.",
            error_type="upstream_connection_error",
            code="bad_gateway",
            request_id=request_id,
            extra_headers=security_headers,
        )

    media_type = upstream_resp.headers.get("content-type", "application/json")
    response_headers = {
        "X-Request-ID": request_id,
        "X-Gateway-Mode": "non-stream",
        **security_headers,
    }
    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        media_type=media_type,
        headers=response_headers,
    )


async def _forward_streaming(
    *,
    client: httpx.AsyncClient,
    upstream_url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    request_id: str,
    security_headers: dict[str, str],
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
        return _openai_error(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            message="Upstream LLM API timed out while establishing stream.",
            error_type="upstream_timeout",
            code="gateway_timeout",
            request_id=request_id,
            extra_headers=security_headers,
        )
    except httpx.RequestError as exc:
        return _openai_error(
            status_code=status.HTTP_502_BAD_GATEWAY,
            message=f"Failed to connect to upstream LLM API: {exc.__class__.__name__}.",
            error_type="upstream_connection_error",
            code="bad_gateway",
            request_id=request_id,
            extra_headers=security_headers,
        )

    if upstream_resp.status_code >= 400:
        try:
            error_body = await upstream_resp.aread()
        finally:
            await upstream_resp.aclose()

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
        )

    return StreamingResponse(
        _sse_line_stream(upstream_resp),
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
    )
