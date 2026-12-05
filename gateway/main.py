"""FastAPI entrypoint for llm-sec-gateway."""

from __future__ import annotations

import asyncio
import importlib.metadata
import json
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from gateway.audit_db import AuditDatabase
from gateway.config import GatewaySettings, settings
from gateway.dashboard import render_dashboard_html
from gateway.metrics import MetricsRegistry
from gateway.pipeline import PayloadTooLargeError, read_bounded_body
from gateway.proxy import router as proxy_router
from guard_core.detector import (
    EmbeddingBackend,
    JudgeBackend,
    LocalClassifierJudgeBackend,
    ONNXEmbeddingBackend,
    OpenAICompatibleJudgeBackend,
    PromptInjectionDetector,
)
from guard_core.intent_aligner import IntentAligner, compute_tool_privilege_weight
from guard_core.pii_masker import PresidioBackend, StreamingPIIMasker
from guard_core.rate_limiter import RateLimiter
from guard_core.rule_loader import RuleLoader
from guard_core.session_guard import RagIndirectSanitizer, SessionGuard
from guard_core.taint_tracker import DynamicTaintTracker
from guard_core.tool_guard import ToolCallGuard


def _resolve_package_version() -> str:
    try:
        return importlib.metadata.version("llm-sec-gateway")
    except importlib.metadata.PackageNotFoundError:
        return "3.1.0"


GATEWAY_VERSION = "3.1.0"

_LOOPBACK_HOSTS: frozenset[str] = frozenset(
    {"127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1", "testclient"}
)


def _is_loopback_request(request: Request) -> bool:
    host = (request.client.host if request.client else "").strip().lower()
    return host in _LOOPBACK_HOSTS


def _check_admin_auth(request: Request, cfg: GatewaySettings) -> JSONResponse | None:
    """Enforce admin auth (when ``ADMIN_API_KEY`` is set) or localhost-only default access."""
    expected = cfg.admin_api_key.strip()
    if not expected:
        if cfg.allow_unauthenticated_admin or _is_loopback_request(request):
            return None
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "error": {
                    "message": (
                        "Forbidden: admin and observability endpoints are restricted to localhost "
                        "until ADMIN_API_KEY is configured."
                    ),
                    "type": "permission_error",
                    "code": "localhost_only",
                }
            },
        )

    supplied = (request.headers.get("x-admin-key") or "").strip()
    if not supplied:
        auth_header = (request.headers.get("authorization") or "").strip()
        if auth_header.lower().startswith("bearer "):
            supplied = auth_header[7:].strip()

    if not supplied or not secrets.compare_digest(supplied, expected):
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={
                "error": {
                    "message": "Unauthorized: valid X-Admin-Key or Bearer admin token required.",
                    "type": "authentication_error",
                    "code": "unauthorized",
                }
            },
        )
    return None


def create_app(
    app_settings: GatewaySettings | None = None,
    http_client: httpx.AsyncClient | None = None,
    detector: PromptInjectionDetector | None = None,
    embedding_backend: EmbeddingBackend | None = None,
    pii_masker: StreamingPIIMasker | None = None,
    presidio_backend: PresidioBackend | None = None,
    rate_limiter: RateLimiter | None = None,
    audit_db: AuditDatabase | None = None,
    tool_guard: ToolCallGuard | None = None,
    session_guard: SessionGuard | None = None,
    rag_sanitizer: RagIndirectSanitizer | None = None,
    taint_tracker: DynamicTaintTracker | None = None,
    intent_aligner: IntentAligner | None = None,
    judge_backend: JudgeBackend | None = None,
) -> FastAPI:
    """Create and configure the FastAPI gateway application.

    Accepting optional dependency overrides enables clean unit testing
    without monkeypatching global state.
    """
    cfg = app_settings or settings
    _ = _resolve_package_version()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = cfg
        app.state.metrics = MetricsRegistry()
        loader = RuleLoader(
            cfg.rules_file_path,
            overlay_path=(
                cfg.distilled_rules_file_path if cfg.enable_distilled_rules else None
            ),
            min_check_interval_seconds=cfg.rules_reload_interval_seconds,
        )
        app.state.rule_loader = loader
        owns_client = http_client is None
        client = http_client or httpx.AsyncClient(
            timeout=httpx.Timeout(
                connect=10.0,
                read=cfg.upstream_timeout_seconds,
                write=30.0,
                pool=10.0,
            ),
            limits=httpx.Limits(
                max_connections=200,
                max_keepalive_connections=50,
            ),
        )
        app.state.http_client = client

        if pii_masker is not None:
            app.state.pii_masker = pii_masker
        elif cfg.enable_pii_masking:
            entities = tuple(
                e.strip() for e in cfg.pii_presidio_entities.split(",") if e.strip()
            )
            app.state.pii_masker = StreamingPIIMasker(
                rule_loader=loader,
                window_chunks=cfg.pii_stream_window_chunks,
                enable_presidio=cfg.enable_presidio,
                presidio_backend=presidio_backend,
                presidio_entities=entities,
                presidio_score_threshold=cfg.pii_presidio_score_threshold,
            )
        else:
            app.state.pii_masker = None

        resolved_embedding_backend = embedding_backend
        if (
            resolved_embedding_backend is None
            and (cfg.enable_semantic_detection or cfg.enable_intent_aligner)
            and cfg.embedding_backend_type.strip().lower() == "onnx"
            and cfg.onnx_model_path
            and cfg.onnx_tokenizer_path
        ):
            resolved_embedding_backend = ONNXEmbeddingBackend(
                model_path=cfg.onnx_model_path,
                tokenizer_path=cfg.onnx_tokenizer_path,
            )

        resolved_judge_backend = judge_backend
        if resolved_judge_backend is None and cfg.enable_stage4_judge:
            if cfg.judge_backend_type.strip().lower() == "local_classifier":
                resolved_judge_backend = LocalClassifierJudgeBackend(
                    model_name=cfg.local_classifier_model_name,
                    threshold=cfg.local_classifier_threshold,
                )
            else:
                judge_url = (cfg.judge_base_url or cfg.upstream_base_url).strip()
                judge_key = (cfg.judge_api_key or cfg.upstream_api_key).strip()
                if judge_url:
                    resolved_judge_backend = OpenAICompatibleJudgeBackend(
                        base_url=judge_url,
                        api_key=judge_key,
                        model=cfg.judge_model,
                        timeout_seconds=cfg.judge_timeout_seconds,
                        http_client=client,
                        pii_masker=app.state.pii_masker,
                    )

        if detector is not None:
            app.state.detector = detector
        elif cfg.enable_injection_detector:
            app.state.detector = PromptInjectionDetector(
                rule_loader=loader,
                enable_semantic=cfg.enable_semantic_detection,
                embedding_model_name=cfg.embedding_model_name,
                embedding_backend=resolved_embedding_backend,
                auto_reload_on_inspect=True,
                enable_stage4_judge=cfg.enable_stage4_judge,
                judge_backend=resolved_judge_backend,
                judge_gray_zone_low=cfg.judge_gray_zone_low,
                judge_gray_zone_high=cfg.judge_gray_zone_high,
                judge_min_confidence=cfg.judge_min_confidence,
                judge_fail_closed=cfg.judge_fail_closed,
            )
        else:
            app.state.detector = None

        if tool_guard is not None:
            app.state.tool_guard = tool_guard
        elif cfg.enable_tool_guard:
            app.state.tool_guard = ToolCallGuard(
                rule_loader=loader,
                embedding_backend=resolved_embedding_backend,
                enable_semantic_alignment=bool(
                    cfg.enable_semantic_detection and resolved_embedding_backend is not None
                ),
            )
        else:
            app.state.tool_guard = None

        if session_guard is not None:
            app.state.session_guard = session_guard
        elif cfg.enable_session_guard:
            app.state.session_guard = SessionGuard(
                rule_loader=loader,
                detector=app.state.detector,
                adaptive_mode=bool(cfg.enable_adaptive_risk or cfg.enable_intent_aligner),
            )
        else:
            app.state.session_guard = None

        if rag_sanitizer is not None:
            app.state.rag_sanitizer = rag_sanitizer
        elif cfg.enable_rag_sanitizer:
            app.state.rag_sanitizer = RagIndirectSanitizer(
                rule_loader=loader,
                detector=app.state.detector,
            )
        else:
            app.state.rag_sanitizer = None

        if taint_tracker is not None:
            app.state.taint_tracker = taint_tracker
        elif cfg.enable_taint_tracker:
            app.state.taint_tracker = DynamicTaintTracker(rule_loader=loader)
        else:
            app.state.taint_tracker = None

        if intent_aligner is not None:
            app.state.intent_aligner = intent_aligner
        elif cfg.enable_intent_aligner:
            app.state.intent_aligner = IntentAligner(
                rule_loader=loader,
                embedding_backend=resolved_embedding_backend,
            )
        else:
            app.state.intent_aligner = None

        if rate_limiter is not None:
            app.state.rate_limiter = rate_limiter
        elif cfg.enable_rate_limit:
            explicit_fields = cfg.model_fields_set
            app.state.rate_limiter = RateLimiter(
                default_qpm=cfg.default_rate_limit_qpm,
                max_input_chars=cfg.default_max_input_chars,
                window_seconds=cfg.rate_limit_window_seconds,
                rule_loader=loader,
                use_rules_qpm="default_rate_limit_qpm" not in explicit_fields,
                use_rules_max_chars="default_max_input_chars" not in explicit_fields,
            )
        else:
            app.state.rate_limiter = None

        owns_audit_db = audit_db is None
        active_audit_db: AuditDatabase | None = None
        if audit_db is not None:
            active_audit_db = audit_db
            await active_audit_db.init_db()
        elif cfg.enable_audit_log:
            active_audit_db = AuditDatabase(cfg.audit_db_path, max_rows=cfg.audit_max_rows)
            await active_audit_db.init_db()
        app.state.audit_db = active_audit_db

        stop_event = asyncio.Event()
        watcher_task: asyncio.Task[None] | None = None
        if cfg.rules_reload_interval_seconds > 0:
            watcher_task = asyncio.create_task(
                loader.watch_loop(cfg.rules_reload_interval_seconds, stop_event),
                name="rules-hot-reload-watcher",
            )
        app.state.rules_watcher_task = watcher_task

        try:
            yield
        finally:
            stop_event.set()
            if watcher_task is not None:
                watcher_task.cancel()
                try:
                    await watcher_task
                except asyncio.CancelledError:
                    pass
            if owns_client:
                await client.aclose()
            if owns_audit_db and active_audit_db is not None:
                await active_audit_db.close()

    app = FastAPI(
        title="LLM Security Gateway",
        description="An OpenAI-compatible AI security firewall for Large Language Models.",
        version=GATEWAY_VERSION,
        lifespan=lifespan,
    )

    @app.get("/health", tags=["System"])
    async def health_check() -> dict[str, object]:
        loader: RuleLoader | None = getattr(app.state, "rule_loader", None)
        active_detector: PromptInjectionDetector | None = getattr(app.state, "detector", None)
        active_masker: StreamingPIIMasker | None = getattr(app.state, "pii_masker", None)
        active_tool_guard: ToolCallGuard | None = getattr(app.state, "tool_guard", None)
        active_session_guard: SessionGuard | None = getattr(app.state, "session_guard", None)
        active_rag_sanitizer: RagIndirectSanitizer | None = getattr(app.state, "rag_sanitizer", None)
        active_limiter: RateLimiter | None = getattr(app.state, "rate_limiter", None)
        active_audit: AuditDatabase | None = getattr(app.state, "audit_db", None)
        ruleset = loader.ruleset if loader is not None else None
        effective_rag_mode = (
            cfg.rag_indirect_mode
            if "rag_indirect_mode" in cfg.model_fields_set or ruleset is None
            else ruleset.rag_guard.mode
        )
        distilled_rules_count = (
            sum(1 for r in ruleset.rules if r.id.startswith("DIST-"))
            + sum(1 for r in ruleset.semantic_rules if r.id.startswith("SEM-DIST-"))
            if ruleset is not None
            else 0
        )
        return {
            "status": "ok",
            "version": app.version,
            "rules_version": ruleset.version if ruleset else None,
            "rules_loaded": len(ruleset.rules) if ruleset else 0,
            "pii_rules_loaded": len(ruleset.pii_rules) if ruleset else 0,
            "semantic_rules_loaded": len(ruleset.semantic_rules) if ruleset else 0,
            "distilled_rules_count": distilled_rules_count,
            "injection_detector_enabled": active_detector is not None,
            "semantic_detection_enabled": (
                active_detector.semantic_enabled if active_detector is not None else False
            ),
            "embedding_backend_type": cfg.embedding_backend_type,
            "stage4_judge_enabled": (
                active_detector.stage4_judge_enabled if active_detector is not None else False
            ),
            "pii_masking_enabled": active_masker is not None,
            "tool_guard_enabled": active_tool_guard is not None,
            "session_guard_enabled": active_session_guard is not None,
            "rag_sanitizer_enabled": active_rag_sanitizer is not None,
            "rag_indirect_mode": effective_rag_mode,
            "dynamic_threshold_enabled": bool(
                cfg.enable_dynamic_threshold
                or getattr(app.state, "intent_aligner", None) is not None
            ),
            "adaptive_risk_enabled": bool(
                cfg.enable_adaptive_risk
                or getattr(app.state, "intent_aligner", None) is not None
            ),
            "taint_tracker_enabled": getattr(app.state, "taint_tracker", None) is not None,
            "intent_aligner_enabled": getattr(app.state, "intent_aligner", None) is not None,
            "distilled_rules_enabled": cfg.enable_distilled_rules,
            "presidio_enabled": (
                active_masker.presidio_enabled if active_masker is not None else False
            ),
            "rate_limit_enabled": active_limiter is not None,
            "audit_log_enabled": active_audit is not None,
            "gateway_client_auth_enabled": bool(
                [k.strip() for k in cfg.gateway_api_keys.split(",") if k.strip()]
            ),
            "admin_auth_enabled": bool(cfg.admin_api_key.strip()),
            "rules_reload_count": loader.reload_count if loader is not None else 0,
        }

    @app.get("/v1/audit/logs", tags=["Audit"], response_model=None)
    async def list_audit_logs(
        request: Request,
        limit: int = Query(default=50, ge=1, le=500),
        blocked_only: bool = Query(default=False),
        client_id: str | None = Query(default=None),
    ) -> Response | dict[str, object]:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        active_audit: AuditDatabase | None = getattr(app.state, "audit_db", None)
        if active_audit is None:
            return {"enabled": False, "count": 0, "items": []}
        items = await active_audit.query_recent(
            limit=limit,
            client_id=client_id,
            blocked_only=blocked_only,
        )
        return {"enabled": True, "count": len(items), "items": items}

    @app.get("/v1/audit/summary", tags=["Audit"], response_model=None)
    async def audit_summary(request: Request) -> Response | dict[str, object]:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        active_audit: AuditDatabase | None = getattr(app.state, "audit_db", None)
        if active_audit is None:
            return {"enabled": False, "summary": {}}
        return {"enabled": True, "summary": await active_audit.get_summary()}

    @app.get("/v1/audit/taint", tags=["Audit"], response_model=None)
    async def list_taint_events(
        request: Request,
        limit: int = Query(default=30, ge=1, le=200),
        blocked_only: bool = Query(default=False),
        session_id: str | None = Query(default=None),
    ) -> Response | dict[str, object]:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        active_audit: AuditDatabase | None = getattr(app.state, "audit_db", None)
        if active_audit is None:
            return {"enabled": False, "count": 0, "items": []}
        items = await active_audit.query_recent_taint_events(
            limit=limit,
            session_id=session_id,
            blocked_only=blocked_only,
        )
        return {"enabled": True, "count": len(items), "items": items}

    @app.get("/metrics", tags=["Observability"], response_model=None)
    async def prometheus_metrics(request: Request) -> Response:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        registry: MetricsRegistry | None = getattr(app.state, "metrics", None)
        if registry is None:
            registry = MetricsRegistry()
            app.state.metrics = registry
        return PlainTextResponse(
            content=registry.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/dashboard", tags=["Observability"], response_model=None)
    async def security_dashboard(request: Request) -> Response:
        if not cfg.admin_api_key.strip() and not cfg.allow_unauthenticated_admin:
            if not _is_loopback_request(request):
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "error": {
                            "message": (
                                "Forbidden: /dashboard is restricted to localhost until "
                                "ADMIN_API_KEY is configured."
                            ),
                            "type": "permission_error",
                            "code": "localhost_only",
                        }
                    },
                )

        nonce = secrets.token_urlsafe(16)
        return HTMLResponse(
            content=render_dashboard_html(nonce),
            headers={
                "Content-Security-Policy": (
                    f"default-src 'self'; script-src 'nonce-{nonce}'; "
                    f"style-src 'nonce-{nonce}'; img-src 'self' data:; "
                    "connect-src 'self'; object-src 'none'; base-uri 'none'; "
                    "frame-ancestors 'none'"
                ),
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
        )

    @app.get("/v1/guard/hitl/pending", tags=["Security"], response_model=None)
    async def list_pending_hitl(
        request: Request,
        status_filter: str = Query(default="pending"),
    ) -> Response | dict[str, object]:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        active_taint: DynamicTaintTracker | None = getattr(app.state, "taint_tracker", None)
        if active_taint is None:
            return {"enabled": False, "count": 0, "items": []}
        filt = None if status_filter == "all" else status_filter
        items = active_taint.list_hitl_requests(status_filter=filt)
        return {"enabled": True, "count": len(items), "items": items}

    @app.post("/v1/guard/hitl/approve", tags=["Security"], response_model=None)
    async def approve_hitl_ticket(request: Request) -> Response | dict[str, object]:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        active_taint: DynamicTaintTracker | None = getattr(app.state, "taint_tracker", None)
        if active_taint is None:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": {"message": "Taint tracker is disabled.", "code": "taint_disabled"}},
            )
        try:
            body = json.loads(await read_bounded_body(request, 65_536))
        except Exception:
            body = {}
        approval_id = str((body or {}).get("approval_id") or "").strip() if isinstance(body, dict) else ""
        if not approval_id:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": {"message": "Field 'approval_id' is required.", "code": "invalid_request"}},
            )
        ticket = active_taint.approve_hitl(approval_id)
        if ticket is None:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"error": {"message": f"HITL ticket '{approval_id}' not found or expired.", "code": "not_found"}},
            )
        return {"approved": True, "ticket": ticket}

    @app.post("/v1/guard/hitl/reject", tags=["Security"], response_model=None)
    async def reject_hitl_ticket(request: Request) -> Response | dict[str, object]:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        active_taint: DynamicTaintTracker | None = getattr(app.state, "taint_tracker", None)
        if active_taint is None:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": {"message": "Taint tracker is disabled.", "code": "taint_disabled"}},
            )
        try:
            body = json.loads(await read_bounded_body(request, 65_536))
        except Exception:
            body = {}
        approval_id = str((body or {}).get("approval_id") or "").strip() if isinstance(body, dict) else ""
        ticket = active_taint.reject_hitl(approval_id)
        if ticket is None:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"error": {"message": f"HITL ticket '{approval_id}' not found or expired.", "code": "not_found"}},
            )
        return {"rejected": True, "ticket": ticket}

    @app.post("/v1/guard/inspect", tags=["Security"], response_model=None)
    async def inspect_dry_run(request: Request) -> Response | dict[str, object]:
        """Dry-run inspection across injection, session, RAG, PII, tool, taint, and intent engines."""
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        try:
            raw_body = await read_bounded_body(request, cfg.max_request_body_bytes)
        except PayloadTooLargeError:
            return JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={
                    "error": {
                        "message": (
                            f"Request body exceeds maximum allowed size ({cfg.max_request_body_bytes} bytes)."
                        ),
                        "code": "payload_too_large",
                    }
                },
            )

        try:
            body = json.loads(raw_body)
        except Exception:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": {"message": "Request body must be valid JSON.", "code": "invalid_request"}},
            )
        if not isinstance(body, dict):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": {"message": "Request body must be a JSON object.", "code": "invalid_request"}},
            )

        from guard_core.tool_guard import extract_tool_schemas, extract_user_intent

        messages = body.get("messages")
        if not isinstance(messages, list):
            messages = []
        tools_payload = body.get("tools") if isinstance(body.get("tools"), list) else None
        tool_schemas = extract_tool_schemas(body)
        user_intent = extract_user_intent(messages)
        p_tools = compute_tool_privilege_weight(
            tools_payload=tools_payload,
            tool_schemas=tool_schemas,
        )
        payload = {"model": str(body.get("model") or "dry-run"), "messages": messages}
        rag_mode = str(body.get("rag_mode") or "block").strip().lower()
        spotlight = bool(body.get("spotlight", False))

        working_payload = payload
        rag_info: dict[str, object] | None = None
        active_rag: RagIndirectSanitizer | None = getattr(app.state, "rag_sanitizer", None)
        if active_rag is not None and rag_mode == "sanitize":
            working_payload, rag_res = active_rag.sanitize_payload(
                working_payload, apply_spotlighting=spotlight
            )
            rag_info = {
                "sanitized_count": rag_res.sanitized_count,
                "spotlighted": rag_res.spotlighted,
                "matched_rule_ids": rag_res.matched_rule_ids,
                "sanitized_messages": working_payload.get("messages", []),
            }

        active_detector: PromptInjectionDetector | None = getattr(app.state, "detector", None)
        det_info: dict[str, object] | None = None
        if active_detector is not None and messages:
            det = await active_detector.ainspect_payload(working_payload)
            det_info = {
                "blocked": det.blocked,
                "action": det.action,
                "stage": det.stage,
                "risk_level": det.risk_level,
                "matched_rule_ids": det.matched_rule_ids,
                "semantic_score": det.semantic_score,
                "reason": det.reason,
                "latency_ms": det.latency_ms,
            }

        active_session: SessionGuard | None = getattr(app.state, "session_guard", None)
        active_aligner: IntentAligner | None = getattr(app.state, "intent_aligner", None)
        session_info: dict[str, object] | None = None
        risk_score = 0.0
        if active_session is not None and messages:
            s_res = active_session.inspect_messages(
                working_payload.get("messages", []),
                tool_privilege_weight=p_tools,
                adaptive_mode=bool(cfg.enable_adaptive_risk or active_aligner is not None),
            )
            risk_score = s_res.cumulative_risk
            session_info = {
                "blocked": s_res.blocked,
                "action": s_res.action,
                "matched_rule_ids": s_res.matched_rule_ids,
                "cumulative_risk": s_res.cumulative_risk,
                "dynamic_threshold": s_res.dynamic_threshold,
                "risky_turns": s_res.risky_turns,
                "reason": s_res.reason,
            }

        active_pii: StreamingPIIMasker | None = getattr(app.state, "pii_masker", None)
        pii_info: dict[str, object] | None = None
        if active_pii is not None and messages:
            masked_payload, p_res = active_pii.mask_chat_payload(
                working_payload, use_presidio=False
            )
            pii_info = {
                "redacted_count": p_res.redacted_count,
                "matched_rule_ids": p_res.matched_rule_ids,
                "masked_messages": masked_payload.get("messages", []),
            }

        active_tool: ToolCallGuard | None = getattr(app.state, "tool_guard", None)
        tool_info: dict[str, object] | None = None
        raw_tool_calls = body.get("tool_calls")
        has_tool_calls = isinstance(raw_tool_calls, list) and bool(raw_tool_calls)
        if active_tool is not None and has_tool_calls:
            t_res = active_tool.inspect_tool_calls(
                raw_tool_calls,
                user_intent=user_intent,
                tool_schemas=tool_schemas,
            )
            tool_info = {
                "blocked": t_res.blocked,
                "action": t_res.action,
                "tool_calls_inspected": t_res.tool_calls_inspected,
                "tool_calls_blocked": t_res.tool_calls_blocked,
                "matched_rule_ids": t_res.matched_rule_ids,
                "risk_level": t_res.risk_level,
                "reason": t_res.reason,
            }

        dry_sid = f"dryrun:{secrets.token_hex(8)}"
        intent_info: dict[str, object] | None = None
        taint_info: dict[str, object] | None = None
        active_taint: DynamicTaintTracker | None = getattr(app.state, "taint_tracker", None)
        try:
            if active_aligner is not None and has_tool_calls:
                i_res = await active_aligner.aevaluate_tool_calls(
                    dry_sid,
                    raw_tool_calls,
                    user_intent=user_intent,
                    tool_schemas=tool_schemas,
                    tools_payload=tools_payload,
                    messages=messages,
                    risk_score=risk_score,
                )
                intent_info = {
                    "blocked": i_res.blocked,
                    "action": i_res.action,
                    "matched_rule_ids": i_res.matched_rule_ids,
                    "min_similarity": i_res.min_similarity,
                    "dynamic_threshold": i_res.dynamic_threshold,
                    "tool_privilege_weight": i_res.tool_privilege_weight,
                    "reason": i_res.reason,
                }

            if active_taint is not None and (messages or has_tool_calls):
                t_state = active_taint.propagate(dry_sid, messages=messages)
                if has_tool_calls:
                    t_dec = active_taint.evaluate_tool_calls(
                        dry_sid,
                        raw_tool_calls,
                        user_intent=user_intent,
                        tool_schemas=tool_schemas,
                    )
                    taint_info = {
                        "blocked": t_dec.blocked,
                        "requires_hitl": t_dec.requires_hitl,
                        "action": t_dec.action,
                        "active_labels": t_dec.active_labels or sorted(t_state.labels),
                        "matched_rule_ids": t_dec.matched_rule_ids,
                        "taint_chain": t_dec.taint_chain,
                        "reason": t_dec.reason,
                    }
                else:
                    taint_info = {
                        "blocked": False,
                        "requires_hitl": False,
                        "action": "allow",
                        "active_labels": sorted(t_state.labels),
                        "matched_rule_ids": [],
                        "taint_chain": [ev.format_node() for ev in t_state.events],
                        "reason": "",
                    }
        finally:
            if active_aligner is not None:
                active_aligner.clear_session(dry_sid)
            if active_taint is not None:
                active_taint.clear_session(dry_sid)

        overall_blocked = bool(
            (det_info and det_info["blocked"])
            or (session_info and session_info["blocked"])
            or (tool_info and tool_info["blocked"])
            or (intent_info and intent_info["blocked"])
            or (taint_info and taint_info["blocked"])
        )
        return {
            "blocked": overall_blocked,
            "detection": det_info,
            "session_guard": session_info,
            "rag_sanitizer": rag_info,
            "pii_masker": pii_info,
            "tool_guard": tool_info,
            "intent_aligner": intent_info,
            "taint_tracker": taint_info,
        }

    app.include_router(proxy_router)
    return app


app = create_app()
