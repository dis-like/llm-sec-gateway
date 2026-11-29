"""FastAPI entrypoint for llm-sec-gateway."""

from __future__ import annotations

import asyncio
import importlib.metadata
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Query, Request, Response, status
from fastapi.responses import JSONResponse

from gateway.audit_db import AuditDatabase
from gateway.config import GatewaySettings, settings
from gateway.proxy import router as proxy_router
from guard_core.detector import (
    EmbeddingBackend,
    JudgeBackend,
    ONNXEmbeddingBackend,
    OpenAICompatibleJudgeBackend,
    PromptInjectionDetector,
)
from guard_core.pii_masker import PresidioBackend, StreamingPIIMasker
from guard_core.rate_limiter import RateLimiter
from guard_core.rule_loader import RuleLoader
from guard_core.session_guard import RagIndirectSanitizer, SessionGuard
from guard_core.tool_guard import ToolCallGuard


def _resolve_package_version() -> str:
    try:
        return importlib.metadata.version("llm-sec-gateway")
    except importlib.metadata.PackageNotFoundError:
        return "1.0.0"


GATEWAY_VERSION = "1.0.0"


def _check_admin_auth(request: Request, cfg: GatewaySettings) -> JSONResponse | None:
    """Enforce constant-time admin key check when ``ADMIN_API_KEY`` is configured."""
    expected = cfg.admin_api_key.strip()
    if not expected:
        return None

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
        loader = RuleLoader(
            cfg.rules_file_path,
            min_check_interval_seconds=cfg.rules_reload_interval_seconds,
        )
        app.state.rule_loader = loader
        resolved_embedding_backend = embedding_backend
        if (
            resolved_embedding_backend is None
            and cfg.enable_semantic_detection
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
            judge_url = (cfg.judge_base_url or cfg.upstream_base_url).strip()
            judge_key = (cfg.judge_api_key or cfg.upstream_api_key).strip()
            if judge_url:
                resolved_judge_backend = OpenAICompatibleJudgeBackend(
                    base_url=judge_url,
                    api_key=judge_key,
                    model=cfg.judge_model,
                    timeout_seconds=cfg.judge_timeout_seconds,
                )

        app.state.detector = detector or PromptInjectionDetector(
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

        if tool_guard is not None:
            app.state.tool_guard = tool_guard
        elif cfg.enable_tool_guard:
            app.state.tool_guard = ToolCallGuard(
                rule_loader=loader,
                embedding_backend=embedding_backend,
                enable_semantic_alignment=bool(
                    cfg.enable_semantic_detection and embedding_backend is not None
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
            )
        else:
            app.state.session_guard = None

        if rag_sanitizer is not None:
            app.state.rag_sanitizer = rag_sanitizer
        else:
            app.state.rag_sanitizer = RagIndirectSanitizer(
                rule_loader=loader,
                detector=app.state.detector,
            )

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
            active_audit_db = AuditDatabase(cfg.audit_db_path)
            await active_audit_db.init_db()
        app.state.audit_db = active_audit_db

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
        active_limiter: RateLimiter | None = getattr(app.state, "rate_limiter", None)
        active_audit: AuditDatabase | None = getattr(app.state, "audit_db", None)
        ruleset = loader.ruleset if loader is not None else None
        effective_rag_mode = (
            cfg.rag_indirect_mode
            if "rag_indirect_mode" in cfg.model_fields_set or ruleset is None
            else ruleset.rag_guard.mode
        )
        return {
            "status": "ok",
            "version": app.version,
            "rules_version": ruleset.version if ruleset else None,
            "rules_loaded": len(ruleset.rules) if ruleset else 0,
            "pii_rules_loaded": len(ruleset.pii_rules) if ruleset else 0,
            "semantic_rules_loaded": len(ruleset.semantic_rules) if ruleset else 0,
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
            "rag_indirect_mode": effective_rag_mode,
            "presidio_enabled": (
                active_masker.presidio_enabled if active_masker is not None else False
            ),
            "rate_limit_enabled": active_limiter is not None,
            "audit_log_enabled": active_audit is not None,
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

    app.include_router(proxy_router)
    return app


app = create_app()
