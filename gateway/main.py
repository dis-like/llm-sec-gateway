"""FastAPI entrypoint for llm-sec-gateway."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from gateway.config import GatewaySettings, settings
from gateway.proxy import router as proxy_router
from guard_core.detector import EmbeddingBackend, PromptInjectionDetector
from guard_core.pii_masker import PresidioBackend, StreamingPIIMasker
from guard_core.rule_loader import RuleLoader


def create_app(
    app_settings: GatewaySettings | None = None,
    http_client: httpx.AsyncClient | None = None,
    detector: PromptInjectionDetector | None = None,
    embedding_backend: EmbeddingBackend | None = None,
    pii_masker: StreamingPIIMasker | None = None,
    presidio_backend: PresidioBackend | None = None,
) -> FastAPI:
    """Create and configure the FastAPI gateway application.

    Accepting optional ``app_settings``, ``http_client``, ``detector``,
    ``embedding_backend``, ``pii_masker``, and ``presidio_backend`` enables
    clean dependency injection for unit tests without monkeypatching global state.
    """
    cfg = app_settings or settings

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = cfg
        loader = RuleLoader(
            cfg.rules_file_path,
            min_check_interval_seconds=cfg.rules_reload_interval_seconds,
        )
        app.state.rule_loader = loader
        app.state.detector = detector or PromptInjectionDetector(
            rule_loader=loader,
            enable_semantic=cfg.enable_semantic_detection,
            embedding_model_name=cfg.embedding_model_name,
            embedding_backend=embedding_backend,
            auto_reload_on_inspect=True,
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

    app = FastAPI(
        title="LLM Security Gateway",
        description="An OpenAI-compatible AI security firewall for Large Language Models.",
        version="0.4.0",
        lifespan=lifespan,
    )

    @app.get("/health", tags=["System"])
    async def health_check() -> dict[str, object]:
        loader: RuleLoader | None = getattr(app.state, "rule_loader", None)
        active_detector: PromptInjectionDetector | None = getattr(app.state, "detector", None)
        active_masker: StreamingPIIMasker | None = getattr(app.state, "pii_masker", None)
        ruleset = loader.ruleset if loader is not None else None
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
            "pii_masking_enabled": active_masker is not None,
            "presidio_enabled": (
                active_masker.presidio_enabled if active_masker is not None else False
            ),
            "rules_reload_count": loader.reload_count if loader is not None else 0,
        }

    app.include_router(proxy_router)
    return app


app = create_app()
