"""FastAPI entrypoint for llm-sec-gateway."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from gateway.config import GatewaySettings, settings
from gateway.proxy import router as proxy_router
from guard_core.rule_loader import RuleLoader


def create_app(
    app_settings: GatewaySettings | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create and configure the FastAPI gateway application.

    Accepting optional ``app_settings`` and ``http_client`` enables clean
    dependency injection for unit tests (e.g., ``httpx.MockTransport``)
    without monkeypatching global state.
    """
    cfg = app_settings or settings

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = cfg
        app.state.rule_loader = RuleLoader(cfg.rules_file_path)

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
        try:
            yield
        finally:
            if owns_client:
                await client.aclose()

    app = FastAPI(
        title="LLM Security Gateway",
        description="An OpenAI-compatible AI security firewall for Large Language Models.",
        version="0.2.0",
        lifespan=lifespan,
    )

    @app.get("/health", tags=["System"])
    async def health_check() -> dict[str, object]:
        loader: RuleLoader | None = getattr(app.state, "rule_loader", None)
        ruleset = loader.ruleset if loader is not None else None
        return {
            "status": "ok",
            "version": app.version,
            "rules_loaded": len(ruleset.rules) if ruleset else 0,
            "pii_rules_loaded": len(ruleset.pii_rules) if ruleset else 0,
        }

    app.include_router(proxy_router)
    return app


app = create_app()
