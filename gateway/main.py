"""FastAPI entrypoint for llm-sec-gateway."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from gateway.config import settings
from gateway.proxy import router as proxy_router
from guard_core.rule_loader import RuleLoader


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.rule_loader = RuleLoader(settings.rules_file_path)
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="LLM Security Gateway",
        description="An OpenAI-compatible AI security firewall for Large Language Models.",
        version="0.1.0",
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
