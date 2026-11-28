"""OpenAI-compatible asynchronous streaming reverse proxy (Phase 2).

Phase 1 provides the route skeleton so the gateway boots cleanly and verifies wiring.
Phase 2 implements full httpx.AsyncClient + StreamingResponse SSE pass-through.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status

router = APIRouter(tags=["OpenAI Compatible Proxy"])


@router.post("/v1/chat/completions")
async def chat_completions_proxy(request: Request) -> dict[str, str]:
    """Forward OpenAI /v1/chat/completions requests (streaming & non-streaming)."""
    _ = request
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail=(
            "Proxy forwarding is scheduled for Phase 2 (FastAPI + httpx async SSE proxy). "
            "See docs/THREAT_MODEL.md and README.md for the implementation roadmap."
        ),
    )
