"""Phase 2 tests: OpenAI-compatible async & SSE streaming reverse proxy."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator

import httpx
import pytest

from gateway.config import GatewaySettings
from gateway.main import create_app


class _AsyncSSEStream(httpx.AsyncByteStream):
    """Helper byte stream that emits SSE chunks incrementally like a real LLM API."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


def _make_settings(upstream_api_key: str = "sk-gateway-test-key") -> GatewaySettings:
    return GatewaySettings(
        upstream_base_url="https://mock-upstream.example/v1",
        upstream_api_key=upstream_api_key,
        rules_file_path="config/rules.yaml",
    )


async def test_non_streaming_chat_completions_passthrough() -> None:
    captured: dict[str, object] = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-test-001",
                "object": "chat.completion",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "你好，这是非流式回复。"},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(app_settings=_make_settings(), http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/v1/chat/completions",
                    json={
                        "model": "deepseek-chat",
                        "messages": [{"role": "user", "content": "你好"}],
                        "stream": False,
                    },
                )

    assert resp.status_code == 200
    assert resp.headers["x-gateway-mode"] == "non-stream"
    assert resp.headers["x-request-id"].startswith("gw-")
    assert resp.json()["choices"][0]["message"]["content"] == "你好，这是非流式回复。"
    assert captured["url"] == "https://mock-upstream.example/v1/chat/completions"
    assert captured["auth"] == "Bearer sk-gateway-test-key"
    assert captured["body"]["model"] == "deepseek-chat"


async def test_streaming_sse_chat_completions_passthrough() -> None:
    sse_chunks = [
        b'data: {"id":"chatcmpl-s1","choices":[{"index":0,"delta":{"role":"assistant","content":"\xe4\xbd\xa0\xe5\xa5\xbd"}}]}\n\n',
        b'data: {"id":"chatcmpl-s1","choices":[{"index":0,"delta":{"content":"\xef\xbc\x8c\xe4\xb8\x96\xe7\x95\x8c\xef\xbc\x81"}}]}\n\n',
        b"data: [DONE]\n\n",
    ]
    stream_obj = _AsyncSSEStream(sse_chunks)

    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("accept") == "text/event-stream"
        return httpx.Response(
            status_code=200,
            headers={"content-type": "text/event-stream"},
            stream=stream_obj,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(app_settings=_make_settings(), http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                async with client.stream(
                    "POST",
                    "/v1/chat/completions",
                    json={
                        "model": "deepseek-chat",
                        "messages": [{"role": "user", "content": "打字机测试"}],
                        "stream": True,
                    },
                ) as resp:
                    assert resp.status_code == 200
                    assert resp.headers["content-type"].startswith("text/event-stream")
                    assert resp.headers["x-accel-buffering"] == "no"
                    assert resp.headers["x-gateway-mode"] == "stream"
                    lines = [line async for line in resp.aiter_lines() if line]

    assert len(lines) == 3
    first_event = json.loads(lines[0].removeprefix("data: "))
    second_event = json.loads(lines[1].removeprefix("data: "))
    assert first_event["choices"][0]["delta"]["content"] == "你好"
    assert second_event["choices"][0]["delta"]["content"] == "，世界！"
    assert lines[2] == "data: [DONE]"
    assert stream_obj.closed is True


async def test_auth_header_fallback_to_client_token() -> None:
    seen_auth: list[str | None] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("authorization"))
        return httpx.Response(status_code=200, json={"id": "ok", "choices": []})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(app_settings=_make_settings(upstream_api_key=""), http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": "Bearer sk-client-supplied"},
                    json={"model": "qwen-plus", "messages": [{"role": "user", "content": "ping"}]},
                )

    assert resp.status_code == 200
    assert seen_auth == ["Bearer sk-client-supplied"]


@pytest.mark.parametrize(
    ("is_stream", "upstream_status"),
    [
        (False, 401),
        (True, 429),
    ],
)
async def test_upstream_error_status_propagated(is_stream: bool, upstream_status: int) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            status_code=upstream_status,
            json={"error": {"message": "upstream failure", "type": "api_error"}},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(app_settings=_make_settings(), http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/v1/chat/completions",
                    json={
                        "model": "deepseek-chat",
                        "messages": [{"role": "user", "content": "test"}],
                        "stream": is_stream,
                    },
                )

    assert resp.status_code == upstream_status
    assert resp.json()["error"]["message"] == "upstream failure"


@pytest.mark.parametrize(
    ("exc_cls", "expected_status"),
    [
        (httpx.ReadTimeout, 504),
        (httpx.ConnectError, 502),
    ],
)
async def test_upstream_network_and_timeout_errors(
    exc_cls: type[httpx.HTTPError],
    expected_status: int,
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        raise exc_cls("simulated error", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(app_settings=_make_settings(), http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/v1/chat/completions",
                    json={
                        "model": "deepseek-chat",
                        "messages": [{"role": "user", "content": "test"}],
                        "stream": True,
                    },
                )

    assert resp.status_code == expected_status
    assert "error" in resp.json()


@pytest.mark.parametrize(
    "raw_payload",
    [
        b"",
        b"{not-valid-json",
        json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode(),
        json.dumps({"model": "deepseek-chat", "messages": []}).encode(),
    ],
)
async def test_invalid_request_body_returns_400(raw_payload: bytes) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Upstream should not be called: {request.url}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(app_settings=_make_settings(), http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/v1/chat/completions",
                    content=raw_payload,
                    headers={"Content-Type": "application/json"},
                )

    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "invalid_request"
