"""Phase 4 tests: streaming sliding-window PII redaction & Presidio NER integration."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator, Sequence
from pathlib import Path

import httpx
import pytest
import yaml

from gateway.config import GatewaySettings
from gateway.main import create_app
from guard_core.pii_masker import (
    EntitySpan,
    PresidioUnavailableError,
    StreamingPIIMasker,
    is_valid_cn_id,
)
from guard_core.rule_loader import RuleLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = PROJECT_ROOT / "config" / "rules.yaml"

# Valid ISO 7064 (GB 11643-1999) test ID numbers (synthetic / standard examples)
VALID_CN_ID_X = "11010519491231002X"
VALID_CN_ID_NUM = "110105199001010010"
INVALID_CN_ID_BAD_CHECKSUM = "110105194912310029"
INVALID_CN_ID_BAD_DATE = "110105199002300015"


class _AsyncSSEStream(httpx.AsyncByteStream):
    """Helper async byte stream emitting SSE chunks incrementally."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


class _StubPresidioBackend:
    """Deterministic zero-dependency PresidioBackend double for CI/unit tests."""

    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self.calls: int = 0
        self._mapping = mapping or {
            "John Smith": "PERSON",
            "Acme Corporation": "ORGANIZATION",
        }

    def analyze(
        self,
        text: str,
        *,
        entities: Sequence[str],
        score_threshold: float,
    ) -> list[EntitySpan]:
        _ = score_threshold
        self.calls += 1
        allowed = set(entities)
        spans: list[EntitySpan] = []
        for phrase, entity_type in self._mapping.items():
            if entity_type not in allowed:
                continue
            start = 0
            while True:
                idx = text.find(phrase, start)
                if idx == -1:
                    break
                spans.append(
                    EntitySpan(
                        start=idx,
                        end=idx + len(phrase),
                        rule_id=f"PRESIDIO-{entity_type}",
                        entity_type=entity_type,
                        score=0.92,
                    )
                )
                start = idx + len(phrase)
        return spans


class _UnavailablePresidioBackend:
    def analyze(
        self,
        text: str,
        *,
        entities: Sequence[str],
        score_threshold: float,
    ) -> list[EntitySpan]:
        _ = (text, entities, score_threshold)
        raise PresidioUnavailableError("presidio-analyzer not installed")


def _sse_chunk(
    content: str | None = None,
    *,
    role: str | None = None,
    finish_reason: str | None = None,
) -> bytes:
    delta: dict[str, str] = {}
    if role is not None:
        delta["role"] = role
    if content is not None:
        delta["content"] = content
    payload = {
        "id": "chatcmpl-pii-s1",
        "object": "chat.completion.chunk",
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
    }
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode()


def _make_settings(
    rules_path: Path = RULES_FILE,
    *,
    enable_pii: bool = True,
    enable_presidio: bool = False,
) -> GatewaySettings:
    return GatewaySettings(
        upstream_base_url="https://mock-upstream.example/v1",
        upstream_api_key="sk-gateway-test-key",
        rules_file_path=str(rules_path),
        enable_pii_masking=enable_pii,
        enable_presidio=enable_presidio,
        rules_reload_interval_seconds=0.0,
    )


# ---------------------------------------------------------------------------
# Unit tests: CN ID Checksum & High-Precision Batch PII Redaction
# ---------------------------------------------------------------------------


def test_cn_id_iso_7064_checksum_validation() -> None:
    assert is_valid_cn_id(VALID_CN_ID_X) is True
    assert is_valid_cn_id(VALID_CN_ID_X.lower()) is True
    assert is_valid_cn_id(VALID_CN_ID_NUM) is True
    assert is_valid_cn_id(INVALID_CN_ID_BAD_CHECKSUM) is False
    assert is_valid_cn_id(INVALID_CN_ID_BAD_DATE) is False
    assert is_valid_cn_id("010105199001010010") is False
    assert is_valid_cn_id("123456") is False


def test_batch_mask_text_redacts_all_pii_types_without_false_positives() -> None:
    loader = RuleLoader(RULES_FILE)
    masker = StreamingPIIMasker(rule_loader=loader)

    sample = (
        f"身份证：{VALID_CN_ID_X}，合法订单号：{INVALID_CN_ID_BAD_CHECKSUM}，"
        "手机：+86 13812345678，邮箱：alice.sec@example.org，"
        "OpenAI Key：sk-proj-AbCdEf1234567890GhIjKlMnOp，"
        "GitHub Token：ghp_1234567890abcdefghij123456，"
        "AWS Key：AKIAIOSFODNN7EXAMPLE。"
    )
    res = masker.mask_text(sample)

    assert res.redacted_count == 6
    assert set(res.matched_rule_ids) == {"PII-001", "PII-002", "PII-003", "PII-004"}
    assert VALID_CN_ID_X not in res.text
    assert "13812345678" not in res.text
    assert "alice.sec@example.org" not in res.text
    assert "sk-proj-AbCdEf1234567890GhIjKlMnOp" not in res.text
    assert "ghp_1234567890abcdefghij123456" not in res.text
    assert "AKIAIOSFODNN7EXAMPLE" not in res.text
    # Non-checksum 18-digit order number must remain intact
    assert INVALID_CN_ID_BAD_CHECKSUM in res.text


# ---------------------------------------------------------------------------
# Unit tests: Sliding-Window Text Stream Redaction Across Arbitrary Splits
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("chunks", "expected_output", "expected_rule"),
    [
        (
            ["联系手机：", "138", "1234", "5678", "，请查收。"],
            "联系手机：[REDACTED]，请查收。",
            "PII-002",
        ),
        (
            ["国际号码 +", "86 139", "0013", "8000！"],
            "国际号码 [REDACTED]！",
            "PII-002",
        ),
        (
            ["ID=", "110", "105", "194", "912", "310", "02X", " 完成"],
            "ID=[REDACTED] 完成",
            "PII-001",
        ),
        (
            ["Key: sk-", "proj-", "AbCdEf", "123456", "7890Gh", "IjKlMn", "OpQrSt."],
            "Key: [REDACTED].",
            "PII-004",
        ),
        (
            ["Email is alice", ".wang", "@corp", ".example", ".com, thanks."],
            "Email is [REDACTED], thanks.",
            "PII-003",
        ),
    ],
)
def test_sliding_window_stream_masks_cross_chunk_pii(
    chunks: list[str],
    expected_output: str,
    expected_rule: str,
) -> None:
    loader = RuleLoader(RULES_FILE)
    masker = StreamingPIIMasker(rule_loader=loader, window_chunks=4)
    session = masker.create_stream_session()

    pieces = [session.feed(c) for c in chunks]
    pieces.append(session.flush())
    combined = "".join(pieces)

    assert combined == expected_output
    assert session.total_redacted == 1
    assert expected_rule in session.matched_rule_ids


def test_sliding_window_keeps_normal_text_and_invalid_id_intact() -> None:
    loader = RuleLoader(RULES_FILE)
    masker = StreamingPIIMasker(rule_loader=loader)
    session = masker.create_stream_session()

    chunks = ["订单编号：", "110105", "194912", "310029", "，状态：已发货。"]
    emitted = "".join(session.feed(c) for c in chunks) + session.flush()

    assert emitted == f"订单编号：{INVALID_CN_ID_BAD_CHECKSUM}，状态：已发货。"
    assert session.total_redacted == 0


# ---------------------------------------------------------------------------
# Unit tests: Presidio NER Integration, Graceful Degradation & Hot-Reload
# ---------------------------------------------------------------------------


def test_presidio_ner_combines_with_regex_in_non_streaming_mode() -> None:
    loader = RuleLoader(RULES_FILE)
    backend = _StubPresidioBackend()
    masker = StreamingPIIMasker(
        rule_loader=loader,
        enable_presidio=True,
        presidio_backend=backend,
    )

    text = "Contact John Smith at Acme Corporation via john@acme.example for details."
    # Streaming path (use_presidio=False) only masks email via regex
    regex_only = masker.mask_text(text, use_presidio=False)
    assert "John Smith" in regex_only.text
    assert "john@acme.example" not in regex_only.text
    assert backend.calls == 0

    # Non-streaming path (use_presidio=True) masks regex + Presidio PERSON & ORGANIZATION
    full_res = masker.mask_text(text, use_presidio=True)
    assert full_res.text == "Contact [REDACTED] at [REDACTED] via [REDACTED] for details."
    assert full_res.redacted_count == 3
    assert set(full_res.matched_rule_ids) == {"PII-003", "PRESIDIO-PERSON", "PRESIDIO-ORGANIZATION"}
    assert backend.calls == 1


def test_presidio_graceful_degradation_when_package_missing() -> None:
    loader = RuleLoader(RULES_FILE)
    masker = StreamingPIIMasker(
        rule_loader=loader,
        enable_presidio=True,
        presidio_backend=_UnavailablePresidioBackend(),
    )

    res = masker.mask_text("John Smith's phone is 13812345678.", use_presidio=True)
    assert "13812345678" not in res.text
    assert "[REDACTED]" in res.text
    assert res.matched_rule_ids == ["PII-002"]


def test_pii_placeholder_updates_after_rules_hot_reload(tmp_path: Path) -> None:
    rules_copy = tmp_path / "rules.yaml"
    rules_copy.write_text(RULES_FILE.read_text(encoding="utf-8"), encoding="utf-8")

    loader = RuleLoader(rules_copy)
    masker = StreamingPIIMasker(rule_loader=loader)
    assert masker.mask_text("手机 13812345678").text == "手机 [REDACTED]"

    raw = yaml.safe_load(rules_copy.read_text(encoding="utf-8"))
    raw["defaults"]["redaction_placeholder"] = "***MASKED***"
    rules_copy.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    new_mtime = os.path.getmtime(rules_copy) + 2.0
    os.utime(rules_copy, (new_mtime, new_mtime))
    assert loader.reload_if_changed() is True

    assert masker.mask_text("手机 13812345678").text == "手机 ***MASKED***"


# ---------------------------------------------------------------------------
# End-to-End Gateway Integration: Ingress, Non-Stream Egress, SSE Stream Egress
# ---------------------------------------------------------------------------


async def test_gateway_masks_ingress_and_non_streaming_egress_with_presidio() -> None:
    seen_upstream_body: dict[str, object] = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        seen_upstream_body.update(json.loads(request.content))
        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-pii-001",
                "object": "chat.completion",
                "model": "deepseek-chat",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": (
                                f"Account owner John Smith at Acme Corporation has ID {VALID_CN_ID_NUM} "
                                "and token ghp_1234567890abcdefghij123456."
                            ),
                        },
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    presidio = _StubPresidioBackend()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(
            app_settings=_make_settings(enable_presidio=True),
            http_client=upstream_client,
            presidio_backend=presidio,
        )
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/v1/chat/completions",
                    json={
                        "model": "deepseek-chat",
                        "stream": False,
                        "messages": [
                            {
                                "role": "user",
                                "content": [
                                    {
                                        "type": "text",
                                        "text": (
                                            "请帮我检查我的手机号 13812345678 和 "
                                            "Key sk-proj-AbCdEf1234567890GhIjKlMnOp。"
                                        ),
                                    }
                                ],
                            }
                        ],
                    },
                )

    # 1. Upstream NEVER saw raw input PII
    forwarded_messages = seen_upstream_body["messages"]
    assert isinstance(forwarded_messages, list)
    forwarded_text = forwarded_messages[0]["content"][0]["text"]
    assert "13812345678" not in forwarded_text
    assert "sk-proj-AbCdEf1234567890GhIjKlMnOp" not in forwarded_text
    assert forwarded_text.count("[REDACTED]") == 2

    # 2. Client received redacted non-streaming output (regex + Presidio)
    assert resp.status_code == 200
    assert resp.headers["x-gateway-pii-input-redacted"] == "2"
    assert resp.headers["x-gateway-pii-output-redacted"] == "4"
    out_content = resp.json()["choices"][0]["message"]["content"]
    assert out_content == (
        "Account owner [REDACTED] at [REDACTED] has ID [REDACTED] and token [REDACTED]."
    )


async def test_gateway_sse_stream_masks_split_pii_and_preserves_envelope() -> None:
    sse_chunks = [
        _sse_chunk("客服电话：", role="assistant"),
        _sse_chunk("138"),
        _sse_chunk("1234"),
        _sse_chunk("5678"),
        _sse_chunk("，身份证："),
        _sse_chunk("110105"),
        _sse_chunk("19491231"),
        _sse_chunk("002X"),
        _sse_chunk("，密钥 sk-proj-"),
        _sse_chunk("AbCdEf1234567890"),
        _sse_chunk("GhIjKlMnOp。"),
        _sse_chunk(finish_reason="stop"),
        b"data: [DONE]\n\n",
    ]
    stream_obj = _AsyncSSEStream(sse_chunks)

    async def handler(request: httpx.Request) -> httpx.Response:
        _ = request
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
                        "messages": [{"role": "user", "content": "请给我联系方式"}],
                        "stream": True,
                    },
                ) as resp:
                    assert resp.status_code == 200
                    assert resp.headers["content-type"].startswith("text/event-stream")
                    lines = [line async for line in resp.aiter_lines() if line]

    assert lines[-1] == "data: [DONE]"
    events = [json.loads(line.removeprefix("data: ")) for line in lines[:-1]]
    assert events[0]["choices"][0]["delta"].get("role") == "assistant"
    assert events[-1]["choices"][0]["finish_reason"] == "stop"

    full_text = "".join(ev["choices"][0]["delta"].get("content", "") for ev in events)
    assert full_text == "客服电话：[REDACTED]，身份证：[REDACTED]，密钥 [REDACTED]。"
    assert "138" not in full_text
    assert "110105" not in full_text
    assert "sk-proj-" not in full_text
    assert stream_obj.closed is True


async def test_gateway_sse_stream_flushes_buffered_tail_without_done_marker() -> None:
    sse_chunks = [
        _sse_chunk("请记住邮箱 alice", role="assistant"),
        _sse_chunk("@corp.example.com"),
    ]
    stream_obj = _AsyncSSEStream(sse_chunks)

    async def handler(request: httpx.Request) -> httpx.Response:
        _ = request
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
                        "messages": [{"role": "user", "content": "给我邮箱"}],
                        "stream": True,
                    },
                ) as resp:
                    lines = [line async for line in resp.aiter_lines() if line]

    events = [json.loads(line.removeprefix("data: ")) for line in lines]
    full_text = "".join(ev["choices"][0]["delta"].get("content", "") for ev in events)
    assert full_text == "请记住邮箱 [REDACTED]"
    assert stream_obj.closed is True
