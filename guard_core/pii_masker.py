"""Real-time streaming & batch PII redaction engine (Phase 4).

Capabilities:
- High-precision regex redaction driven by hot-reloaded ``config/rules.yaml`` ``pii_rules``:
  - CN Resident ID (18-digit) with ISO 7064 (GB 11643-1999) MOD 11-2 checksum & birth-date check
  - CN Mobile phone numbers (with optional +86 / 86 prefix)
  - Email addresses
  - Common API keys & tokens (OpenAI/DeepSeek/Anthropic ``sk-``, GitHub ``ghp_``, AWS ``AKIA``)
- Dynamic tail-holdback sliding-window SSE stream redactor (``SSEStreamPIISession``) that
  prevents cross-chunk PII leakage (e.g., ``138`` + ``1234`` + ``5678``) while preserving
  low-latency typewriter delivery for normal text and keeping SSE JSON metadata intact.
- Optional lazy-loaded Microsoft Presidio backend (``PresidioBackend``) for English
  ``PERSON`` / ``ORGANIZATION`` NER redaction in non-streaming mode, with graceful degradation.
"""

from __future__ import annotations

import asyncio
import copy
import datetime
import json
import logging
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from guard_core.rule_loader import RuleLoader, RuleSet, SecurityRule

logger = logging.getLogger(__name__)

# GB 11643-1999 / ISO 7064 MOD 11-2 weights & check digits for 18-digit CN ID
_CN_ID_WEIGHTS: tuple[int, ...] = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_CN_ID_CHECK_CODES: str = "10X98765432"

# Tail pattern matching characters that could be the unfinished prefix of a CN ID,
# CN phone (+86 ...), Email (local@domain), or API key (sk-..., ghp_..., AKIA...).
_POTENTIAL_PII_TAIL_RE = re.compile(
    r"(?:\+?86[- ]?)?[A-Za-z0-9][A-Za-z0-9._%+\-@]*$|\+86[- ]?$|\+$"
)

_DEFAULT_MAX_HOLDBACK_CHARS = 128


class PresidioUnavailableError(RuntimeError):
    """Raised when optional ``presidio-analyzer`` dependencies or NLP models are missing."""


@dataclass(frozen=True)
class EntitySpan:
    """A single detected PII span inside a text string."""

    start: int
    end: int
    rule_id: str
    entity_type: str
    score: float = 1.0


class PresidioBackend(Protocol):
    """Pluggable NER backend protocol for non-streaming Presidio integration."""

    def analyze(
        self,
        text: str,
        *,
        entities: Sequence[str],
        score_threshold: float,
    ) -> list[EntitySpan]:
        """Return detected entity spans for ``text``."""
        ...


class MicrosoftPresidioBackend:
    """Lazy-loading Microsoft Presidio ``AnalyzerEngine`` wrapper."""

    def __init__(self, language: str = "en") -> None:
        self.language = language
        self._analyzer: Any = None
        self._lock = threading.Lock()

    def _get_analyzer(self) -> Any:
        if self._analyzer is not None:
            return self._analyzer
        with self._lock:
            if self._analyzer is not None:
                return self._analyzer
            try:
                from presidio_analyzer import AnalyzerEngine  # type: ignore[import-not-found]
                from presidio_analyzer.nlp_engine import (  # type: ignore[import-not-found]
                    NlpEngineProvider,
                )
            except ImportError as exc:
                raise PresidioUnavailableError(
                    "presidio-analyzer is not installed. "
                    "Install optional ML dependencies with: pip install -e '.[ml]'"
                ) from exc

            try:
                import spacy.util  # type: ignore[import-not-found]

                selected_model: str | None = None
                for candidate_model in ("en_core_web_lg", "en_core_web_md", "en_core_web_sm"):
                    if spacy.util.is_package(candidate_model):
                        selected_model = candidate_model
                        break

                if selected_model is not None:
                    provider = NlpEngineProvider(
                        nlp_configuration={
                            "nlp_engine_name": "spacy",
                            "models": [{"lang_code": self.language, "model_name": selected_model}],
                        }
                    )
                    self._analyzer = AnalyzerEngine(nlp_engine=provider.create_engine())
                else:
                    self._analyzer = AnalyzerEngine()
            except Exception as exc:
                raise PresidioUnavailableError(
                    f"Failed to initialize Presidio AnalyzerEngine: {exc}"
                ) from exc
            return self._analyzer

    def analyze(
        self,
        text: str,
        *,
        entities: Sequence[str],
        score_threshold: float,
    ) -> list[EntitySpan]:
        if not text or not entities:
            return []
        analyzer = self._get_analyzer()
        results = analyzer.analyze(
            text=text,
            entities=list(entities),
            language=self.language,
            score_threshold=score_threshold,
        )
        spans: list[EntitySpan] = []
        for item in results:
            entity_type = str(getattr(item, "entity_type", "UNKNOWN"))
            spans.append(
                EntitySpan(
                    start=int(item.start),
                    end=int(item.end),
                    rule_id=f"PRESIDIO-{entity_type}",
                    entity_type=entity_type,
                    score=float(getattr(item, "score", 1.0)),
                )
            )
        return spans


def is_valid_cn_id(id_number: str) -> bool:
    """Validate an 18-digit Chinese Resident Identity Card number (ISO 7064 MOD 11-2)."""
    if len(id_number) != 18:
        return False
    if not id_number[:17].isdigit():
        return False
    if id_number[0] == "0":
        return False

    # Validate birth date portion YYYYMMDD
    try:
        year = int(id_number[6:10])
        month = int(id_number[10:12])
        day = int(id_number[12:14])
        if year < 1900 or year > 2099:
            return False
        datetime.date(year, month, day)
    except ValueError:
        return False

    checksum = sum(int(d) * w for d, w in zip(id_number[:17], _CN_ID_WEIGHTS, strict=True))
    expected_check = _CN_ID_CHECK_CODES[checksum % 11]
    return id_number[17].upper() == expected_check


@dataclass
class PIIMaskResult:
    text: str
    redacted_count: int = 0
    matched_rule_ids: list[str] = field(default_factory=list)
    matched_entities: list[str] = field(default_factory=list)


def _merge_and_apply_spans(
    text: str,
    spans: list[EntitySpan],
    placeholder: str,
) -> PIIMaskResult:
    if not spans:
        return PIIMaskResult(text=text)

    # Sort by start ascending, then longer spans first
    ordered = sorted(spans, key=lambda s: (s.start, -(s.end - s.start)))

    merged_ranges: list[tuple[int, int]] = []
    rule_ids: list[str] = []
    entities: list[str] = []

    for span in ordered:
        if span.start < 0 or span.end <= span.start or span.end > len(text):
            continue
        if span.rule_id not in rule_ids:
            rule_ids.append(span.rule_id)
        if span.entity_type not in entities:
            entities.append(span.entity_type)

        if not merged_ranges:
            merged_ranges.append((span.start, span.end))
        else:
            prev_start, prev_end = merged_ranges[-1]
            if span.start <= prev_end:
                merged_ranges[-1] = (prev_start, max(prev_end, span.end))
            else:
                merged_ranges.append((span.start, span.end))

    if not merged_ranges:
        return PIIMaskResult(text=text)

    parts: list[str] = []
    cursor = 0
    for start, end in merged_ranges:
        parts.append(text[cursor:start])
        parts.append(placeholder)
        cursor = end
    parts.append(text[cursor:])

    return PIIMaskResult(
        text="".join(parts),
        redacted_count=len(merged_ranges),
        matched_rule_ids=rule_ids,
        matched_entities=entities,
    )


def _compute_safe_emit_cutoff(buffer: str, max_holdback_chars: int) -> int:
    """Return index up to which ``buffer`` can be safely masked & emitted mid-stream.

    Holds back only a trailing unfinished ASCII token / ``+86`` prefix that could
    grow into a phone number, CN ID, email, or API key in subsequent SSE chunks.
    Normal CJK text and completed sentences flush with zero delay.
    """
    if not buffer:
        return 0

    match = _POTENTIAL_PII_TAIL_RE.search(buffer)
    if match is None:
        return len(buffer)

    tail_start = match.start()
    tail_len = len(buffer) - tail_start
    if tail_len > max_holdback_chars:
        return len(buffer) - max_holdback_chars
    return tail_start


class StreamingPIIMasker:
    """Batch & SSE streaming PII redaction engine powered by hot-reloaded rules."""

    def __init__(
        self,
        rule_loader: RuleLoader | None = None,
        *,
        window_chunks: int = 4,
        max_holdback_chars: int = _DEFAULT_MAX_HOLDBACK_CHARS,
        placeholder: str = "[REDACTED]",
        enable_presidio: bool = False,
        presidio_backend: PresidioBackend | None = None,
        presidio_entities: Sequence[str] = ("PERSON", "ORGANIZATION"),
        presidio_score_threshold: float = 0.65,
    ) -> None:
        self._rule_loader = rule_loader
        self.window_chunks = max(1, int(window_chunks))
        self.max_holdback_chars = max(32, int(max_holdback_chars))
        self.placeholder = placeholder
        self._enable_presidio = enable_presidio
        self._presidio_backend: PresidioBackend | None = presidio_backend
        self._presidio_entities = tuple(e.strip().upper() for e in presidio_entities if e.strip())
        self._presidio_score_threshold = float(presidio_score_threshold)
        self._presidio_unavailable_warned = False

    @property
    def presidio_enabled(self) -> bool:
        return self._enable_presidio

    def _get_ruleset(self) -> RuleSet | None:
        if self._rule_loader is None:
            return None
        return self._rule_loader.ruleset

    def _effective_placeholder(self, ruleset: RuleSet | None) -> str:
        if ruleset is not None and ruleset.defaults.redaction_placeholder:
            return ruleset.defaults.redaction_placeholder
        return self.placeholder

    def _get_presidio_backend(self) -> PresidioBackend:
        if self._presidio_backend is None:
            self._presidio_backend = MicrosoftPresidioBackend()
        return self._presidio_backend

    @staticmethod
    def _collect_regex_spans(text: str, rules: list[SecurityRule]) -> list[EntitySpan]:
        spans: list[EntitySpan] = []
        for rule in rules:
            if not rule.enabled or rule.action != "mask":
                continue
            is_cn_id_rule = rule.id == "PII-001" or rule.category == "pii_cn_id"

            if rule.match_type == "regex":
                for pattern in rule.compiled_regexes:
                    for match in pattern.finditer(text):
                        matched_text = match.group(0)
                        if is_cn_id_rule and not is_valid_cn_id(matched_text):
                            continue
                        spans.append(
                            EntitySpan(
                                start=match.start(),
                                end=match.end(),
                                rule_id=rule.id,
                                entity_type=rule.category,
                            )
                        )
            else:
                lowered = text.lower()
                for kw in rule.normalized_keywords:
                    start = 0
                    while True:
                        idx = lowered.find(kw, start)
                        if idx == -1:
                            break
                        spans.append(
                            EntitySpan(
                                start=idx,
                                end=idx + len(kw),
                                rule_id=rule.id,
                                entity_type=rule.category,
                            )
                        )
                        start = idx + len(kw)
        return spans

    def _collect_presidio_spans(self, text: str) -> list[EntitySpan]:
        if not self._enable_presidio or not self._presidio_entities or not text.strip():
            return []
        try:
            backend = self._get_presidio_backend()
            return backend.analyze(
                text,
                entities=self._presidio_entities,
                score_threshold=self._presidio_score_threshold,
            )
        except PresidioUnavailableError as exc:
            if not self._presidio_unavailable_warned:
                self._presidio_unavailable_warned = True
                logger.warning("Presidio NER redaction skipped: %s", exc)
            return []
        except Exception as exc:
            logger.warning("Presidio NER analysis failed: %s", exc)
            return []

    def mask_text(self, text: str, *, use_presidio: bool = False) -> PIIMaskResult:
        """Mask PII in ``text`` using regex rules and optional Presidio NER."""
        if not text:
            return PIIMaskResult(text=text)

        ruleset = self._get_ruleset()
        placeholder = self._effective_placeholder(ruleset)
        pii_rules = ruleset.pii_rules if ruleset is not None else []

        spans = self._collect_regex_spans(text, pii_rules)
        if use_presidio:
            spans.extend(self._collect_presidio_spans(text))

        return _merge_and_apply_spans(text, spans, placeholder)

    def mask_chat_payload(
        self,
        payload: dict[str, Any],
        *,
        use_presidio: bool = False,
    ) -> tuple[dict[str, Any], PIIMaskResult]:
        """Return a sanitized copy of an OpenAI request payload (input-side PII masking)."""
        messages = payload.get("messages")
        if not isinstance(messages, list):
            return payload, PIIMaskResult(text="")

        total_redacted = 0
        rule_ids: list[str] = []
        entities: list[str] = []
        sanitized: dict[str, Any] | None = None

        def _record(res: PIIMaskResult) -> None:
            nonlocal total_redacted
            total_redacted += res.redacted_count
            for rid in res.matched_rule_ids:
                if rid not in rule_ids:
                    rule_ids.append(rid)
            for ent in res.matched_entities:
                if ent not in entities:
                    entities.append(ent)

        for idx, msg in enumerate(messages):
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str) and content:
                res = self.mask_text(content, use_presidio=use_presidio)
                if res.redacted_count > 0:
                    if sanitized is None:
                        sanitized = copy.deepcopy(payload)
                    sanitized["messages"][idx]["content"] = res.text
                    _record(res)
            elif isinstance(content, list):
                for part_idx, part in enumerate(content):
                    if not isinstance(part, dict):
                        continue
                    for key in ("text", "input_text"):
                        val = part.get(key)
                        if isinstance(val, str) and val:
                            res = self.mask_text(val, use_presidio=use_presidio)
                            if res.redacted_count > 0:
                                if sanitized is None:
                                    sanitized = copy.deepcopy(payload)
                                sanitized["messages"][idx]["content"][part_idx][key] = res.text
                                _record(res)

        summary = PIIMaskResult(
            text="",
            redacted_count=total_redacted,
            matched_rule_ids=rule_ids,
            matched_entities=entities,
        )
        return (sanitized if sanitized is not None else payload), summary

    def mask_response_payload(
        self,
        response_data: dict[str, Any],
        *,
        use_presidio: bool = True,
    ) -> tuple[dict[str, Any], PIIMaskResult]:
        """Sanitize non-streaming OpenAI chat completion JSON (output-side PII + Presidio)."""
        choices = response_data.get("choices")
        if not isinstance(choices, list):
            return response_data, PIIMaskResult(text="")

        total_redacted = 0
        rule_ids: list[str] = []
        entities: list[str] = []
        sanitized: dict[str, Any] | None = None

        def _record(res: PIIMaskResult) -> None:
            nonlocal total_redacted
            total_redacted += res.redacted_count
            for rid in res.matched_rule_ids:
                if rid not in rule_ids:
                    rule_ids.append(rid)
            for ent in res.matched_entities:
                if ent not in entities:
                    entities.append(ent)

        for idx, choice in enumerate(choices):
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue
            for field_name in ("content", "reasoning_content"):
                val = message.get(field_name)
                if isinstance(val, str) and val:
                    res = self.mask_text(val, use_presidio=use_presidio)
                    if res.redacted_count > 0:
                        if sanitized is None:
                            sanitized = copy.deepcopy(response_data)
                        sanitized["choices"][idx]["message"][field_name] = res.text
                        _record(res)

        summary = PIIMaskResult(
            text="",
            redacted_count=total_redacted,
            matched_rule_ids=rule_ids,
            matched_entities=entities,
        )
        return (sanitized if sanitized is not None else response_data), summary

    async def amask_response_payload(
        self,
        response_data: dict[str, Any],
        *,
        use_presidio: bool = True,
    ) -> tuple[dict[str, Any], PIIMaskResult]:
        """Async wrapper that offloads Presidio NER inference to a worker thread."""
        if use_presidio and self._enable_presidio:
            return await asyncio.to_thread(
                self.mask_response_payload,
                response_data,
                use_presidio=True,
            )
        return self.mask_response_payload(response_data, use_presidio=False)

    def create_stream_session(self) -> TextStreamPIISession:
        """Create a stateful sliding-window masker for raw streaming text chunks."""
        return TextStreamPIISession(self)

    def create_sse_session(self) -> SSEStreamPIISession:
        """Create a stateful OpenAI SSE stream masker preserving JSON frame envelopes."""
        return SSEStreamPIISession(self)


class TextStreamPIISession:
    """Sliding-window text stream redactor preventing cross-chunk PII truncation."""

    def __init__(self, masker: StreamingPIIMasker) -> None:
        self._masker = masker
        self._buffer: str = ""
        self._held_chunks: int = 0
        self.total_redacted: int = 0
        self.matched_rule_ids: list[str] = []
        self.matched_entities: list[str] = []

    def _record(self, res: PIIMaskResult) -> None:
        self.total_redacted += res.redacted_count
        for rid in res.matched_rule_ids:
            if rid not in self.matched_rule_ids:
                self.matched_rule_ids.append(rid)
        for ent in res.matched_entities:
            if ent not in self.matched_entities:
                self.matched_entities.append(ent)

    def feed(self, chunk: str) -> str:
        """Push one incoming text chunk and return the safely redacted prefix ready to emit."""
        if not chunk:
            return ""

        self._buffer += chunk
        cutoff = _compute_safe_emit_cutoff(self._buffer, self._masker.max_holdback_chars)

        if cutoff <= 0:
            self._held_chunks += 1
            return ""

        safe_prefix = self._buffer[:cutoff]
        self._buffer = self._buffer[cutoff:]
        self._held_chunks = 1 if self._buffer else 0

        res = self._masker.mask_text(safe_prefix, use_presidio=False)
        self._record(res)
        return res.text

    def flush(self) -> str:
        """Finalize the stream, redacting and returning any remaining buffered text."""
        if not self._buffer:
            return ""
        remaining = self._buffer
        self._buffer = ""
        self._held_chunks = 0

        res = self._masker.mask_text(remaining, use_presidio=False)
        self._record(res)
        return res.text


class SSEStreamPIISession:
    """Line-oriented OpenAI SSE redactor for ``delta.content`` & ``delta.reasoning_content``."""

    _STREAM_TEXT_FIELDS: tuple[str, ...] = ("reasoning_content", "content")

    def __init__(self, masker: StreamingPIIMasker) -> None:
        self._masker = masker
        self._field_sessions: dict[tuple[int, str], TextStreamPIISession] = {}
        self._last_template: dict[int, dict[str, Any]] = {}
        self._pending_role: dict[int, str] = {}

    @property
    def total_redacted(self) -> int:
        return sum(s.total_redacted for s in self._field_sessions.values())

    @property
    def matched_rule_ids(self) -> list[str]:
        ids: list[str] = []
        for session in self._field_sessions.values():
            for rid in session.matched_rule_ids:
                if rid not in ids:
                    ids.append(rid)
        return ids

    def _get_field_session(self, choice_index: int, field_name: str) -> TextStreamPIISession:
        key = (choice_index, field_name)
        session = self._field_sessions.get(key)
        if session is None:
            session = self._masker.create_stream_session()
            self._field_sessions[key] = session
        return session

    def _build_sse_frame(
        self,
        template: dict[str, Any],
        choice_index: int,
        field_values: dict[str, str],
        *,
        extra_delta: dict[str, Any] | None = None,
        finish_reason: Any = None,
    ) -> str:
        frame = copy.deepcopy(template)
        delta: dict[str, Any] = {}
        pending_role = self._pending_role.pop(choice_index, None)
        if pending_role is not None:
            delta["role"] = pending_role
        if extra_delta:
            delta.update(extra_delta)
        for fname in self._STREAM_TEXT_FIELDS:
            val = field_values.get(fname)
            if val:
                delta[fname] = val

        frame["choices"] = [
            {
                "index": choice_index,
                "delta": delta,
                "finish_reason": finish_reason,
            }
        ]
        return f"data: {json.dumps(frame, ensure_ascii=False, separators=(',', ':'))}"

    def _flush_choice_fields(
        self,
        choice_index: int,
        *,
        fields: tuple[str, ...] = _STREAM_TEXT_FIELDS,
    ) -> list[str]:
        emitted: list[str] = []
        template = self._last_template.get(choice_index, {"object": "chat.completion.chunk"})
        for fname in fields:
            session = self._field_sessions.get((choice_index, fname))
            if session is None:
                continue
            remaining = session.flush()
            if remaining:
                emitted.append(self._build_sse_frame(template, choice_index, {fname: remaining}))
        return emitted

    def flush_all(self) -> list[str]:
        """Flush any buffered text across all choices and stream fields as SSE lines."""
        choice_indices = sorted({idx for idx, _ in self._field_sessions})
        emitted: list[str] = []
        for choice_index in choice_indices:
            emitted.extend(self._flush_choice_fields(choice_index))
        return emitted

    def process_line(self, line: str) -> list[str]:
        """Process a single SSE line (without trailing ``\\n``) and return lines to emit."""
        if not line.startswith("data:"):
            return [line]

        raw_data = line[5:].strip()
        if raw_data == "[DONE]":
            flushed = self.flush_all()
            if flushed:
                out: list[str] = []
                for frame in flushed:
                    out.append(frame)
                    out.append("")
                out.append(line)
                return out
            return [line]

        try:
            event = json.loads(raw_data)
        except json.JSONDecodeError:
            return [line]

        if not isinstance(event, dict):
            return [line]

        choices = event.get("choices")
        if not isinstance(choices, list) or len(choices) != 1:
            return [line]

        choice = choices[0]
        if not isinstance(choice, dict):
            return [line]

        delta = choice.get("delta")
        if not isinstance(delta, dict):
            return [line]

        choice_index = int(choice.get("index", 0))
        finish_reason = choice.get("finish_reason")

        # Keep template envelope (id, object, created, model, system_fingerprint, etc.)
        template = {k: v for k, v in event.items() if k != "choices"}
        self._last_template[choice_index] = template

        active_inputs: dict[str, str] = {}
        for fname in self._STREAM_TEXT_FIELDS:
            raw_val = delta.get(fname)
            if isinstance(raw_val, str) and raw_val != "":
                active_inputs[fname] = raw_val

        # If this chunk has no streamable text (e.g., role-only, tool_calls, finish_reason)
        if not active_inputs:
            if finish_reason is not None:
                flushed_frames = self._flush_choice_fields(choice_index)
                if flushed_frames:
                    out_lines: list[str] = []
                    for frame in flushed_frames:
                        out_lines.append(frame)
                        out_lines.append("")
                    out_lines.append(line)
                    return out_lines
            return [line]

        out_frames: list[str] = []
        # When transitioning from reasoning_content to content, flush buffered reasoning tail first
        if "content" in active_inputs and "reasoning_content" not in active_inputs:
            for frame in self._flush_choice_fields(choice_index, fields=("reasoning_content",)):
                out_frames.append(frame)
                out_frames.append("")

        extra_delta = {
            k: v for k, v in delta.items() if k not in self._STREAM_TEXT_FIELDS
        }
        if "role" in extra_delta:
            self._pending_role[choice_index] = str(extra_delta.pop("role"))

        emitted_fields: dict[str, str] = {}
        for fname, chunk_text in active_inputs.items():
            session = self._get_field_session(choice_index, fname)
            piece = session.feed(chunk_text)
            if finish_reason is not None:
                piece += session.flush()
            if piece:
                emitted_fields[fname] = piece

        # If finish_reason is on the same chunk, ensure any other buffered field also flushes
        if finish_reason is not None:
            for fname in self._STREAM_TEXT_FIELDS:
                if fname in active_inputs:
                    continue
                other_session = self._field_sessions.get((choice_index, fname))
                if other_session is not None:
                    rem = other_session.flush()
                    if rem:
                        emitted_fields[fname] = rem

        if not emitted_fields and not extra_delta and finish_reason is None:
            return out_frames

        out_frames.append(
            self._build_sse_frame(
                template,
                choice_index,
                emitted_fields,
                extra_delta=extra_delta or None,
                finish_reason=finish_reason,
            )
        )
        return out_frames
