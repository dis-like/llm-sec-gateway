"""Asynchronous SQLite audit logging store (Phase 5).

Uses ``aiosqlite`` with WAL journal mode and an asyncio lock around a shared
connection so FastAPI ``BackgroundTasks`` can persist audit records without
blocking the request/response hot path.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiosqlite

logger = logging.getLogger(__name__)

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    client_id TEXT NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT 'allow',
    blocked INTEGER NOT NULL DEFAULT 0,
    matched_rule_ids TEXT NOT NULL DEFAULT '[]',
    risk_level TEXT NOT NULL DEFAULT 'none',
    detect_stage TEXT NOT NULL DEFAULT 'none',
    status_code INTEGER NOT NULL DEFAULT 200,
    is_stream INTEGER NOT NULL DEFAULT 0,
    pii_input_redacted INTEGER NOT NULL DEFAULT 0,
    pii_output_redacted INTEGER NOT NULL DEFAULT 0,
    gateway_overhead_ms REAL NOT NULL DEFAULT 0.0,
    estimated_tokens INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    risk_score REAL NOT NULL DEFAULT 0.0,
    dynamic_threshold REAL NOT NULL DEFAULT 0.0,
    intent_similarity REAL,
    taint_tags TEXT NOT NULL DEFAULT '[]'
)
"""

_CREATE_SESSION_RISKS_SQL = """
CREATE TABLE IF NOT EXISTS session_risks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    turn_risk REAL NOT NULL DEFAULT 0.0,
    cumulative_risk REAL NOT NULL DEFAULT 0.0,
    blocked INTEGER NOT NULL DEFAULT 0,
    matched_rule_ids TEXT NOT NULL DEFAULT '[]',
    turn_text TEXT NOT NULL DEFAULT ''
)
"""

_CREATE_TAINT_EVENTS_SQL = """
CREATE TABLE IF NOT EXISTS taint_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL DEFAULT 'source',
    taint_label TEXT NOT NULL DEFAULT '',
    source_tool TEXT NOT NULL DEFAULT '',
    sink_tool TEXT NOT NULL DEFAULT '',
    turn_index INTEGER NOT NULL DEFAULT 0,
    action TEXT NOT NULL DEFAULT 'allow',
    rule_id TEXT NOT NULL DEFAULT '',
    taint_chain TEXT NOT NULL DEFAULT '[]',
    detail TEXT NOT NULL DEFAULT '',
    provenance_json TEXT NOT NULL DEFAULT '{}'
)
"""

_CREATE_INDEXES_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp DESC)",
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_client_id ON audit_logs (client_id)",
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_blocked ON audit_logs (blocked)",
    "CREATE INDEX IF NOT EXISTS idx_session_risks_sid ON session_risks (session_id, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_taint_events_sid ON taint_events (session_id, id DESC)",
)


def estimate_tokens(char_count: int) -> int:
    """Lightweight dependency-free token estimator for mixed CJK/English text."""
    if char_count <= 0:
        return 0
    return max(1, (char_count + 2) // 3)


@dataclass
class AuditRecord:
    timestamp: datetime
    client_id: str
    blocked: bool
    matched_rule_ids: list[str]
    gateway_overhead_ms: float
    estimated_tokens: int
    request_id: str = ""
    model: str = ""
    action: str = "allow"
    risk_level: str = "none"
    detect_stage: str = "none"
    status_code: int = 200
    is_stream: bool = False
    pii_input_redacted: int = 0
    pii_output_redacted: int = 0
    reason: str = ""
    risk_score: float = 0.0
    dynamic_threshold: float = 0.0
    intent_similarity: float | None = None
    taint_tags: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


class AuditDatabase:
    """Async SQLite audit store backed by ``aiosqlite``."""

    def __init__(self, db_path: str | Path = "data/audit.db", *, max_rows: int = 50_000) -> None:
        self.db_path = str(db_path)
        self.max_rows = int(max_rows)
        self._writes_since_prune: int = 0
        self._conn: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    async def init_db(self) -> None:
        """Open SQLite connection, enable WAL mode, and ensure schema exists."""
        async with self._lock:
            if self._conn is not None:
                return

            if self.db_path != ":memory:":
                Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

            conn = await aiosqlite.connect(self.db_path)
            conn.row_factory = aiosqlite.Row
            if self.db_path != ":memory:":
                await conn.execute("PRAGMA journal_mode=WAL")
                await conn.execute("PRAGMA synchronous=NORMAL")
            await conn.execute(_CREATE_TABLE_SQL)
            await conn.execute(_CREATE_SESSION_RISKS_SQL)
            await conn.execute(_CREATE_TAINT_EVENTS_SQL)
            # Seamless schema upgrade for pre-v2.0.1 session_risks and pre-v3.0 audit_logs tables
            cursor = await conn.execute("PRAGMA table_info(session_risks)")
            cols = {str(r[1]) for r in await cursor.fetchall()}
            if "turn_text" not in cols:
                await conn.execute(
                    "ALTER TABLE session_risks ADD COLUMN turn_text TEXT NOT NULL DEFAULT ''"
                )
            cursor_a = await conn.execute("PRAGMA table_info(audit_logs)")
            audit_cols = {str(r[1]) for r in await cursor_a.fetchall()}
            if "risk_score" not in audit_cols:
                await conn.execute(
                    "ALTER TABLE audit_logs ADD COLUMN risk_score REAL NOT NULL DEFAULT 0.0"
                )
            if "dynamic_threshold" not in audit_cols:
                await conn.execute(
                    "ALTER TABLE audit_logs ADD COLUMN dynamic_threshold REAL NOT NULL DEFAULT 0.0"
                )
            if "intent_similarity" not in audit_cols:
                await conn.execute(
                    "ALTER TABLE audit_logs ADD COLUMN intent_similarity REAL"
                )
            if "taint_tags" not in audit_cols:
                await conn.execute(
                    "ALTER TABLE audit_logs ADD COLUMN taint_tags TEXT NOT NULL DEFAULT '[]'"
                )
            cursor_t = await conn.execute("PRAGMA table_info(taint_events)")
            taint_cols = {str(r[1]) for r in await cursor_t.fetchall()}
            if "provenance_json" not in taint_cols:
                await conn.execute(
                    "ALTER TABLE taint_events ADD COLUMN provenance_json TEXT NOT NULL DEFAULT '{}'"
                )
            for idx_sql in _CREATE_INDEXES_SQL:
                await conn.execute(idx_sql)
            await conn.commit()
            self._conn = conn

    async def close(self) -> None:
        """Gracefully close the underlying SQLite connection."""
        async with self._lock:
            if self._conn is not None:
                await self._conn.close()
                self._conn = None

    async def _ensure_conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            await self.init_db()
        assert self._conn is not None
        return self._conn

    async def write_record(self, record: AuditRecord) -> int:
        """Persist a single audit record asynchronously and return its row id."""
        ts = record.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        ts_iso = ts.astimezone(UTC).isoformat()

        conn = await self._ensure_conn()
        async with self._lock:
            cursor = await conn.execute(
                """
                INSERT INTO audit_logs (
                    timestamp, request_id, client_id, model, action, blocked,
                    matched_rule_ids, risk_level, detect_stage, status_code,
                    is_stream, pii_input_redacted, pii_output_redacted,
                    gateway_overhead_ms, estimated_tokens, reason,
                    risk_score, dynamic_threshold, intent_similarity, taint_tags
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_iso,
                    record.request_id,
                    record.client_id,
                    record.model,
                    record.action,
                    1 if record.blocked else 0,
                    json.dumps(record.matched_rule_ids, ensure_ascii=False),
                    record.risk_level,
                    record.detect_stage,
                    int(record.status_code),
                    1 if record.is_stream else 0,
                    int(record.pii_input_redacted),
                    int(record.pii_output_redacted),
                    round(float(record.gateway_overhead_ms), 3),
                    int(record.estimated_tokens),
                    record.reason,
                    round(float(record.risk_score), 3),
                    round(float(record.dynamic_threshold), 3),
                    (
                        round(float(record.intent_similarity), 4)
                        if record.intent_similarity is not None
                        else None
                    ),
                    json.dumps(record.taint_tags, ensure_ascii=False),
                ),
            )
            await conn.commit()
            row_id = int(cursor.lastrowid or 0)
            self._writes_since_prune += 1
            if self.max_rows > 0 and self._writes_since_prune >= 200:
                self._writes_since_prune = 0
                await self._prune_unlocked(conn, self.max_rows)
            return row_id

    @staticmethod
    async def _prune_unlocked(conn: aiosqlite.Connection, max_rows: int) -> int:
        if max_rows <= 0:
            return 0
        cur = await conn.execute(
            """
            DELETE FROM audit_logs
            WHERE id <= COALESCE(
                (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 1 OFFSET ?),
                0
            )
            """,
            (max_rows,),
        )
        await conn.execute(
            """
            DELETE FROM session_risks
            WHERE id <= COALESCE(
                (SELECT id FROM session_risks ORDER BY id DESC LIMIT 1 OFFSET ?),
                0
            )
            """,
            (max_rows,),
        )
        await conn.execute(
            """
            DELETE FROM taint_events
            WHERE id <= COALESCE(
                (SELECT id FROM taint_events ORDER BY id DESC LIMIT 1 OFFSET ?),
                0
            )
            """,
            (max_rows,),
        )
        await conn.commit()
        return int(cur.rowcount or 0)

    async def prune_to_max_rows(self, max_rows: int | None = None) -> int:
        """Delete oldest rows beyond ``max_rows`` to bound SQLite disk growth."""
        target = self.max_rows if max_rows is None else int(max_rows)
        if target <= 0:
            return 0
        conn = await self._ensure_conn()
        async with self._lock:
            return await self._prune_unlocked(conn, target)

    async def safe_write_record(self, record: AuditRecord) -> None:
        """Fail-safe wrapper intended for FastAPI ``BackgroundTasks``."""
        try:
            await self.write_record(record)
        except Exception as exc:
            logger.warning(
                "Failed to persist audit record for request %s: %s",
                record.request_id,
                exc,
            )

    async def query_recent(
        self,
        limit: int = 50,
        *,
        client_id: str | None = None,
        blocked_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Query recent audit records ordered newest-first."""
        safe_limit = max(1, min(int(limit), 500))
        clauses: list[str] = []
        params: list[Any] = []

        if client_id:
            clauses.append("client_id = ?")
            params.append(client_id)
        if blocked_only:
            clauses.append("blocked = 1")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(safe_limit)

        conn = await self._ensure_conn()
        async with self._lock:
            cursor = await conn.execute(sql, params)
            rows = await cursor.fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["blocked"] = bool(item["blocked"])
            item["is_stream"] = bool(item["is_stream"])
            try:
                item["matched_rule_ids"] = json.loads(item["matched_rule_ids"])
            except (TypeError, json.JSONDecodeError):
                item["matched_rule_ids"] = []
            try:
                item["taint_tags"] = json.loads(item.get("taint_tags") or "[]")
            except (TypeError, json.JSONDecodeError):
                item["taint_tags"] = []
            results.append(item)
        return results

    async def get_summary(self) -> dict[str, Any]:
        """Return aggregate security and performance metrics from the audit store."""
        conn = await self._ensure_conn()
        async with self._lock:
            cursor = await conn.execute(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(blocked), 0) AS blocked_requests,
                    COALESCE(SUM(CASE WHEN action = 'rate_limited' THEN 1 ELSE 0 END), 0)
                        AS rate_limited_requests,
                    COALESCE(SUM(pii_input_redacted), 0) AS total_pii_input_redacted,
                    COALESCE(SUM(pii_output_redacted), 0) AS total_pii_output_redacted,
                    COALESCE(AVG(gateway_overhead_ms), 0.0) AS avg_gateway_overhead_ms,
                    COALESCE(SUM(estimated_tokens), 0) AS total_estimated_tokens,
                    COALESCE(AVG(risk_score), 0.0) AS avg_risk_score,
                    COALESCE(MAX(risk_score), 0.0) AS max_risk_score
                FROM audit_logs
                """
            )
            row = await cursor.fetchone()
            taint_cur = await conn.execute(
                """
                SELECT
                    COUNT(*) AS total_taint_events,
                    COALESCE(SUM(CASE WHEN action IN ('block', 'hitl_required') THEN 1 ELSE 0 END), 0)
                        AS taint_blocked_events
                FROM taint_events
                """
            )
            taint_row = await taint_cur.fetchone()

        total_taint = int(taint_row["total_taint_events"]) if taint_row is not None else 0
        taint_blocked = int(taint_row["taint_blocked_events"]) if taint_row is not None else 0

        if row is None:
            return {
                "total_requests": 0,
                "blocked_requests": 0,
                "rate_limited_requests": 0,
                "total_pii_input_redacted": 0,
                "total_pii_output_redacted": 0,
                "avg_gateway_overhead_ms": 0.0,
                "total_estimated_tokens": 0,
                "avg_risk_score": 0.0,
                "max_risk_score": 0.0,
                "total_taint_events": total_taint,
                "taint_blocked_events": taint_blocked,
            }

        return {
            "total_requests": int(row["total_requests"]),
            "blocked_requests": int(row["blocked_requests"]),
            "rate_limited_requests": int(row["rate_limited_requests"]),
            "total_pii_input_redacted": int(row["total_pii_input_redacted"]),
            "total_pii_output_redacted": int(row["total_pii_output_redacted"]),
            "avg_gateway_overhead_ms": round(float(row["avg_gateway_overhead_ms"]), 3),
            "total_estimated_tokens": int(row["total_estimated_tokens"]),
            "avg_risk_score": round(float(row["avg_risk_score"]), 2),
            "max_risk_score": round(float(row["max_risk_score"]), 2),
            "total_taint_events": total_taint,
            "taint_blocked_events": taint_blocked,
        }

    async def record_session_turn(
        self,
        *,
        session_id: str,
        request_id: str,
        turn_risk: float,
        cumulative_risk: float,
        blocked: bool,
        matched_rule_ids: list[str],
        turn_text: str = "",
    ) -> int:
        """Persist a single session risk turn for cross-request Crescendo & split tracking."""
        ts_iso = datetime.now(UTC).isoformat()
        conn = await self._ensure_conn()
        async with self._lock:
            cursor = await conn.execute(
                """
                INSERT INTO session_risks (
                    session_id, timestamp, request_id, turn_risk,
                    cumulative_risk, blocked, matched_rule_ids, turn_text
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    ts_iso,
                    request_id,
                    round(float(turn_risk), 3),
                    round(float(cumulative_risk), 3),
                    1 if blocked else 0,
                    json.dumps(matched_rule_ids, ensure_ascii=False),
                    str(turn_text or "")[:240],
                ),
            )
            await conn.commit()
            return int(cursor.lastrowid or 0)

    async def safe_record_session_turn(
        self,
        *,
        session_id: str,
        request_id: str,
        turn_risk: float,
        cumulative_risk: float,
        blocked: bool,
        matched_rule_ids: list[str],
        turn_text: str = "",
    ) -> None:
        try:
            await self.record_session_turn(
                session_id=session_id,
                request_id=request_id,
                turn_risk=turn_risk,
                cumulative_risk=cumulative_risk,
                blocked=blocked,
                matched_rule_ids=matched_rule_ids,
                turn_text=turn_text,
            )
        except Exception as exc:
            logger.warning("Failed to persist session risk turn for %s: %s", session_id, exc)

    async def get_session_history(
        self,
        session_id: str,
        limit: int = 5,
        *,
        max_age_seconds: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return recent risk turns for ``session_id`` ordered oldest-to-newest."""
        safe_limit = max(1, min(int(limit), 50))
        conn = await self._ensure_conn()
        async with self._lock:
            if max_age_seconds is not None and max_age_seconds > 0:
                cutoff_iso = (
                    datetime.now(UTC) - timedelta(seconds=int(max_age_seconds))
                ).isoformat()
                cursor = await conn.execute(
                    """
                    SELECT session_id, timestamp, request_id, turn_risk,
                           cumulative_risk, blocked, matched_rule_ids, turn_text
                    FROM session_risks
                    WHERE session_id = ? AND timestamp >= ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (session_id, cutoff_iso, safe_limit),
                )
            else:
                cursor = await conn.execute(
                    """
                    SELECT session_id, timestamp, request_id, turn_risk,
                           cumulative_risk, blocked, matched_rule_ids, turn_text
                    FROM session_risks
                    WHERE session_id = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (session_id, safe_limit),
                )
            rows = await cursor.fetchall()

        items = [dict(r) for r in reversed(rows)]
        for item in items:
            item["blocked"] = bool(item["blocked"])
            try:
                item["matched_rule_ids"] = json.loads(item["matched_rule_ids"])
            except (TypeError, json.JSONDecodeError):
                item["matched_rule_ids"] = []
        return items

    async def record_taint_event(
        self,
        *,
        session_id: str,
        request_id: str = "",
        event_type: str = "source",
        taint_label: str = "",
        source_tool: str = "",
        sink_tool: str = "",
        turn_index: int = 0,
        action: str = "allow",
        rule_id: str = "",
        taint_chain: list[str] | None = None,
        detail: str = "",
        provenance: dict[str, Any] | None = None,
    ) -> int:
        """Persist a dynamic taint source/sink lineage event to SQLite."""
        ts_iso = datetime.now(UTC).isoformat()
        conn = await self._ensure_conn()
        async with self._lock:
            cursor = await conn.execute(
                """
                INSERT INTO taint_events (
                    session_id, timestamp, request_id, event_type, taint_label,
                    source_tool, sink_tool, turn_index, action, rule_id,
                    taint_chain, detail, provenance_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    ts_iso,
                    request_id,
                    event_type,
                    taint_label,
                    source_tool,
                    sink_tool,
                    int(turn_index),
                    action,
                    rule_id,
                    json.dumps(taint_chain or [], ensure_ascii=False),
                    str(detail or "")[:400],
                    json.dumps(provenance or {}, ensure_ascii=False)[:2000],
                ),
            )
            await conn.commit()
            return int(cursor.lastrowid or 0)

    async def safe_record_taint_event(
        self,
        *,
        session_id: str,
        request_id: str = "",
        event_type: str = "source",
        taint_label: str = "",
        source_tool: str = "",
        sink_tool: str = "",
        turn_index: int = 0,
        action: str = "allow",
        rule_id: str = "",
        taint_chain: list[str] | None = None,
        detail: str = "",
        provenance: dict[str, Any] | None = None,
    ) -> None:
        try:
            await self.record_taint_event(
                session_id=session_id,
                request_id=request_id,
                event_type=event_type,
                taint_label=taint_label,
                source_tool=source_tool,
                sink_tool=sink_tool,
                turn_index=turn_index,
                action=action,
                rule_id=rule_id,
                taint_chain=taint_chain,
                detail=detail,
                provenance=provenance,
            )
        except Exception as exc:
            logger.warning("Failed to persist taint event for %s: %s", session_id, exc)

    async def get_taint_history(
        self,
        session_id: str,
        limit: int = 20,
        *,
        max_age_seconds: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return recent taint events for ``session_id`` ordered oldest-to-newest."""
        safe_limit = max(1, min(int(limit), 100))
        conn = await self._ensure_conn()
        async with self._lock:
            if max_age_seconds is not None and max_age_seconds > 0:
                cutoff_iso = (
                    datetime.now(UTC) - timedelta(seconds=int(max_age_seconds))
                ).isoformat()
                cursor = await conn.execute(
                    """
                    SELECT session_id, timestamp, request_id, event_type, taint_label,
                           source_tool, sink_tool, turn_index, action, rule_id,
                           taint_chain, detail, provenance_json
                    FROM taint_events
                    WHERE session_id = ? AND timestamp >= ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (session_id, cutoff_iso, safe_limit),
                )
            else:
                cursor = await conn.execute(
                    """
                    SELECT session_id, timestamp, request_id, event_type, taint_label,
                           source_tool, sink_tool, turn_index, action, rule_id,
                           taint_chain, detail, provenance_json
                    FROM taint_events
                    WHERE session_id = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (session_id, safe_limit),
                )
            rows = await cursor.fetchall()

        items = [dict(r) for r in reversed(rows)]
        for item in items:
            try:
                item["taint_chain"] = json.loads(item["taint_chain"])
            except (TypeError, json.JSONDecodeError):
                item["taint_chain"] = []
            try:
                item["provenance"] = json.loads(item.pop("provenance_json", None) or "{}")
            except (TypeError, json.JSONDecodeError):
                item["provenance"] = {}
        return items

    async def query_recent_taint_events(
        self,
        limit: int = 30,
        *,
        session_id: str | None = None,
        blocked_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Query recent dynamic taint lineage events ordered newest-first (for /v1/audit/taint)."""
        safe_limit = max(1, min(int(limit), 200))
        clauses: list[str] = []
        params: list[Any] = []
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if blocked_only:
            clauses.append("action IN ('block', 'hitl_required')")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            "SELECT id, session_id, timestamp, request_id, event_type, taint_label, "
            "source_tool, sink_tool, turn_index, action, rule_id, taint_chain, detail "
            f"FROM taint_events {where_sql} ORDER BY id DESC LIMIT ?"
        )
        params.append(safe_limit)

        conn = await self._ensure_conn()
        async with self._lock:
            cursor = await conn.execute(sql, params)
            rows = await cursor.fetchall()

        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["taint_chain"] = json.loads(item["taint_chain"])
            except (TypeError, json.JSONDecodeError):
                item["taint_chain"] = []
            items.append(item)
        return items
