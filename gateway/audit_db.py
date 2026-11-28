"""Asynchronous SQLite audit logging store (Phase 5)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass
class AuditRecord:
    timestamp: datetime
    client_id: str
    blocked: bool
    matched_rule_ids: list[str]
    gateway_overhead_ms: float
    estimated_tokens: int


class AuditDatabase:
    """Stub async SQLite audit store to be implemented in Phase 5."""

    def __init__(self, db_path: str = "data/audit.db") -> None:
        self.db_path = db_path

    async def init_db(self) -> None:
        raise NotImplementedError("AuditDatabase will be implemented in Phase 5.")

    async def write_record(self, record: AuditRecord) -> None:
        raise NotImplementedError("AuditDatabase will be implemented in Phase 5.")
