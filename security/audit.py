"""PostgreSQL audit logging for agent actions (hashed inputs only)."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
from datetime import datetime, timezone
from typing import (
    List,
    Optional,
)

from sqlalchemy import text
from sqlmodel import Field, Session, SQLModel, select

logger = logging.getLogger(__name__)

_engine = None


def _get_engine():
    """Return a SQLAlchemy engine, preferring ``DATABASE_URL`` then ``db_manager``."""
    global _engine
    if _engine is not None:
        return _engine
    database_url = os.getenv("DATABASE_URL", "").strip()
    if database_url:
        from sqlalchemy import create_engine

        _engine = create_engine(database_url, pool_pre_ping=True)
        return _engine
    from src.data.db_manager import db_manager

    _engine = db_manager.engine
    return _engine


class SecurityAuditLog(SQLModel, table=True):
    """Immutable audit trail for security-sensitive agent operations."""

    __tablename__ = "security_audit_log"

    id: Optional[int] = Field(default=None, primary_key=True)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    user_id: Optional[int] = Field(default=None, index=True)
    action_type: str = Field(index=True)
    input_hash: str = Field(max_length=64)
    output_summary: str = Field(max_length=200)
    pii_detected: bool = Field(default=False)
    injection_attempted: bool = Field(default=False)
    model_used: str = Field(default="")
    latency_ms: float = Field(default=0.0)
    ip_address: Optional[str] = Field(default=None, max_length=45)


def init_audit_table() -> None:
    """Create the security audit table if it does not exist."""
    engine = _get_engine()
    SQLModel.metadata.create_all(engine, tables=[SecurityAuditLog.__table__])
    logger.info("security_audit_table_ready")


def _sync_insert_row(
    user_id: Optional[int],
    action_type: str,
    input_hash: str,
    output_summary: str,
    pii_detected: bool,
    injection_attempted: bool,
    model_used: str,
    latency_ms: float,
    ip_address: Optional[str],
) -> None:
    """Persist one audit row synchronously (invoked from a thread pool)."""
    row = SecurityAuditLog(
        user_id=user_id,
        action_type=action_type,
        input_hash=input_hash,
        output_summary=output_summary[:200],
        pii_detected=pii_detected,
        injection_attempted=injection_attempted,
        model_used=model_used,
        latency_ms=latency_ms,
        ip_address=ip_address,
    )
    with Session(_get_engine()) as session:
        session.add(row)
        session.commit()


async def log_agent_action(
    *,
    user_id: Optional[int],
    action_type: str,
    input_payload: str,
    output_summary: str,
    pii_detected: bool,
    injection_attempted: bool,
    model_used: str,
    latency_ms: float,
    ip_address: Optional[str],
) -> None:
    """Schedule a non-blocking audit log write (SHA256 of input, never raw text)."""

    def _run() -> None:
        input_hash = hashlib.sha256(input_payload.encode("utf-8")).hexdigest()
        _sync_insert_row(
            user_id=user_id,
            action_type=action_type,
            input_hash=input_hash,
            output_summary=output_summary,
            pii_detected=pii_detected,
            injection_attempted=injection_attempted,
            model_used=model_used,
            latency_ms=latency_ms,
            ip_address=ip_address,
        )

    asyncio.get_event_loop().create_task(asyncio.to_thread(_run))


async def get_audit_trail(user_id: int, limit: int = 50) -> List[SecurityAuditLog]:
    """Return recent audit entries for a user (newest first)."""
    def _query() -> List[SecurityAuditLog]:
        with Session(_get_engine()) as session:
            stmt = (
                select(SecurityAuditLog)
                .where(SecurityAuditLog.user_id == user_id)
                .order_by(SecurityAuditLog.timestamp.desc())
                .limit(limit)
            )
            return list(session.exec(stmt).all())

    return await asyncio.to_thread(_query)


def hash_input(payload: str) -> str:
    """Return SHA256 hex digest for user input (for tests and callers)."""
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
