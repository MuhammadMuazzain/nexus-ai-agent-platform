"""Tests for security audit logging."""

import asyncio
from pathlib import Path

import pytest
from sqlmodel import Session, select

import security.audit as audit_mod
from security.audit import (
    SecurityAuditLog,
    get_audit_trail,
    hash_input,
    init_audit_table,
    log_agent_action,
)


@pytest.fixture(autouse=True)
def sqlite_audit_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Use an isolated SQLite DB for audit tests."""
    db_path = tmp_path / "audit.db"
    url = f"sqlite:///{db_path}"
    monkeypatch.setenv("DATABASE_URL", url)
    audit_mod._engine = None
    init_audit_table()
    yield
    audit_mod._engine = None


@pytest.mark.asyncio
async def test_log_agent_action_persists_row() -> None:
    """Arrange: log an action. Act: await flush. Assert: row exists with hashed input only."""
    await log_agent_action(
        user_id=42,
        action_type="unit_test",
        input_payload="secret content",
        output_summary="ok summary",
        pii_detected=False,
        injection_attempted=False,
        model_used="test-model",
        latency_ms=12.5,
        ip_address="127.0.0.1",
    )
    await asyncio.sleep(0.15)

    engine = audit_mod._get_engine()
    with Session(engine) as session:
        rows = list(session.exec(select(SecurityAuditLog)).all())

    assert len(rows) >= 1
    row = rows[-1]
    assert row.user_id == 42
    assert row.action_type == "unit_test"
    assert row.input_hash == hash_input("secret content")
    assert "secret" not in row.input_hash
    assert row.output_summary == "ok summary"
    assert row.model_used == "test-model"


@pytest.mark.asyncio
async def test_raw_input_never_stored() -> None:
    """Assert DB row never contains raw user text."""
    raw = "password=supersecret"
    await log_agent_action(
        user_id=1,
        action_type="t",
        input_payload=raw,
        output_summary="x",
        pii_detected=False,
        injection_attempted=False,
        model_used="m",
        latency_ms=1.0,
        ip_address=None,
    )
    await asyncio.sleep(0.15)

    engine = audit_mod._get_engine()
    with Session(engine) as session:
        rows = list(session.exec(select(SecurityAuditLog)).all())
    blob = "".join(str(r.model_dump()) for r in rows)
    assert "supersecret" not in blob


@pytest.mark.asyncio
async def test_get_audit_trail_filters_by_user() -> None:
    """Arrange: two users. Assert: trail only returns matching user_id."""
    await log_agent_action(
        user_id=7,
        action_type="a1",
        input_payload="u7",
        output_summary="o",
        pii_detected=False,
        injection_attempted=False,
        model_used="m",
        latency_ms=1.0,
        ip_address=None,
    )
    await log_agent_action(
        user_id=8,
        action_type="a2",
        input_payload="u8",
        output_summary="o",
        pii_detected=False,
        injection_attempted=False,
        model_used="m",
        latency_ms=1.0,
        ip_address=None,
    )
    await asyncio.sleep(0.2)

    trail = await get_audit_trail(7, limit=10)
    assert all(r.user_id == 7 for r in trail)
