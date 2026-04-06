"""Tests for JWT role-based access on security routes."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from jose import jwt

from security.routes import security_router


@pytest.fixture
def rbac_app() -> FastAPI:
    """Minimal app exposing security routes only."""
    app = FastAPI()
    app.include_router(security_router, prefix="/api/v1/security", tags=["security"])
    return app


def _token(sub: str, role: str, *, expired: bool = False) -> str:
    now = datetime.now(timezone.utc)
    exp = now + timedelta(hours=-1 if expired else 1)
    payload = {
        "sub": sub,
        "role": role,
        "user_id": int(sub) if sub.isdigit() else 1,
        "exp": exp,
        "iat": now,
    }
    return jwt.encode(payload, "test-jwt-secret-for-unit-tests", algorithm="HS256")


@pytest.mark.asyncio
async def test_admin_can_access_threats(rbac_app: FastAPI) -> None:
    """ADMIN role can read threat summary."""
    transport = ASGITransport(app=rbac_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get(
            "/api/v1/security/threats",
            headers={"Authorization": f"Bearer {_token('1', 'ADMIN')}"},
        )
    assert r.status_code == 200
    assert "threat_summary" in r.json()


@pytest.mark.asyncio
async def test_viewer_cannot_access_developer_audit_trail(rbac_app: FastAPI) -> None:
    """VIEWER receives 403 on DEVELOPER-only audit trail."""
    transport = ASGITransport(app=rbac_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get(
            "/api/v1/security/audit-trail",
            headers={"Authorization": f"Bearer {_token('1', 'VIEWER')}"},
        )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_expired_jwt_rejected(rbac_app: FastAPI) -> None:
    """Expired JWT yields 401."""
    transport = ASGITransport(app=rbac_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get(
            "/api/v1/security/audit-trail",
            headers={"Authorization": f"Bearer {_token('1', 'DEVELOPER', expired=True)}"},
        )
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_missing_jwt_rejected(rbac_app: FastAPI) -> None:
    """Missing Authorization yields 401/403 from HTTPBearer."""
    transport = ASGITransport(app=rbac_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/api/v1/security/audit-trail")
    assert r.status_code in (401, 403)