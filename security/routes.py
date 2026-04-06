"""Security API routes (audit, threats, health)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from security.audit import get_audit_trail
from security.rbac import Role, require_role
from security.threat_detection import get_threat_summary

security_router = APIRouter()


def _resolve_audit_user_id(claims: dict[str, Any]) -> int:
    """Derive numeric user id from JWT claims for audit queries."""
    payload = claims.get("token_payload") or {}
    uid = payload.get("user_id")
    if uid is not None:
        return int(uid)
    sub = claims.get("sub")
    if sub is not None and str(sub).isdigit():
        return int(sub)
    raise HTTPException(
        status_code=400,
        detail="Token must include user_id claim or numeric sub for audit access",
    )


@security_router.get("/health")
async def security_health() -> dict[str, str]:
    """Public health check for the security subsystem."""
    return {"status": "healthy", "component": "security_layer"}


@security_router.get("/audit-trail")
async def audit_trail(
    limit: int = 50,
    claims: dict[str, Any] = Depends(require_role(Role.DEVELOPER)),
) -> dict[str, Any]:
    """Return recent audit entries for the authenticated user."""
    uid = _resolve_audit_user_id(claims)
    rows = await get_audit_trail(uid, limit=limit)
    return {
        "user_id": uid,
        "entries": [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat(),
                "action_type": r.action_type,
                "input_hash": r.input_hash,
                "output_summary": r.output_summary,
                "pii_detected": r.pii_detected,
                "injection_attempted": r.injection_attempted,
                "model_used": r.model_used,
                "latency_ms": r.latency_ms,
                "ip_address": r.ip_address,
            }
            for r in rows
        ],
    }


@security_router.get("/threats")
async def threats_summary(
    _claims: dict[str, Any] = Depends(require_role(Role.ADMIN)),
) -> dict[str, Any]:
    """Return aggregated threat-detection statistics (admin only)."""
    summary = await get_threat_summary()
    return {"threat_summary": summary}
