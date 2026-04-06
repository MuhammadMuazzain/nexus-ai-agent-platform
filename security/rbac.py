"""Role-based access control using JWT role claims."""

from __future__ import annotations

import os
import re
from enum import Enum
from typing import (
    Any,
    Callable,
    Dict,
)

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt

security = HTTPBearer(auto_error=True)


class Role(str, Enum):
    """Application roles ordered by privilege (higher index = more access)."""

    VIEWER = "VIEWER"
    DEVELOPER = "DEVELOPER"
    ADMIN = "ADMIN"


ROLE_RANK: Dict[str, int] = {
    Role.VIEWER.value: 0,
    Role.DEVELOPER.value: 1,
    Role.ADMIN.value: 2,
}

def get_jwt_secret() -> str:
    """Resolve signing secret from environment (JWT_SECRET preferred)."""
    return (os.getenv("JWT_SECRET") or os.getenv("JWT_SECRET_KEY") or "").strip()


def get_jwt_algorithm() -> str:
    """JWT algorithm from environment."""
    return os.getenv("JWT_ALGORITHM", "HS256")


def decode_jwt_payload(token: str) -> Dict[str, Any]:
    """Decode and validate a JWT, returning claims."""
    secret = get_jwt_secret()
    if not secret:
        raise HTTPException(status_code=500, detail="JWT secret not configured")
    if not token or not isinstance(token, str):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    if not re.match(r"^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$", token):
        raise HTTPException(status_code=401, detail="Invalid token format")
    try:
        return jwt.decode(token, secret, algorithms=[get_jwt_algorithm()])
    except JWTError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> Dict[str, Any]:
    """Decode JWT and return user-oriented claims (sub, role, optional email)."""
    payload = decode_jwt_payload(credentials.credentials)
    sub = payload.get("sub")
    role = payload.get("role", Role.DEVELOPER.value)
    return {
        "sub": sub,
        "role": role,
        "email": payload.get("email"),
        "token_payload": payload,
    }


def require_role(min_role: Role) -> Callable[..., Any]:
    """FastAPI dependency factory: require JWT role at least min_role."""

    async def _dependency(
        credentials: HTTPAuthorizationCredentials = Depends(security),
    ) -> Dict[str, Any]:
        payload = decode_jwt_payload(credentials.credentials)
        token_role = str(payload.get("role", Role.DEVELOPER.value))
        if ROLE_RANK.get(token_role, -1) < ROLE_RANK.get(min_role.value, 0):
            raise HTTPException(status_code=403, detail="Insufficient role")
        return {
            "sub": payload.get("sub"),
            "role": token_role,
            "email": payload.get("email"),
            "token_payload": payload,
        }

    return _dependency
