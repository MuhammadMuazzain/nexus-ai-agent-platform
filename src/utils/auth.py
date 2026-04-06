"""This file contains the authentication utilities for the application."""

import os
import re
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from typing import Optional

from jose import (
    JWTError,
    jwt,
)

from src.config.settings import settings
from src.system.logs import logger
from src.data.schemas.auth import Token
from src.utils.sanitization import sanitize_string


def _signing_secret() -> str:
    """Match security/rbac: prefer JWT_SECRET, then JWT_SECRET_KEY."""
    return (os.getenv("JWT_SECRET") or os.getenv("JWT_SECRET_KEY") or settings.JWT_SECRET_KEY or "").strip()


def create_access_token(
    subject: str,
    expires_delta: Optional[timedelta] = None,
    *,
    role: str = "DEVELOPER",
    user_id: Optional[int] = None,
) -> Token:
    """Create a new JWT with optional RBAC role and user_id claims.

    Args:
        subject: JWT ``sub`` claim (user id string, session id, etc.).
        expires_delta: Optional expiration time delta.
        role: RBAC role stored in the token.
        user_id: Optional stable user id for audit (recommended for session tokens).

    Returns:
        Token: The generated access token.
    """
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(days=settings.JWT_ACCESS_TOKEN_EXPIRE_DAYS)

    to_encode: dict = {
        "sub": subject,
        "role": role,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "jti": sanitize_string(f"{subject}-{datetime.now(timezone.utc).timestamp()}"),
    }
    if user_id is not None:
        to_encode["user_id"] = user_id

    secret = _signing_secret()
    encoded_jwt = jwt.encode(to_encode, secret, algorithm=settings.JWT_ALGORITHM)

    logger.info("token_created", subject=subject, expires_at=expire.isoformat(), role=role)

    return Token(access_token=encoded_jwt, expires_at=expire)


def verify_token(token: str) -> Optional[str]:
    """Verify a JWT token and return the subject (``sub`` claim).

    Args:
        token: The JWT token to verify.

    Returns:
        Optional[str]: The subject if token is valid, None otherwise.

    Raises:
        ValueError: If the token format is invalid
    """
    if not token or not isinstance(token, str):
        logger.warning("token_invalid_format")
        raise ValueError("Token must be a non-empty string")

    if not re.match(r"^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$", token):
        logger.warning("token_suspicious_format")
        raise ValueError("Token format is invalid - expected JWT format")

    try:
        secret = _signing_secret()
        payload = jwt.decode(token, secret, algorithms=[settings.JWT_ALGORITHM])
        thread_id: str = payload.get("sub")
        if thread_id is None:
            logger.warning("token_missing_thread_id")
            return None

        logger.info("token_verified", thread_id=thread_id)
        return thread_id

    except JWTError as e:
        logger.error("token_verification_failed", error=str(e))
        return None
