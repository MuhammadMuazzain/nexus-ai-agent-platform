"""IP-based rate limiting, failed-auth tracking, and Prometheus threat metrics."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections import defaultdict, deque
from typing import (
    Awaitable,
    Callable,
    Deque,
    Dict,
    Optional,
)

from prometheus_client import Counter
from security.headers import apply_security_headers
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

logger = logging.getLogger(__name__)

security_threats_detected_total = Counter(
    "security_threats_detected_total",
    "Count of security threats detected by type",
    ["threat_type"],
)

MINUTE_WINDOW = 60.0
HOUR_WINDOW = 3600.0
MAX_PER_MINUTE = 100
MAX_PER_HOUR = 1000
AUTH_FAILURE_THRESHOLD = 10
AUTH_FAILURE_WINDOW = 300.0

_redis_client: Optional[object] = None

try:
    import redis.asyncio as aioredis

    _redis_url = os.getenv("REDIS_URL", "").strip()
    if _redis_url:
        _redis_client = aioredis.from_url(_redis_url, decode_responses=True)
except Exception:  # pragma: no cover - optional redis
    _redis_client = None


class _InMemoryRateStore:
    """Tracks per-IP request timestamps and auth failures."""

    def __init__(self) -> None:
        self._minute_hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._hour_hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._auth_failures: Dict[str, Deque[float]] = defaultdict(deque)
        self._blocked: Dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def _prune(self, dq: Deque[float], window: float, now: float) -> None:
        while dq and now - dq[0] > window:
            dq.popleft()

    async def check_rate_limit(self, ip: str) -> tuple[bool, Optional[int]]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        async with self._lock:
            if ip in self._blocked and now < self._blocked[ip]:
                return False, int(self._blocked[ip] - now) + 1
            if ip in self._blocked and now >= self._blocked[ip]:
                del self._blocked[ip]

            await self._prune(self._minute_hits[ip], MINUTE_WINDOW, now)
            await self._prune(self._hour_hits[ip], HOUR_WINDOW, now)

            if len(self._minute_hits[ip]) >= MAX_PER_MINUTE:
                return False, 60
            if len(self._hour_hits[ip]) >= MAX_PER_HOUR:
                return False, 3600

            self._minute_hits[ip].append(now)
            self._hour_hits[ip].append(now)
            return True, None

    async def record_auth_failure(self, ip: str) -> None:
        """Record a failed login; block IP after threshold."""
        now = time.monotonic()
        async with self._lock:
            dq = self._auth_failures[ip]
            dq.append(now)
            while dq and now - dq[0] > AUTH_FAILURE_WINDOW:
                dq.popleft()
            if len(dq) >= AUTH_FAILURE_THRESHOLD:
                self._blocked[ip] = now + AUTH_FAILURE_WINDOW
                security_threats_detected_total.labels(threat_type="auth_failure").inc()
                logger.warning("ip_blocked_after_auth_failures", extra={"ip": ip})


_rate_store = _InMemoryRateStore()


def reset_threat_detection_state_for_tests() -> None:
    """Clear in-memory rate-limit state (pytest only; not for production use)."""
    _rate_store._minute_hits.clear()
    _rate_store._hour_hits.clear()
    _rate_store._auth_failures.clear()
    _rate_store._blocked.clear()


async def get_threat_summary() -> dict[str, object]:
    """Return a snapshot of rate-limit and block statistics (in-memory view)."""
    async with _rate_store._lock:
        now = time.monotonic()
        blocked = {k: v for k, v in _rate_store._blocked.items() if now < v}
        return {
            "redis_enabled": _redis_client is not None,
            "blocked_ips": len(blocked),
            "tracked_ips_sample": list(_rate_store._minute_hits.keys())[:20],
        }


async def _redis_rate_check(ip: str) -> tuple[bool, Optional[int]]:
    """Redis-backed rate limiter using INCR with TTL."""
    if _redis_client is None:
        return await _rate_store.check_rate_limit(ip)
    try:
        r = _redis_client
        minute_key = f"rl:min:{ip}"
        hour_key = f"rl:hour:{ip}"
        pipe = r.pipeline()
        pipe.incr(minute_key)
        pipe.expire(minute_key, 60)
        pipe.incr(hour_key)
        pipe.expire(hour_key, 3600)
        results = await pipe.execute()
        minute_count = int(results[0])
        hour_count = int(results[2])
        if minute_count > MAX_PER_MINUTE:
            return False, 60
        if hour_count > MAX_PER_HOUR:
            return False, 3600
        return True, None
    except Exception as exc:  # pragma: no cover
        logger.warning("redis_rate_limit_fallback: %s", exc)
        return await _rate_store.check_rate_limit(ip)


class ThreatDetectionMiddleware(BaseHTTPMiddleware):
    """Rate limits by IP and tracks failed authentication attempts."""

    async def dispatch(  # type: ignore[override]
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        client_ip = request.client.host if request.client else "unknown"

        if _redis_client is not None:
            allowed, retry_after = await _redis_rate_check(client_ip)
        else:
            allowed, retry_after = await _rate_store.check_rate_limit(client_ip)

        if not allowed:
            security_threats_detected_total.labels(threat_type="rate_limit").inc()
            headers = {"Retry-After": str(retry_after or 60)}
            resp = JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded"},
                headers=headers,
            )
            return apply_security_headers(resp)

        response = await call_next(request)

        path = request.url.path
        if path.endswith("/auth/login") and response.status_code == 401:
            await _rate_store.record_auth_failure(client_ip)

        return response
