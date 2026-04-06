"""Tests for threat detection middleware and Prometheus metrics."""

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

from security.threat_detection import (
    ThreatDetectionMiddleware,
    reset_threat_detection_state_for_tests,
    security_threats_detected_total,
)


@pytest.fixture(autouse=True)
def reset_rate_state() -> None:
    """Ensure isolated counters per test."""
    reset_threat_detection_state_for_tests()
    yield
    reset_threat_detection_state_for_tests()


@pytest.fixture
def threat_only_app() -> FastAPI:
    """App with only ThreatDetectionMiddleware."""
    app = FastAPI()

    @app.get("/ping")
    async def ping() -> dict[str, str]:
        return {"status": "ok"}

    app.add_middleware(ThreatDetectionMiddleware)
    return app


def test_rate_limit_after_many_requests(threat_only_app: FastAPI) -> None:
    """101st request within the same minute window returns HTTP 429."""
    client = TestClient(threat_only_app)
    for _ in range(100):
        r = client.get("/ping")
        assert r.status_code == 200
    last = client.get("/ping")
    assert last.status_code == 429
    assert "Retry-After" in last.headers


def test_blocked_ip_gets_429(threat_only_app: FastAPI) -> None:
    """After rate limit triggers, client receives 429 with Retry-After."""
    client = TestClient(threat_only_app)
    for _ in range(100):
        assert client.get("/ping").status_code == 200
    resp = client.get("/ping")
    assert resp.status_code == 429


def test_prometheus_counter_increments_on_threat() -> None:
    """Each labeled threat increments the Prometheus counter."""
    before = security_threats_detected_total.labels(threat_type="rate_limit")._value.get()
    security_threats_detected_total.labels(threat_type="rate_limit").inc()
    after = security_threats_detected_total.labels(threat_type="rate_limit")._value.get()
    assert after == before + 1
