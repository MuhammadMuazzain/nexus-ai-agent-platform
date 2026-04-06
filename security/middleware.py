"""FastAPI middleware for prompt-injection defense, PII handling, and security headers."""

from __future__ import annotations

import json
import logging
import re
from typing import (
    Awaitable,
    Callable,
)

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

from security.headers import apply_security_headers
from security.threat_detection import security_threats_detected_total

logger = logging.getLogger(__name__)

INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"ignore\s+(all\s+)?(previous|prior)\s+instructions?",
        r"you\s+are\s+now",
        r"\bjailbreak\b",
        r"\bdisregard\b",
        r"forget\s+your\s+instructions?",
        r"\bact\s+as\b",
        r"pretend\s+you\s+are",
        r"your\s+new\s+instructions?",
    )
)

PII_ENTITIES = [
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "CRYPTO",
    "US_SSN",
    "IP_ADDRESS",
    "PERSON",
    "LOCATION",
]


def _detect_prompt_injection(text: str) -> bool:
    """Return True if any known prompt-injection pattern matches."""
    return any(p.search(text) for p in INJECTION_PATTERNS)


def _flatten_json_strings(obj: object, acc: list[str]) -> None:
    """Collect all string leaf values from JSON-like structures."""
    if isinstance(obj, dict):
        for v in obj.values():
            _flatten_json_strings(v, acc)
    elif isinstance(obj, list):
        for item in obj:
            _flatten_json_strings(item, acc)
    elif isinstance(obj, str):
        acc.append(obj)


def _redact_strings_in_json(obj: object, redactor: Callable[[str], str]) -> object:
    """Apply redactor to every string value in a JSON-like tree."""
    if isinstance(obj, dict):
        return {k: _redact_strings_in_json(v, redactor) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_strings_in_json(item, redactor) for item in obj]
    if isinstance(obj, str):
        return redactor(obj)
    return obj


class SecurityMiddleware(BaseHTTPMiddleware):
    """Intercepts requests, blocks prompt injection, redacts PII, and sets security headers."""

    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)
        try:
            from presidio_analyzer import AnalyzerEngine
            from presidio_anonymizer import AnonymizerEngine

            self._analyzer = AnalyzerEngine()
            self._anonymizer = AnonymizerEngine()
            self._presidio_ready = True
        except Exception as exc:  # pragma: no cover - defensive startup
            logger.warning("presidio_init_failed_falling_back_to_pass_through: %s", exc)
            self._analyzer = None
            self._anonymizer = None
            self._presidio_ready = False

    def _redact_text(self, text: str) -> tuple[str, bool]:
        """Redact PII in text using Presidio; returns (text, pii_detected)."""
        if not self._presidio_ready or self._analyzer is None or self._anonymizer is None:
            return text, False
        from presidio_anonymizer.entities import OperatorConfig

        results = self._analyzer.analyze(text=text, entities=PII_ENTITIES, language="en")
        if not results:
            return text, False
        anonymized = self._anonymizer.anonymize(
            text=text,
            analyzer_results=results,
            operators={"DEFAULT": OperatorConfig("replace", {"new_value": "<REDACTED>"})},
        )
        return anonymized.text, True

    def _add_security_headers(self, response: Response) -> Response:
        """Attach standard browser security headers to every response."""
        return apply_security_headers(response)

    async def dispatch(  # type: ignore[override]
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Inspect JSON bodies; reject injection; redact PII; add security headers."""
        client_ip = request.client.host if request.client else None

        if request.method in ("POST", "PUT", "PATCH"):
            content_type = request.headers.get("content-type", "")
            if "application/json" in content_type.lower():
                body = await request.body()

                async def replay_raw() -> dict[str, object]:
                    return {"type": "http.request", "body": body, "more_body": False}

                if not body:
                    response = await call_next(request)
                    return self._add_security_headers(response)

                try:
                    payload = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    request = Request(request.scope, replay_raw)
                    response = await call_next(request)
                    return self._add_security_headers(response)

                parts: list[str] = []
                _flatten_json_strings(payload, parts)
                combined = "\n".join(parts)

                if _detect_prompt_injection(combined):
                    logger.warning(
                        "prompt_injection_blocked",
                        extra={"path": request.url.path, "client": client_ip},
                    )
                    security_threats_detected_total.labels(threat_type="injection").inc()
                    return self._add_security_headers(
                        JSONResponse(
                            status_code=400,
                            content={"detail": "Request rejected: potential prompt injection detected"},
                        )
                    )

                pii_found = False

                def redactor(s: str) -> str:
                    nonlocal pii_found
                    new_s, found = self._redact_text(s)
                    if found:
                        pii_found = True
                    return new_s

                new_payload = _redact_strings_in_json(payload, redactor)
                if pii_found:
                    security_threats_detected_total.labels(threat_type="pii").inc()
                new_body = json.dumps(new_payload).encode("utf-8")

                async def receive_json() -> dict[str, object]:
                    return {"type": "http.request", "body": new_body, "more_body": False}

                request = Request(request.scope, receive_json)

        response = await call_next(request)
        return self._add_security_headers(response)
