"""Guards for RAG ingestion, SQL, and API data paths."""

from __future__ import annotations

import functools
import re
from pathlib import Path
from typing import (
    Awaitable,
    Callable,
    Optional,
    ParamSpec,
    TypeVar,
    Union,
)

from security.audit import log_agent_action

P = ParamSpec("P")
R = TypeVar("R")

MAX_PAYLOAD_BYTES = 10 * 1024 * 1024
DISALLOWED_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".sh", ".ps1", ".scr"}
MALICIOUS_URL_PATTERN = re.compile(
    r"https?://[^\s]+?(?:\.onion|bit\.ly/|tinyurl\.com/|malware)", re.IGNORECASE
)
SCRIPT_INJECTION_PATTERN = re.compile(
    r"<script[\s/>]|javascript:|on\w+\s*=",
    re.IGNORECASE | re.DOTALL,
)
SQL_PARAM_PATTERN = re.compile(r"%\([^)]+\)s|\?|:\w+")


def _scan_document_text(content: str, filename: Optional[str]) -> tuple[bool, str]:
    """Return (ok, reason_if_blocked)."""
    if len(content.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        return False, "payload_too_large"
    if filename:
        ext = Path(filename).suffix.lower()
        if ext in DISALLOWED_EXTENSIONS:
            return False, "disallowed_file_type"
    if MALICIOUS_URL_PATTERN.search(content):
        return False, "malicious_url"
    if SCRIPT_INJECTION_PATTERN.search(content):
        return False, "script_injection"
    return True, ""


def assert_parameterized_sql(query: str) -> None:
    """Raise ValueError if the query string appears to lack parameter placeholders.

    Threat model: encourages callers to use bound parameters instead of string
    concatenation, reducing classic SQL injection risk.
    """
    stripped = query.strip()
    if not stripped:
        raise ValueError("empty_sql")
    lowered = stripped.lower()
    if lowered.startswith("select") or lowered.startswith("insert") or lowered.startswith("update"):
        if not SQL_PARAM_PATTERN.search(stripped):
            raise ValueError("sql_must_use_parameterized_placeholders")


def secure_pipeline(
    _fn: Optional[Callable[P, Awaitable[R]]] = None,
    *,
    action_name: str = "data_pipeline_ingest",
) -> Union[
    Callable[P, Awaitable[R]],
    Callable[[Callable[P, Awaitable[R]]], Callable[P, Awaitable[R]]],
]:
    """Decorator for async ingestion: scan content, audit, then run the wrapped coroutine."""

    def _decorate(fn: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
        @functools.wraps(fn)
        async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            raw = ""
            if args:
                raw = str(args[0]) if args[0] is not None else ""
            filename = kwargs.get("filename") if isinstance(kwargs.get("filename"), str) else None
            ok, reason = _scan_document_text(raw, filename)
            if not ok:
                await log_agent_action(
                    user_id=None,
                    action_type=f"{action_name}_blocked",
                    input_payload=raw[:4096],
                    output_summary=f"blocked:{reason}",
                    pii_detected=False,
                    injection_attempted=False,
                    model_used="n/a",
                    latency_ms=0.0,
                    ip_address=None,
                )
                raise ValueError(f"pipeline_guard:{reason}")

            await log_agent_action(
                user_id=None,
                action_type=f"{action_name}_start",
                input_payload=raw[:4096],
                output_summary="pipeline start",
                pii_detected=False,
                injection_attempted=False,
                model_used="n/a",
                latency_ms=0.0,
                ip_address=None,
            )
            return await fn(*args, **kwargs)

        return wrapper

    if _fn is not None and callable(_fn):
        return _decorate(_fn)
    return _decorate
