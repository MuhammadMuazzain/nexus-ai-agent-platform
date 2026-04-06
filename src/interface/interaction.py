"""Chatbot API endpoints for handling chat interactions.

This module provides endpoints for chat interactions, including regular chat,
streaming chat, message history management, and chat history clearing.
"""

import json
import time
from typing import List

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
)
from fastapi.responses import StreamingResponse

from src.interface.auth import get_current_session
from src.config.settings import settings
from src.agent.workflow import LangGraphAgent
from src.system.rate_limit import limiter
from src.system.logs import logger
from src.system.telemetry import llm_stream_duration_seconds
from src.data.models.session import Session
from src.data.schemas.chat import (
    ChatRequest,
    ChatResponse,
    StreamResponse,
)
from security.audit import log_agent_action
from security.rbac import Role, require_role

router = APIRouter(
    dependencies=[Depends(require_role(Role.DEVELOPER))],
)
agent = LangGraphAgent()


def _model_name() -> str:
    llm = agent.llm_service.get_llm()
    if llm is None:
        return settings.DEFAULT_LLM_MODEL
    return getattr(llm, "model_name", settings.DEFAULT_LLM_MODEL)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("/chat", response_model=ChatResponse)
@limiter.limit(settings.RATE_LIMIT_ENDPOINTS["chat"][0])
async def chat(
    request: Request,
    chat_request: ChatRequest,
    session: Session = Depends(get_current_session),
):
    """Process a chat request using LangGraph.

    Args:
        request: The FastAPI request object for rate limiting.
        chat_request: The chat request containing messages.
        session: The current session from the auth token.

    Returns:
        ChatResponse: The processed chat response.

    Raises:
        HTTPException: If there's an error processing the request.
    """
    try:
        logger.info(
            "chat_request_received",
            session_id=session.id,
            message_count=len(chat_request.messages),
        )

        t0 = time.perf_counter()
        result = await agent.get_response(chat_request.messages, session.id, user_id=str(session.user_id))
        latency_ms = (time.perf_counter() - t0) * 1000

        if result is None:
            raise HTTPException(status_code=500, detail="Agent returned no response")

        out = json.dumps(result) if result else ""
        await log_agent_action(
            user_id=session.user_id,
            action_type="chat_completion",
            input_payload=chat_request.model_dump_json(),
            output_summary=out[:200],
            pii_detected=False,
            injection_attempted=False,
            model_used=_model_name(),
            latency_ms=latency_ms,
            ip_address=_client_ip(request),
        )

        logger.info("chat_request_processed", session_id=session.id)

        return ChatResponse(messages=result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("chat_request_failed", session_id=session.id, error=str(e), exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/chat/stream")
@limiter.limit(settings.RATE_LIMIT_ENDPOINTS["chat_stream"][0])
async def chat_stream(
    request: Request,
    chat_request: ChatRequest,
    session: Session = Depends(get_current_session),
):
    """Process a chat request using LangGraph with streaming response.

    Args:
        request: The FastAPI request object for rate limiting.
        chat_request: The chat request containing messages.
        session: The current session from the auth token.

    Returns:
        StreamingResponse: A streaming response of the chat completion.

    Raises:
        HTTPException: If there's an error processing the request.
    """
    try:
        logger.info(
            "stream_chat_request_received",
            session_id=session.id,
            message_count=len(chat_request.messages),
        )

        async def event_generator():
            """Generate streaming events.

            Yields:
                str: Server-sent events in JSON format.

            Raises:
                Exception: If there's an error during streaming.
            """
            t0 = time.perf_counter()
            try:
                full_response = ""
                with llm_stream_duration_seconds.labels(model=_model_name()).time():
                    async for chunk in agent.get_stream_response(
                        chat_request.messages, session.id, user_id=str(session.user_id)
                    ):
                        full_response += chunk
                        response = StreamResponse(content=chunk, done=False)
                        yield f"data: {json.dumps(response.model_dump())}\n\n"

                final_response = StreamResponse(content="", done=True)
                yield f"data: {json.dumps(final_response.model_dump())}\n\n"

                latency_ms = (time.perf_counter() - t0) * 1000
                await log_agent_action(
                    user_id=session.user_id,
                    action_type="chat_stream",
                    input_payload=chat_request.model_dump_json(),
                    output_summary=full_response[:200],
                    pii_detected=False,
                    injection_attempted=False,
                    model_used=_model_name(),
                    latency_ms=latency_ms,
                    ip_address=_client_ip(request),
                )

            except Exception as e:
                logger.error(
                    "stream_chat_request_failed",
                    session_id=session.id,
                    error=str(e),
                    exc_info=True,
                )
                error_response = StreamResponse(content=str(e), done=True)
                yield f"data: {json.dumps(error_response.model_dump())}\n\n"

        return StreamingResponse(event_generator(), media_type="text/event-stream")

    except Exception as e:
        logger.error(
            "stream_chat_request_failed",
            session_id=session.id,
            error=str(e),
            exc_info=True,
        )
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/messages", response_model=ChatResponse)
@limiter.limit(settings.RATE_LIMIT_ENDPOINTS["messages"][0])
async def get_session_messages(
    request: Request,
    session: Session = Depends(get_current_session),
):
    """Get all messages for a session.

    Args:
        request: The FastAPI request object for rate limiting.
        session: The current session from the auth token.

    Returns:
        ChatResponse: All messages in the session.

    Raises:
        HTTPException: If there's an error retrieving the messages.
    """
    try:
        t0 = time.perf_counter()
        messages = await agent.get_chat_history(session.id)
        latency_ms = (time.perf_counter() - t0) * 1000
        await log_agent_action(
            user_id=session.user_id,
            action_type="read_messages",
            input_payload=json.dumps({"session_id": session.id}),
            output_summary=json.dumps(messages)[:200] if messages else "",
            pii_detected=False,
            injection_attempted=False,
            model_used="n/a",
            latency_ms=latency_ms,
            ip_address=_client_ip(request),
        )
        return ChatResponse(messages=messages)
    except Exception as e:
        logger.error("get_messages_failed", session_id=session.id, error=str(e), exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/messages")
@limiter.limit(settings.RATE_LIMIT_ENDPOINTS["messages"][0])
async def clear_chat_history(
    request: Request,
    session: Session = Depends(get_current_session),
):
    """Clear all messages for a session.

    Args:
        request: The FastAPI request object for rate limiting.
        session: The current session from the auth token.

    Returns:
        dict: A message indicating the chat history was cleared.
    """
    try:
        t0 = time.perf_counter()
        await agent.clear_chat_history(session.id)
        latency_ms = (time.perf_counter() - t0) * 1000
        await log_agent_action(
            user_id=session.user_id,
            action_type="clear_history",
            input_payload=json.dumps({"session_id": session.id}),
            output_summary="cleared",
            pii_detected=False,
            injection_attempted=False,
            model_used="n/a",
            latency_ms=latency_ms,
            ip_address=_client_ip(request),
        )
        return {"message": "Chat history cleared successfully"}
    except Exception as e:
        logger.error("clear_chat_history_failed", session_id=session.id, error=str(e), exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))
