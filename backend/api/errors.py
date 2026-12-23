"""API exception types and standardized error handlers."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from fastapi import HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from backend.api.schemas.common import ErrorDetail, ErrorResponse

logger = logging.getLogger(__name__)


class AppAPIException(Exception):
    """Base exception for application-layer API errors matching the API error contract."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        stage: Optional[str] = None,
        generation_run_id: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.stage = stage
        self.generation_run_id = generation_run_id


class NotFoundException(AppAPIException):
    """HTTP 404 Resource Not Found."""

    def __init__(
        self,
        message: str = "Resource was not found.",
        code: str = "RESOURCE_NOT_FOUND",
        stage: Optional[str] = None,
        generation_run_id: Optional[str] = None,
    ) -> None:
        super().__init__(
            status_code=404,
            code=code,
            message=message,
            stage=stage,
            generation_run_id=generation_run_id,
        )


class ConflictException(AppAPIException):
    """HTTP 409 Conflict."""

    def __init__(
        self,
        code: str,
        message: str,
        stage: Optional[str] = None,
        generation_run_id: Optional[str] = None,
    ) -> None:
        super().__init__(
            status_code=409,
            code=code,
            message=message,
            stage=stage,
            generation_run_id=generation_run_id,
        )


class UnprocessableException(AppAPIException):
    """HTTP 422 Unprocessable Entity."""

    def __init__(
        self,
        code: str,
        message: str,
        stage: Optional[str] = None,
        generation_run_id: Optional[str] = None,
    ) -> None:
        super().__init__(
            status_code=422,
            code=code,
            message=message,
            stage=stage,
            generation_run_id=generation_run_id,
        )


class DatabaseUnavailableException(AppAPIException):
    """HTTP 500 Database Unavailable."""

    def __init__(
        self,
        message: str = "Database connection is unavailable.",
    ) -> None:
        super().__init__(
            status_code=500,
            code="DATABASE_UNAVAILABLE",
            message=message,
        )


def make_error_envelope(
    code: str,
    message: str,
    stage: Optional[str] = None,
    generation_run_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build canonical ErrorResponse dictionary."""
    envelope = ErrorResponse(
        error=ErrorDetail(code=code, message=message, stage=stage),
        generation_run_id=generation_run_id,
    )
    return envelope.model_dump()


async def app_api_exception_handler(
    request: Request, exc: AppAPIException
) -> JSONResponse:
    """Handle explicit application API exceptions."""
    payload = make_error_envelope(
        code=exc.code,
        message=exc.message,
        stage=exc.stage,
        generation_run_id=exc.generation_run_id,
    )
    return JSONResponse(status_code=exc.status_code, content=payload)


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Handle FastAPI / Pydantic schema validation errors."""
    error_msgs = []
    for err in exc.errors():
        loc = " -> ".join(str(l) for l in err.get("loc", []))
        msg = err.get("msg", "invalid")
        error_msgs.append(f"{loc}: {msg}" if loc else msg)
    safe_message = "Request body failed schema validation. " + "; ".join(error_msgs) if error_msgs else "Request body failed schema validation."
    payload = make_error_envelope(
        code="VALIDATION_ERROR",
        message=safe_message,
    )
    return JSONResponse(status_code=422, content=payload)


async def http_exception_handler(
    request: Request, exc: HTTPException
) -> JSONResponse:
    """Handle standard Starlette / FastAPI HTTP exceptions."""
    code = "RESOURCE_NOT_FOUND" if exc.status_code == 404 else "INTERNAL_SERVER_ERROR"
    message = str(exc.detail) if exc.detail else "An HTTP error occurred."
    payload = make_error_envelope(
        code=code,
        message=message,
    )
    return JSONResponse(status_code=exc.status_code, content=payload)


async def unhandled_exception_handler(
    request: Request, exc: Exception
) -> JSONResponse:
    """Handle unexpected server errors without exposing paths or traces."""
    logger.exception("Unhandled server exception: %s", exc)
    payload = make_error_envelope(
        code="INTERNAL_SERVER_ERROR",
        message="An unexpected internal error occurred.",
    )
    return JSONResponse(status_code=500, content=payload)

