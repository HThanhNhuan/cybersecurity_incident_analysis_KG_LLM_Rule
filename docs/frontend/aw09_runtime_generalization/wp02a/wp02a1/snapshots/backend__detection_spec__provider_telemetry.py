"""Request-scoped LLM provider execution telemetry, fingerprinting, and sanitization (WP02A.1 CHG-03).

Provides immutable, request-scoped provenance records returned alongside provider outputs
and attached to typed provider exceptions so concurrent or sequential calls never share
or corrupt per-request telemetry.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple
import uuid

from pydantic import BaseModel, ConfigDict, Field


_SECRET_PATTERNS = (
    (re.compile(r"AIza[0-9A-Za-z_\-]{10,}"), "[REDACTED]"),
    (re.compile(r"sk-[A-Za-z0-9_\-]{10,}"), "[REDACTED]"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(x-goog-api-key\s*[:=]\s*)[^\s,;'\"]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(authorization\s*[:=]\s*)[^\s,;'\"]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(api[_-]?key\s*[:=]\s*)[^\s,;'\"]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"([?&]key=)[^&\s'\"]+", re.IGNORECASE), r"\1[REDACTED]"),
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def new_invocation_id() -> str:
    """Generate a unique per-invocation UUID4 string."""
    return str(uuid.uuid4())


def sanitize_provider_text(
    raw: Any,
    *secrets: Optional[str],
    max_length: int = 500,
) -> str:
    """Redact credentials, API keys, and tokens from provider messages."""
    text = str(raw) if raw is not None else ""
    for secret in secrets:
        if secret and isinstance(secret, str):
            text = text.replace(secret, "[REDACTED]")
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    if len(text) > max_length:
        text = text[:max_length] + "..."
    return text


def parse_retry_after_seconds(
    headers: Optional[Mapping[str, Any]],
    *,
    max_cap_seconds: float = 5.0,
) -> Tuple[Optional[float], Optional[float]]:
    """Parse numeric Retry-After header and compute bounded sleep duration.

    Returns:
        Tuple of (raw_retry_after_seconds, bounded_sleep_seconds).
        Returns (None, None) when header is absent or not a valid non-negative number.
    """
    if not headers:
        return None, None

    raw_val: Any = None
    for k, v in headers.items():
        if str(k).lower() == "retry-after":
            raw_val = v
            break
    if raw_val is None:
        return None, None

    try:
        parsed = float(str(raw_val).strip())
    except (TypeError, ValueError):
        return None, None

    if parsed < 0 or parsed != parsed:  # NaN or negative check
        return None, None

    bounded = min(parsed, max(0.0, float(max_cap_seconds)))
    return parsed, bounded


def extract_provider_request_id(
    headers: Optional[Mapping[str, Any]] = None,
    response_obj: Any = None,
) -> Optional[str]:
    """Extract provider request/correlation ID from headers or response attributes."""
    header_candidates = (
        "x-request-id",
        "request-id",
        "x-goog-request-id",
        "x-guploader-uploadid",
        "x-cloud-trace-context",
    )
    if headers:
        lower_map = {str(k).lower(): v for k, v in headers.items()}
        for key in header_candidates:
            val = lower_map.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()

    if response_obj is not None:
        for attr in ("_request_id", "request_id", "id", "responseId"):
            val = getattr(response_obj, attr, None)
            if isinstance(val, str) and val.strip():
                return val.strip()
        if isinstance(response_obj, Mapping):
            for key in ("responseId", "id", "request_id"):
                val = response_obj.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()

    return None


def compute_request_fingerprint(
    *,
    provider_vendor: Optional[str],
    requested_model: Optional[str],
    invocation_purpose: str,
    system_prompt: str,
    user_prompt: str,
    response_schema: Any = None,
    temperature: Optional[float] = None,
    max_output_tokens: Optional[int] = None,
) -> str:
    """Compute canonical SHA-256 digest of request parameters excluding secrets/headers."""
    normalized_schema: Any = None
    if response_schema is not None:
        if hasattr(response_schema, "model_json_schema"):
            normalized_schema = response_schema.model_json_schema()
        elif isinstance(response_schema, (dict, list, str, int, float, bool)):
            normalized_schema = response_schema
        else:
            normalized_schema = str(response_schema)

    payload = {
        "provider_vendor": provider_vendor,
        "requested_model": requested_model,
        "invocation_purpose": invocation_purpose,
        "system_prompt": system_prompt,
        "user_prompt": user_prompt,
        "response_schema": normalized_schema,
        "temperature": temperature,
        "max_output_tokens": max_output_tokens,
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def classify_provider_identity(provider: Any) -> Tuple[str, str, Optional[str]]:
    """Classify (provider_class, provider_mode, provider_vendor) strictly without heuristics leakage."""
    if provider is None:
        return "None", "NOT_AVAILABLE", None

    cls_name = provider.__class__.__name__
    lower = cls_name.lower()
    if "gemini" in lower:
        return cls_name, "EXTERNAL_LIVE_PROVIDER", "gemini"
    if "openai" in lower:
        return cls_name, "EXTERNAL_LIVE_PROVIDER", "openai"
    if "controlled" in lower:
        return cls_name, "CONTROLLED_TEST_PROVIDER", "controlled"
    if any(tok in lower for tok in ("mock", "fake", "deterministic", "test")):
        return cls_name, "CONTROLLED_TEST_PROVIDER", "test"
    return cls_name, "EXTERNAL_LIVE_PROVIDER", None


class AttemptOutcomeRecord(BaseModel):
    """Per-attempt outcome trace attached to ProviderExecutionTelemetry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    attempt_number: int = Field(..., ge=1)
    outcome: str = Field(...)
    http_status: Optional[int] = Field(default=None)
    provider_request_id: Optional[str] = Field(default=None)
    retry_after_seconds: Optional[float] = Field(default=None)
    applied_backoff_seconds: Optional[float] = Field(default=None)
    elapsed_ms: int = Field(default=0, ge=0)
    sanitized_error_code: Optional[str] = Field(default=None)
    sanitized_error_message: Optional[str] = Field(default=None)


class ProviderExecutionTelemetry(BaseModel):
    """Immutable, request-scoped provider execution provenance record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    telemetry_schema_version: str = Field(default="1.0")
    invocation_id: str = Field(...)
    generation_run_id: Optional[str] = Field(default=None)
    invocation_purpose: str = Field(default="SPEC_DRAFT")
    provider_class: str = Field(...)
    provider_vendor: Optional[str] = Field(default=None)
    provider_mode: str = Field(...)
    requested_model: Optional[str] = Field(default=None)
    runtime_model: Optional[str] = Field(
        default=None,
        description="Runtime model identifier returned by provider response; None if absent (never inferred).",
    )
    execution_status: str = Field(...)  # SUCCEEDED, FAILED, NOT_DISPATCHED_CONFIG_ERROR
    external_execution_verified: bool = Field(default=False)
    request_fingerprint_sha256: str = Field(...)
    provider_request_id: Optional[str] = Field(default=None)
    attempt_count: int = Field(default=0, ge=0)
    attempt_outcomes: List[AttemptOutcomeRecord] = Field(default_factory=list)
    retry_reasons: List[str] = Field(default_factory=list)
    timeout_seconds: Optional[float] = Field(default=None)
    http_status: Optional[int] = Field(default=None)
    prompt_tokens: Optional[int] = Field(default=None)
    completion_tokens: Optional[int] = Field(default=None)
    total_tokens: Optional[int] = Field(default=None)
    latency_ms: Optional[int] = Field(default=None)
    started_at_utc: str = Field(...)
    completed_at_utc: str = Field(...)
    error_category: Optional[str] = Field(default=None)
    sanitized_error_code: Optional[str] = Field(default=None)
    sanitized_error_message: Optional[str] = Field(default=None)


class ProviderInvocationResult(BaseModel):
    """Typed wrapper pairing generated output payload with request-scoped telemetry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    output: Any = Field(...)
    telemetry: ProviderExecutionTelemetry = Field(...)
