"""Request-scoped LLM provider execution telemetry, fingerprinting, and sanitization (WP02A.1 CHG-03).

Provides immutable, request-scoped provenance records returned alongside provider outputs
and attached to typed provider exceptions so concurrent or sequential calls never share
or corrupt per-request telemetry.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import inspect
import json
import os
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple
from unittest.mock import NonCallableMock
import uuid

from pydantic import BaseModel, ConfigDict, Field


EXECUTION_ORIGINS = (
    "CONTROLLED_DETERMINISTIC",
    "FAKE_TEST_PROVIDER",
    "MOCKED_EXTERNAL_TRANSPORT",
    "ACTUAL_EXTERNAL_TRANSPORT",
    "UNKNOWN_UNVERIFIED",
    "PRE_DISPATCH_CONFIG_ERROR",
)

SCIENTIFIC_ELIGIBILITY_STATES = (
    "ELIGIBLE_EXTERNAL_VERIFIED",
    "CONTROLLED_ONLY",
    "INELIGIBLE_MOCKED_TRANSPORT",
    "INELIGIBLE_FAKE_TEST",
    "INELIGIBLE_UNKNOWN_ORIGIN",
    "PRE_DISPATCH_CONFIG_ERROR",
)


_SECRET_PATTERNS = (
    (re.compile(r"AIza[0-9A-Za-z_\-]{10,}"), "[REDACTED]"),
    (re.compile(r"sk-[A-Za-z0-9_\-]{10,}"), "[REDACTED]"),
    (re.compile(r"ya29\.[0-9A-Za-z\-_]{10,}"), "[REDACTED]"),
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


class ProviderIdentity(BaseModel):
    """Explicit, non-heuristic classification of an LLM provider instance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider_class: str
    provider_mode: str  # EXTERNAL_LIVE_PROVIDER | CONTROLLED_TEST_PROVIDER | UNKNOWN_UNVERIFIED_PROVIDER | NOT_AVAILABLE
    provider_vendor: Optional[str] = None
    trusted_external: bool = False
    identity_source: str = "UNVERIFIED_UNKNOWN"
    default_execution_origin: str = "UNKNOWN_UNVERIFIED"


_EXACT_CLASS_REGISTRY: Dict[Tuple[str, str], Tuple[str, Optional[str], bool, str, str]] = {
    (
        "backend.detection_spec.gemini_provider",
        "GeminiProvider",
    ): (
        "EXTERNAL_LIVE_PROVIDER",
        "gemini",
        True,
        "EXPLICIT_CLASS_ALLOWLIST",
        "UNKNOWN_UNVERIFIED",
    ),
    (
        "backend.detection_spec.openai_provider",
        "OpenAIResponsesProvider",
    ): (
        "EXTERNAL_LIVE_PROVIDER",
        "openai",
        True,
        "EXPLICIT_CLASS_ALLOWLIST",
        "UNKNOWN_UNVERIFIED",
    ),
    (
        "backend.application.integration.controlled_demo_llm_provider",
        "ControlledDemoLLMProvider",
    ): (
        "CONTROLLED_TEST_PROVIDER",
        "controlled",
        False,
        "EXPLICIT_CONTROLLED_CLASS",
        "CONTROLLED_DETERMINISTIC",
    ),
    (
        "backend.detection_spec.llm_provider",
        "FakeLLMProvider",
    ): (
        "CONTROLLED_TEST_PROVIDER",
        "test",
        False,
        "EXPLICIT_TEST_STUB",
        "FAKE_TEST_PROVIDER",
    ),
    (
        "backend.detection_spec.llm_provider",
        "LiveLLMProvider",
    ): (
        "CONTROLLED_TEST_PROVIDER",
        "test",
        False,
        "EXPLICIT_TEST_STUB",
        "FAKE_TEST_PROVIDER",
    ),
}


def resolve_provider_identity(provider: Any) -> ProviderIdentity:
    """Resolve provider identity strictly via verified exact class membership (no substring spoofing)."""
    if provider is None:
        return ProviderIdentity(
            provider_class="None",
            provider_mode="NOT_AVAILABLE",
            provider_vendor=None,
            trusted_external=False,
            identity_source="NONE_SUPPLIED",
            default_execution_origin="PRE_DISPATCH_CONFIG_ERROR",
        )

    if isinstance(provider, NonCallableMock):
        return ProviderIdentity(
            provider_class=provider.__class__.__name__,
            provider_mode="CONTROLLED_TEST_PROVIDER",
            provider_vendor="test",
            trusted_external=False,
            identity_source="EXPLICIT_MOCK_OBJECT",
            default_execution_origin="FAKE_TEST_PROVIDER",
        )

    cls = type(provider)
    mod_name = getattr(cls, "__module__", "")
    cls_name = getattr(cls, "__name__", str(cls))

    reg = _EXACT_CLASS_REGISTRY.get((mod_name, cls_name))
    if reg is not None:
        mode, vendor, trusted_ext, id_src, default_origin = reg
        return ProviderIdentity(
            provider_class=cls_name,
            provider_mode=mode,
            provider_vendor=vendor,
            trusted_external=trusted_ext,
            identity_source=id_src,
            default_execution_origin=default_origin,
        )

    # Known integration suite test class defined in tests/integration/conftest.py
    if cls_name == "ControlledTestLLMProvider":
        src_file = (inspect.getsourcefile(cls) or "").replace("\\", "/")
        if mod_name.startswith("tests.") or src_file.endswith("/tests/integration/conftest.py"):
            return ProviderIdentity(
                provider_class=cls_name,
                provider_mode="CONTROLLED_TEST_PROVIDER",
                provider_vendor="test",
                trusted_external=False,
                identity_source="EXPLICIT_INTEGRATION_TEST_CLASS",
                default_execution_origin="FAKE_TEST_PROVIDER",
            )

    # Unknown classes MUST NEVER default to EXTERNAL_LIVE_PROVIDER even if named *Gemini* / *OpenAI*
    return ProviderIdentity(
        provider_class=cls_name,
        provider_mode="UNKNOWN_UNVERIFIED_PROVIDER",
        provider_vendor=None,
        trusted_external=False,
        identity_source="UNVERIFIED_UNKNOWN",
        default_execution_origin="UNKNOWN_UNVERIFIED",
    )


def classify_provider_identity(provider: Any) -> Tuple[str, str, Optional[str]]:
    """Backward-compatible 3-tuple view of resolve_provider_identity()."""
    ident = resolve_provider_identity(provider)
    return ident.provider_class, ident.provider_mode, ident.provider_vendor


def assess_httpx_transport_origin(
    *,
    injected_client: Any,
    active_client: Any,
    response_obj: Any = None,
) -> Tuple[str, bool, str]:
    """Verify whether an HTTPX request used genuine HTTPX network transport vs mock/stub.

    Returns:
        (execution_origin, transport_evidence_verified, reason)
    """
    import httpx

    if injected_client is not None:
        if (
            isinstance(injected_client, NonCallableMock)
            or type(injected_client) is not httpx.Client
            or type(getattr(injected_client, "_transport", None)) is not httpx.HTTPTransport
        ):
            return "MOCKED_EXTERNAL_TRANSPORT", False, "Injected non-HTTPTransport HTTP client."

    if active_client is None or isinstance(active_client, NonCallableMock):
        return "MOCKED_EXTERNAL_TRANSPORT", False, "Mock or absent HTTP client."

    if type(active_client) is not httpx.Client:
        return "MOCKED_EXTERNAL_TRANSPORT", False, f"Non-standard HTTP client type '{type(active_client).__name__}'."

    transport = getattr(active_client, "_transport", None)
    if type(transport) is not httpx.HTTPTransport:
        return "MOCKED_EXTERNAL_TRANSPORT", False, f"Non-HTTPTransport transport '{type(transport).__name__}'."

    post_attr = getattr(active_client, "post", None)
    if isinstance(post_attr, NonCallableMock) or hasattr(post_attr, "assert_called"):
        return "MOCKED_EXTERNAL_TRANSPORT", False, "Monkeypatched or mocked client.post method."

    if response_obj is not None:
        if isinstance(response_obj, NonCallableMock) or type(response_obj) is not httpx.Response:
            return "MOCKED_EXTERNAL_TRANSPORT", False, "Mock or synthetic non-httpx.Response object."

    return "ACTUAL_EXTERNAL_TRANSPORT", True, "Verified httpx.Client with genuine httpx.HTTPTransport."


def assess_openai_transport_origin(
    *,
    injected_client: Any,
    active_client: Any,
    response_obj: Any = None,
) -> Tuple[str, bool, str]:
    """Verify whether an OpenAI SDK call used genuine OpenAI SDK client vs mock/stub."""
    import openai

    if active_client is None or isinstance(active_client, NonCallableMock):
        return "MOCKED_EXTERNAL_TRANSPORT", False, "Mock or absent OpenAI client."

    if type(active_client) is not openai.OpenAI:
        return "MOCKED_EXTERNAL_TRANSPORT", False, f"Non-OpenAI SDK client type '{type(active_client).__name__}'."

    responses_attr = getattr(active_client, "responses", None)
    parse_attr = getattr(responses_attr, "parse", None) if responses_attr is not None else None
    if (
        responses_attr is None
        or isinstance(responses_attr, NonCallableMock)
        or parse_attr is None
        or isinstance(parse_attr, NonCallableMock)
        or hasattr(parse_attr, "assert_called")
    ):
        return "MOCKED_EXTERNAL_TRANSPORT", False, "Mocked or patched responses.parse client interface."

    inner_client = getattr(active_client, "_client", None)
    if inner_client is not None and (
        isinstance(inner_client, NonCallableMock)
        or hasattr(inner_client, "send") and isinstance(getattr(inner_client, "send"), NonCallableMock)
    ):
        return "MOCKED_EXTERNAL_TRANSPORT", False, "Mocked internal SDK HTTP client."

    if injected_client is not None and type(injected_client) is not openai.OpenAI:
        return "MOCKED_EXTERNAL_TRANSPORT", False, "Injected non-OpenAI SDK client."

    if response_obj is not None:
        resp_mod = getattr(type(response_obj), "__module__", "")
        if isinstance(response_obj, NonCallableMock) or isinstance(response_obj, dict) or not resp_mod.startswith("openai."):
            return "MOCKED_EXTERNAL_TRANSPORT", False, "Non-SDK or mock response object."

    return "ACTUAL_EXTERNAL_TRANSPORT", True, "Verified official openai.OpenAI SDK transport."


def compute_scientific_eligibility(
    *,
    execution_origin: str,
    execution_status: str,
    trusted_external: bool,
    external_execution_verified: bool,
) -> str:
    """Derive fail-closed scientific eligibility state from provenance without inference."""
    if execution_status == "NOT_DISPATCHED_CONFIG_ERROR" or execution_origin == "PRE_DISPATCH_CONFIG_ERROR":
        return "PRE_DISPATCH_CONFIG_ERROR"
    if execution_origin == "CONTROLLED_DETERMINISTIC":
        return "CONTROLLED_ONLY"
    if execution_origin == "FAKE_TEST_PROVIDER":
        return "INELIGIBLE_FAKE_TEST"
    if execution_origin == "MOCKED_EXTERNAL_TRANSPORT":
        return "INELIGIBLE_MOCKED_TRANSPORT"
    if execution_origin == "ACTUAL_EXTERNAL_TRANSPORT":
        if trusted_external and external_execution_verified and execution_status == "SUCCEEDED":
            return "ELIGIBLE_EXTERNAL_VERIFIED"
        return "INELIGIBLE_UNKNOWN_ORIGIN"
    return "INELIGIBLE_UNKNOWN_ORIGIN"


class AttemptOutcomeRecord(BaseModel):
    """Per-attempt outcome trace attached to ProviderExecutionTelemetry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    attempt_number: int = Field(..., ge=1)
    outcome: str = Field(...)
    execution_origin: str = Field(default="UNKNOWN_UNVERIFIED")
    transport_dispatched: bool = Field(default=False)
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

    telemetry_schema_version: str = Field(default="1.1")
    invocation_id: str = Field(...)
    generation_run_id: Optional[str] = Field(default=None)
    invocation_purpose: str = Field(default="SPEC_DRAFT")
    provider_class: str = Field(...)
    provider_vendor: Optional[str] = Field(default=None)
    provider_mode: str = Field(...)
    provider_trusted_external: bool = Field(default=False)
    provider_identity_source: str = Field(default="UNVERIFIED_UNKNOWN")
    execution_origin: str = Field(default="UNKNOWN_UNVERIFIED")
    scientific_eligibility: str = Field(default="INELIGIBLE_UNKNOWN_ORIGIN")
    requested_model: Optional[str] = Field(default=None)
    runtime_model: Optional[str] = Field(
        default=None,
        description="Runtime model identifier returned by provider response; None if absent (never inferred).",
    )
    execution_status: str = Field(...)  # SUCCEEDED, FAILED, NOT_DISPATCHED_CONFIG_ERROR
    external_execution_verified: bool = Field(default=False)
    fingerprint_scope: str = Field(default="CANONICAL_EFFECTIVE_REQUEST_PARAMETERS")
    request_fingerprint_sha256: str = Field(...)
    provider_request_id: Optional[str] = Field(default=None)
    attempt_count: int = Field(
        default=0,
        ge=0,
        description="Provider-operation invocation attempts (0 on pre-dispatch config failure; <=2 when bounded retry occurs).",
    )
    actual_external_dispatch_count: Optional[int] = Field(
        default=0,
        description="Genuine unmocked external HTTP/SDK dispatches (0 for controlled/mocked/config errors, None when unknown).",
    )
    external_response_count: Optional[int] = Field(
        default=0,
        description="Responses received over verified actual external transport (0 for controlled/mocked/config errors, None when unknown).",
    )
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
