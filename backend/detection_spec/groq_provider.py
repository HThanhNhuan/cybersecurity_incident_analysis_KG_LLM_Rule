"""GroqCloud Live Provider Integration for AW09-WP02A.4-B1-R1.

Provides OpenAI-compatible GroqCloud integration via chat.completions with:
- Effective HTTP transport boundary instrumentation (httpx event_hooks + pre/post checks)
- Mandatory shared single-process pilot budget enforcement (<=6 primary, <=2 repair, <=2 retry, <=10 total)
- Explicit, versioned structured-output modes (json_schema / json_object) with strict-schema inspection
- Direct TLS transport defaults (trust_env=False, follow_redirects=False, verify=True)
- SDK automatic retry suppression (max_retries=0) and bounded transient retries (<=1)
- Full request-scoped provenance telemetry and gsk_ secret redaction
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import logging
import os
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Type, Union

import httpx
from pydantic import BaseModel, Field

from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
from backend.detection_spec.provider_telemetry import (
    AttemptOutcomeRecord,
    DEFAULT_VENDOR_BASE_URLS,
    ProviderExecutionTelemetry,
    ProviderInvocationResult,
    assess_groq_transport_origin,
    compute_request_fingerprint,
    compute_scientific_eligibility,
    extract_provider_request_id,
    new_invocation_id,
    parse_retry_after_seconds,
    resolve_provider_identity,
    sanitize_endpoint_url,
    sanitize_provider_text,
    utc_now_iso,
)

logger = logging.getLogger("groq_provider")

GROQ_STRUCTURED_OUTPUT_MODE_VERSION = "groq_structured_v1"
GROQ_STRICT_SCHEMA_V2_VERSION = "groq_strict_schema_v2"
GROQ_VALID_STRUCTURED_OUTPUT_MODE_VERSIONS = (
    GROQ_STRUCTURED_OUTPUT_MODE_VERSION,
    GROQ_STRICT_SCHEMA_V2_VERSION,
)
GROQ_VALID_STRUCTURED_OUTPUT_MODES = ("json_schema", "json_object")

# Documented Groq structured-output compatibility (console.groq.com/docs/structured-outputs);
# actual account availability remains NOT_VERIFIED until an authorized live check runs.
GROQ_DOCUMENTED_STRUCTURED_OUTPUT_SUPPORT: Dict[str, Dict[str, Any]] = {
    "openai/gpt-oss-20b": {"json_schema_strict": True, "json_object": True},
    "openai/gpt-oss-120b": {"json_schema_strict": True, "json_object": True},
    "llama-3.3-70b-versatile": {"json_schema_strict": False, "json_object": True},
    "meta-llama/llama-4-scout-17b-16e-instruct": {"json_schema_strict": False, "json_object": True},
}


class GroqProviderError(Exception):
    """Base exception for all GroqCloud provider operations."""

    def __init__(
        self,
        message: str = "",
        *,
        telemetry: Optional[ProviderExecutionTelemetry] = None,
        error_code: Optional[str] = None,
    ) -> None:
        self.telemetry = telemetry
        self.error_code = error_code
        super().__init__(message)


class GroqLiveDisabledError(GroqProviderError):
    """Raised when GROQ_LIVE_ENABLED != 'true'."""


class GroqKeyMissingError(GroqProviderError):
    """Raised when GROQ_API_KEY is missing or empty."""


class GroqModelMissingError(GroqProviderError):
    """Raised when GROQ_MODEL is missing or empty."""


class GroqConfigurationError(GroqProviderError):
    """Raised on invalid Groq configuration (e.g. invalid structured_output_mode)."""


class GroqAuthenticationError(GroqProviderError):
    """Raised on HTTP 401 authentication failure. Fail closed, 0 retries."""


class GroqPermissionDeniedError(GroqProviderError):
    """Raised on HTTP 403/404 permission/model denial. Fail closed, 0 retries."""


class GroqQuotaError(GroqProviderError):
    """Raised on quota/billing exhaustion. Fail closed, 0 retries."""


class GroqRateLimitError(GroqProviderError):
    """Raised on transient HTTP 429 rate limit. Max 1 retry."""


class GroqTimeoutError(GroqProviderError):
    """Raised on request timeout. Max 1 retry."""


class GroqMalformedResponseError(GroqProviderError):
    """Raised on malformed JSON or schema validation failure. Fail closed, 0 retries."""


class GroqServerError(GroqProviderError):
    """Raised on HTTP 5xx or connection failure. Max 1 retry."""


class GroqBudgetExceededError(GroqProviderError):
    """Raised when pilot-wide dispatch budget cap is reached. Fail closed, 0 retries."""


class GroqBudgetGuardMissingError(GroqProviderError):
    """Raised when pilot_mode=True without a shared PilotExecutionContext/budget guard."""


class InstrumentedHTTPTransport(httpx.BaseTransport):
    """Minimal instrumented transport boundary immediately before genuine httpx.HTTPTransport delegation."""

    def __init__(
        self,
        inner_transport: httpx.HTTPTransport,
        *,
        invocation_id: str,
        attempt_number: int,
        purpose: str,
        attempt_state: Dict[str, Any],
        official_vendor_dispatch: bool = False,
        budget_guard: Optional["SharedPilotBudgetGuard"] = None,
    ) -> None:
        if type(inner_transport) is not httpx.HTTPTransport:
            raise TypeError("InstrumentedHTTPTransport requires a genuine httpx.HTTPTransport instance.")
        self.inner_transport = inner_transport
        self.invocation_id = invocation_id
        self.attempt_number = attempt_number
        self.purpose = purpose
        self.attempt_state = attempt_state
        self.official_vendor_dispatch = bool(official_vendor_dispatch)
        self.budget_guard = budget_guard

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        req_url = sanitize_endpoint_url(str(request.url))
        self.attempt_state["request_url"] = req_url
        self.attempt_state["request_obj"] = request
        if self.budget_guard is not None:
            self.budget_guard.reserve_dispatch(
                invocation_id=self.invocation_id,
                purpose=self.purpose,
                attempt_number=self.attempt_number,
                actual_transport=True,
                request_url=req_url,
            )
            self.attempt_state["budget_reservation_count"] = (
                int(self.attempt_state.get("budget_reservation_count") or 0) + 1
            )
        self.attempt_state["transport_entered"] = True
        self.attempt_state["transport_dispatch_count"] = (
            int(self.attempt_state.get("transport_dispatch_count") or 0) + 1
        )
        if self.official_vendor_dispatch:
            self.attempt_state["actual_external_dispatch_count"] = (
                int(self.attempt_state.get("actual_external_dispatch_count") or 0) + 1
            )

        response = self.inner_transport.handle_request(request)
        self.attempt_state["response_received"] = True
        self.attempt_state["http_status"] = response.status_code
        self.attempt_state["headers"] = response.headers
        self.attempt_state["transport_response_count"] = (
            int(self.attempt_state.get("transport_response_count") or 0) + 1
        )
        resp_req = getattr(response, "_request", None)
        self.attempt_state["response_correlated"] = bool(
            (resp_req is None or resp_req is request)
            and self.attempt_state.get("invocation_id") == self.invocation_id
            and self.attempt_state.get("attempt_number") == self.attempt_number
        )
        return response

    def close(self) -> None:
        self.inner_transport.close()


class SharedPilotBudgetGuard:
    """Thread-safe intra-process fail-closed guard capping pilot dispatches.

    Enforces single-process caps:
    - max_primary = 6 (SPEC_DRAFT, attempt 1)
    - max_repair  = 2 (SPEC_REPAIR, attempt 1)
    - max_retry   = 2 (attempt_number > 1)
    - max_dispatches = 10 total

    Note: Uses threading.Lock (single controlled pilot process only; not cross-process).
    """

    def __init__(
        self,
        max_dispatches: int = 10,
        *,
        max_primary: int = 6,
        max_repair: int = 2,
        max_retry: int = 2,
    ) -> None:
        if max_dispatches < 1:
            raise ValueError("max_dispatches must be >= 1")
        self.max_dispatches = int(max_dispatches)
        self.max_primary = int(max_primary)
        self.max_repair = int(max_repair)
        self.max_retry = int(max_retry)
        self._lock = threading.Lock()
        self._used = 0
        self._primary_used = 0
        self._repair_used = 0
        self._retry_used = 0
        self._actual_dispatches: List[Dict[str, Any]] = []
        self._reservations: List[Dict[str, Any]] = []

    @property
    def used_dispatches(self) -> int:
        with self._lock:
            return self._used

    @property
    def remaining_dispatches(self) -> int:
        with self._lock:
            return max(0, self.max_dispatches - self._used)

    @property
    def breakdown(self) -> Dict[str, int]:
        with self._lock:
            return {
                "total": self._used,
                "primary": self._primary_used,
                "repair": self._repair_used,
                "retry": self._retry_used,
            }

    @property
    def reservation_records(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._reservations)

    @property
    def actual_dispatch_records(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._actual_dispatches)

    def _classify_bucket(self, purpose: str, attempt_number: int) -> str:
        if attempt_number > 1:
            return "retry"
        if purpose == "SPEC_REPAIR":
            return "repair"
        return "primary"

    def check_available(self, *, purpose: str = "SPEC_DRAFT", attempt_number: int = 1) -> None:
        """Fail closed before SDK entry if budget is already exhausted."""
        bucket = self._classify_bucket(purpose, attempt_number)
        with self._lock:
            if self._used >= self.max_dispatches:
                raise GroqBudgetExceededError(
                    f"Pilot total dispatch budget exhausted ({self._used}/{self.max_dispatches}).",
                    error_code="PILOT_DISPATCH_BUDGET_EXCEEDED",
                )
            if bucket == "primary" and self._primary_used >= self.max_primary:
                raise GroqBudgetExceededError(
                    f"Pilot primary dispatch budget exhausted ({self._primary_used}/{self.max_primary}).",
                    error_code="PILOT_PRIMARY_BUDGET_EXCEEDED",
                )
            if bucket == "repair" and self._repair_used >= self.max_repair:
                raise GroqBudgetExceededError(
                    f"Pilot repair dispatch budget exhausted ({self._repair_used}/{self.max_repair}).",
                    error_code="PILOT_REPAIR_BUDGET_EXCEEDED",
                )
            if bucket == "retry" and self._retry_used >= self.max_retry:
                raise GroqBudgetExceededError(
                    f"Pilot retry dispatch budget exhausted ({self._retry_used}/{self.max_retry}).",
                    error_code="PILOT_RETRY_BUDGET_EXCEEDED",
                )

    def reserve_dispatch(
        self,
        *,
        invocation_id: str,
        purpose: str = "SPEC_DRAFT",
        attempt_number: int = 1,
        actual_transport: bool = True,
        request_url: Optional[str] = None,
    ) -> int:
        """Atomically consume one dispatch slot at the transport boundary (or record reservation)."""
        bucket = self._classify_bucket(purpose, attempt_number)
        with self._lock:
            if self._used >= self.max_dispatches:
                raise GroqBudgetExceededError(
                    f"Pilot dispatch budget exhausted ({self._used}/{self.max_dispatches}); "
                    f"refusing dispatch for invocation_id={invocation_id}.",
                    error_code="PILOT_DISPATCH_BUDGET_EXCEEDED",
                )
            if bucket == "primary" and self._primary_used >= self.max_primary:
                raise GroqBudgetExceededError(
                    f"Pilot primary dispatch budget exhausted ({self._primary_used}/{self.max_primary}).",
                    error_code="PILOT_PRIMARY_BUDGET_EXCEEDED",
                )
            if bucket == "repair" and self._repair_used >= self.max_repair:
                raise GroqBudgetExceededError(
                    f"Pilot repair dispatch budget exhausted ({self._repair_used}/{self.max_repair}).",
                    error_code="PILOT_REPAIR_BUDGET_EXCEEDED",
                )
            if bucket == "retry" and self._retry_used >= self.max_retry:
                raise GroqBudgetExceededError(
                    f"Pilot retry dispatch budget exhausted ({self._retry_used}/{self.max_retry}).",
                    error_code="PILOT_RETRY_BUDGET_EXCEEDED",
                )

            rec = {
                "invocation_id": invocation_id,
                "purpose": purpose,
                "attempt_number": attempt_number,
                "bucket": bucket,
                "request_url": sanitize_endpoint_url(request_url) if request_url else None,
                "recorded_at_utc": utc_now_iso(),
            }
            self._reservations.append(rec)
            if not actual_transport:
                return self._used

            self._used += 1
            if bucket == "primary":
                self._primary_used += 1
            elif bucket == "repair":
                self._repair_used += 1
            else:
                self._retry_used += 1
            slot = self._used
            self._actual_dispatches.append({"slot": slot, **rec})
            return slot


# Backward-compatible alias
PilotDispatchBudgetGuard = SharedPilotBudgetGuard


class PilotExecutionContext:
    """Explicit pilot-scoped execution context binding one mandatory shared budget across all providers."""

    def __init__(
        self,
        *,
        pilot_id: str = "aw09_wp02a4_pilot",
        budget_guard: Optional[SharedPilotBudgetGuard] = None,
    ) -> None:
        self.pilot_id = pilot_id
        self.budget_guard = budget_guard or SharedPilotBudgetGuard(max_dispatches=10)


class SafeGroqMetadata(BaseModel):
    """Sanitized telemetry metadata for GroqCloud API generation calls."""

    model_config = {"extra": "forbid", "frozen": True}

    provider: str = Field(default="groq")
    model: str = Field(...)
    api_family: str = Field(default="chat.completions")
    structured_output_mode: str = Field(default="json_schema")
    response_id: Optional[str] = Field(default=None)
    status: Optional[str] = Field(default=None)
    latency_ms: Optional[float] = Field(default=None)
    input_tokens: Optional[int] = Field(default=None)
    output_tokens: Optional[int] = Field(default=None)
    total_tokens: Optional[int] = Field(default=None)


_DIAG_MAX_BODY_BYTES = 16384
_DIAG_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_DIAG_PARAM_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")
_DIAG_REQ_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")
_DIAG_UNSAFE_RE = re.compile(
    r"(?i)(?:authorization\s*:|bearer\s+[A-Za-z0-9_.\-]+|gsk_[0-9A-Za-z_\-]+|AIza[0-9A-Za-z_\-]+|"
    r"sk-[A-Za-z0-9_\-]+|<untrusted_context>|respond strictly with a single valid json object|"
    r"system_prompt|user_prompt|<[a-zA-Z!/][^>]*>|[\x00-\x08\x0b\x0c\x0e-\x1f])"
)


def _validate_diag_token(val: Any, pattern: re.Pattern[str]) -> Optional[str]:
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s or not pattern.match(s):
        return None
    if _DIAG_UNSAFE_RE.search(s):
        return None
    return s


def _contains_sensitive_fragment(text: str, sensitive_texts: Sequence[str]) -> bool:
    low_text = text.lower()
    for src in sensitive_texts:
        if not isinstance(src, str) or len(src) < 24:
            continue
        # Sample non-overlapping 24-char windows across prompt/ticket content
        step = 24
        for idx in range(0, len(src) - 23, step):
            frag = src[idx : idx + 24].strip()
            if len(frag) >= 20 and frag.lower() in low_text:
                return True
    return False


def extract_safe_provider_error_diagnostics(
    exc: Exception,
    *,
    api_key: Optional[str] = None,
    sensitive_texts: Sequence[str] = (),
) -> Dict[str, Any]:
    """Extract strictly validated, bounded, redacted diagnostics from an OpenAI/Groq status error."""
    hdrs, sc, raw_req_id = GroqProvider._extract_exc_headers_and_status(exc)
    req_id = _validate_diag_token(raw_req_id, _DIAG_REQ_ID_RE)
    status_prefix = f"Error code: {sc}" if sc is not None else "Provider error"

    raw_body: Any = getattr(exc, "body", None)
    oversized = False

    if raw_body is None:
        resp = getattr(exc, "response", None)
        if resp is not None:
            is_closed = bool(getattr(resp, "is_closed", False))
            is_consumed = bool(getattr(resp, "is_stream_consumed", False))
            if not is_closed or is_consumed:
                raw_content = getattr(resp, "content", None)
                if isinstance(raw_content, (bytes, bytearray)) and len(raw_content) > _DIAG_MAX_BODY_BYTES:
                    oversized = True
                else:
                    try:
                        txt = getattr(resp, "text", None)
                        if isinstance(txt, str):
                            if len(txt.encode("utf-8", errors="ignore")) > _DIAG_MAX_BODY_BYTES:
                                oversized = True
                            else:
                                raw_body = txt
                    except Exception:
                        raw_body = None

    if oversized:
        return {
            "http_status": sc,
            "provider_request_id": req_id,
            "provider_error_type": None,
            "provider_error_code": None,
            "provider_error_param": None,
            "safe_message": f"{status_prefix} (diagnostic body oversized)",
            "diagnostic_availability_status": "OVERSIZED",
        }

    if raw_body is None:
        return {
            "http_status": sc,
            "provider_request_id": req_id,
            "provider_error_type": None,
            "provider_error_code": None,
            "provider_error_param": None,
            "safe_message": status_prefix,
            "diagnostic_availability_status": "MISSING",
        }

    parsed_body: Any = raw_body
    if isinstance(raw_body, str):
        if not raw_body.strip():
            return {
                "http_status": sc,
                "provider_request_id": req_id,
                "provider_error_type": None,
                "provider_error_code": None,
                "provider_error_param": None,
                "safe_message": status_prefix,
                "diagnostic_availability_status": "EMPTY",
            }
        if len(raw_body.encode("utf-8", errors="ignore")) > _DIAG_MAX_BODY_BYTES:
            return {
                "http_status": sc,
                "provider_request_id": req_id,
                "provider_error_type": None,
                "provider_error_code": None,
                "provider_error_param": None,
                "safe_message": f"{status_prefix} (diagnostic body oversized)",
                "diagnostic_availability_status": "OVERSIZED",
            }
        try:
            parsed_body = json.loads(raw_body)
        except Exception:
            return {
                "http_status": sc,
                "provider_request_id": req_id,
                "provider_error_type": None,
                "provider_error_code": None,
                "provider_error_param": None,
                "safe_message": f"{status_prefix} (malformed non-JSON error body)",
                "diagnostic_availability_status": "MALFORMED_NON_JSON",
            }

    if not isinstance(parsed_body, Mapping):
        return {
            "http_status": sc,
            "provider_request_id": req_id,
            "provider_error_type": None,
            "provider_error_code": None,
            "provider_error_param": None,
            "safe_message": f"{status_prefix} (malformed non-JSON error body)",
            "diagnostic_availability_status": "MALFORMED_NON_JSON",
        }

    try:
        serialized_len = len(json.dumps(parsed_body, default=str).encode("utf-8", errors="ignore"))
    except Exception:
        serialized_len = _DIAG_MAX_BODY_BYTES + 1
    if serialized_len > _DIAG_MAX_BODY_BYTES:
        return {
            "http_status": sc,
            "provider_request_id": req_id,
            "provider_error_type": None,
            "provider_error_code": None,
            "provider_error_param": None,
            "safe_message": f"{status_prefix} (diagnostic body oversized)",
            "diagnostic_availability_status": "OVERSIZED",
        }

    err_obj = parsed_body.get("error") if isinstance(parsed_body.get("error"), Mapping) else parsed_body
    err_type = _validate_diag_token(err_obj.get("type"), _DIAG_TOKEN_RE)
    err_code = _validate_diag_token(err_obj.get("code"), _DIAG_TOKEN_RE)
    err_param = _validate_diag_token(err_obj.get("param"), _DIAG_PARAM_RE)
    raw_msg = err_obj.get("message")

    if raw_msg is None or (isinstance(raw_msg, str) and not raw_msg.strip()):
        avail = "EXTRACTED" if (err_type or err_code or err_param) else "EMPTY"
        return {
            "http_status": sc,
            "provider_request_id": req_id,
            "provider_error_type": err_type,
            "provider_error_code": err_code,
            "provider_error_param": err_param,
            "safe_message": status_prefix,
            "diagnostic_availability_status": avail,
        }

    if not isinstance(raw_msg, str):
        return {
            "http_status": sc,
            "provider_request_id": req_id,
            "provider_error_type": err_type,
            "provider_error_code": err_code,
            "provider_error_param": err_param,
            "safe_message": f"{status_prefix} (diagnostic message omitted: non-string)",
            "diagnostic_availability_status": "REDACTED_OR_OMITTED",
        }

    msg_clean = " ".join(raw_msg.split())
    unsafe = (
        bool(_DIAG_UNSAFE_RE.search(msg_clean))
        or (bool(api_key) and api_key in msg_clean)
        or _contains_sensitive_fragment(msg_clean, sensitive_texts)
    )
    if unsafe:
        return {
            "http_status": sc,
            "provider_request_id": req_id,
            "provider_error_type": err_type,
            "provider_error_code": err_code,
            "provider_error_param": err_param,
            "safe_message": f"{status_prefix} (diagnostic message omitted due to redaction policy)",
            "diagnostic_availability_status": "REDACTED_OR_OMITTED",
        }

    sanitized_msg = sanitize_provider_text(msg_clean, api_key, max_length=300)
    if "[REDACTED]" in sanitized_msg:
        return {
            "http_status": sc,
            "provider_request_id": req_id,
            "provider_error_type": err_type,
            "provider_error_code": err_code,
            "provider_error_param": err_param,
            "safe_message": f"{status_prefix} (diagnostic message omitted due to redaction policy)",
            "diagnostic_availability_status": "REDACTED_OR_OMITTED",
        }

    return {
        "http_status": sc,
        "provider_request_id": req_id,
        "provider_error_type": err_type,
        "provider_error_code": err_code,
        "provider_error_param": err_param,
        "safe_message": sanitized_msg,
        "diagnostic_availability_status": "EXTRACTED",
    }


class GroqProvider:
    """Production GroqCloud OpenAI-compatible provider with strict transport & provenance guarantees."""

    DEFAULT_BASE_URL = DEFAULT_VENDOR_BASE_URLS["groq"]

    def __init__(
        self,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        live_enabled: Optional[bool] = None,
        base_url: Optional[str] = None,
        client: Optional[Any] = None,
        http_client: Optional[httpx.Client] = None,
        timeout: Optional[float] = None,
        max_retries: int = 1,
        max_output_tokens: Optional[int] = None,
        max_completion_tokens: Optional[int] = None,
        max_retry_after_seconds: float = 5.0,
        structured_output_mode: Optional[str] = None,
        strict_json_schema: Optional[bool] = None,
        structured_output_mode_version: Optional[str] = None,
        prompt_version: Optional[str] = None,
        budget_guard: Optional[SharedPilotBudgetGuard] = None,
        pilot_context: Optional[PilotExecutionContext] = None,
        pilot_mode: bool = False,
        sleep_fn: Optional[Callable[[float], None]] = None,
        raw_capture_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        reasoning_effort: Optional[str] = None,
    ) -> None:
        if live_enabled is None:
            self.live_enabled = os.getenv("GROQ_LIVE_ENABLED", "false").strip().lower() == "true"
        else:
            self.live_enabled = bool(live_enabled)

        self._api_key: str = (
            str(api_key).strip() if api_key is not None else os.getenv("GROQ_API_KEY", "").strip()
        )
        self.model: str = (
            str(model).strip() if model is not None else os.getenv("GROQ_MODEL", "").strip()
        )
        if base_url is not None:
            self.base_url: str = str(base_url).strip() or self.DEFAULT_BASE_URL
        else:
            self.base_url = os.getenv("GROQ_BASE_URL", "").strip() or self.DEFAULT_BASE_URL

        if timeout is not None:
            resolved_timeout = float(timeout)
        else:
            raw_t = os.getenv("GROQ_TIMEOUT_SECONDS", "30.0").strip()
            try:
                resolved_timeout = float(raw_t)
            except ValueError:
                resolved_timeout = 30.0
        self.timeout: float = max(5.0, min(resolved_timeout, 120.0))
        self.max_retries: int = max(0, min(int(max_retries), 1))
        self.max_output_tokens: Optional[int] = int(max_output_tokens) if max_output_tokens is not None else None
        if max_completion_tokens is not None:
            resolved_mct: Optional[int] = int(max_completion_tokens)
        else:
            raw_mct = os.getenv("GROQ_MAX_COMPLETION_TOKENS", "").strip()
            if raw_mct:
                try:
                    resolved_mct = int(raw_mct)
                except ValueError as exc:
                    raise GroqConfigurationError(
                        f"Invalid GROQ_MAX_COMPLETION_TOKENS '{raw_mct}'.",
                        error_code="GROQ_INVALID_MAX_COMPLETION_TOKENS",
                    ) from exc
            else:
                resolved_mct = None
        if resolved_mct is not None and resolved_mct <= 0:
            raise GroqConfigurationError(
                f"GROQ_MAX_COMPLETION_TOKENS must be positive, got {resolved_mct}.",
                error_code="GROQ_INVALID_MAX_COMPLETION_TOKENS",
            )
        if self.max_output_tokens is not None and resolved_mct is not None:
            raise GroqConfigurationError(
                "Conflicting max_output_tokens and max_completion_tokens specified; provide at most one.",
                error_code="GROQ_CONFLICTING_TOKEN_LIMITS",
            )
        self.max_completion_tokens: Optional[int] = resolved_mct
        self.max_retry_after_seconds: float = max(0.0, float(max_retry_after_seconds))
        self._raw_capture_callback: Optional[Callable[[Dict[str, Any]], None]] = raw_capture_callback
        self.last_raw_response_capture: Optional[Dict[str, Any]] = None
        if reasoning_effort is not None:
            norm_re = str(reasoning_effort).strip().lower()
            if norm_re not in ("low", "medium", "high"):
                raise GroqConfigurationError(
                    f"Unsupported reasoning_effort '{reasoning_effort}'. Expected one of: low, medium, high.",
                    error_code="GROQ_INVALID_REASONING_EFFORT",
                )
            self.reasoning_effort: Optional[str] = norm_re
        else:
            self.reasoning_effort = None

        raw_mode = (
            structured_output_mode
            if structured_output_mode is not None
            else os.getenv("GROQ_STRUCTURED_OUTPUT_MODE", "json_schema")
        ).strip().lower()
        if raw_mode not in GROQ_VALID_STRUCTURED_OUTPUT_MODES:
            raise GroqConfigurationError(
                f"Unsupported GROQ_STRUCTURED_OUTPUT_MODE '{raw_mode}'. "
                f"Expected one of: {', '.join(GROQ_VALID_STRUCTURED_OUTPUT_MODES)}.",
                error_code="GROQ_INVALID_STRUCTURED_OUTPUT_MODE",
            )
        self.structured_output_mode: str = raw_mode
        raw_version = (
            structured_output_mode_version
            if structured_output_mode_version is not None
            else os.getenv("GROQ_STRUCTURED_OUTPUT_MODE_VERSION", GROQ_STRUCTURED_OUTPUT_MODE_VERSION)
        ).strip() or GROQ_STRUCTURED_OUTPUT_MODE_VERSION
        if raw_version not in GROQ_VALID_STRUCTURED_OUTPUT_MODE_VERSIONS:
            raise GroqConfigurationError(
                f"Unsupported GROQ_STRUCTURED_OUTPUT_MODE_VERSION '{raw_version}'. "
                f"Expected one of: {', '.join(GROQ_VALID_STRUCTURED_OUTPUT_MODE_VERSIONS)}.",
                error_code="GROQ_INVALID_STRUCTURED_OUTPUT_MODE_VERSION",
            )
        self.structured_output_mode_version: str = raw_version
        if prompt_version is not None:
            from backend.detection_spec.prompt_builder import resolve_prompt_version
            self.prompt_version: Optional[str] = resolve_prompt_version(prompt_version)
        else:
            self.prompt_version = None

        if strict_json_schema is not None:
            self.strict_json_schema = bool(strict_json_schema)
        else:
            self.strict_json_schema = (
                os.getenv("GROQ_STRUCTURED_OUTPUT_STRICT", "false").strip().lower() == "true"
            )

        self._client: Optional[Any] = client
        self._http_client: Optional[httpx.Client] = http_client
        self._pilot_context: Optional[PilotExecutionContext] = pilot_context
        self._budget_guard: Optional[SharedPilotBudgetGuard] = (
            pilot_context.budget_guard if pilot_context is not None else budget_guard
        )
        self.pilot_mode: bool = bool(pilot_mode)
        self._sleep_fn: Optional[Callable[[float], None]] = sleep_fn
        self.last_metadata: Optional[SafeGroqMetadata] = None
        self.sampling_setting: str = "provider_default_sampling"

    def __repr__(self) -> str:
        masked_key = "***" if self._api_key else None
        return (
            f"GroqProvider(model={self.model!r}, "
            f"live_enabled={self.live_enabled}, "
            f"api_key={masked_key!r}, "
            f"structured_output_mode={self.structured_output_mode!r}, "
            f"strict_json_schema={self.strict_json_schema}, "
            f"timeout={self.timeout}, "
            f"max_retries={self.max_retries})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def _sanitize(self, text: Any) -> str:
        if text is None:
            return ""
        return sanitize_provider_text(str(text), self._api_key, max_length=2000)

    def _sleep(self, seconds: float) -> None:
        if seconds <= 0:
            return
        if self._sleep_fn is not None:
            self._sleep_fn(seconds)
        else:
            time.sleep(seconds)

    def _check_safety_switch(self) -> None:
        if not self.live_enabled:
            raise GroqLiveDisabledError(
                "GroqCloud live generation is disabled (GROQ_LIVE_ENABLED != 'true').",
                error_code="GROQ_LIVE_DISABLED",
            )
        if not self._api_key:
            raise GroqKeyMissingError(
                "GROQ_API_KEY is missing or empty.",
                error_code="GROQ_KEY_MISSING",
            )
        if not self.model:
            raise GroqModelMissingError(
                "GROQ_MODEL is missing or empty. Explicit model pinning is required.",
                error_code="GROQ_MODEL_MISSING",
            )
        if self.pilot_mode:
            if self._pilot_context is None or self._budget_guard is None:
                raise GroqBudgetGuardMissingError(
                    "Pilot mode requires a mandatory shared PilotExecutionContext / SharedPilotBudgetGuard.",
                    error_code="PILOT_BUDGET_GUARD_MISSING",
                )
            if self._client is not None or self._http_client is not None:
                raise GroqConfigurationError(
                    "Pilot mode rejects externally injected SDK or HTTP clients; use internally constructed direct TLS clients.",
                    error_code="PILOT_MODE_REJECTS_INJECTED_CLIENT",
                )
            if self.base_url.rstrip("/") != self.DEFAULT_BASE_URL.rstrip("/"):
                raise GroqConfigurationError(
                    f"Pilot mode requires approved Groq endpoint '{self.DEFAULT_BASE_URL}', got '{sanitize_endpoint_url(self.base_url)}'.",
                    error_code="PILOT_ENDPOINT_NOT_APPROVED",
                )

    def _build_clients_for_attempt(
        self,
        *,
        invocation_id: str,
        attempt_number: int,
        purpose: str,
        attempt_state: Dict[str, Any],
    ) -> tuple[Any, Optional[httpx.Client], bool]:
        """Build or return (openai_client, httpx_client, owns_http_client) with SDK retries disabled."""
        if self._client is not None:
            inner = self._http_client or getattr(self._client, "_client", None)
            return self._client, inner if isinstance(inner, httpx.Client) else None, False

        import openai

        owns_http = False
        http_cli = self._http_client
        if http_cli is None:
            official_ep = self.base_url.rstrip("/") == self.DEFAULT_BASE_URL.rstrip("/")
            inst_tx = InstrumentedHTTPTransport(
                httpx.HTTPTransport(verify=True),
                invocation_id=invocation_id,
                attempt_number=attempt_number,
                purpose=purpose,
                attempt_state=attempt_state,
                official_vendor_dispatch=official_ep,
                budget_guard=self._budget_guard,
            )
            http_cli = httpx.Client(
                transport=inst_tx,
                timeout=self.timeout,
                trust_env=False,
                follow_redirects=False,
            )
            owns_http = True

        sdk_client = openai.OpenAI(
            api_key=self._api_key,
            base_url=self.base_url,
            http_client=http_cli,
            timeout=self.timeout,
            max_retries=0,  # Disable SDK automatic retries; GroqProvider accounts for every dispatch
        )
        return sdk_client, http_cli, owns_http

    @staticmethod
    def _extract_exc_headers_and_status(exc: Exception) -> tuple[Optional[Mapping[str, Any]], Optional[int], Optional[str]]:
        resp = getattr(exc, "response", None)
        hdrs = getattr(resp, "headers", None) if resp is not None else None
        status_code = getattr(exc, "status_code", None)
        if status_code is None and resp is not None:
            status_code = getattr(resp, "status_code", None)
        req_id = extract_provider_request_id(hdrs if isinstance(hdrs, Mapping) else None, resp)
        if not req_id and isinstance(hdrs, Mapping):
            for k, v in hdrs.items():
                if str(k).lower() in ("groq-request-id", "x-groq-request-id") and isinstance(v, str) and v.strip():
                    req_id = v.strip()
                    break
        if not req_id:
            req_id = getattr(exc, "request_id", None)
        return hdrs if isinstance(hdrs, Mapping) else None, status_code, req_id

    @staticmethod
    def _is_quota_exhaustion(exc: Exception, msg: str) -> bool:
        low = msg.lower()
        return any(tok in low for tok in ("quota", "billing", "insufficient_quota", "credit"))

    @classmethod
    def _normalize_strict_schema_node(cls, node: Any) -> Any:
        """Transform JSON schema for Groq strict:true requirements (all properties required, additionalProperties:false)."""
        if isinstance(node, list):
            return [cls._normalize_strict_schema_node(item) for item in node]
        if not isinstance(node, dict):
            return node
        out: Dict[str, Any] = {}
        for k, v in node.items():
            if k == "$defs" and isinstance(v, dict):
                out[k] = {dk: cls._normalize_strict_schema_node(dv) for dk, dv in v.items()}
            elif k == "properties" and isinstance(v, dict):
                out[k] = {pk: cls._normalize_strict_schema_node(pv) for pk, pv in v.items()}
            elif k in ("anyOf", "oneOf", "allOf") and isinstance(v, list):
                out[k] = [cls._normalize_strict_schema_node(sub) for sub in v]
            elif k == "items":
                out[k] = cls._normalize_strict_schema_node(v)
            else:
                out[k] = v
        if out.get("type") == "object" or "properties" in out:
            out["additionalProperties"] = False
            props = out.get("properties")
            if isinstance(props, dict):
                out["required"] = sorted(props.keys())
        return out

    @staticmethod
    def _is_unconstrained_numeric_branch(branch: Any, expected_type: str) -> bool:
        """Return True only for a constraint-free numeric branch (exact {'type': expected_type})."""
        return isinstance(branch, dict) and set(branch.keys()) == {"type"} and branch.get("type") == expected_type

    @classmethod
    def _normalize_strict_schema_v2_node(cls, node: Any) -> Any:
        """Transform JSON schema for groq_strict_schema_v2: V1 strictness + deduplicate redundant integer in unconstrained anyOf numeric unions."""
        if isinstance(node, list):
            return [cls._normalize_strict_schema_v2_node(item) for item in node]
        if not isinstance(node, dict):
            return node
        out: Dict[str, Any] = {}
        for k, v in node.items():
            if k == "$defs" and isinstance(v, dict):
                out[k] = {dk: cls._normalize_strict_schema_v2_node(dv) for dk, dv in v.items()}
            elif k == "properties" and isinstance(v, dict):
                out[k] = {pk: cls._normalize_strict_schema_v2_node(pv) for pk, pv in v.items()}
            elif k == "anyOf" and isinstance(v, list):
                normalized_branches = [cls._normalize_strict_schema_v2_node(sub) for sub in v]
                has_unconstrained_num = any(cls._is_unconstrained_numeric_branch(b, "number") for b in normalized_branches)
                has_unconstrained_int = any(cls._is_unconstrained_numeric_branch(b, "integer") for b in normalized_branches)
                if has_unconstrained_num and has_unconstrained_int:
                    normalized_branches = [
                        b for b in normalized_branches if not cls._is_unconstrained_numeric_branch(b, "integer")
                    ]
                out[k] = normalized_branches
            elif k in ("oneOf", "allOf") and isinstance(v, list):
                out[k] = [cls._normalize_strict_schema_v2_node(sub) for sub in v]
            elif k == "items":
                out[k] = cls._normalize_strict_schema_v2_node(v)
            else:
                out[k] = v
        if out.get("type") == "object" or "properties" in out:
            out["additionalProperties"] = False
            props = out.get("properties")
            if isinstance(props, dict):
                out["required"] = sorted(props.keys())
        return out

    def _build_strict_schema(self, schema_dict: Dict[str, Any]) -> Dict[str, Any]:
        """Return serialized schema; transform for strict:true when strict_json_schema is enabled."""
        copied = json.loads(json.dumps(schema_dict))
        if self.strict_json_schema:
            if self.structured_output_mode_version == GROQ_STRICT_SCHEMA_V2_VERSION:
                return self._normalize_strict_schema_v2_node(copied)
            return self._normalize_strict_schema_node(copied)
        return copied

    def _build_response_format(self, schema_dict: Dict[str, Any]) -> Dict[str, Any]:
        if self.structured_output_mode == "json_schema":
            return {
                "type": "json_schema",
                "json_schema": {
                    "name": "llm_detection_specification_draft",
                    "strict": self.strict_json_schema,
                    "schema": self._build_strict_schema(schema_dict),
                },
            }
        return {"type": "json_object"}

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Union[Dict[str, Any], Type[BaseModel]]] = None,
    ) -> Dict[str, Any]:
        res = self.generate_with_telemetry(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=response_schema,
        )
        return res.output

    def generate_with_telemetry(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Union[Dict[str, Any], Type[BaseModel]]] = None,
        *,
        generation_run_id: Optional[str] = None,
        invocation_purpose: str = "SPEC_DRAFT",
        invocation_id: Optional[str] = None,
    ) -> ProviderInvocationResult:
        """Execute GroqCloud chat.completions call with effective transport boundary accounting."""
        inv_id = invocation_id or new_invocation_id()
        self.last_raw_response_capture = None
        started_at_utc = utc_now_iso()
        call_t0 = time.perf_counter()
        ident = resolve_provider_identity(self)
        requested_model = self.model or None

        target_schema_cls: Type[BaseModel] = (
            response_schema
            if isinstance(response_schema, type) and issubclass(response_schema, BaseModel)
            else LLMDetectionSpecificationDraft
        )
        if isinstance(response_schema, Mapping):
            schema_dict = dict(response_schema)
        else:
            schema_dict = target_schema_cls.model_json_schema()

        effective_user_prompt = user_prompt
        if self.structured_output_mode == "json_object":
            effective_user_prompt = (
                f"{user_prompt}\n\nRespond strictly with a single valid JSON object conforming to schema:\n"
                f"{json.dumps(schema_dict, ensure_ascii=True)}"
            )

        effective_response_format = self._build_response_format(schema_dict)

        request_fp = compute_request_fingerprint(
            provider_vendor="groq",
            requested_model=requested_model,
            invocation_purpose=invocation_purpose,
            system_prompt=system_prompt,
            user_prompt=effective_user_prompt,
            response_schema=schema_dict,
            max_output_tokens=self.max_output_tokens,
            max_completion_tokens=self.max_completion_tokens,
            structured_output_mode=self.structured_output_mode,
            structured_output_mode_version=self.structured_output_mode_version,
            strict_json_schema=self.strict_json_schema,
            effective_response_format=effective_response_format,
            sampling_setting=self.sampling_setting,
        )

        last_execution_origin = "UNKNOWN_UNVERIFIED"
        last_transport_kind = "UNKNOWN"
        last_endpoint_cls = "UNVERIFIED_ENDPOINT"
        last_effective_endpoint: Optional[str] = None
        last_vendor_provenance = "NOT_DISPATCHED"
        last_eff_mode = "NONE_PRE_DISPATCH"
        last_proxy_detected = False
        last_custom_mount = False
        last_redirects_enabled = False
        last_tls_verify = True
        last_trust_env = False
        transport_dispatch_count = 0
        transport_response_count = 0
        actual_dispatch_count = 0
        actual_response_count = 0
        sdk_invocation_count = 0
        budget_reservation_count = 0
        http_response_received = False
        parsed_response_ok = False
        actual_request_url: Optional[str] = None
        last_http_headers: Optional[Mapping[str, Any]] = None

        def _make_telemetry(
            *,
            execution_status: str,
            execution_origin: Optional[str] = None,
            attempt_count: int,
            attempt_outcomes: List[AttemptOutcomeRecord],
            retry_reasons: List[str],
            runtime_model: Optional[str] = None,
            provider_request_id: Optional[str] = None,
            http_status: Optional[int] = None,
            prompt_tokens: Optional[int] = None,
            completion_tokens: Optional[int] = None,
            total_tokens: Optional[int] = None,
            external_execution_verified: bool = False,
            error_category: Optional[str] = None,
            sanitized_error_code: Optional[str] = None,
            sanitized_error_message: Optional[str] = None,
            provider_error_type: Optional[str] = None,
            provider_error_code: Optional[str] = None,
            provider_error_param: Optional[str] = None,
            diagnostic_availability_status: Optional[str] = None,
            invocation_correlated: Optional[bool] = None,
        ) -> ProviderExecutionTelemetry:
            eff_origin = execution_origin or last_execution_origin
            if eff_origin == "PRE_DISPATCH_CONFIG_ERROR":
                eff_transport_kind = "NONE_PRE_DISPATCH"
                eff_vendor_prov = "NOT_DISPATCHED"
                eff_mode = "NONE_PRE_DISPATCH"
            else:
                eff_transport_kind = last_transport_kind
                eff_vendor_prov = last_vendor_provenance
                eff_mode = last_eff_mode

            verified = (
                bool(external_execution_verified)
                and ident.trusted_external is True
                and eff_origin == "ACTUAL_EXTERNAL_TRANSPORT"
                and last_endpoint_cls == "OFFICIAL_VENDOR_ENDPOINT"
                and eff_mode == "DIRECT_VENDOR_TLS"
                and not last_proxy_detected
                and not last_custom_mount
                and not last_redirects_enabled
                and last_tls_verify is True
                and execution_status == "SUCCEEDED"
                and actual_dispatch_count >= 1
                and actual_response_count >= 1
                and http_response_received is True
                and parsed_response_ok is True
                and invocation_correlated is True
            )
            eligibility = compute_scientific_eligibility(
                execution_origin=eff_origin,
                execution_status=execution_status,
                trusted_external=ident.trusted_external,
                external_execution_verified=verified,
                endpoint_classification=last_endpoint_cls,
            )
            mismatch: Optional[bool] = None
            if requested_model and runtime_model:
                mismatch = requested_model.strip() != runtime_model.strip()
            cohort_eligible = (
                eligibility == "ELIGIBLE_EXTERNAL_VERIFIED"
                and verified is True
                and bool(runtime_model)
                and mismatch is False
            )
            return ProviderExecutionTelemetry(
                invocation_id=inv_id,
                generation_run_id=generation_run_id,
                invocation_purpose=invocation_purpose,
                provider_class=ident.provider_class,
                provider_vendor="groq",
                provider_mode=ident.provider_mode,
                provider_trusted_external=ident.trusted_external,
                provider_identity_source=ident.identity_source,
                execution_origin=eff_origin,
                transport_kind=eff_transport_kind,
                endpoint_classification=last_endpoint_cls,
                effective_endpoint=last_effective_endpoint,
                vendor_execution_provenance=eff_vendor_prov,
                scientific_eligibility=eligibility,
                requested_model=requested_model,
                runtime_model=runtime_model,
                execution_status=execution_status,
                external_execution_verified=verified,
                fingerprint_scope="CANONICAL_EFFECTIVE_REQUEST_PARAMETERS",
                request_fingerprint_sha256=request_fp,
                provider_request_id=provider_request_id,
                attempt_count=attempt_count,
                transport_dispatch_count=transport_dispatch_count,
                transport_response_count=transport_response_count,
                actual_external_dispatch_count=actual_dispatch_count,
                external_response_count=actual_response_count,
                attempt_outcomes=attempt_outcomes,
                retry_reasons=retry_reasons,
                timeout_seconds=self.timeout,
                http_status=http_status,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                latency_ms=max(0, int((time.perf_counter() - call_t0) * 1000)),
                started_at_utc=started_at_utc,
                completed_at_utc=utc_now_iso(),
                error_category=error_category,
                sanitized_error_code=sanitized_error_code,
                sanitized_error_message=(
                    self._sanitize(sanitized_error_message) if sanitized_error_message is not None else None
                ),
                provider_error_type=provider_error_type,
                provider_error_code=provider_error_code,
                provider_error_param=provider_error_param,
                diagnostic_availability_status=diagnostic_availability_status,
                structured_output_mode=self.structured_output_mode,
                structured_output_mode_version=self.structured_output_mode_version,
                effective_transport_mode=eff_mode,
                proxy_detected=last_proxy_detected,
                custom_mount_detected=last_custom_mount,
                redirects_enabled=last_redirects_enabled,
                tls_verify_enabled=last_tls_verify,
                trust_env_enabled=last_trust_env,
                model_mismatch=mismatch,
                scientific_cohort_eligible=cohort_eligible,
                sdk_invocation_count=sdk_invocation_count,
                budget_reservation_count=budget_reservation_count,
                http_response_received=http_response_received,
                parsed_response_ok=parsed_response_ok,
                actual_request_url=actual_request_url,
                invocation_correlated=invocation_correlated,
            )

        try:
            self._check_safety_switch()
        except GroqProviderError as cfg_err:
            err_code = cfg_err.error_code or "GROQ_CONFIG_ERROR"
            clean_msg = self._sanitize(str(cfg_err))
            cfg_err.telemetry = _make_telemetry(
                execution_status="NOT_DISPATCHED_CONFIG_ERROR",
                execution_origin="PRE_DISPATCH_CONFIG_ERROR",
                attempt_count=0,
                attempt_outcomes=[],
                retry_reasons=[],
                error_category="CONFIG_ERROR",
                sanitized_error_code=err_code,
                sanitized_error_message=clean_msg,
            )
            raise

        import openai

        attempts = 0
        max_attempts = 1 + self.max_retries
        attempt_outcomes: List[AttemptOutcomeRecord] = []
        retry_reasons: List[str] = []
        last_transient_exc: Optional[Exception] = None

        while attempts < max_attempts:
            attempts += 1
            t0 = time.perf_counter()
            attempt_state: Dict[str, Any] = {
                "invocation_id": inv_id,
                "attempt_number": attempts,
                "transport_entered": False,
                "response_received": False,
                "response_correlated": False,
                "http_status": None,
                "headers": None,
                "request_url": None,
                "transport_dispatch_count": 0,
                "transport_response_count": 0,
                "actual_external_dispatch_count": 0,
                "budget_reservation_count": 0,
            }

            sdk_client, http_cli, owns_http = self._build_clients_for_attempt(
                invocation_id=inv_id,
                attempt_number=attempts,
                purpose=invocation_purpose,
                attempt_state=attempt_state,
            )

            tx = assess_groq_transport_origin(
                injected_client=self._client,
                injected_http_client=self._http_client or http_cli,
                active_client=sdk_client,
                base_url=self.base_url,
                provider_trusted_external=ident.trusted_external,
                response_obj=None,
            )
            last_execution_origin = tx.execution_origin
            last_transport_kind = tx.transport_kind
            last_endpoint_cls = tx.endpoint_classification
            last_effective_endpoint = tx.effective_endpoint
            last_vendor_provenance = tx.vendor_execution_provenance
            last_eff_mode = tx.effective_transport_mode
            last_proxy_detected = tx.proxy_detected
            last_custom_mount = tx.custom_mount_detected
            last_redirects_enabled = tx.redirects_enabled
            last_tls_verify = tx.tls_verify_enabled
            last_trust_env = tx.trust_env_enabled

            # Pre-check budget if guard is active (actual slot consumption occurs at transport boundary)
            if self._budget_guard is not None:
                try:
                    self._budget_guard.check_available(
                        purpose=invocation_purpose,
                        attempt_number=attempts,
                    )
                except GroqBudgetExceededError as budget_err:
                    if owns_http and http_cli is not None:
                        http_cli.close()
                    clean_msg = self._sanitize(str(budget_err))
                    budget_err.telemetry = _make_telemetry(
                        execution_status="NOT_DISPATCHED_CONFIG_ERROR",
                        execution_origin="PRE_DISPATCH_CONFIG_ERROR",
                        attempt_count=attempts - 1,
                        attempt_outcomes=attempt_outcomes,
                        retry_reasons=retry_reasons,
                        error_category="BUDGET_EXCEEDED",
                        sanitized_error_code=budget_err.error_code or "PILOT_DISPATCH_BUDGET_EXCEEDED",
                        sanitized_error_message=clean_msg,
                    )
                    raise

            # Non-pilot test fallback when an external http_client without InstrumentedHTTPTransport was injected
            hooks_attached = False
            orig_req_hooks: List[Any] = []
            orig_resp_hooks: List[Any] = []
            if (
                isinstance(http_cli, httpx.Client)
                and not isinstance(getattr(http_cli, "_transport", None), InstrumentedHTTPTransport)
            ):
                def _on_http_request(request: httpx.Request) -> None:
                    req_url = sanitize_endpoint_url(str(request.url))
                    attempt_state["request_url"] = req_url
                    attempt_state["request_obj"] = request
                    if self._budget_guard is not None:
                        self._budget_guard.reserve_dispatch(
                            invocation_id=inv_id,
                            purpose=invocation_purpose,
                            attempt_number=attempts,
                            actual_transport=True,
                            request_url=req_url,
                        )
                        attempt_state["budget_reservation_count"] += 1
                    if tx.genuine_transport_dispatched:
                        attempt_state["transport_entered"] = True
                        attempt_state["transport_dispatch_count"] += 1
                        if tx.official_vendor_dispatch:
                            attempt_state["actual_external_dispatch_count"] += 1

                def _on_http_response(response: httpx.Response) -> None:
                    attempt_state["response_received"] = True
                    attempt_state["http_status"] = response.status_code
                    attempt_state["headers"] = response.headers
                    attempt_state["response_correlated"] = bool(response.request is attempt_state.get("request_obj"))
                    if tx.genuine_transport_dispatched:
                        attempt_state["transport_response_count"] += 1

                orig_req_hooks = list(http_cli.event_hooks.get("request", []))
                orig_resp_hooks = list(http_cli.event_hooks.get("response", []))
                http_cli.event_hooks["request"] = [*orig_req_hooks, _on_http_request]
                http_cli.event_hooks["response"] = [*orig_resp_hooks, _on_http_response]
                hooks_attached = True

            def _sync_attempt_counters() -> None:
                nonlocal transport_dispatch_count, transport_response_count, actual_dispatch_count
                nonlocal budget_reservation_count, http_response_received, actual_request_url, last_http_headers
                if attempt_state.get("synced"):
                    return
                attempt_state["synced"] = True
                transport_dispatch_count += int(attempt_state.get("transport_dispatch_count") or 0)
                transport_response_count += int(attempt_state.get("transport_response_count") or 0)
                actual_dispatch_count += int(attempt_state.get("actual_external_dispatch_count") or 0)
                budget_reservation_count += int(attempt_state.get("budget_reservation_count") or 0)
                if attempt_state.get("response_received") and tx.genuine_transport_dispatched:
                    http_response_received = True
                if attempt_state.get("request_url"):
                    actual_request_url = attempt_state["request_url"]
                if attempt_state.get("headers") is not None:
                    last_http_headers = attempt_state["headers"]

            try:
                request_kwargs: Dict[str, Any] = {
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": effective_user_prompt},
                    ],
                    "response_format": effective_response_format,
                }
                if self.max_completion_tokens is not None:
                    request_kwargs["max_completion_tokens"] = self.max_completion_tokens
                elif self.max_output_tokens is not None:
                    request_kwargs["max_tokens"] = self.max_output_tokens
                if self.reasoning_effort is not None:
                    request_kwargs["reasoning_effort"] = self.reasoning_effort

                sdk_invocation_count += 1
                response = sdk_client.chat.completions.create(**request_kwargs)
                _sync_attempt_counters()

                tx_post = assess_groq_transport_origin(
                    injected_client=self._client,
                    injected_http_client=self._http_client or http_cli,
                    active_client=sdk_client,
                    base_url=self.base_url,
                    provider_trusted_external=ident.trusted_external,
                    response_obj=response,
                    headers=attempt_state["headers"],
                )
                last_execution_origin = tx_post.execution_origin
                last_transport_kind = tx_post.transport_kind
                last_endpoint_cls = tx_post.endpoint_classification
                last_effective_endpoint = tx_post.effective_endpoint
                last_vendor_provenance = tx_post.vendor_execution_provenance
                last_eff_mode = tx_post.effective_transport_mode
                last_proxy_detected = tx_post.proxy_detected
                last_custom_mount = tx_post.custom_mount_detected
                last_redirects_enabled = tx_post.redirects_enabled
                last_tls_verify = tx_post.tls_verify_enabled
                last_trust_env = tx_post.trust_env_enabled

                # Require actual transport entry & response receipt for official vendor corroboration
                transport_corroborated = (
                    attempt_state["transport_entered"]
                    and attempt_state["response_received"]
                    and tx_post.official_vendor_dispatch
                    and tx_post.vendor_execution_verified
                )
                if transport_corroborated:
                    actual_response_count += 1

                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                latency_ms = (time.perf_counter() - t0) * 1000.0
                raw_resp_id = getattr(response, "id", None)
                resp_id = raw_resp_id.strip() if isinstance(raw_resp_id, str) and raw_resp_id.strip() else None
                provider_req_id = extract_provider_request_id(attempt_state["headers"], response) or resp_id
                raw_runtime_model = getattr(response, "model", None)
                runtime_model = (
                    raw_runtime_model.strip()
                    if isinstance(raw_runtime_model, str) and raw_runtime_model.strip()
                    else None
                )

                usage = getattr(response, "usage", None)
                p_tok = getattr(usage, "prompt_tokens", None) if usage is not None else None
                c_tok = getattr(usage, "completion_tokens", None) if usage is not None else None
                t_tok = getattr(usage, "total_tokens", None) if usage is not None else None

                choices = getattr(response, "choices", None)
                raw_content: Optional[str] = None
                finish_reason: Optional[str] = None
                if isinstance(choices, list) and choices:
                    finish_reason = getattr(choices[0], "finish_reason", None)
                    msg_obj = getattr(choices[0], "message", None)
                    raw_content = getattr(msg_obj, "content", None)
                capture_rec: Dict[str, Any] = {
                    "capture_scope": "PROVIDER_MESSAGE_CONTENT_AND_SDK_METADATA",
                    "raw_content": raw_content,
                    "response_id": resp_id,
                    "provider_request_id": provider_req_id,
                    "runtime_model": runtime_model,
                    "http_status": attempt_state["http_status"],
                    "finish_reason": finish_reason,
                    "usage": {
                        "prompt_tokens": p_tok,
                        "completion_tokens": c_tok,
                        "total_tokens": t_tok,
                    },
                    "latency_ms": latency_ms,
                }
                self.last_raw_response_capture = capture_rec
                if self._raw_capture_callback is not None:
                    self._raw_capture_callback(capture_rec)

                if not isinstance(choices, list) or not choices:
                    raise GroqMalformedResponseError(
                        "GroqCloud response contained no choices.",
                        error_code="GROQ_MALFORMED_RESPONSE",
                    )
                if not isinstance(raw_content, str) or not raw_content.strip():
                    raise GroqMalformedResponseError(
                        "GroqCloud response message content was empty.",
                        error_code="GROQ_MALFORMED_RESPONSE",
                    )
                try:
                    parsed_json = json.loads(raw_content)
                    validated = target_schema_cls.model_validate(parsed_json)
                    payload_dict = validated.model_dump(mode="json")
                except Exception as parse_exc:
                    raise GroqMalformedResponseError(
                        f"GroqCloud output failed local schema validation: {self._sanitize(parse_exc)}",
                        error_code="GROQ_SCHEMA_VALIDATION_FAILED",
                    ) from parse_exc

                parsed_response_ok = True
                inv_corr = bool(
                    attempt_state["transport_entered"]
                    and attempt_state["response_received"]
                    and attempt_state["response_correlated"]
                    and attempt_state.get("invocation_id") == inv_id
                    and attempt_state.get("attempt_number") == attempts
                )
                self.last_metadata = SafeGroqMetadata(
                    provider="groq",
                    model=runtime_model or self.model,
                    api_family="chat.completions",
                    structured_output_mode=self.structured_output_mode,
                    response_id=resp_id,
                    status="completed",
                    latency_ms=latency_ms,
                    input_tokens=p_tok,
                    output_tokens=c_tok,
                    total_tokens=t_tok,
                )
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="SUCCEEDED",
                        execution_origin=last_execution_origin,
                        transport_dispatched=attempt_state["transport_entered"],
                        endpoint_classification=last_endpoint_cls,
                        http_status=attempt_state["http_status"],
                        provider_request_id=provider_req_id,
                        elapsed_ms=elapsed_ms,
                    )
                )
                telemetry = _make_telemetry(
                    execution_status="SUCCEEDED",
                    attempt_count=attempts,
                    attempt_outcomes=attempt_outcomes,
                    retry_reasons=retry_reasons,
                    runtime_model=runtime_model,
                    provider_request_id=provider_req_id,
                    http_status=attempt_state["http_status"],
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    total_tokens=t_tok,
                    external_execution_verified=transport_corroborated,
                    invocation_correlated=inv_corr,
                )
                return ProviderInvocationResult(output=payload_dict, telemetry=telemetry)

            except GroqBudgetExceededError as budget_err:
                _sync_attempt_counters()
                clean_msg = self._sanitize(str(budget_err))
                budget_err.telemetry = _make_telemetry(
                    execution_status="NOT_DISPATCHED_CONFIG_ERROR",
                    execution_origin="PRE_DISPATCH_CONFIG_ERROR",
                    attempt_count=attempts - 1,
                    attempt_outcomes=attempt_outcomes,
                    retry_reasons=retry_reasons,
                    error_category="BUDGET_EXCEEDED",
                    sanitized_error_code=budget_err.error_code or "PILOT_DISPATCH_BUDGET_EXCEEDED",
                    sanitized_error_message=clean_msg,
                )
                raise

            except GroqMalformedResponseError as mal_err:
                _sync_attempt_counters()
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                err_code = mal_err.error_code or "GROQ_MALFORMED_RESPONSE"
                clean_msg = self._sanitize(str(mal_err))
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="MALFORMED_RESPONSE",
                        execution_origin=last_execution_origin,
                        transport_dispatched=attempt_state["transport_entered"],
                        endpoint_classification=last_endpoint_cls,
                        http_status=attempt_state["http_status"],
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                    )
                )
                mal_err.telemetry = _make_telemetry(
                    execution_status="FAILED",
                    attempt_count=attempts,
                    attempt_outcomes=attempt_outcomes,
                    retry_reasons=retry_reasons,
                    http_status=attempt_state["http_status"],
                    error_category="MALFORMED_RESPONSE",
                    sanitized_error_code=err_code,
                    sanitized_error_message=clean_msg,
                )
                raise

            except openai.AuthenticationError as auth_err:
                _sync_attempt_counters()
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                diag = extract_safe_provider_error_diagnostics(
                    auth_err,
                    api_key=self._api_key,
                    sensitive_texts=(system_prompt, effective_user_prompt),
                )
                sc = diag["http_status"]
                req_id = diag["provider_request_id"]
                clean_msg = diag["safe_message"]
                err_code = "GROQ_AUTHENTICATION_FAILED"
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="AUTHENTICATION_FAILED",
                        execution_origin=last_execution_origin,
                        transport_dispatched=attempt_state["transport_entered"],
                        endpoint_classification=last_endpoint_cls,
                        http_status=sc or 401,
                        provider_request_id=req_id,
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                        provider_error_type=diag["provider_error_type"],
                        provider_error_code=diag["provider_error_code"],
                        provider_error_param=diag["provider_error_param"],
                        diagnostic_availability_status=diag["diagnostic_availability_status"],
                    )
                )
                raise GroqAuthenticationError(
                    clean_msg,
                    error_code=err_code,
                    telemetry=_make_telemetry(
                        execution_status="FAILED",
                        attempt_count=attempts,
                        attempt_outcomes=attempt_outcomes,
                        retry_reasons=retry_reasons,
                        provider_request_id=req_id,
                        http_status=sc or 401,
                        error_category="AUTHENTICATION",
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                        provider_error_type=diag["provider_error_type"],
                        provider_error_code=diag["provider_error_code"],
                        provider_error_param=diag["provider_error_param"],
                        diagnostic_availability_status=diag["diagnostic_availability_status"],
                    ),
                ) from auth_err

            except (openai.PermissionDeniedError, openai.NotFoundError) as perm_err:
                _sync_attempt_counters()
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                diag = extract_safe_provider_error_diagnostics(
                    perm_err,
                    api_key=self._api_key,
                    sensitive_texts=(system_prompt, effective_user_prompt),
                )
                sc = diag["http_status"]
                req_id = diag["provider_request_id"]
                clean_msg = diag["safe_message"]
                err_code = "GROQ_PERMISSION_OR_MODEL_DENIED"
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="PERMISSION_DENIED",
                        execution_origin=last_execution_origin,
                        transport_dispatched=attempt_state["transport_entered"],
                        endpoint_classification=last_endpoint_cls,
                        http_status=sc,
                        provider_request_id=req_id,
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                        provider_error_type=diag["provider_error_type"],
                        provider_error_code=diag["provider_error_code"],
                        provider_error_param=diag["provider_error_param"],
                        diagnostic_availability_status=diag["diagnostic_availability_status"],
                    )
                )
                raise GroqPermissionDeniedError(
                    clean_msg,
                    error_code=err_code,
                    telemetry=_make_telemetry(
                        execution_status="FAILED",
                        attempt_count=attempts,
                        attempt_outcomes=attempt_outcomes,
                        retry_reasons=retry_reasons,
                        provider_request_id=req_id,
                        http_status=sc,
                        error_category="PERMISSION_DENIED",
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                        provider_error_type=diag["provider_error_type"],
                        provider_error_code=diag["provider_error_code"],
                        provider_error_param=diag["provider_error_param"],
                        diagnostic_availability_status=diag["diagnostic_availability_status"],
                    ),
                ) from perm_err

            except openai.BadRequestError as bad_err:
                _sync_attempt_counters()
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                diag = extract_safe_provider_error_diagnostics(
                    bad_err,
                    api_key=self._api_key,
                    sensitive_texts=(system_prompt, effective_user_prompt),
                )
                sc = diag["http_status"]
                req_id = diag["provider_request_id"]
                clean_msg = diag["safe_message"]
                err_code = "GROQ_BAD_REQUEST"
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="BAD_REQUEST",
                        execution_origin=last_execution_origin,
                        transport_dispatched=attempt_state["transport_entered"],
                        endpoint_classification=last_endpoint_cls,
                        http_status=sc or 400,
                        provider_request_id=req_id,
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                        provider_error_type=diag["provider_error_type"],
                        provider_error_code=diag["provider_error_code"],
                        provider_error_param=diag["provider_error_param"],
                        diagnostic_availability_status=diag["diagnostic_availability_status"],
                    )
                )
                raise GroqMalformedResponseError(
                    clean_msg,
                    error_code=err_code,
                    telemetry=_make_telemetry(
                        execution_status="FAILED",
                        attempt_count=attempts,
                        attempt_outcomes=attempt_outcomes,
                        retry_reasons=retry_reasons,
                        provider_request_id=req_id,
                        http_status=sc or 400,
                        error_category="BAD_REQUEST",
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                        provider_error_type=diag["provider_error_type"],
                        provider_error_code=diag["provider_error_code"],
                        provider_error_param=diag["provider_error_param"],
                        diagnostic_availability_status=diag["diagnostic_availability_status"],
                    ),
                ) from bad_err

            except openai.RateLimitError as rle:
                _sync_attempt_counters()
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                hdrs, sc, req_id = self._extract_exc_headers_and_status(rle)
                clean_msg = self._sanitize(str(rle))
                if self._is_quota_exhaustion(rle, clean_msg):
                    err_code = "GROQ_QUOTA_EXHAUSTED"
                    attempt_outcomes.append(
                        AttemptOutcomeRecord(
                            attempt_number=attempts,
                            outcome="QUOTA_EXHAUSTED",
                            execution_origin=last_execution_origin,
                            transport_dispatched=attempt_state["transport_entered"],
                            endpoint_classification=last_endpoint_cls,
                            http_status=sc or 429,
                            provider_request_id=req_id,
                            elapsed_ms=elapsed_ms,
                            sanitized_error_code=err_code,
                            sanitized_error_message=clean_msg,
                        )
                    )
                    raise GroqQuotaError(
                        clean_msg,
                        error_code=err_code,
                        telemetry=_make_telemetry(
                            execution_status="FAILED",
                            attempt_count=attempts,
                            attempt_outcomes=attempt_outcomes,
                            retry_reasons=retry_reasons,
                            provider_request_id=req_id,
                            http_status=sc or 429,
                            error_category="QUOTA_EXHAUSTED",
                            sanitized_error_code=err_code,
                            sanitized_error_message=clean_msg,
                        ),
                    ) from rle

                raw_ra, bounded_backoff = parse_retry_after_seconds(
                    hdrs, max_cap_seconds=self.max_retry_after_seconds
                )
                will_retry = attempts < max_attempts
                sleep_dur = (bounded_backoff if bounded_backoff is not None else 0.05) if will_retry else None
                err_code = "GROQ_RATE_LIMIT"
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="RATE_LIMIT_TRANSIENT",
                        execution_origin=last_execution_origin,
                        transport_dispatched=attempt_state["transport_entered"],
                        endpoint_classification=last_endpoint_cls,
                        http_status=sc or 429,
                        provider_request_id=req_id,
                        retry_after_seconds=raw_ra,
                        applied_backoff_seconds=sleep_dur,
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                    )
                )
                last_transient_exc = rle
                if not will_retry:
                    raise GroqRateLimitError(
                        clean_msg,
                        error_code=err_code,
                        telemetry=_make_telemetry(
                            execution_status="FAILED",
                            attempt_count=attempts,
                            attempt_outcomes=attempt_outcomes,
                            retry_reasons=retry_reasons,
                            provider_request_id=req_id,
                            http_status=sc or 429,
                            error_category="RATE_LIMIT",
                            sanitized_error_code=err_code,
                            sanitized_error_message=clean_msg,
                        ),
                    ) from rle
                retry_reasons.append("HTTP_429_RATE_LIMIT")
                self._sleep(sleep_dur or 0.0)

            except openai.APITimeoutError as te:
                _sync_attempt_counters()
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                _, sc, req_id = self._extract_exc_headers_and_status(te)
                clean_msg = self._sanitize(str(te))
                will_retry = attempts < max_attempts
                sleep_dur = 0.05 if will_retry else None
                err_code = "GROQ_TIMEOUT"
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="TIMEOUT",
                        execution_origin=last_execution_origin,
                        transport_dispatched=attempt_state["transport_entered"],
                        endpoint_classification=last_endpoint_cls,
                        http_status=sc,
                        provider_request_id=req_id,
                        applied_backoff_seconds=sleep_dur,
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                    )
                )
                last_transient_exc = te
                if not will_retry:
                    raise GroqTimeoutError(
                        clean_msg,
                        error_code=err_code,
                        telemetry=_make_telemetry(
                            execution_status="FAILED",
                            attempt_count=attempts,
                            attempt_outcomes=attempt_outcomes,
                            retry_reasons=retry_reasons,
                            provider_request_id=req_id,
                            http_status=sc,
                            error_category="TIMEOUT",
                            sanitized_error_code=err_code,
                            sanitized_error_message=clean_msg,
                        ),
                    ) from te
                retry_reasons.append("TIMEOUT")
                self._sleep(sleep_dur or 0.0)

            except (openai.InternalServerError, openai.APIConnectionError, openai.APIStatusError) as se:
                _sync_attempt_counters()
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                _, sc, req_id = self._extract_exc_headers_and_status(se)
                clean_msg = self._sanitize(str(se))
                will_retry = attempts < max_attempts and (sc is None or sc >= 500)
                sleep_dur = 0.05 if will_retry else None
                err_code = "GROQ_SERVER_ERROR"
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="SERVER_ERROR",
                        execution_origin=last_execution_origin,
                        transport_dispatched=attempt_state["transport_entered"],
                        endpoint_classification=last_endpoint_cls,
                        http_status=sc,
                        provider_request_id=req_id,
                        applied_backoff_seconds=sleep_dur,
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                    )
                )
                last_transient_exc = se
                if not will_retry:
                    raise GroqServerError(
                        clean_msg,
                        error_code=err_code,
                        telemetry=_make_telemetry(
                            execution_status="FAILED",
                            attempt_count=attempts,
                            attempt_outcomes=attempt_outcomes,
                            retry_reasons=retry_reasons,
                            provider_request_id=req_id,
                            http_status=sc,
                            error_category="SERVER_ERROR",
                            sanitized_error_code=err_code,
                            sanitized_error_message=clean_msg,
                        ),
                    ) from se
                retry_reasons.append("SERVER_OR_CONNECTION_ERROR")
                self._sleep(sleep_dur or 0.0)

            finally:
                _sync_attempt_counters()
                if hooks_attached and isinstance(http_cli, httpx.Client):
                    http_cli.event_hooks["request"] = orig_req_hooks
                    http_cli.event_hooks["response"] = orig_resp_hooks
                if owns_http and http_cli is not None:
                    try:
                        http_cli.close()
                    except Exception:
                        pass

        raise GroqServerError(
            f"GroqCloud failed after {attempts} attempt(s): {self._sanitize(last_transient_exc)}",
            error_code="GROQ_RETRIES_EXHAUSTED",
        )
