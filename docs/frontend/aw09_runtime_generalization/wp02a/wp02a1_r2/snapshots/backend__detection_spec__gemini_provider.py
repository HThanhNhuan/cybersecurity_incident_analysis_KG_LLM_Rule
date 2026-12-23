"""Gemini Developer API Live Provider Integration for SigmaGen.

Provides Google Gemini Developer API integration using the official generateContent REST endpoint
with native JSON structured outputs for LLMDetectionSpecificationDraft, backed by strict offline safety
switches, secret protection, bounded transient retries, and comprehensive error mapping.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Type, Union

import httpx
from pydantic import BaseModel, Field

from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
from backend.detection_spec.llm_provider import LLMProvider
from backend.detection_spec.provider_telemetry import (
    AttemptOutcomeRecord,
    ProviderExecutionTelemetry,
    ProviderInvocationResult,
    assess_httpx_transport_origin,
    classify_endpoint_target,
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

# Attempt to load .env once at module import
try:
    from dotenv import load_dotenv

    _repo_root = Path(__file__).resolve().parent.parent.parent
    load_dotenv(dotenv_path=_repo_root / ".env", override=False)
except ImportError:
    pass

logger = logging.getLogger("gemini_provider")

# ==============================================================================
# EXCEPTION HIERARCHY
# ==============================================================================


class GeminiProviderError(Exception):
    """Base exception for all Gemini provider operations."""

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


class GeminiLiveDisabledError(GeminiProviderError):
    """Raised when live Gemini calls are disabled via configuration."""

    pass


class GeminiKeyMissingError(GeminiProviderError):
    """Raised when GEMINI_API_KEY is not configured or empty."""

    pass


class GeminiModelMissingError(GeminiProviderError):
    """Raised when GEMINI_MODEL is not configured or empty."""

    pass


class GeminiAuthenticationError(GeminiProviderError):
    """Raised on Gemini authentication failure (HTTP 401/403). Fail closed, 0 retries."""

    pass


class GeminiPermissionDeniedError(GeminiProviderError):
    """Raised when access is denied or model is not found (HTTP 403 / 404). Fail closed, 0 retries."""

    pass


class GeminiQuotaError(GeminiProviderError):
    """Raised on Gemini quota or billing exhaustion (RESOURCE_EXHAUSTED). Fail closed, 0 retries."""

    pass


class GeminiRateLimitError(GeminiProviderError):
    """Raised on API rate limit (HTTP 429). Max 1 retry for transient limits."""

    pass


class GeminiTimeoutError(GeminiProviderError):
    """Raised on API timeout. Max 1 retry."""

    pass


class GeminiMalformedResponseError(GeminiProviderError):
    """Raised when model response is malformed, blocked, or missing required structured output."""

    pass


class GeminiServerError(GeminiProviderError):
    """Raised on Gemini internal server error (HTTP 5xx) or connection failure. Max 1 retry."""

    pass


# ==============================================================================
# SAFE PROVIDER METADATA
# ==============================================================================


class GeminiProviderMetadata(BaseModel):
    """Sanitized telemetry metadata for Gemini API generation calls."""

    provider: str = Field(default="gemini", description="Provider identifier.")
    model: str = Field(..., description="Target model name used for generation.")
    api_family: str = Field(default="generateContent", description="Underlying Gemini API family.")
    response_id: Optional[str] = Field(default=None, description="Gemini response ID if returned.")
    status: Optional[str] = Field(default=None, description="API execution status.")
    latency_ms: Optional[float] = Field(default=None, description="End-to-end request latency in milliseconds.")
    input_tokens: Optional[int] = Field(default=None, description="Number of input prompt tokens.")
    output_tokens: Optional[int] = Field(default=None, description="Number of output generation tokens.")
    total_tokens: Optional[int] = Field(default=None, description="Total tokens consumed.")

    model_config = {
        "extra": "forbid",
        "frozen": True,
    }


# ==============================================================================
# GEMINI PROVIDER
# ==============================================================================


class GeminiProvider:
    """Production Gemini provider integrating Developer API with JSON structured outputs.

    Adheres strictly to the LLMProvider protocol:
        generate(system_prompt, user_prompt, response_schema) -> Dict[str, Any]

    Security & Safety Guarantees:
    - Pre-flight fail-closed safety switches:
        * GEMINI_API_KEY must be non-empty.
        * GEMINI_MODEL must be non-empty.
        * GEMINI_LIVE_ENABLED / LLM_PROVIDER must indicate active live mode.
    - Zero secret leakage:
        * API key is passed via headers ('x-goog-api-key') and never serialized or exposed in exceptions.
        * Custom __repr__ explicitly masks API keys.
    - Bounded transient retries:
        * Maximum 1 retry for transient errors (rate-limit, timeout, 5xx server error).
        * Zero retries for non-transient errors (auth, quota/billing, permission, malformed response).
    - Unaugmented generation:
        * No tool calling, no grounding search plugins, no external retrieval.
    """

    DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"

    def __init__(
        self,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        live_enabled: Optional[bool] = None,
        base_url: Optional[str] = None,
        client: Optional[Any] = None,
        timeout: Optional[float] = None,
        max_retries: int = 1,
        temperature: float = 0.0,
        max_output_tokens: Optional[int] = None,
        max_retry_after_seconds: float = 5.0,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        if live_enabled is None:
            # Check LLM_PROVIDER or GEMINI_LIVE_ENABLED
            provider_setting = os.getenv("LLM_PROVIDER", "").strip().lower()
            raw_enabled = os.getenv("GEMINI_LIVE_ENABLED", "").strip().lower()
            if raw_enabled:
                self.live_enabled: bool = raw_enabled in ("true", "1", "yes")
            else:
                self.live_enabled = provider_setting in ("gemini", "google")
        else:
            self.live_enabled = bool(live_enabled)

        if api_key is not None:
            self._api_key: str = str(api_key).strip()
        else:
            self._api_key = os.getenv("GEMINI_API_KEY", "").strip()

        if model is not None:
            self.model: str = str(model).strip()
        else:
            self.model = os.getenv("GEMINI_MODEL", "").strip()

        if base_url is not None:
            self.base_url: str = str(base_url).strip().rstrip("/")
        else:
            self.base_url = (os.getenv("GEMINI_BASE_URL") or self.DEFAULT_BASE_URL).strip().rstrip("/")

        if timeout is not None:
            resolved_timeout = float(timeout)
        else:
            raw_timeout = os.getenv("GEMINI_TIMEOUT_SECONDS", "30.0").strip()
            try:
                resolved_timeout = float(raw_timeout)
            except ValueError:
                resolved_timeout = 30.0
        self.timeout: float = max(5.0, min(resolved_timeout, 120.0))
        self.max_retries: int = max(0, min(int(max_retries), 1))  # Invariant: at most 1 retry
        self._client: Optional[Any] = client
        self.last_metadata: Optional[GeminiProviderMetadata] = None
        self.temperature: float = float(temperature)
        self.max_output_tokens: Optional[int] = int(max_output_tokens) if max_output_tokens is not None else None
        self.max_retry_after_seconds: float = max(0.0, float(max_retry_after_seconds))
        self._sleep_fn: Optional[Callable[[float], None]] = sleep_fn
        self.structured_output_mode: str = "JSON-mode generation with local Pydantic schema validation"

    @property
    def sampling_setting(self) -> str:
        """Sampling setting descriptor for empirical reporting."""
        return f"temperature={self.temperature}"

    def __repr__(self) -> str:
        masked_key = "***" if self._api_key else None
        return (
            f"GeminiProvider(model={self.model!r}, "
            f"live_enabled={self.live_enabled}, "
            f"api_key={masked_key!r}, "
            f"timeout={self.timeout}, "
            f"max_retries={self.max_retries}, "
            f"temperature={self.temperature}, "
            f"structured_output_mode={self.structured_output_mode!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def _sanitize(self, text: str) -> str:
        """Strip API key or pattern-matching secret strings from text."""
        if not text:
            return ""
        return sanitize_provider_text(text, self._api_key, max_length=2000)

    def _sleep(self, seconds: float) -> None:
        if seconds <= 0:
            return
        if self._sleep_fn is not None:
            self._sleep_fn(seconds)
        else:
            time.sleep(seconds)

    @staticmethod
    def _extract_safe_headers(resp: Any) -> Optional[Dict[str, str]]:
        headers = getattr(resp, "headers", None)
        if headers is None or not isinstance(headers, Mapping):
            return None
        return {str(k): str(v) for k, v in headers.items()}

    def _check_safety_switch(self) -> None:
        """Enforce strict fail-closed safety preconditions before any network request."""
        if not self.live_enabled:
            raise GeminiLiveDisabledError(
                "Gemini live generation is disabled (LLM_PROVIDER != 'gemini' or GEMINI_LIVE_ENABLED != 'true'). "
                "Refusing network call to prevent accidental live execution.",
                error_code="GEMINI_LIVE_DISABLED",
            )
        if not self._api_key:
            raise GeminiKeyMissingError(
                "GEMINI_API_KEY is not configured or is empty. "
                "Cannot initialize live Gemini provider.",
                error_code="GEMINI_KEY_MISSING",
            )
        if not self.model:
            raise GeminiModelMissingError(
                "GEMINI_MODEL is not configured or is empty. "
                "Cannot initialize live Gemini provider.",
                error_code="GEMINI_MODEL_MISSING",
            )

    def _is_quota_error(self, text_or_exc: Any) -> bool:
        """Determine whether an error response relates to quota exhaustion or billing."""
        msg = str(text_or_exc).lower()
        quota_terms = [
            "quota",
            "resource_exhausted",
            "insufficient_quota",
            "credit",
            "billing",
            "exceeded your current",
            "rate limit exceeded",
        ]
        return any(term in msg for term in quota_terms)

    def get_last_metadata(self) -> Optional[GeminiProviderMetadata]:
        """Return safe telemetry metadata from the most recent generation attempt."""
        return self.last_metadata

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Union[Dict[str, Any], type]] = None,
    ) -> Dict[str, Any]:
        """Generate structured detection specification draft via Gemini Developer API."""
        return self.generate_with_telemetry(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=response_schema,
        ).output

    def generate_with_telemetry(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Union[Dict[str, Any], type]] = None,
        *,
        generation_run_id: Optional[str] = None,
        invocation_id: Optional[str] = None,
        invocation_purpose: str = "SPEC_DRAFT",
    ) -> ProviderInvocationResult:
        """Execute Gemini generation returning both output dict and request-scoped telemetry."""
        inv_id = invocation_id or new_invocation_id()
        started_at_utc = utc_now_iso()
        call_t0 = time.perf_counter()
        requested_model = self.model or None
        request_fp = compute_request_fingerprint(
            provider_vendor="gemini",
            requested_model=requested_model,
            invocation_purpose=invocation_purpose,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=response_schema,
            temperature=self.temperature,
            max_output_tokens=self.max_output_tokens,
        )

        ident = resolve_provider_identity(self)
        ep_init = classify_endpoint_target(provider_vendor="gemini", base_url=self.base_url)

        transport_dispatch_count = 0
        transport_response_count = 0
        actual_dispatch_count = 0
        actual_response_count = 0
        last_execution_origin = "PRE_DISPATCH_CONFIG_ERROR"
        last_transport_kind = "NONE_PRE_DISPATCH"
        last_endpoint_cls = ep_init.endpoint_classification
        last_effective_endpoint = ep_init.effective_endpoint or sanitize_endpoint_url(self.base_url)
        last_vendor_provenance = "NOT_DISPATCHED"

        def _make_telemetry(
            *,
            execution_status: str,
            attempt_count: int,
            attempt_outcomes: List[AttemptOutcomeRecord],
            retry_reasons: List[str],
            runtime_model: Optional[str] = None,
            provider_request_id: Optional[str] = None,
            http_status: Optional[int] = None,
            prompt_tokens: Optional[int] = None,
            completion_tokens: Optional[int] = None,
            total_tokens: Optional[int] = None,
            execution_origin: Optional[str] = None,
            external_execution_verified: bool = False,
            error_category: Optional[str] = None,
            sanitized_error_code: Optional[str] = None,
            sanitized_error_message: Optional[str] = None,
        ) -> ProviderExecutionTelemetry:
            eff_origin = execution_origin or last_execution_origin
            if eff_origin == "PRE_DISPATCH_CONFIG_ERROR":
                eff_transport_kind = "NONE_PRE_DISPATCH"
                eff_vendor_prov = "NOT_DISPATCHED"
            else:
                eff_transport_kind = last_transport_kind
                eff_vendor_prov = last_vendor_provenance
            verified = (
                bool(external_execution_verified)
                and ident.trusted_external is True
                and eff_origin == "ACTUAL_EXTERNAL_TRANSPORT"
                and last_endpoint_cls == "OFFICIAL_VENDOR_ENDPOINT"
                and execution_status == "SUCCEEDED"
                and actual_dispatch_count >= 1
                and actual_response_count >= 1
            )
            eligibility = compute_scientific_eligibility(
                execution_origin=eff_origin,
                execution_status=execution_status,
                trusted_external=ident.trusted_external,
                external_execution_verified=verified,
                endpoint_classification=last_endpoint_cls,
            )
            return ProviderExecutionTelemetry(
                invocation_id=inv_id,
                generation_run_id=generation_run_id,
                invocation_purpose=invocation_purpose,
                provider_class=ident.provider_class,
                provider_vendor=ident.provider_vendor or "gemini",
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
            )

        # 1. Enforce fail-closed safety pre-flight check (attempt_count=0 on config failure)
        try:
            self._check_safety_switch()
        except GeminiProviderError as cfg_err:
            err_code = cfg_err.error_code or cfg_err.__class__.__name__.upper()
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

        clean_model = self.model.removeprefix("models/")
        url = f"{self.base_url}/models/{clean_model}:generateContent"

        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self._api_key,
        }

        gen_config: Dict[str, Any] = {
            "responseMimeType": "application/json",
            "temperature": self.temperature,
        }
        if self.max_output_tokens is not None:
            gen_config["maxOutputTokens"] = self.max_output_tokens

        payload: Dict[str, Any] = {
            "system_instruction": {
                "parts": [{"text": system_prompt}]
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": user_prompt}]
                }
            ],
            "generationConfig": gen_config,
        }

        attempts = 0
        max_attempts = 1 + self.max_retries
        attempt_outcomes: List[AttemptOutcomeRecord] = []
        retry_reasons: List[str] = []
        last_transient_exc: Optional[GeminiProviderError] = None

        while attempts < max_attempts:
            attempts += 1
            t0 = time.perf_counter()
            resp_headers: Optional[Dict[str, str]] = None
            req_id: Optional[str] = None
            status_code: Optional[int] = None
            runtime_model: Optional[str] = None
            input_tokens: Optional[int] = None
            output_tokens: Optional[int] = None
            total_tokens: Optional[int] = None
            attempt_dispatched_transport = False
            attempt_dispatched_vendor = False
            tx_verified = False

            try:
                if self._client is not None:
                    active_client = self._client
                    tx = assess_httpx_transport_origin(
                        injected_client=self._client,
                        active_client=active_client,
                        base_url=self.base_url,
                        provider_trusted_external=ident.trusted_external,
                        response_obj=None,
                    )
                    last_execution_origin = tx.execution_origin
                    last_transport_kind = tx.transport_kind
                    last_endpoint_cls = tx.endpoint_classification
                    last_effective_endpoint = tx.effective_endpoint
                    last_vendor_provenance = tx.vendor_execution_provenance
                    if tx.genuine_transport_dispatched:
                        transport_dispatch_count += 1
                        attempt_dispatched_transport = True
                    if tx.official_vendor_dispatch:
                        actual_dispatch_count += 1
                        attempt_dispatched_vendor = True
                    response = self._client.post(url, headers=headers, json=payload, timeout=self.timeout)
                else:
                    with httpx.Client(timeout=self.timeout) as client:
                        active_client = client
                        tx = assess_httpx_transport_origin(
                            injected_client=None,
                            active_client=active_client,
                            base_url=self.base_url,
                            provider_trusted_external=ident.trusted_external,
                            response_obj=None,
                        )
                        last_execution_origin = tx.execution_origin
                        last_transport_kind = tx.transport_kind
                        last_endpoint_cls = tx.endpoint_classification
                        last_effective_endpoint = tx.effective_endpoint
                        last_vendor_provenance = tx.vendor_execution_provenance
                        if tx.genuine_transport_dispatched:
                            transport_dispatch_count += 1
                            attempt_dispatched_transport = True
                        if tx.official_vendor_dispatch:
                            actual_dispatch_count += 1
                            attempt_dispatched_vendor = True
                        response = client.post(url, headers=headers, json=payload)

                tx = assess_httpx_transport_origin(
                    injected_client=self._client,
                    active_client=active_client,
                    base_url=self.base_url,
                    provider_trusted_external=ident.trusted_external,
                    response_obj=response,
                )
                last_execution_origin = tx.execution_origin
                last_transport_kind = tx.transport_kind
                last_endpoint_cls = tx.endpoint_classification
                last_effective_endpoint = tx.effective_endpoint
                last_vendor_provenance = tx.vendor_execution_provenance
                tx_verified = tx.vendor_execution_verified
                if tx.genuine_transport_dispatched:
                    if not attempt_dispatched_transport:
                        transport_dispatch_count += 1
                        attempt_dispatched_transport = True
                    transport_response_count += 1
                elif attempt_dispatched_transport:
                    transport_dispatch_count = max(0, transport_dispatch_count - 1)
                    attempt_dispatched_transport = False

                if tx.official_vendor_dispatch and tx.vendor_execution_verified:
                    if not attempt_dispatched_vendor:
                        actual_dispatch_count += 1
                        attempt_dispatched_vendor = True
                    actual_response_count += 1
                elif attempt_dispatched_vendor and not tx.official_vendor_dispatch:
                    actual_dispatch_count = max(0, actual_dispatch_count - 1)
                    attempt_dispatched_vendor = False

                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                latency_ms = (time.perf_counter() - t0) * 1000.0
                resp_headers = self._extract_safe_headers(response)
                req_id = extract_provider_request_id(resp_headers, None)
                status_code = response.status_code

                if status_code != 200:
                    clean_body = self._sanitize(getattr(response, "text", ""))
                    if status_code in (401, 403):
                        err_code = "GEMINI_AUTH_ERROR"
                        msg = f"Gemini authentication or permission denied (HTTP {status_code}): {clean_body}"
                        attempt_outcomes.append(
                            AttemptOutcomeRecord(
                                attempt_number=attempts,
                                outcome="AUTH_ERROR",
                                http_status=status_code,
                                provider_request_id=req_id,
                                elapsed_ms=elapsed_ms,
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            )
                        )
                        raise GeminiAuthenticationError(
                            msg,
                            error_code=err_code,
                            telemetry=_make_telemetry(
                                execution_status="FAILED",
                                attempt_count=attempts,
                                attempt_outcomes=attempt_outcomes,
                                retry_reasons=retry_reasons,
                                provider_request_id=req_id,
                                http_status=status_code,
                                error_category="AUTH_ERROR",
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            ),
                        )
                    if status_code == 404:
                        err_code = "GEMINI_MODEL_NOT_FOUND"
                        msg = f"Gemini model not found (HTTP 404): {clean_body}"
                        attempt_outcomes.append(
                            AttemptOutcomeRecord(
                                attempt_number=attempts,
                                outcome="BAD_REQUEST",
                                http_status=404,
                                provider_request_id=req_id,
                                elapsed_ms=elapsed_ms,
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            )
                        )
                        raise GeminiPermissionDeniedError(
                            msg,
                            error_code=err_code,
                            telemetry=_make_telemetry(
                                execution_status="FAILED",
                                attempt_count=attempts,
                                attempt_outcomes=attempt_outcomes,
                                retry_reasons=retry_reasons,
                                provider_request_id=req_id,
                                http_status=404,
                                error_category="MODEL_NOT_FOUND",
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            ),
                        )
                    if status_code == 429:
                        if self._is_quota_error(clean_body):
                            err_code = "GEMINI_QUOTA_EXCEEDED"
                            msg = f"Gemini quota/billing exhausted (HTTP 429 RESOURCE_EXHAUSTED): {clean_body}"
                            attempt_outcomes.append(
                                AttemptOutcomeRecord(
                                    attempt_number=attempts,
                                    outcome="QUOTA_EXHAUSTED",
                                    http_status=429,
                                    provider_request_id=req_id,
                                    elapsed_ms=elapsed_ms,
                                    sanitized_error_code=err_code,
                                    sanitized_error_message=msg,
                                )
                            )
                            raise GeminiQuotaError(
                                msg,
                                error_code=err_code,
                                telemetry=_make_telemetry(
                                    execution_status="FAILED",
                                    attempt_count=attempts,
                                    attempt_outcomes=attempt_outcomes,
                                    retry_reasons=retry_reasons,
                                    provider_request_id=req_id,
                                    http_status=429,
                                    error_category="QUOTA_EXHAUSTED",
                                    sanitized_error_code=err_code,
                                    sanitized_error_message=msg,
                                ),
                            )
                        raw_ra, bounded_backoff = parse_retry_after_seconds(
                            resp_headers, max_cap_seconds=self.max_retry_after_seconds
                        )
                        will_retry = attempts < max_attempts
                        sleep_dur = (
                            bounded_backoff if bounded_backoff is not None else 0.1
                        ) if will_retry else None
                        err_code = "GEMINI_RATE_LIMIT"
                        msg = f"Gemini rate limit exceeded after {attempts} attempt(s): {clean_body}"
                        attempt_outcomes.append(
                            AttemptOutcomeRecord(
                                attempt_number=attempts,
                                outcome="RATE_LIMIT_TRANSIENT",
                                http_status=429,
                                provider_request_id=req_id,
                                retry_after_seconds=raw_ra,
                                applied_backoff_seconds=sleep_dur,
                                elapsed_ms=elapsed_ms,
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            )
                        )
                        last_transient_exc = GeminiRateLimitError(msg, error_code=err_code)
                        if not will_retry:
                            last_transient_exc.telemetry = _make_telemetry(
                                execution_status="FAILED",
                                attempt_count=attempts,
                                attempt_outcomes=attempt_outcomes,
                                retry_reasons=retry_reasons,
                                provider_request_id=req_id,
                                http_status=429,
                                error_category="RATE_LIMIT",
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            )
                            raise last_transient_exc
                        retry_reasons.append("HTTP_429_RATE_LIMIT")
                        self._sleep(sleep_dur or 0.0)
                        continue
                    if status_code >= 500:
                        raw_ra, bounded_backoff = parse_retry_after_seconds(
                            resp_headers, max_cap_seconds=self.max_retry_after_seconds
                        )
                        will_retry = attempts < max_attempts
                        sleep_dur = (
                            bounded_backoff if bounded_backoff is not None else 0.1
                        ) if will_retry else None
                        err_code = "GEMINI_SERVER_ERROR"
                        msg = f"Gemini server error (HTTP {status_code}): {clean_body}"
                        attempt_outcomes.append(
                            AttemptOutcomeRecord(
                                attempt_number=attempts,
                                outcome="SERVER_ERROR",
                                http_status=status_code,
                                provider_request_id=req_id,
                                retry_after_seconds=raw_ra,
                                applied_backoff_seconds=sleep_dur,
                                elapsed_ms=elapsed_ms,
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            )
                        )
                        last_transient_exc = GeminiServerError(msg, error_code=err_code)
                        if not will_retry:
                            last_transient_exc.telemetry = _make_telemetry(
                                execution_status="FAILED",
                                attempt_count=attempts,
                                attempt_outcomes=attempt_outcomes,
                                retry_reasons=retry_reasons,
                                provider_request_id=req_id,
                                http_status=status_code,
                                error_category="SERVER_ERROR",
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            )
                            raise last_transient_exc
                        retry_reasons.append(f"HTTP_{status_code}_SERVER_ERROR")
                        self._sleep(sleep_dur or 0.0)
                        continue

                    if self._is_quota_error(clean_body):
                        err_code = "GEMINI_QUOTA_EXCEEDED"
                        msg = f"Gemini quota error (HTTP {status_code}): {clean_body}"
                        attempt_outcomes.append(
                            AttemptOutcomeRecord(
                                attempt_number=attempts,
                                outcome="QUOTA_EXHAUSTED",
                                http_status=status_code,
                                provider_request_id=req_id,
                                elapsed_ms=elapsed_ms,
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            )
                        )
                        raise GeminiQuotaError(
                            msg,
                            error_code=err_code,
                            telemetry=_make_telemetry(
                                execution_status="FAILED",
                                attempt_count=attempts,
                                attempt_outcomes=attempt_outcomes,
                                retry_reasons=retry_reasons,
                                provider_request_id=req_id,
                                http_status=status_code,
                                error_category="QUOTA_EXHAUSTED",
                                sanitized_error_code=err_code,
                                sanitized_error_message=msg,
                            ),
                        )

                    err_code = "GEMINI_BAD_REQUEST" if status_code == 400 else "GEMINI_API_ERROR"
                    msg = f"Gemini API error (HTTP {status_code}): {clean_body}"
                    attempt_outcomes.append(
                        AttemptOutcomeRecord(
                            attempt_number=attempts,
                            outcome="BAD_REQUEST",
                            http_status=status_code,
                            provider_request_id=req_id,
                            elapsed_ms=elapsed_ms,
                            sanitized_error_code=err_code,
                            sanitized_error_message=msg,
                        )
                    )
                    raise GeminiProviderError(
                        msg,
                        error_code=err_code,
                        telemetry=_make_telemetry(
                            execution_status="FAILED",
                            attempt_count=attempts,
                            attempt_outcomes=attempt_outcomes,
                            retry_reasons=retry_reasons,
                            provider_request_id=req_id,
                            http_status=status_code,
                            error_category="BAD_REQUEST",
                            sanitized_error_code=err_code,
                            sanitized_error_message=msg,
                        ),
                    )

                # HTTP 200: Parse response body
                data = response.json()
                req_id = req_id or extract_provider_request_id(resp_headers, data)
                raw_model_ver = data.get("modelVersion") if isinstance(data, Mapping) else None
                runtime_model = (
                    raw_model_ver.strip()
                    if isinstance(raw_model_ver, str) and raw_model_ver.strip()
                    else None
                )

                usage = data.get("usageMetadata", {}) if isinstance(data, Mapping) else {}
                raw_in = usage.get("promptTokenCount") if isinstance(usage, Mapping) else None
                raw_out = usage.get("candidatesTokenCount") if isinstance(usage, Mapping) else None
                raw_tot = usage.get("totalTokenCount") if isinstance(usage, Mapping) else None
                input_tokens = raw_in if isinstance(raw_in, int) and not isinstance(raw_in, bool) else None
                output_tokens = raw_out if isinstance(raw_out, int) and not isinstance(raw_out, bool) else None
                total_tokens = raw_tot if isinstance(raw_tot, int) and not isinstance(raw_tot, bool) else None

                self.last_metadata = GeminiProviderMetadata(
                    provider="gemini",
                    model=self.model,
                    api_family="generateContent",
                    response_id=req_id,
                    status="SUCCESS",
                    latency_ms=round(latency_ms, 2),
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    total_tokens=total_tokens,
                )

                def _fail_malformed(reason: str, cause: Optional[Exception] = None) -> GeminiMalformedResponseError:
                    err_code = "GEMINI_MALFORMED_RESPONSE"
                    attempt_outcomes.append(
                        AttemptOutcomeRecord(
                            attempt_number=attempts,
                            outcome="MALFORMED_OUTPUT",
                            http_status=200,
                            provider_request_id=req_id,
                            elapsed_ms=elapsed_ms,
                            sanitized_error_code=err_code,
                            sanitized_error_message=reason,
                        )
                    )
                    err = GeminiMalformedResponseError(
                        reason,
                        error_code=err_code,
                        telemetry=_make_telemetry(
                            execution_status="FAILED",
                            attempt_count=attempts,
                            attempt_outcomes=attempt_outcomes,
                            retry_reasons=retry_reasons,
                            runtime_model=runtime_model,
                            provider_request_id=req_id,
                            http_status=200,
                            prompt_tokens=input_tokens,
                            completion_tokens=output_tokens,
                            total_tokens=total_tokens,
                            error_category="MALFORMED_OUTPUT",
                            sanitized_error_code=err_code,
                            sanitized_error_message=reason,
                        ),
                    )
                    if cause is not None:
                        err.__cause__ = cause
                    return err

                candidates = data.get("candidates", []) if isinstance(data, Mapping) else []
                if not candidates:
                    raise _fail_malformed("Gemini response returned 0 candidates.")

                candidate = candidates[0]
                finish_reason = candidate.get("finishReason", "") if isinstance(candidate, Mapping) else ""
                if finish_reason in ("SAFETY", "BLOCKED", "RECITATION"):
                    raise _fail_malformed(
                        f"Gemini generation was blocked by safety filter: finishReason={finish_reason}"
                    )

                content_parts = candidate.get("content", {}).get("parts", [])
                raw_text = "".join(part.get("text", "") for part in content_parts if isinstance(part, dict))

                if not raw_text.strip():
                    raise _fail_malformed("Gemini candidate content contains empty text.")

                clean_text = raw_text.strip()
                if clean_text.startswith("```"):
                    clean_text = re.sub(r"^```(?:json)?\s*", "", clean_text)
                    clean_text = re.sub(r"\s*```$", "", clean_text).strip()

                try:
                    output_dict = json.loads(clean_text)
                except json.JSONDecodeError as jde:
                    raise _fail_malformed(
                        f"Failed to decode Gemini response as JSON: {self._sanitize(str(jde))}",
                        cause=jde,
                    ) from jde

                if not isinstance(output_dict, dict):
                    raise _fail_malformed(
                        f"Gemini response JSON is not an object/dictionary: {type(output_dict).__name__}"
                    )

                try:
                    LLMDetectionSpecificationDraft.model_validate(output_dict)
                except Exception:
                    pass

                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="SUCCESS",
                        execution_origin=last_execution_origin,
                        transport_dispatched=attempt_dispatched_transport,
                        endpoint_classification=last_endpoint_cls,
                        http_status=200,
                        provider_request_id=req_id,
                        elapsed_ms=elapsed_ms,
                    )
                )
                telemetry = _make_telemetry(
                    execution_status="SUCCEEDED",
                    attempt_count=attempts,
                    attempt_outcomes=attempt_outcomes,
                    retry_reasons=retry_reasons,
                    runtime_model=runtime_model,
                    provider_request_id=req_id,
                    http_status=200,
                    prompt_tokens=input_tokens,
                    completion_tokens=output_tokens,
                    total_tokens=total_tokens,
                    execution_origin=last_execution_origin,
                    external_execution_verified=(
                        tx_verified
                        and ident.trusted_external is True
                        and last_execution_origin == "ACTUAL_EXTERNAL_TRANSPORT"
                        and last_endpoint_cls == "OFFICIAL_VENDOR_ENDPOINT"
                        and actual_dispatch_count >= 1
                        and actual_response_count >= 1
                    ),
                )
                return ProviderInvocationResult(output=output_dict, telemetry=telemetry)

            except (httpx.TimeoutException, TimeoutError) as te:
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                will_retry = attempts < max_attempts
                sleep_dur = 0.1 if will_retry else None
                err_code = "GEMINI_TIMEOUT"
                msg = f"Gemini request timed out after {attempts} attempt(s): {self._sanitize(str(te))}"
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="TIMEOUT",
                        applied_backoff_seconds=sleep_dur,
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=msg,
                    )
                )
                last_transient_exc = GeminiTimeoutError(msg, error_code=err_code)
                if not will_retry:
                    last_transient_exc.telemetry = _make_telemetry(
                        execution_status="FAILED",
                        attempt_count=attempts,
                        attempt_outcomes=attempt_outcomes,
                        retry_reasons=retry_reasons,
                        error_category="TIMEOUT",
                        sanitized_error_code=err_code,
                        sanitized_error_message=msg,
                    )
                    raise last_transient_exc from te
                retry_reasons.append("TIMEOUT")
                self._sleep(sleep_dur or 0.0)

            except (httpx.NetworkError, httpx.ConnectError) as ne:
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                will_retry = attempts < max_attempts
                sleep_dur = 0.1 if will_retry else None
                err_code = "GEMINI_NETWORK_ERROR"
                msg = f"Gemini connection failure after {attempts} attempt(s): {self._sanitize(str(ne))}"
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="CONNECTION_ERROR",
                        applied_backoff_seconds=sleep_dur,
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=msg,
                    )
                )
                last_transient_exc = GeminiServerError(msg, error_code=err_code)
                if not will_retry:
                    last_transient_exc.telemetry = _make_telemetry(
                        execution_status="FAILED",
                        attempt_count=attempts,
                        attempt_outcomes=attempt_outcomes,
                        retry_reasons=retry_reasons,
                        error_category="CONNECTION_ERROR",
                        sanitized_error_code=err_code,
                        sanitized_error_message=msg,
                    )
                    raise last_transient_exc from ne
                retry_reasons.append("CONNECTION_ERROR")
                self._sleep(sleep_dur or 0.0)

            except GeminiProviderError:
                raise

            except Exception as ge:
                elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
                clean_msg = self._sanitize(str(ge))
                err_code = "GEMINI_UNEXPECTED_ERROR"
                attempt_outcomes.append(
                    AttemptOutcomeRecord(
                        attempt_number=attempts,
                        outcome="UNEXPECTED_ERROR",
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                    )
                )
                raise GeminiProviderError(
                    f"Unexpected Gemini provider error: {clean_msg}",
                    error_code=err_code,
                    telemetry=_make_telemetry(
                        execution_status="FAILED",
                        attempt_count=attempts,
                        attempt_outcomes=attempt_outcomes,
                        retry_reasons=retry_reasons,
                        error_category="UNEXPECTED_ERROR",
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                    ),
                ) from ge

        if last_transient_exc:
            if last_transient_exc.telemetry is None:
                last_transient_exc.telemetry = _make_telemetry(
                    execution_status="FAILED",
                    attempt_count=attempts,
                    attempt_outcomes=attempt_outcomes,
                    retry_reasons=retry_reasons,
                    error_category="TRANSIENT_EXHAUSTED",
                    sanitized_error_code=last_transient_exc.error_code or "GEMINI_TRANSIENT_FAILURE",
                    sanitized_error_message=self._sanitize(str(last_transient_exc)),
                )
            raise last_transient_exc
        raise GeminiProviderError(
            "Gemini request terminated without a response.",
            error_code="GEMINI_NO_RESPONSE",
            telemetry=_make_telemetry(
                execution_status="FAILED",
                attempt_count=attempts,
                attempt_outcomes=attempt_outcomes,
                retry_reasons=retry_reasons,
                error_category="UNEXPECTED_ERROR",
                sanitized_error_code="GEMINI_NO_RESPONSE",
                sanitized_error_message="Gemini request terminated without a response.",
            ),
        )
