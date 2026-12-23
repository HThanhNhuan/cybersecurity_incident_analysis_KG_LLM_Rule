"""LLM Provider Interface and Deterministic Test Stubs for Phase LLM-1."""

import os
import time
from typing import Any, Dict, List, Optional, Protocol, Union

from backend.detection_spec.provider_telemetry import (
    AttemptOutcomeRecord,
    ProviderExecutionTelemetry,
    ProviderInvocationResult,
    compute_request_fingerprint,
    compute_scientific_eligibility,
    new_invocation_id,
    resolve_provider_identity,
    sanitize_provider_text,
    utc_now_iso,
)


class LLMProvider(Protocol):
    """Protocol defining the controlled LLM generation boundary."""

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Dict[str, Any]] = None,
    ) -> Union[str, Dict[str, Any]]:
        """Generate structured detection specification output given prompts and optional schema."""
        ...


class FakeLLMProvider:
    """Deterministic in-memory LLM provider for unit tests, verification fixtures, and synthetic cases."""

    def __init__(
        self,
        canned_response: Optional[Union[str, Dict[str, Any], List[Union[str, Dict[str, Any]]]]] = None,
        raise_exception: Optional[Exception] = None,
    ) -> None:
        self.call_count = 0
        self.history: List[Dict[str, Any]] = []
        self.raise_exception = raise_exception

        if canned_response is None:
            self._responses: List[Union[str, Dict[str, Any]]] = []
        elif isinstance(canned_response, list):
            self._responses = list(canned_response)
        else:
            self._responses = [canned_response]

    def set_response(self, response: Union[str, Dict[str, Any]]) -> None:
        """Set or reset the default canned response."""
        self._responses = [response]

    def add_response(self, response: Union[str, Dict[str, Any]]) -> None:
        """Queue an additional response for sequential consumption."""
        self._responses.append(response)

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Dict[str, Any]] = None,
    ) -> Union[str, Dict[str, Any]]:
        """Record prompts and return the deterministic canned response."""
        self.call_count += 1
        record = {
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
            "response_schema": response_schema,
        }
        self.history.append(record)

        if self.raise_exception:
            raise self.raise_exception

        if not self._responses:
            raise RuntimeError("FakeLLMProvider has no configured responses.")

        if len(self._responses) == 1:
            return self._responses[0]
        else:
            return self._responses.pop(0)

    @property
    def last_system_prompt(self) -> Optional[str]:
        return self.history[-1]["system_prompt"] if self.history else None

    @property
    def last_user_prompt(self) -> Optional[str]:
        return self.history[-1]["user_prompt"] if self.history else None

    @property
    def last_response_schema(self) -> Optional[Dict[str, Any]]:
        return self.history[-1]["response_schema"] if self.history else None

    def generate_with_telemetry(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Dict[str, Any]] = None,
        *,
        generation_run_id: Optional[str] = None,
        invocation_id: Optional[str] = None,
        invocation_purpose: str = "SPEC_DRAFT",
    ) -> ProviderInvocationResult:
        """Invoke FakeLLMProvider returning normalized request-scoped telemetry."""
        return invoke_provider_with_telemetry(
            self,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=response_schema,
            generation_run_id=generation_run_id,
            invocation_id=invocation_id,
            invocation_purpose=invocation_purpose,
            use_direct_generate=True,
        )


def invoke_provider_with_telemetry(
    provider: Any,
    *,
    system_prompt: str,
    user_prompt: str,
    response_schema: Optional[Any] = None,
    generation_run_id: Optional[str] = None,
    invocation_id: Optional[str] = None,
    invocation_purpose: str = "SPEC_DRAFT",
    use_direct_generate: bool = False,
) -> ProviderInvocationResult:
    """Invoke any LLMProvider returning a typed ProviderInvocationResult (or attaching telemetry to failures)."""
    if not use_direct_generate and hasattr(provider, "generate_with_telemetry"):
        return provider.generate_with_telemetry(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=response_schema,
            generation_run_id=generation_run_id,
            invocation_id=invocation_id,
            invocation_purpose=invocation_purpose,
        )

    inv_id = invocation_id or new_invocation_id()
    started_at = utc_now_iso()
    t0 = time.perf_counter()
    ident = resolve_provider_identity(provider)
    p_cls = ident.provider_class
    p_mode = ident.provider_mode
    p_vendor = ident.provider_vendor
    eff_origin = ident.default_execution_origin
    dispatch_count = 0 if eff_origin in ("CONTROLLED_DETERMINISTIC", "FAKE_TEST_PROVIDER", "PRE_DISPATCH_CONFIG_ERROR") else None
    response_count = 0 if dispatch_count == 0 else None
    tx_kind = (
        "CONTROLLED_IN_MEMORY"
        if eff_origin == "CONTROLLED_DETERMINISTIC"
        else ("FAKE_TEST_STUB" if eff_origin == "FAKE_TEST_PROVIDER" else "UNKNOWN")
    )
    ep_cls = "NOT_APPLICABLE" if eff_origin in ("CONTROLLED_DETERMINISTIC", "FAKE_TEST_PROVIDER", "PRE_DISPATCH_CONFIG_ERROR") else "UNVERIFIED_ENDPOINT"
    vendor_prov = (
        "CONTROLLED_NOT_VENDOR"
        if eff_origin == "CONTROLLED_DETERMINISTIC"
        else ("FAKE_TEST_NOT_VENDOR" if eff_origin == "FAKE_TEST_PROVIDER" else "UNKNOWN_UNVERIFIED")
    )

    req_model = (
        getattr(provider, "model", None)
        or getattr(provider, "model_identifier", None)
        or getattr(provider, "model_name", None)
    )
    if not isinstance(req_model, str) or not req_model.strip():
        req_model = None
    req_fp = compute_request_fingerprint(
        provider_vendor=p_vendor,
        requested_model=req_model,
        invocation_purpose=invocation_purpose,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        response_schema=response_schema,
    )

    try:
        raw_out = provider.generate(
            system_prompt,
            user_prompt,
            response_schema=response_schema,
        )
    except Exception as exc:
        elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
        existing_tel = getattr(exc, "telemetry", None)
        is_current_invocation_tel = (
            isinstance(existing_tel, ProviderExecutionTelemetry)
            and existing_tel.invocation_id == inv_id
            and existing_tel.generation_run_id == generation_run_id
        )
        if not is_current_invocation_tel:
            secret_hint = getattr(provider, "_api_key", None)
            clean_msg = sanitize_provider_text(exc, secret_hint if isinstance(secret_hint, str) else None)
            err_code = getattr(exc, "error_code", None) or exc.__class__.__name__.upper()
            eligibility = compute_scientific_eligibility(
                execution_origin=eff_origin,
                execution_status="FAILED",
                trusted_external=ident.trusted_external,
                external_execution_verified=False,
            )
            telemetry = ProviderExecutionTelemetry(
                invocation_id=inv_id,
                generation_run_id=generation_run_id,
                invocation_purpose=invocation_purpose,
                provider_class=p_cls,
                provider_vendor=p_vendor,
                provider_mode=p_mode,
                provider_trusted_external=ident.trusted_external,
                provider_identity_source=ident.identity_source,
                execution_origin=eff_origin,
                transport_kind=tx_kind,
                endpoint_classification=ep_cls,
                effective_endpoint=None,
                vendor_execution_provenance=vendor_prov,
                scientific_eligibility=eligibility,
                requested_model=req_model,
                runtime_model=None,
                execution_status="FAILED",
                external_execution_verified=False,
                fingerprint_scope="CANONICAL_EFFECTIVE_REQUEST_PARAMETERS",
                request_fingerprint_sha256=req_fp,
                attempt_count=1,
                transport_dispatch_count=dispatch_count,
                transport_response_count=response_count,
                actual_external_dispatch_count=dispatch_count,
                external_response_count=response_count,
                attempt_outcomes=[
                    AttemptOutcomeRecord(
                        attempt_number=1,
                        outcome="PROVIDER_ERROR",
                        execution_origin=eff_origin,
                        transport_dispatched=False,
                        endpoint_classification=ep_cls,
                        elapsed_ms=elapsed_ms,
                        sanitized_error_code=err_code,
                        sanitized_error_message=clean_msg,
                    )
                ],
                retry_reasons=[],
                latency_ms=elapsed_ms,
                started_at_utc=started_at,
                completed_at_utc=utc_now_iso(),
                error_category="PROVIDER_ERROR",
                sanitized_error_code=err_code,
                sanitized_error_message=clean_msg,
            )
            try:
                setattr(exc, "telemetry", telemetry)
            except Exception:
                pass
        raise

    elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
    eligibility = compute_scientific_eligibility(
        execution_origin=eff_origin,
        execution_status="SUCCEEDED",
        trusted_external=ident.trusted_external,
        external_execution_verified=False,
    )
    telemetry = ProviderExecutionTelemetry(
        invocation_id=inv_id,
        generation_run_id=generation_run_id,
        invocation_purpose=invocation_purpose,
        provider_class=p_cls,
        provider_vendor=p_vendor,
        provider_mode=p_mode,
        provider_trusted_external=ident.trusted_external,
        provider_identity_source=ident.identity_source,
        execution_origin=eff_origin,
        transport_kind=tx_kind,
        endpoint_classification=ep_cls,
        effective_endpoint=None,
        vendor_execution_provenance=vendor_prov,
        scientific_eligibility=eligibility,
        requested_model=req_model,
        runtime_model=None,
        execution_status="SUCCEEDED",
        external_execution_verified=False,
        fingerprint_scope="CANONICAL_EFFECTIVE_REQUEST_PARAMETERS",
        request_fingerprint_sha256=req_fp,
        attempt_count=1,
        transport_dispatch_count=dispatch_count,
        transport_response_count=response_count,
        actual_external_dispatch_count=dispatch_count,
        external_response_count=response_count,
        attempt_outcomes=[
            AttemptOutcomeRecord(
                attempt_number=1,
                outcome="SUCCESS",
                execution_origin=eff_origin,
                transport_dispatched=False,
                endpoint_classification=ep_cls,
                elapsed_ms=elapsed_ms,
            )
        ],
        retry_reasons=[],
        latency_ms=elapsed_ms,
        started_at_utc=started_at,
        completed_at_utc=utc_now_iso(),
    )
    return ProviderInvocationResult(output=raw_out, telemetry=telemetry)


class LiveLLMProvider:
    """Scaffold for opt-in live provider. Disabled by default during LLM-1 to guarantee zero network calls."""

    def __init__(
        self,
        provider_name: str = "generic",
        api_key_env_var: str = "LLM_API_KEY",
        enabled: bool = False,
    ) -> None:
        self.provider_name = provider_name
        self.api_key_env_var = api_key_env_var
        self.enabled = enabled

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Dict[str, Any]] = None,
    ) -> Union[str, Dict[str, Any]]:
        """Live generation boundary. Fail closed if not explicitly enabled."""
        if not self.enabled:
            raise RuntimeError(
                f"LiveLLMProvider ('{self.provider_name}') is disabled. "
                "Phase LLM-1 operates strictly via deterministic test providers. "
                "Zero external network calls are permitted."
            )

        api_key = os.getenv(self.api_key_env_var)
        if not api_key:
            raise RuntimeError(
                f"Environment variable '{self.api_key_env_var}' is not configured for LiveLLMProvider."
            )

        raise NotImplementedError(
            "Live provider adapters are scaffolded for future pilot phases only."
        )

