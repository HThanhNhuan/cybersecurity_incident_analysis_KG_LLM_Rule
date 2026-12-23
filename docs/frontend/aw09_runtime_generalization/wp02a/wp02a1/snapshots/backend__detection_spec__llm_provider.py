"""LLM Provider Interface and Deterministic Test Stubs for Phase LLM-1."""

import os
import time
from typing import Any, Dict, List, Optional, Protocol, Union

from backend.detection_spec.provider_telemetry import (
    AttemptOutcomeRecord,
    ProviderExecutionTelemetry,
    ProviderInvocationResult,
    classify_provider_identity,
    compute_request_fingerprint,
    new_invocation_id,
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
    p_cls, p_mode, p_vendor = classify_provider_identity(provider)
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
        if getattr(exc, "telemetry", None) is None:
            clean_msg = sanitize_provider_text(exc)
            err_code = getattr(exc, "error_code", None) or exc.__class__.__name__.upper()
            telemetry = ProviderExecutionTelemetry(
                invocation_id=inv_id,
                generation_run_id=generation_run_id,
                invocation_purpose=invocation_purpose,
                provider_class=p_cls,
                provider_vendor=p_vendor,
                provider_mode=p_mode,
                requested_model=req_model,
                runtime_model=None,
                execution_status="FAILED",
                external_execution_verified=False,
                request_fingerprint_sha256=req_fp,
                attempt_count=1,
                attempt_outcomes=[
                    AttemptOutcomeRecord(
                        attempt_number=1,
                        outcome="PROVIDER_ERROR",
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
    telemetry = ProviderExecutionTelemetry(
        invocation_id=inv_id,
        generation_run_id=generation_run_id,
        invocation_purpose=invocation_purpose,
        provider_class=p_cls,
        provider_vendor=p_vendor,
        provider_mode=p_mode,
        requested_model=req_model,
        runtime_model=None,
        execution_status="SUCCEEDED",
        external_execution_verified=False,
        request_fingerprint_sha256=req_fp,
        attempt_count=1,
        attempt_outcomes=[
            AttemptOutcomeRecord(
                attempt_number=1,
                outcome="SUCCESS",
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

