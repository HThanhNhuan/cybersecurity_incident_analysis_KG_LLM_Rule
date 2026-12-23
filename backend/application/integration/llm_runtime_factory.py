"""LLM Runtime Factory for Phase APP-3.6A, APP-5.4, Gemini, and WP02A.1 Strict Selection.

Enforces strict deterministic precedence between execution policies
(`external_strict`, `controlled_only`, `auto`), production external LLM vendors
(`gemini`, `openai`), controlled demonstrator mode, and disabled/unconfigured states.

Invariants:
- Explicit Precedence:
  1. test_provider_override (argument-scoped test injection; rejected under `external_strict` unless external)
  2. Execution policy & explicit vendor selection checks (no silent vendor cross-fallback)
  3. Live external provider (`gemini` or `openai`) when enabled & completely configured
  4. Controlled demonstrator provider ONLY when permitted by policy (`auto` or `controlled_only`) and explicitly enabled
  5. Fail-closed `None` (default `auto` when both live and controlled disabled) or typed config exception
- `external_strict` and live-enabled vendor modes NEVER silently fall back to `ControlledDemoLLMProvider`.
- Zero external network requests are made during `probe_readiness()` or provider instantiation.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Optional

from backend.detection_spec.llm_provider import LLMProvider
from backend.detection_spec.provider_telemetry import (
    ProviderExecutionTelemetry,
    ProviderIdentity,
    classify_provider_identity,
    compute_request_fingerprint,
    new_invocation_id,
    resolve_provider_identity,
    sanitize_provider_text,
    utc_now_iso,
)

try:
    from dotenv import load_dotenv

    _repo_root = Path(__file__).resolve().parent.parent.parent.parent
    load_dotenv(dotenv_path=_repo_root / ".env", override=False)
except ImportError:
    pass


class LLMConfigurationError(RuntimeError):
    """Base typed failure for invalid, conflicting, or disabled LLM runtime selection."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "LLM_CONFIGURATION_ERROR",
        telemetry: Optional[ProviderExecutionTelemetry] = None,
    ) -> None:
        self.error_code = error_code
        self.telemetry = telemetry
        super().__init__(message)


class LLMExecutionPolicyError(LLMConfigurationError):
    """Raised when LLM_EXECUTION_POLICY contains an unrecognized or violated policy."""


class LLMProviderSelectionError(LLMConfigurationError):
    """Raised when LLM_PROVIDER cannot be resolved or no live vendor is active under external_strict."""


class LLMConfigurationConflictError(LLMConfigurationError):
    """Raised when execution policy, provider selection, and live/controlled flags conflict."""


def _parse_bool_env(name: str) -> Optional[bool]:
    raw = os.getenv(name)
    if raw is None:
        return None
    val = raw.strip().lower()
    if not val:
        return None
    if val in ("true", "1", "yes"):
        return True
    if val in ("false", "0", "no"):
        return False
    return None


def _build_selection_failure_telemetry(
    *,
    requested_model: Optional[str],
    provider_class: str,
    provider_vendor: Optional[str],
    provider_mode: str,
    error_code: str,
    message: str,
    generation_run_id: Optional[str] = None,
    provider_trusted_external: bool = False,
    provider_identity_source: str = "NONE_SUPPLIED",
) -> ProviderExecutionTelemetry:
    now = utc_now_iso()
    clean_msg = sanitize_provider_text(message)
    return ProviderExecutionTelemetry(
        invocation_id=new_invocation_id(),
        generation_run_id=generation_run_id,
        invocation_purpose="PROVIDER_SELECTION",
        provider_class=provider_class,
        provider_vendor=provider_vendor,
        provider_mode=provider_mode,
        provider_trusted_external=provider_trusted_external,
        provider_identity_source=provider_identity_source,
        execution_origin="PRE_DISPATCH_CONFIG_ERROR",
        transport_kind="NONE_PRE_DISPATCH",
        endpoint_classification="NOT_APPLICABLE",
        effective_endpoint=None,
        vendor_execution_provenance="NOT_DISPATCHED",
        scientific_eligibility="PRE_DISPATCH_CONFIG_ERROR",
        requested_model=requested_model,
        runtime_model=None,
        execution_status="NOT_DISPATCHED_CONFIG_ERROR",
        external_execution_verified=False,
        transport_dispatch_count=0,
        transport_response_count=0,
        actual_external_dispatch_count=0,
        external_response_count=0,
        request_fingerprint_sha256=compute_request_fingerprint(
            provider_vendor=provider_vendor,
            requested_model=requested_model,
            invocation_purpose="PROVIDER_SELECTION",
            system_prompt="",
            user_prompt="",
        ),
        attempt_count=0,
        attempt_outcomes=[],
        retry_reasons=[],
        timeout_seconds=None,
        http_status=None,
        started_at_utc=now,
        completed_at_utc=now,
        error_category="CONFIG_ERROR",
        sanitized_error_code=error_code,
        sanitized_error_message=clean_msg,
    )


class LLMRuntimeFactory:
    """Factory governing operational LLM provider instantiation with strict policy enforcement."""

    VALID_POLICIES = ("auto", "external_strict", "controlled_only")

    @classmethod
    def get_execution_policy(cls) -> str:
        """Return normalized execution policy: 'auto', 'external_strict', or 'controlled_only'."""
        raw = os.getenv("LLM_EXECUTION_POLICY", "").strip().lower()
        if not raw:
            return "auto"
        if raw not in cls.VALID_POLICIES:
            raise LLMExecutionPolicyError(
                f"Invalid LLM_EXECUTION_POLICY '{raw}'. Expected one of: {', '.join(cls.VALID_POLICIES)}.",
                error_code="INVALID_EXECUTION_POLICY",
            )
        return raw

    @classmethod
    def get_explicit_provider_env(cls) -> Optional[str]:
        """Return normalized explicit LLM_PROVIDER if set, or None if unset."""
        raw = os.getenv("LLM_PROVIDER", "").strip().lower()
        if not raw:
            return None
        if raw in ("gemini", "google"):
            return "gemini"
        if raw == "openai":
            return "openai"
        if raw == "groq":
            return "groq"
        if raw == "controlled":
            return "controlled"
        raise LLMProviderSelectionError(
            f"Unsupported LLM_PROVIDER '{raw}'. Expected 'groq', 'gemini', 'openai', or 'controlled'.",
            error_code="UNSUPPORTED_LLM_PROVIDER",
        )

    @classmethod
    def get_selected_provider_type(cls) -> str:
        """Resolve configured live provider vendor: 'groq', 'gemini', 'openai', or 'controlled'."""
        explicit = cls.get_explicit_provider_env()
        if explicit is not None:
            return explicit

        groq_live = _parse_bool_env("GROQ_LIVE_ENABLED")
        gemini_live = _parse_bool_env("GEMINI_LIVE_ENABLED")
        openai_live = _parse_bool_env("OPENAI_LIVE_ENABLED")

        if groq_live is True and gemini_live is not True and openai_live is not True:
            return "groq"
        if openai_live is True and gemini_live is not True and groq_live is not True:
            return "openai"
        if gemini_live is True and openai_live is not True and groq_live is not True:
            return "gemini"
        if os.getenv("GROQ_API_KEY", "").strip() and gemini_live is not True and openai_live is not True:
            return "groq"
        if os.getenv("GEMINI_API_KEY", "").strip() and openai_live is not True:
            return "gemini"
        return "openai"

    @classmethod
    def is_live_enabled(cls) -> bool:
        """Check whether live external LLM generation is explicitly enabled."""
        try:
            policy = cls.get_execution_policy()
            if policy == "controlled_only":
                return False
            provider_type = cls.get_selected_provider_type()
        except LLMConfigurationError:
            return False

        if provider_type == "controlled":
            return False
        if provider_type == "groq":
            return os.getenv("GROQ_LIVE_ENABLED", "false").strip().lower() in ("true", "1", "yes")
        if provider_type == "gemini":
            raw = os.getenv("GEMINI_LIVE_ENABLED", "").strip().lower()
            if raw:
                return raw in ("true", "1", "yes")
            return os.getenv("LLM_PROVIDER", "").strip().lower() in ("gemini", "google")
        return os.getenv("OPENAI_LIVE_ENABLED", "false").lower() in ("true", "1", "yes")

    @classmethod
    def is_controlled_enabled(cls) -> bool:
        """Check whether controlled deterministic demonstrator LLM is explicitly enabled."""
        return os.getenv("CONTROLLED_LLM_ENABLED", "false").lower() in ("true", "1", "yes")

    @classmethod
    def _validate_policy_and_flags(cls) -> Dict[str, Any]:
        """Validate execution policy, vendor flags, and environment consistency cleanly."""
        policy = cls.get_execution_policy()
        explicit = cls.get_explicit_provider_env()
        openai_live = _parse_bool_env("OPENAI_LIVE_ENABLED")
        gemini_live = _parse_bool_env("GEMINI_LIVE_ENABLED")
        groq_live = _parse_bool_env("GROQ_LIVE_ENABLED")
        controlled_env = _parse_bool_env("CONTROLLED_LLM_ENABLED")

        if policy == "external_strict":
            if explicit == "controlled" or controlled_env is True:
                raise LLMConfigurationConflictError(
                    "LLM_EXECUTION_POLICY='external_strict' conflicts with controlled demo flags "
                    "(LLM_PROVIDER='controlled' or CONTROLLED_LLM_ENABLED='true').",
                    error_code="CONFLICTING_LLM_POLICY_FLAGS",
                )

        if policy == "controlled_only":
            if (
                explicit in ("gemini", "openai", "groq")
                or openai_live is True
                or gemini_live is True
                or groq_live is True
            ):
                raise LLMConfigurationConflictError(
                    "LLM_EXECUTION_POLICY='controlled_only' conflicts with external live provider flags.",
                    error_code="CONFLICTING_LLM_POLICY_FLAGS",
                )

        if explicit == "controlled" and (openai_live is True or gemini_live is True or groq_live is True):
            raise LLMConfigurationConflictError(
                "LLM_PROVIDER='controlled' conflicts with external live provider flags.",
                error_code="CONFLICTING_LLM_PROVIDER_FLAGS",
            )
        if explicit == "gemini" and (openai_live is True or groq_live is True):
            raise LLMConfigurationConflictError(
                "LLM_PROVIDER='gemini' conflicts with OPENAI_LIVE_ENABLED/GROQ_LIVE_ENABLED='true'.",
                error_code="CONFLICTING_LLM_PROVIDER_FLAGS",
            )
        if explicit == "openai" and (gemini_live is True or groq_live is True):
            raise LLMConfigurationConflictError(
                "LLM_PROVIDER='openai' conflicts with GEMINI_LIVE_ENABLED/GROQ_LIVE_ENABLED='true'.",
                error_code="CONFLICTING_LLM_PROVIDER_FLAGS",
            )
        if explicit == "groq" and (openai_live is True or gemini_live is True):
            raise LLMConfigurationConflictError(
                "LLM_PROVIDER='groq' conflicts with OPENAI_LIVE_ENABLED/GEMINI_LIVE_ENABLED='true'.",
                error_code="CONFLICTING_LLM_PROVIDER_FLAGS",
            )
        active_live_count = sum(1 for flag in (openai_live, gemini_live, groq_live) if flag is True)
        if explicit is None and active_live_count > 1:
            raise LLMConfigurationConflictError(
                "Multiple external *_LIVE_ENABLED='true' flags are active without explicit LLM_PROVIDER.",
                error_code="AMBIGUOUS_DUAL_LIVE_PROVIDERS",
            )

        selected = explicit if explicit is not None else cls.get_selected_provider_type()
        return {
            "policy": policy,
            "explicit_provider": explicit,
            "selected_provider": selected,
            "openai_live": openai_live,
            "gemini_live": gemini_live,
            "groq_live": groq_live,
            "controlled_env": controlled_env,
        }

    @classmethod
    def probe_readiness_detail(cls) -> Dict[str, Any]:
        """Inspect local provider readiness and policy metadata without making external requests."""
        try:
            cfg = cls._validate_policy_and_flags()
        except LLMConfigurationError as exc:
            return {
                "status": "NOT_CONFIGURED",
                "readiness_state": "configuration_conflict",
                "execution_policy": os.getenv("LLM_EXECUTION_POLICY", "").strip().lower() or "auto",
                "selected_provider": os.getenv("LLM_PROVIDER", "").strip().lower() or None,
                "configured_model": None,
                "external_execution_verified": False,
                "config_error_code": exc.error_code,
                "config_error_message": str(exc),
            }

        policy = cfg["policy"]
        selected = cfg["selected_provider"]

        if policy == "controlled_only" or selected == "controlled":
            if cfg["controlled_env"] is True:
                return {
                    "status": "AVAILABLE_CONTROLLED",
                    "readiness_state": "controlled_only",
                    "execution_policy": policy,
                    "selected_provider": "controlled",
                    "configured_model": "controlled-deterministic-v1",
                    "external_execution_verified": False,
                    "config_error_code": None,
                }
            return {
                "status": "DISABLED",
                "readiness_state": "disabled",
                "execution_policy": policy,
                "selected_provider": "controlled",
                "configured_model": None,
                "external_execution_verified": False,
                "config_error_code": "CONTROLLED_LLM_DISABLED",
            }

        if selected == "groq":
            live_active = cls.is_live_enabled()
            if not live_active:
                if policy == "auto" and cfg["explicit_provider"] is None and cfg["controlled_env"] is True:
                    return {
                        "status": "AVAILABLE_CONTROLLED",
                        "readiness_state": "controlled_only",
                        "execution_policy": policy,
                        "selected_provider": "controlled",
                        "configured_model": "controlled-deterministic-v1",
                        "external_execution_verified": False,
                        "config_error_code": None,
                    }
                return {
                    "status": "NOT_CONFIGURED" if policy == "external_strict" else "DISABLED",
                    "readiness_state": "disabled",
                    "execution_policy": policy,
                    "selected_provider": "groq",
                    "configured_model": None,
                    "external_execution_verified": False,
                    "config_error_code": "GROQ_LIVE_DISABLED",
                }
            api_key = os.getenv("GROQ_API_KEY", "").strip()
            model = os.getenv("GROQ_MODEL", "").strip()
            if not api_key or not model:
                return {
                    "status": "NOT_CONFIGURED",
                    "readiness_state": "not_configured",
                    "execution_policy": policy,
                    "selected_provider": "groq",
                    "configured_model": model or None,
                    "external_execution_verified": False,
                    "config_error_code": "GROQ_KEY_MISSING" if not api_key else "GROQ_MODEL_MISSING",
                }
            return {
                "status": "AVAILABLE",
                "readiness_state": "configured_unverified",
                "execution_policy": policy,
                "selected_provider": "groq",
                "configured_model": model,
                "external_execution_verified": False,
                "config_error_code": None,
            }

        if selected == "gemini":
            live_active = cls.is_live_enabled()
            if not live_active:
                if policy == "auto" and cfg["explicit_provider"] is None and cfg["controlled_env"] is True:
                    return {
                        "status": "AVAILABLE_CONTROLLED",
                        "readiness_state": "controlled_only",
                        "execution_policy": policy,
                        "selected_provider": "controlled",
                        "configured_model": "controlled-deterministic-v1",
                        "external_execution_verified": False,
                        "config_error_code": None,
                    }
                return {
                    "status": "NOT_CONFIGURED" if policy == "external_strict" else "DISABLED",
                    "readiness_state": "disabled",
                    "execution_policy": policy,
                    "selected_provider": "gemini",
                    "configured_model": None,
                    "external_execution_verified": False,
                    "config_error_code": "GEMINI_LIVE_DISABLED",
                }
            api_key = os.getenv("GEMINI_API_KEY", "").strip()
            model = os.getenv("GEMINI_MODEL", "").strip()
            if not api_key or not model:
                return {
                    "status": "NOT_CONFIGURED",
                    "readiness_state": "not_configured",
                    "execution_policy": policy,
                    "selected_provider": "gemini",
                    "configured_model": model or None,
                    "external_execution_verified": False,
                    "config_error_code": "GEMINI_KEY_MISSING" if not api_key else "GEMINI_MODEL_MISSING",
                }
            return {
                "status": "AVAILABLE",
                "readiness_state": "configured_unverified",
                "execution_policy": policy,
                "selected_provider": "gemini",
                "configured_model": model,
                "external_execution_verified": False,
                "config_error_code": None,
            }

        # OpenAI path
        if cls.is_live_enabled():
            api_key = os.getenv("OPENAI_API_KEY", "").strip()
            model = os.getenv("OPENAI_MODEL", "").strip()
            if not api_key or not model:
                return {
                    "status": "NOT_CONFIGURED",
                    "readiness_state": "not_configured",
                    "execution_policy": policy,
                    "selected_provider": "openai",
                    "configured_model": model or None,
                    "external_execution_verified": False,
                    "config_error_code": "OPENAI_KEY_MISSING" if not api_key else "OPENAI_MODEL_MISSING",
                }
            return {
                "status": "AVAILABLE",
                "readiness_state": "configured_unverified",
                "execution_policy": policy,
                "selected_provider": "openai",
                "configured_model": model,
                "external_execution_verified": False,
                "config_error_code": None,
            }

        if policy == "auto" and cfg["explicit_provider"] is None and cfg["controlled_env"] is True:
            return {
                "status": "AVAILABLE_CONTROLLED",
                "readiness_state": "controlled_only",
                "execution_policy": policy,
                "selected_provider": "controlled",
                "configured_model": "controlled-deterministic-v1",
                "external_execution_verified": False,
                "config_error_code": None,
            }

        return {
            "status": "NOT_CONFIGURED" if policy == "external_strict" else "DISABLED",
            "readiness_state": "disabled",
            "execution_policy": policy,
            "selected_provider": "openai" if cfg["explicit_provider"] == "openai" else None,
            "configured_model": None,
            "external_execution_verified": False,
            "config_error_code": "LLM_GENERATION_DISABLED",
        }

    @classmethod
    def probe_readiness(cls) -> str:
        """Probe LLM drafting readiness without making external network calls.

        Returns:
            'AVAILABLE' if live-enabled and required local credentials and model are configured,
            'NOT_CONFIGURED' if live-enabled or policy-invalid with missing/conflicting configuration,
            'AVAILABLE_CONTROLLED' if controlled demo provider is explicitly enabled,
            'DISABLED' if both live external and controlled LLM generation are disabled.
        """
        return str(cls.probe_readiness_detail()["status"])

    @classmethod
    def _validate_injected_provider(
        cls,
        provider: Any,
        *,
        injection_source: str,
    ) -> ProviderIdentity:
        """Validate injected or override providers against exact identity, policy, vendor, model, and flags."""
        ident = resolve_provider_identity(provider)
        req_model = str(getattr(provider, "model", "") or "").strip() or None

        def _fail(code: str, msg: str) -> LLMConfigurationConflictError:
            return LLMConfigurationConflictError(
                msg,
                error_code=code,
                telemetry=_build_selection_failure_telemetry(
                    requested_model=req_model,
                    provider_class=ident.provider_class,
                    provider_vendor=ident.provider_vendor,
                    provider_mode=ident.provider_mode,
                    error_code=code,
                    message=msg,
                    provider_trusted_external=ident.trusted_external,
                    provider_identity_source=ident.identity_source,
                ),
            )

        if ident.spoof_detected:
            raise _fail(
                "SPOOFED_PROVIDER_IDENTITY_REJECTED",
                f"Rejected spoofed or subclassed provider '{ident.provider_class}' via {injection_source} "
                f"(identity_source={ident.identity_source}).",
            )

        try:
            cfg = cls._validate_policy_and_flags()
        except LLMConfigurationError as exc:
            if exc.telemetry is None:
                exc.telemetry = _build_selection_failure_telemetry(
                    requested_model=req_model,
                    provider_class=ident.provider_class,
                    provider_vendor=ident.provider_vendor,
                    provider_mode=ident.provider_mode,
                    error_code=exc.error_code,
                    message=str(exc),
                    provider_trusted_external=ident.trusted_external,
                    provider_identity_source=ident.identity_source,
                )
            raise

        policy = cfg["policy"]
        explicit_provider = cfg["explicit_provider"]
        selected_provider = cfg["selected_provider"]

        if policy == "external_strict":
            if not ident.trusted_external or ident.provider_mode != "EXTERNAL_LIVE_PROVIDER":
                code = (
                    "UNTRUSTED_UNKNOWN_PROVIDER_REJECTED"
                    if ident.provider_mode == "UNKNOWN_UNVERIFIED_PROVIDER"
                    else (
                        "EXTERNAL_STRICT_REJECTS_CONTROLLED_OVERRIDE"
                        if injection_source == "test_provider_override"
                        else "EXTERNAL_STRICT_REJECTS_DIRECT_INJECTION"
                    )
                )
                raise _fail(
                    code,
                    f"LLM_EXECUTION_POLICY='external_strict' rejects {injection_source} provider "
                    f"'{ident.provider_class}' (mode={ident.provider_mode}, source={ident.identity_source}).",
                )

            # Enforce selected provider vendor consistency
            if explicit_provider is not None and ident.provider_vendor != explicit_provider:
                raise _fail(
                    "PROVIDER_VENDOR_MISMATCH",
                    f"Injected provider vendor '{ident.provider_vendor}' conflicts with configured "
                    f"LLM_PROVIDER='{explicit_provider}' under external_strict.",
                )
            if explicit_provider is None and (
                (cfg["openai_live"] is True and ident.provider_vendor != "openai")
                or (cfg["gemini_live"] is True and ident.provider_vendor != "gemini")
                or (cfg["groq_live"] is True and ident.provider_vendor != "groq")
            ):
                raise _fail(
                    "PROVIDER_VENDOR_MISMATCH",
                    f"Injected provider vendor '{ident.provider_vendor}' conflicts with active live vendor '{selected_provider}'.",
                )

            # Enforce live-enabled state consistency (both instance and env flag)
            instance_live = bool(getattr(provider, "live_enabled", False))
            if ident.provider_vendor == "gemini":
                if not instance_live or cfg["gemini_live"] is False or (
                    cfg["gemini_live"] is None and explicit_provider != "gemini"
                ):
                    raise _fail(
                        "GEMINI_LIVE_DISABLED",
                        "Gemini live mode is disabled (instance live_enabled or GEMINI_LIVE_ENABLED) under external_strict.",
                    )
                env_model = os.getenv("GEMINI_MODEL", "").strip()
                if not req_model:
                    raise _fail("GEMINI_MODEL_MISSING", "GEMINI_MODEL is empty on injected GeminiProvider.")
                if env_model and req_model != env_model:
                    raise _fail(
                        "CONFIGURED_MODEL_MISMATCH",
                        f"Injected GeminiProvider model '{req_model}' does not match configured GEMINI_MODEL '{env_model}'.",
                    )
            elif ident.provider_vendor == "openai":
                if not instance_live or cfg["openai_live"] is not True:
                    raise _fail(
                        "OPENAI_LIVE_DISABLED",
                        "OpenAI live mode is disabled (instance live_enabled or OPENAI_LIVE_ENABLED != 'true') under external_strict.",
                    )
                env_model = os.getenv("OPENAI_MODEL", "").strip()
                if not req_model:
                    raise _fail("OPENAI_MODEL_MISSING", "OPENAI_MODEL is empty on injected OpenAIResponsesProvider.")
                if env_model and req_model != env_model:
                    raise _fail(
                        "CONFIGURED_MODEL_MISMATCH",
                        f"Injected OpenAIResponsesProvider model '{req_model}' does not match configured OPENAI_MODEL '{env_model}'.",
                    )
            elif ident.provider_vendor == "groq":
                if not instance_live or cfg["groq_live"] is not True:
                    raise _fail(
                        "GROQ_LIVE_DISABLED",
                        "Groq live mode is disabled (instance live_enabled or GROQ_LIVE_ENABLED != 'true') under external_strict.",
                    )
                env_model = os.getenv("GROQ_MODEL", "").strip()
                if not req_model:
                    raise _fail("GROQ_MODEL_MISSING", "GROQ_MODEL is empty on injected GroqProvider.")
                if env_model and req_model != env_model:
                    raise _fail(
                        "CONFIGURED_MODEL_MISMATCH",
                        f"Injected GroqProvider model '{req_model}' does not match configured GROQ_MODEL '{env_model}'.",
                    )

        elif policy == "controlled_only":
            if ident.provider_mode in ("EXTERNAL_LIVE_PROVIDER", "UNKNOWN_UNVERIFIED_PROVIDER", "NOT_AVAILABLE"):
                code = (
                    "CONTROLLED_ONLY_REJECTS_EXTERNAL_INJECTION"
                    if ident.provider_mode == "EXTERNAL_LIVE_PROVIDER"
                    else (
                        "CONTROLLED_ONLY_REJECTS_OVERRIDE"
                        if injection_source == "test_provider_override"
                        else "CONTROLLED_ONLY_REJECTS_UNKNOWN_PROVIDER"
                    )
                )
                raise _fail(
                    code,
                    f"LLM_EXECUTION_POLICY='controlled_only' rejects {injection_source} provider "
                    f"'{ident.provider_class}' (mode={ident.provider_mode}).",
                )
            if ident.provider_vendor == "controlled" and cfg["controlled_env"] is False:
                raise _fail(
                    "CONTROLLED_LLM_DISABLED",
                    "Controlled LLM provider rejected because CONTROLLED_LLM_ENABLED is 'false'.",
                )

        else:
            # auto policy: preserve explicit offline test injections while rejecting explicit contradictions
            if explicit_provider == "controlled" and ident.provider_mode == "EXTERNAL_LIVE_PROVIDER":
                raise _fail(
                    "PROVIDER_VENDOR_MISMATCH",
                    f"Injected external provider '{ident.provider_class}' conflicts with LLM_PROVIDER='controlled'.",
                )
            if ident.provider_mode == "EXTERNAL_LIVE_PROVIDER":
                if (
                    (cfg["openai_live"] is True and ident.provider_vendor != "openai")
                    or (cfg["gemini_live"] is True and ident.provider_vendor != "gemini")
                    or (cfg["groq_live"] is True and ident.provider_vendor != "groq")
                ):
                    raise _fail(
                        "PROVIDER_VENDOR_MISMATCH",
                        f"Injected external provider vendor '{ident.provider_vendor}' conflicts with active live env flag.",
                    )

        return ident

    @classmethod
    def validate_direct_provider_injection(cls, provider: Any) -> ProviderIdentity:
        """Validate a directly injected workflow provider against policy and runtime config consistency."""
        return cls._validate_injected_provider(provider, injection_source="direct_workflow_injection")

    @classmethod
    def get_llm_provider(
        cls,
        test_provider_override: Optional[LLMProvider] = None,
        *,
        pilot_context: Optional[Any] = None,
    ) -> Optional[LLMProvider]:
        """Resolve the operational LLM provider according to strict runtime policy.

        Precedence:
        1. test_provider_override (argument-scoped test injection; validated against active policy/config)
        2. Policy & conflict validation (`auto`, `external_strict`, `controlled_only`)
        3. Live external provider (`gemini` or `openai`) when enabled — NEVER falls back to controlled demo
        4. Controlled demo provider ONLY when permitted (`auto` with no explicit external override, or `controlled_only`)
        5. None (fail-closed default under `auto` when disabled) or typed config error under `external_strict`
        """
        try:
            cls.get_execution_policy()
        except LLMConfigurationError as exc:
            if exc.telemetry is None:
                exc.telemetry = _build_selection_failure_telemetry(
                    requested_model=None,
                    provider_class="None",
                    provider_vendor=None,
                    provider_mode="NOT_AVAILABLE",
                    error_code=exc.error_code,
                    message=str(exc),
                )
            raise

        if test_provider_override is not None:
            cls._validate_injected_provider(
                test_provider_override,
                injection_source="test_provider_override",
            )
            return test_provider_override

        try:
            cfg = cls._validate_policy_and_flags()
        except LLMConfigurationError as exc:
            if exc.telemetry is None:
                exc.telemetry = _build_selection_failure_telemetry(
                    requested_model=None,
                    provider_class="None",
                    provider_vendor=None,
                    provider_mode="NOT_AVAILABLE",
                    error_code=exc.error_code,
                    message=str(exc),
                )
            raise

        policy = cfg["policy"]
        selected = cfg["selected_provider"]

        if policy == "controlled_only" or selected == "controlled":
            if cfg["controlled_env"] is True:
                from backend.application.integration.controlled_demo_llm_provider import (
                    ControlledDemoLLMProvider,
                )

                return ControlledDemoLLMProvider()
            msg = (
                "Controlled LLM provider requested, but CONTROLLED_LLM_ENABLED is not 'true'."
            )
            raise LLMConfigurationError(
                msg,
                error_code="CONTROLLED_LLM_DISABLED",
                telemetry=_build_selection_failure_telemetry(
                    requested_model=None,
                    provider_class="ControlledDemoLLMProvider",
                    provider_vendor="controlled",
                    provider_mode="CONTROLLED_TEST_PROVIDER",
                    error_code="CONTROLLED_LLM_DISABLED",
                    message=msg,
                ),
            )

        def _checked_live_provider(
            provider_obj: LLMProvider,
            *,
            vendor: str,
            requested_model: Optional[str],
            default_err_code: str,
        ) -> LLMProvider:
            try:
                provider_obj._check_safety_switch()  # type: ignore[attr-defined]
            except Exception as cfg_err:
                if getattr(cfg_err, "telemetry", None) is None:
                    obj_ident = resolve_provider_identity(provider_obj)
                    setattr(
                        cfg_err,
                        "telemetry",
                        _build_selection_failure_telemetry(
                            requested_model=requested_model,
                            provider_class=obj_ident.provider_class,
                            provider_vendor=obj_ident.provider_vendor or vendor,
                            provider_mode=obj_ident.provider_mode,
                            error_code=getattr(cfg_err, "error_code", None) or default_err_code,
                            message=str(cfg_err),
                            provider_trusted_external=obj_ident.trusted_external,
                            provider_identity_source=obj_ident.identity_source,
                        ),
                    )
                raise
            return provider_obj

        if selected == "groq":
            live_active = cls.is_live_enabled()
            if live_active:
                from backend.detection_spec.groq_provider import (
                    GroqModelMissingError,
                    GroqProvider,
                )

                explicit_model = os.getenv("GROQ_MODEL", "").strip()
                if not explicit_model:
                    msg = (
                        "GROQ_MODEL is not configured. Strict external Groq mode requires an explicit model name."
                    )
                    raise GroqModelMissingError(
                        msg,
                        error_code="GROQ_MODEL_MISSING",
                        telemetry=_build_selection_failure_telemetry(
                            requested_model=None,
                            provider_class="GroqProvider",
                            provider_vendor="groq",
                            provider_mode="EXTERNAL_LIVE_PROVIDER",
                            error_code="GROQ_MODEL_MISSING",
                            message=msg,
                        ),
                    )
                return _checked_live_provider(
                    GroqProvider(
                        model=explicit_model,
                        pilot_context=pilot_context,
                        pilot_mode=(pilot_context is not None),
                    ),
                    vendor="groq",
                    requested_model=explicit_model,
                    default_err_code="GROQ_CONFIGURATION_ERROR",
                )

            if policy == "external_strict" or cfg["explicit_provider"] == "groq":
                if policy == "external_strict":
                    from backend.detection_spec.groq_provider import GroqLiveDisabledError

                    msg = "Groq live mode is disabled under LLM_EXECUTION_POLICY='external_strict'."
                    raise GroqLiveDisabledError(
                        msg,
                        error_code="GROQ_LIVE_DISABLED",
                        telemetry=_build_selection_failure_telemetry(
                            requested_model=os.getenv("GROQ_MODEL", "").strip() or None,
                            provider_class="GroqProvider",
                            provider_vendor="groq",
                            provider_mode="EXTERNAL_LIVE_PROVIDER",
                            error_code="GROQ_LIVE_DISABLED",
                            message=msg,
                        ),
                    )
                return None

        if selected == "gemini":
            live_active = cls.is_live_enabled()
            if live_active:
                from backend.detection_spec.gemini_provider import (
                    GeminiModelMissingError,
                    GeminiProvider,
                )

                explicit_model = os.getenv("GEMINI_MODEL", "").strip()
                if not explicit_model:
                    msg = (
                        "GEMINI_MODEL is not configured. Strict external Gemini mode requires an explicit model name."
                    )
                    raise GeminiModelMissingError(
                        msg,
                        error_code="GEMINI_MODEL_MISSING",
                        telemetry=_build_selection_failure_telemetry(
                            requested_model=None,
                            provider_class="GeminiProvider",
                            provider_vendor="gemini",
                            provider_mode="EXTERNAL_LIVE_PROVIDER",
                            error_code="GEMINI_MODEL_MISSING",
                            message=msg,
                        ),
                    )
                return _checked_live_provider(
                    GeminiProvider(model=explicit_model),
                    vendor="gemini",
                    requested_model=explicit_model,
                    default_err_code="GEMINI_CONFIGURATION_ERROR",
                )

            if policy == "external_strict" or cfg["explicit_provider"] == "gemini":
                if policy == "external_strict":
                    from backend.detection_spec.gemini_provider import GeminiLiveDisabledError

                    msg = "Gemini live mode is disabled under LLM_EXECUTION_POLICY='external_strict'."
                    raise GeminiLiveDisabledError(
                        msg,
                        error_code="GEMINI_LIVE_DISABLED",
                        telemetry=_build_selection_failure_telemetry(
                            requested_model=os.getenv("GEMINI_MODEL", "").strip() or None,
                            provider_class="GeminiProvider",
                            provider_vendor="gemini",
                            provider_mode="EXTERNAL_LIVE_PROVIDER",
                            error_code="GEMINI_LIVE_DISABLED",
                            message=msg,
                        ),
                    )
                return None

        if selected == "openai":
            if cls.is_live_enabled():
                from backend.detection_spec.openai_provider import OpenAIResponsesProvider

                provider = OpenAIResponsesProvider()
                return _checked_live_provider(
                    provider,
                    vendor="openai",
                    requested_model=getattr(provider, "model", None) or None,
                    default_err_code="OPENAI_CONFIGURATION_ERROR",
                )

            if policy == "external_strict":
                from backend.detection_spec.openai_provider import OpenAILiveDisabledError

                msg = "OpenAI live mode is disabled under LLM_EXECUTION_POLICY='external_strict'."
                raise OpenAILiveDisabledError(
                    msg,
                    error_code="OPENAI_LIVE_DISABLED",
                    telemetry=_build_selection_failure_telemetry(
                        requested_model=os.getenv("OPENAI_MODEL", "").strip() or None,
                        provider_class="OpenAIResponsesProvider",
                        provider_vendor="openai",
                        provider_mode="EXTERNAL_LIVE_PROVIDER",
                        error_code="OPENAI_LIVE_DISABLED",
                        message=msg,
                    ),
                )

        if policy == "auto" and cfg["explicit_provider"] is None and cfg["controlled_env"] is True:
            from backend.application.integration.controlled_demo_llm_provider import (
                ControlledDemoLLMProvider,
            )

            return ControlledDemoLLMProvider()

        return None

