"""Request-scoped LLM provider execution telemetry, fingerprinting, and sanitization (WP02A.1 + R2).

Provides immutable, request-scoped provenance records returned alongside provider outputs
and attached to typed provider exceptions so concurrent or sequential calls never share
or corrupt per-request telemetry.

R2 Provenance Invariants:
- Provider identity uses exact Python class object identity (`is`), preventing module/name
  or subclass spoofing.
- Genuine network transport is tracked separately (`transport_dispatch_count`,
  `transport_response_count`, `transport_kind`, `endpoint_classification`) from verified
  external LLM vendor execution (`actual_external_dispatch_count`, `external_response_count`,
  `external_execution_verified`, `vendor_execution_provenance`).
- Localhost, loopback, mocked transport, synthetic endpoints, and custom unverified endpoints
  NEVER produce `external_execution_verified=True` or eligible external vendor evidence.
- Missing (`None`) and invalid provenance values fail closed without `bool()` coercion.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib
import inspect
import ipaddress
import json
import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Tuple
from unittest.mock import NonCallableMock
from urllib.parse import urlsplit
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


EXECUTION_ORIGINS = (
    "CONTROLLED_DETERMINISTIC",
    "FAKE_TEST_PROVIDER",
    "MOCKED_EXTERNAL_TRANSPORT",
    "SIMULATED_LOCAL_ENDPOINT",
    "CUSTOM_UNVERIFIED_ENDPOINT",
    "ACTUAL_EXTERNAL_TRANSPORT",
    "UNKNOWN_UNVERIFIED",
    "PRE_DISPATCH_CONFIG_ERROR",
)

SCIENTIFIC_ELIGIBILITY_STATES = (
    "ELIGIBLE_EXTERNAL_VERIFIED",
    "CONTROLLED_ONLY",
    "INELIGIBLE_MOCKED_TRANSPORT",
    "INELIGIBLE_LOCAL_LOOPBACK",
    "INELIGIBLE_CUSTOM_ENDPOINT",
    "INELIGIBLE_FAKE_TEST",
    "INELIGIBLE_UNKNOWN_ORIGIN",
    "PRE_DISPATCH_CONFIG_ERROR",
)

ENDPOINT_CLASSIFICATIONS = (
    "OFFICIAL_VENDOR_ENDPOINT",
    "LOCAL_LOOPBACK_ENDPOINT",
    "CUSTOM_UNVERIFIED_ENDPOINT",
    "SYNTHETIC_OR_INVALID_ENDPOINT",
    "NOT_APPLICABLE",
    "UNVERIFIED_ENDPOINT",
)

OFFICIAL_VENDOR_HOSTS: Dict[str, Tuple[str, ...]] = {
    "gemini": ("generativelanguage.googleapis.com",),
    "openai": ("api.openai.com",),
    "groq": ("api.groq.com",),
}

DEFAULT_VENDOR_BASE_URLS: Dict[str, str] = {
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
    "openai": "https://api.openai.com/v1",
    "groq": "https://api.groq.com/openai/v1",
}

_SYNTHETIC_TLDS = (".invalid", ".test", ".example", ".localhost", ".local", ".internal")

_SECRET_PATTERNS = (
    (re.compile(r"gsk_[0-9A-Za-z_\-]{10,}"), "[REDACTED]"),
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


def sanitize_endpoint_url(raw_url: Optional[str]) -> Optional[str]:
    """Return scheme://host[:port]/path with query strings and userinfo stripped."""
    if not raw_url or not isinstance(raw_url, str):
        return None
    stripped = raw_url.strip()
    if not stripped:
        return None
    try:
        parsed = urlsplit(stripped)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname or ""
        port = parsed.port
        path = parsed.path or ""
        if scheme and host:
            host_fmt = f"[{host}]" if ":" in host else host
            netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
            clean = f"{scheme}://{netloc}{path}".rstrip("/")
            return sanitize_provider_text(clean, max_length=256)
    except Exception:
        pass
    return sanitize_provider_text(stripped.split("?", 1)[0], max_length=256)


def parse_retry_after_seconds(
    headers: Optional[Mapping[str, Any]],
    *,
    max_cap_seconds: float = 5.0,
) -> Tuple[Optional[float], Optional[float]]:
    """Parse numeric Retry-After header and compute bounded sleep duration."""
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

    if parsed < 0 or parsed != parsed:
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
    max_completion_tokens: Optional[int] = None,
    structured_output_mode: Optional[str] = None,
    structured_output_mode_version: Optional[str] = None,
    strict_json_schema: Optional[bool] = None,
    effective_response_format: Optional[Dict[str, Any]] = None,
    sampling_setting: Optional[str] = None,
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
    if max_completion_tokens is not None:
        payload["max_completion_tokens"] = max_completion_tokens
    if structured_output_mode is not None:
        payload["structured_output_mode"] = structured_output_mode
    if structured_output_mode_version is not None:
        payload["structured_output_mode_version"] = structured_output_mode_version
    if strict_json_schema is not None:
        payload["strict_json_schema"] = strict_json_schema
    if effective_response_format is not None:
        payload["effective_response_format"] = effective_response_format
    if sampling_setting is not None:
        payload["sampling_setting"] = sampling_setting
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_bool_provenance(
    raw_value: Any,
    *,
    present: bool = True,
) -> Optional[bool]:
    """Preserve None/False/True strictly; fail closed on invalid non-boolean types."""
    if not present or raw_value is None:
        return None
    if isinstance(raw_value, bool):
        return raw_value
    # Strings ("true", "false"), integers (1, 0), or structured types fail closed
    return False


def normalize_external_execution_verified(
    raw_value: Any,
    *,
    present: bool = True,
    telemetry: Optional[Mapping[str, Any]] = None,
    require_telemetry_corroboration: bool = True,
) -> Optional[bool]:
    """Validate external_execution_verified without unsafe bool() coercion or backfill.

    Semantics (R2-03):
    - Missing metadata -> None
    - Explicit None -> None
    - Explicit False -> False
    - Invalid types (e.g. "true", "false", 1, 0, dict) -> False (fail closed)
    - Explicit True -> True ONLY when supported by valid provenance; otherwise False
    """
    if not present or raw_value is None:
        return None
    if not isinstance(raw_value, bool):
        return False
    if raw_value is False:
        return False

    if not require_telemetry_corroboration:
        return True
    if not isinstance(telemetry, Mapping):
        return False

    if telemetry.get("provider_mode") != "EXTERNAL_LIVE_PROVIDER":
        return False
    if telemetry.get("provider_trusted_external") is not True:
        return False
    if telemetry.get("execution_origin") != "ACTUAL_EXTERNAL_TRANSPORT":
        return False
    if telemetry.get("execution_status") != "SUCCEEDED":
        return False

    ep_cls = telemetry.get("endpoint_classification")
    if ep_cls is not None and ep_cls != "OFFICIAL_VENDOR_ENDPOINT":
        return False

    disp = telemetry.get("actual_external_dispatch_count")
    resp = telemetry.get("external_response_count")
    if not (isinstance(disp, int) and not isinstance(disp, bool) and disp >= 1):
        return False
    if not (isinstance(resp, int) and not isinstance(resp, bool) and resp >= 1):
        return False

    if (
        telemetry.get("invocation_correlated") is False
        or telemetry.get("proxy_detected") is True
        or telemetry.get("custom_mount_detected") is True
        or telemetry.get("redirects_enabled") is True
        or telemetry.get("tls_verify_enabled") is False
    ):
        return False

    if telemetry.get("provider_vendor") == "groq":
        if telemetry.get("invocation_correlated") is not True:
            return False
        if telemetry.get("effective_transport_mode") != "DIRECT_VENDOR_TLS":
            return False

    return True


class ProviderIdentity(BaseModel):
    """Explicit, exact-object-identity classification of an LLM provider instance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider_class: str
    provider_mode: str  # EXTERNAL_LIVE_PROVIDER | CONTROLLED_TEST_PROVIDER | UNKNOWN_UNVERIFIED_PROVIDER | NOT_AVAILABLE
    provider_vendor: Optional[str] = None
    trusted_external: bool = False
    identity_source: str = "UNVERIFIED_UNKNOWN"
    default_execution_origin: str = "UNKNOWN_UNVERIFIED"
    spoof_detected: bool = False


# Canonical trusted implementation specifications: (module_path, class_name) -> identity tuple
_TRUSTED_IMPLEMENTATION_SPECS: Dict[Tuple[str, str], Tuple[str, Optional[str], bool, str, str]] = {
    (
        "backend.detection_spec.gemini_provider",
        "GeminiProvider",
    ): (
        "EXTERNAL_LIVE_PROVIDER",
        "gemini",
        True,
        "EXPLICIT_TRUSTED_IMPLEMENTATION",
        "UNKNOWN_UNVERIFIED",
    ),
    (
        "backend.detection_spec.openai_provider",
        "OpenAIResponsesProvider",
    ): (
        "EXTERNAL_LIVE_PROVIDER",
        "openai",
        True,
        "EXPLICIT_TRUSTED_IMPLEMENTATION",
        "UNKNOWN_UNVERIFIED",
    ),
    (
        "backend.detection_spec.groq_provider",
        "GroqProvider",
    ): (
        "EXTERNAL_LIVE_PROVIDER",
        "groq",
        True,
        "EXPLICIT_TRUSTED_IMPLEMENTATION",
        "UNKNOWN_UNVERIFIED",
    ),
    (
        "backend.application.integration.controlled_demo_llm_provider",
        "ControlledDemoLLMProvider",
    ): (
        "CONTROLLED_TEST_PROVIDER",
        "controlled",
        False,
        "EXPLICIT_CONTROLLED_IMPLEMENTATION",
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

_RESERVED_CLASS_NAMES = {cls_name for _, cls_name in _TRUSTED_IMPLEMENTATION_SPECS}


def _resolve_canonical_class_object(module_path: str, class_name: str) -> Optional[type]:
    """Resolve the genuine canonical Python class object lazily without circular imports."""
    try:
        mod = sys.modules.get(module_path)
        if mod is None:
            mod = importlib.import_module(module_path)
        cls_obj = getattr(mod, class_name, None)
        return cls_obj if isinstance(cls_obj, type) else None
    except Exception:
        return None


def resolve_provider_identity(provider: Any) -> ProviderIdentity:
    """Resolve provider identity strictly via exact Python class object identity (`is`)."""
    if provider is None:
        return ProviderIdentity(
            provider_class="None",
            provider_mode="NOT_AVAILABLE",
            provider_vendor=None,
            trusted_external=False,
            identity_source="NONE_SUPPLIED",
            default_execution_origin="PRE_DISPATCH_CONFIG_ERROR",
            spoof_detected=False,
        )

    if isinstance(provider, NonCallableMock):
        return ProviderIdentity(
            provider_class=provider.__class__.__name__,
            provider_mode="CONTROLLED_TEST_PROVIDER",
            provider_vendor="test",
            trusted_external=False,
            identity_source="EXPLICIT_MOCK_OBJECT",
            default_execution_origin="FAKE_TEST_PROVIDER",
            spoof_detected=False,
        )

    cls = type(provider)
    mod_name = str(getattr(cls, "__module__", "") or "")
    cls_name = str(getattr(cls, "__name__", str(cls)) or "")

    # 1. Exact pointer identity comparison (`cls is canonical_cls`) — blocks subclasses & module/name spoofing
    for (target_mod, target_cls), meta_tuple in _TRUSTED_IMPLEMENTATION_SPECS.items():
        canonical_cls = _resolve_canonical_class_object(target_mod, target_cls)
        if canonical_cls is not None and cls is canonical_cls:
            mode, vendor, trusted_ext, id_src, default_origin = meta_tuple
            return ProviderIdentity(
                provider_class=target_cls,
                provider_mode=mode,
                provider_vendor=vendor,
                trusted_external=trusted_ext,
                identity_source=id_src,
                default_execution_origin=default_origin,
                spoof_detected=False,
            )

    # 2. Known integration suite test double defined directly in tests/integration/conftest.py
    if cls_name == "ControlledTestLLMProvider" and mod_name in (
        "tests.integration.conftest",
        "integration.conftest",
        "conftest",
    ):
        src_file = (inspect.getsourcefile(cls) or "").replace("\\", "/")
        mod = sys.modules.get(mod_name)
        mod_cls = getattr(mod, "ControlledTestLLMProvider", None) if mod is not None else None
        if mod_cls is cls and src_file.endswith("/tests/integration/conftest.py"):
            return ProviderIdentity(
                provider_class=cls_name,
                provider_mode="CONTROLLED_TEST_PROVIDER",
                provider_vendor="test",
                trusted_external=False,
                identity_source="EXPLICIT_INTEGRATION_TEST_CLASS",
                default_execution_origin="FAKE_TEST_PROVIDER",
                spoof_detected=False,
            )

    # 3. Detect reserved-name or canonical-module spoofing explicitly
    spoof_detected = (
        (mod_name, cls_name) in _TRUSTED_IMPLEMENTATION_SPECS
        or cls_name in _RESERVED_CLASS_NAMES
        or mod_name.startswith("backend.detection_spec.")
        or mod_name == "backend.application.integration.controlled_demo_llm_provider"
    )
    id_source = "SPOOFED_CLASS_IDENTITY_MISMATCH" if spoof_detected else "UNVERIFIED_UNKNOWN"

    return ProviderIdentity(
        provider_class=cls_name,
        provider_mode="UNKNOWN_UNVERIFIED_PROVIDER",
        provider_vendor=None,
        trusted_external=False,
        identity_source=id_source,
        default_execution_origin="UNKNOWN_UNVERIFIED",
        spoof_detected=spoof_detected,
    )


def classify_provider_identity(provider: Any) -> Tuple[str, str, Optional[str]]:
    """Backward-compatible 3-tuple view of resolve_provider_identity()."""
    ident = resolve_provider_identity(provider)
    return ident.provider_class, ident.provider_mode, ident.provider_vendor


class EndpointAssessment(BaseModel):
    """Explicit classification of the target endpoint URL without making network calls."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    endpoint_classification: str  # OFFICIAL_VENDOR_ENDPOINT | LOCAL_LOOPBACK_ENDPOINT | CUSTOM_UNVERIFIED_ENDPOINT | SYNTHETIC_OR_INVALID_ENDPOINT | UNVERIFIED_ENDPOINT
    effective_endpoint: Optional[str] = None
    is_loopback: bool = False
    is_official_vendor: bool = False
    reason: str = ""


def classify_endpoint_target(
    *,
    provider_vendor: Optional[str],
    base_url: Optional[str] = None,
    active_client: Any = None,
) -> EndpointAssessment:
    """Classify the effective endpoint URL into official vendor vs local/loopback vs custom/synthetic."""
    raw_url: Optional[str] = None
    if isinstance(base_url, str) and base_url.strip():
        raw_url = base_url.strip()
    elif active_client is not None and not isinstance(active_client, NonCallableMock):
        client_base = getattr(active_client, "base_url", None)
        if client_base is not None:
            cand = str(client_base).strip()
            if cand:
                raw_url = cand

    if not raw_url and provider_vendor in DEFAULT_VENDOR_BASE_URLS:
        raw_url = DEFAULT_VENDOR_BASE_URLS[provider_vendor]

    if not raw_url:
        return EndpointAssessment(
            endpoint_classification="UNVERIFIED_ENDPOINT",
            effective_endpoint=None,
            is_loopback=False,
            is_official_vendor=False,
            reason="Effective endpoint URL could not be determined.",
        )

    sanitized = sanitize_endpoint_url(raw_url)
    try:
        parsed = urlsplit(raw_url)
    except Exception:
        return EndpointAssessment(
            endpoint_classification="SYNTHETIC_OR_INVALID_ENDPOINT",
            effective_endpoint=sanitized,
            is_loopback=False,
            is_official_vendor=False,
            reason="Malformed endpoint URL.",
        )

    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")

    if not host:
        return EndpointAssessment(
            endpoint_classification="SYNTHETIC_OR_INVALID_ENDPOINT",
            effective_endpoint=sanitized,
            is_loopback=False,
            is_official_vendor=False,
            reason="Endpoint URL missing hostname.",
        )

    # Loopback / localhost / unspecified checks
    if host == "localhost" or host.endswith(".localhost") or host in ("0.0.0.0", "::", "::1"):
        return EndpointAssessment(
            endpoint_classification="LOCAL_LOOPBACK_ENDPOINT",
            effective_endpoint=sanitized,
            is_loopback=True,
            is_official_vendor=False,
            reason=f"Host '{host}' is local loopback/localhost.",
        )

    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            return EndpointAssessment(
                endpoint_classification="LOCAL_LOOPBACK_ENDPOINT",
                effective_endpoint=sanitized,
                is_loopback=True,
                is_official_vendor=False,
                reason=f"IP address '{host}' is loopback/unspecified.",
            )
        if ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            return EndpointAssessment(
                endpoint_classification="SYNTHETIC_OR_INVALID_ENDPOINT",
                effective_endpoint=sanitized,
                is_loopback=False,
                is_official_vendor=False,
                reason=f"Non-public IP address '{host}' cannot be an official external vendor endpoint.",
            )
    except ValueError:
        pass

    if any(host.endswith(suffix) for suffix in _SYNTHETIC_TLDS):
        return EndpointAssessment(
            endpoint_classification="SYNTHETIC_OR_INVALID_ENDPOINT",
            effective_endpoint=sanitized,
            is_loopback=False,
            is_official_vendor=False,
            reason=f"Reserved/synthetic domain host '{host}'.",
        )

    official_hosts = OFFICIAL_VENDOR_HOSTS.get(provider_vendor or "", ())
    if scheme == "https" and host in official_hosts:
        return EndpointAssessment(
            endpoint_classification="OFFICIAL_VENDOR_ENDPOINT",
            effective_endpoint=sanitized,
            is_loopback=False,
            is_official_vendor=True,
            reason=f"Official HTTPS vendor endpoint '{host}'.",
        )

    if scheme != "https":
        return EndpointAssessment(
            endpoint_classification="SYNTHETIC_OR_INVALID_ENDPOINT",
            effective_endpoint=sanitized,
            is_loopback=False,
            is_official_vendor=False,
            reason=f"Non-HTTPS scheme '{scheme}' cannot verify external vendor execution.",
        )

    return EndpointAssessment(
        endpoint_classification="CUSTOM_UNVERIFIED_ENDPOINT",
        effective_endpoint=sanitized,
        is_loopback=False,
        is_official_vendor=False,
        reason=f"Custom/non-official HTTPS endpoint '{host}'.",
    )


class TransportOriginAssessment(BaseModel):
    """Combined assessment of transport path, endpoint classification, and response provenance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_origin: str
    transport_kind: str
    endpoint_classification: str
    effective_endpoint: Optional[str] = None
    genuine_transport_dispatched: bool = False
    official_vendor_dispatch: bool = False
    vendor_execution_verified: bool = False
    vendor_execution_provenance: str = "UNKNOWN_UNVERIFIED"
    effective_transport_mode: str = "UNKNOWN"
    proxy_detected: bool = False
    custom_mount_detected: bool = False
    redirects_enabled: bool = False
    tls_verify_enabled: bool = True
    trust_env_enabled: bool = False
    reason: str = ""


def _check_gemini_response_provenance(response_obj: Any, headers: Optional[Mapping[str, Any]] = None) -> bool:
    """Require real httpx.Response HTTP 200 with structured Gemini vendor payload/correlation markers."""
    import httpx

    if response_obj is None or isinstance(response_obj, NonCallableMock) or type(response_obj) is not httpx.Response:
        return False
    if getattr(response_obj, "status_code", None) != 200:
        return False
    hdrs = headers if headers is not None else getattr(response_obj, "headers", None)
    try:
        data = response_obj.json()
    except Exception:
        data = None
    req_id = extract_provider_request_id(hdrs if isinstance(hdrs, Mapping) else None, data)
    if not isinstance(data, Mapping):
        return False
    has_candidates = isinstance(data.get("candidates"), list) and len(data.get("candidates", [])) > 0
    has_vendor_markers = bool(req_id or data.get("responseId") or data.get("modelVersion") or data.get("usageMetadata"))
    return has_candidates and has_vendor_markers


def _check_groq_response_provenance(
    response_obj: Any,
    headers: Optional[Mapping[str, Any]] = None,
) -> bool:
    """Require genuine openai ChatCompletion response object with ID, model, and choices."""
    if response_obj is None or isinstance(response_obj, NonCallableMock) or isinstance(response_obj, dict):
        return False
    resp_mod = getattr(type(response_obj), "__module__", "")
    if not resp_mod.startswith("openai."):
        return False
    resp_id = getattr(response_obj, "id", None)
    has_id = isinstance(resp_id, str) and bool(resp_id.strip())
    has_req = extract_provider_request_id(headers, response_obj) is not None
    raw_model = getattr(response_obj, "model", None)
    has_model = isinstance(raw_model, str) and bool(raw_model.strip())
    choices = getattr(response_obj, "choices", None)
    has_choices = isinstance(choices, list) and len(choices) > 0
    return (has_id or has_req) and has_model and has_choices


def _inspect_httpx_effective_transport(
    http_client: Any,
    target_url: Optional[str],
) -> Dict[str, Any]:
    """Inspect effective httpx transport selection: mounts, proxy routing, redirects, TLS verify, trust_env."""
    import os
    from urllib.request import proxy_bypass

    if http_client is None or isinstance(http_client, NonCallableMock):
        return {
            "effective_transport_mode": "MOCKED_TRANSPORT",
            "proxy_detected": False,
            "custom_mount_detected": False,
            "redirects_enabled": False,
            "tls_verify_enabled": False,
            "trust_env_enabled": False,
            "reason": "HTTP client is absent or mocked.",
        }

    mounts = getattr(http_client, "_mounts", None)
    custom_mount_detected = bool(isinstance(mounts, Mapping) and len(mounts) > 0)
    follow_redirects = bool(getattr(http_client, "follow_redirects", False))
    trust_env = bool(getattr(http_client, "trust_env", True))

    proxy_detected = False
    if trust_env and target_url:
        parsed = urlsplit(target_url)
        host = parsed.hostname or ""
        scheme = (parsed.scheme or "https").lower()
        proxy_vars = (
            os.getenv(f"{scheme.upper()}_PROXY")
            or os.getenv(f"{scheme.lower()}_proxy")
            or os.getenv("ALL_PROXY")
            or os.getenv("all_proxy")
        )
        if proxy_vars and proxy_vars.strip():
            try:
                if not proxy_bypass(host):
                    proxy_detected = True
            except Exception:
                proxy_detected = True

    transport = getattr(http_client, "_transport", None)
    canonical_inst_cls = _resolve_canonical_class_object(
        "backend.detection_spec.groq_provider",
        "InstrumentedHTTPTransport",
    )
    if canonical_inst_cls is not None and type(transport) is canonical_inst_cls:
        transport = getattr(transport, "inner_transport", None)
    tls_verify_enabled = True
    if transport is not None:
        pool = getattr(transport, "_pool", None)
        ssl_ctx = getattr(pool, "_ssl_context", None) if pool is not None else None
        if ssl_ctx is not None:
            import ssl
            if getattr(ssl_ctx, "verify_mode", None) == ssl.CERT_NONE:
                tls_verify_enabled = False

    if proxy_detected:
        mode = "PROXY_ROUTED"
    elif custom_mount_detected:
        mode = "CUSTOM_MOUNT"
    elif not tls_verify_enabled:
        mode = "INSECURE_TLS"
    elif follow_redirects:
        mode = "REDIRECTS_ENABLED"
    else:
        mode = "DIRECT_VENDOR_TLS"

    return {
        "effective_transport_mode": mode,
        "proxy_detected": proxy_detected,
        "custom_mount_detected": custom_mount_detected,
        "redirects_enabled": follow_redirects,
        "tls_verify_enabled": tls_verify_enabled,
        "trust_env_enabled": trust_env,
        "reason": f"effective_transport_mode={mode}",
    }


def assess_groq_transport_origin(
    *,
    injected_client: Any,
    injected_http_client: Any,
    active_client: Any,
    base_url: Optional[str] = None,
    provider_trusted_external: bool = True,
    response_obj: Any = None,
    headers: Optional[Mapping[str, Any]] = None,
) -> TransportOriginAssessment:
    """Assess Groq OpenAI-compatible transport path, mounts, proxy, redirects, TLS, and response provenance."""
    import openai

    ep = classify_endpoint_target(
        provider_vendor="groq",
        base_url=base_url,
        active_client=active_client if injected_client is None else injected_client,
    )

    if active_client is None or isinstance(active_client, NonCallableMock) or type(active_client) is not openai.OpenAI:
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            effective_transport_mode="MOCKED_TRANSPORT",
            reason="Mock or non-OpenAI SDK client.",
        )

    chat_attr = getattr(active_client, "chat", None)
    completions_attr = getattr(chat_attr, "completions", None) if chat_attr is not None else None
    create_attr = getattr(completions_attr, "create", None) if completions_attr is not None else None
    if (
        chat_attr is None
        or isinstance(chat_attr, NonCallableMock)
        or completions_attr is None
        or isinstance(completions_attr, NonCallableMock)
        or create_attr is None
        or isinstance(create_attr, NonCallableMock)
        or hasattr(create_attr, "assert_called")
    ):
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            effective_transport_mode="MOCKED_TRANSPORT",
            reason="Mocked or patched chat.completions.create interface.",
        )

    if injected_client is not None and injected_http_client is not None:
        sdk_inner = getattr(injected_client, "_client", None)
        if sdk_inner is not None and sdk_inner is not injected_http_client:
            return TransportOriginAssessment(
                execution_origin="MOCKED_EXTERNAL_TRANSPORT",
                transport_kind="MISMATCHED_CLIENT_TRANSPORT",
                endpoint_classification=ep.endpoint_classification,
                effective_endpoint=ep.effective_endpoint,
                genuine_transport_dispatched=False,
                official_vendor_dispatch=False,
                vendor_execution_verified=False,
                vendor_execution_provenance="MISMATCHED_CLIENT_HTTP_CLIENT",
                effective_transport_mode="MISMATCHED_CLIENT_TRANSPORT",
                reason="Injected SDK client._client does not match separately supplied http_client.",
            )

    if getattr(active_client, "max_retries", 0) not in (0, None):
        return TransportOriginAssessment(
            execution_origin="UNKNOWN_UNVERIFIED",
            transport_kind="SDK_RETRIES_ENABLED",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="SDK_AUTOMATIC_RETRIES_ENABLED",
            effective_transport_mode="SDK_RETRIES_ENABLED",
            reason=f"SDK client has automatic retries enabled (max_retries={getattr(active_client, 'max_retries', None)}).",
        )

    inner_client = injected_http_client if injected_http_client is not None else getattr(active_client, "_client", None)
    inner_tx = getattr(inner_client, "_transport", None) if inner_client is not None else None
    import httpx
    canonical_inst_cls = _resolve_canonical_class_object(
        "backend.detection_spec.groq_provider",
        "InstrumentedHTTPTransport",
    )
    if canonical_inst_cls is not None and type(inner_tx) is canonical_inst_cls:
        inner_tx = getattr(inner_tx, "inner_transport", None)
    tx_cls = type(inner_tx) if inner_tx is not None else None
    is_genuine_tx = (
        inner_client is not None
        and not isinstance(inner_client, NonCallableMock)
        and inner_tx is not None
        and not isinstance(inner_tx, NonCallableMock)
        and (
            tx_cls is httpx.HTTPTransport
            or (getattr(tx_cls, "__module__", "") == "httpx2" and getattr(tx_cls, "__name__", "") == "HTTPTransport")
        )
    )
    if not is_genuine_tx:
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            effective_transport_mode="MOCKED_TRANSPORT",
            reason=f"Non-HTTPTransport inner transport '{getattr(tx_cls, '__name__', None)}'.",
        )

    eff = _inspect_httpx_effective_transport(inner_client, ep.effective_endpoint or base_url)

    if response_obj is not None:
        resp_mod = getattr(type(response_obj), "__module__", "")
        if isinstance(response_obj, NonCallableMock) or isinstance(response_obj, dict) or not resp_mod.startswith("openai."):
            return TransportOriginAssessment(
                execution_origin="MOCKED_EXTERNAL_TRANSPORT",
                transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
                endpoint_classification=ep.endpoint_classification,
                effective_endpoint=ep.effective_endpoint,
                genuine_transport_dispatched=False,
                official_vendor_dispatch=False,
                vendor_execution_verified=False,
                vendor_execution_provenance="MOCKED_NOT_VENDOR",
                effective_transport_mode="MOCKED_TRANSPORT",
                proxy_detected=eff["proxy_detected"],
                custom_mount_detected=eff["custom_mount_detected"],
                redirects_enabled=eff["redirects_enabled"],
                tls_verify_enabled=eff["tls_verify_enabled"],
                trust_env_enabled=eff["trust_env_enabled"],
                reason="Non-SDK or mock response object.",
            )

    if ep.is_loopback:
        return TransportOriginAssessment(
            execution_origin="SIMULATED_LOCAL_ENDPOINT",
            transport_kind="GENUINE_OPENAI_SDK_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=True,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="LOCAL_SIMULATION_NOT_VENDOR",
            effective_transport_mode=eff["effective_transport_mode"],
            proxy_detected=eff["proxy_detected"],
            custom_mount_detected=eff["custom_mount_detected"],
            redirects_enabled=eff["redirects_enabled"],
            tls_verify_enabled=eff["tls_verify_enabled"],
            trust_env_enabled=eff["trust_env_enabled"],
            reason=ep.reason,
        )

    if not ep.is_official_vendor or eff["effective_transport_mode"] != "DIRECT_VENDOR_TLS":
        return TransportOriginAssessment(
            execution_origin="CUSTOM_UNVERIFIED_ENDPOINT",
            transport_kind="GENUINE_OPENAI_SDK_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=True,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance=f"UNVERIFIED_TRANSPORT_{eff['effective_transport_mode']}",
            effective_transport_mode=eff["effective_transport_mode"],
            proxy_detected=eff["proxy_detected"],
            custom_mount_detected=eff["custom_mount_detected"],
            redirects_enabled=eff["redirects_enabled"],
            tls_verify_enabled=eff["tls_verify_enabled"],
            trust_env_enabled=eff["trust_env_enabled"],
            reason=f"{ep.reason} ({eff['reason']})",
        )

    if not provider_trusted_external:
        return TransportOriginAssessment(
            execution_origin="UNKNOWN_UNVERIFIED",
            transport_kind="GENUINE_OPENAI_SDK_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=True,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="UNTRUSTED_PROVIDER_IDENTITY",
            effective_transport_mode=eff["effective_transport_mode"],
            proxy_detected=eff["proxy_detected"],
            custom_mount_detected=eff["custom_mount_detected"],
            redirects_enabled=eff["redirects_enabled"],
            tls_verify_enabled=eff["tls_verify_enabled"],
            trust_env_enabled=eff["trust_env_enabled"],
            reason="Provider instance failed exact trusted implementation check.",
        )

    resp_corroborated = _check_groq_response_provenance(response_obj, headers) if response_obj is not None else False
    return TransportOriginAssessment(
        execution_origin="ACTUAL_EXTERNAL_TRANSPORT",
        transport_kind="GENUINE_OPENAI_SDK_TRANSPORT",
        endpoint_classification=ep.endpoint_classification,
        effective_endpoint=ep.effective_endpoint,
        genuine_transport_dispatched=True,
        official_vendor_dispatch=True,
        vendor_execution_verified=resp_corroborated,
        vendor_execution_provenance=(
            "VENDOR_RESPONSE_CORROBORATED" if resp_corroborated else "OFFICIAL_VENDOR_TRANSPORT_PENDING_OR_UNCORROBORATED"
        ),
        effective_transport_mode=eff["effective_transport_mode"],
        proxy_detected=eff["proxy_detected"],
        custom_mount_detected=eff["custom_mount_detected"],
        redirects_enabled=eff["redirects_enabled"],
        tls_verify_enabled=eff["tls_verify_enabled"],
        trust_env_enabled=eff["trust_env_enabled"],
        reason=ep.reason,
    )


def _check_openai_response_provenance(response_obj: Any) -> bool:
    """Require genuine openai SDK response object with response ID and model/output provenance."""
    if response_obj is None or isinstance(response_obj, NonCallableMock) or isinstance(response_obj, dict):
        return False
    resp_mod = getattr(type(response_obj), "__module__", "")
    if not resp_mod.startswith("openai."):
        return False
    resp_id = getattr(response_obj, "id", None)
    has_id = isinstance(resp_id, str) and bool(resp_id.strip())
    has_req = extract_provider_request_id(None, response_obj) is not None
    has_model = isinstance(getattr(response_obj, "model", None), str) and bool(getattr(response_obj, "model", "").strip())
    return (has_id or has_req) and has_model


def assess_httpx_transport_origin(
    *,
    injected_client: Any,
    active_client: Any,
    base_url: Optional[str] = None,
    provider_trusted_external: bool = True,
    response_obj: Any = None,
) -> TransportOriginAssessment:
    """Assess Gemini HTTPX client transport path, endpoint target, and response provenance."""
    import httpx

    ep = classify_endpoint_target(
        provider_vendor="gemini",
        base_url=base_url,
        active_client=active_client if injected_client is None else injected_client,
    )

    if injected_client is not None:
        if (
            isinstance(injected_client, NonCallableMock)
            or type(injected_client) is not httpx.Client
            or type(getattr(injected_client, "_transport", None)) is not httpx.HTTPTransport
        ):
            return TransportOriginAssessment(
                execution_origin="MOCKED_EXTERNAL_TRANSPORT",
                transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
                endpoint_classification=ep.endpoint_classification,
                effective_endpoint=ep.effective_endpoint,
                genuine_transport_dispatched=False,
                official_vendor_dispatch=False,
                vendor_execution_verified=False,
                vendor_execution_provenance="MOCKED_NOT_VENDOR",
                reason="Injected non-HTTPTransport HTTP client.",
            )

    if active_client is None or isinstance(active_client, NonCallableMock):
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            reason="Mock or absent HTTP client.",
        )

    if type(active_client) is not httpx.Client:
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            reason=f"Non-standard HTTP client type '{type(active_client).__name__}'.",
        )

    transport = getattr(active_client, "_transport", None)
    if type(transport) is not httpx.HTTPTransport:
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            reason=f"Non-HTTPTransport transport '{type(transport).__name__}'.",
        )

    post_attr = getattr(active_client, "post", None)
    if isinstance(post_attr, NonCallableMock) or hasattr(post_attr, "assert_called"):
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            reason="Monkeypatched or mocked client.post method.",
        )

    if response_obj is not None:
        if isinstance(response_obj, NonCallableMock) or type(response_obj) is not httpx.Response:
            return TransportOriginAssessment(
                execution_origin="MOCKED_EXTERNAL_TRANSPORT",
                transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
                endpoint_classification=ep.endpoint_classification,
                effective_endpoint=ep.effective_endpoint,
                genuine_transport_dispatched=False,
                official_vendor_dispatch=False,
                vendor_execution_verified=False,
                vendor_execution_provenance="MOCKED_NOT_VENDOR",
                reason="Mock or synthetic non-httpx.Response object.",
            )

    # Genuine httpx.HTTPTransport confirmed; now classify endpoint & vendor provenance
    if ep.is_loopback:
        return TransportOriginAssessment(
            execution_origin="SIMULATED_LOCAL_ENDPOINT",
            transport_kind="GENUINE_HTTPX_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=True,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="LOCAL_SIMULATION_NOT_VENDOR",
            reason=ep.reason,
        )

    if not ep.is_official_vendor:
        return TransportOriginAssessment(
            execution_origin="CUSTOM_UNVERIFIED_ENDPOINT",
            transport_kind="GENUINE_HTTPX_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=True,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="CUSTOM_ENDPOINT_UNVERIFIED",
            reason=ep.reason,
        )

    if not provider_trusted_external:
        return TransportOriginAssessment(
            execution_origin="UNKNOWN_UNVERIFIED",
            transport_kind="GENUINE_HTTPX_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=True,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="UNTRUSTED_PROVIDER_IDENTITY",
            reason="Provider instance failed exact trusted implementation check.",
        )

    resp_corroborated = _check_gemini_response_provenance(response_obj) if response_obj is not None else False
    return TransportOriginAssessment(
        execution_origin="ACTUAL_EXTERNAL_TRANSPORT",
        transport_kind="GENUINE_HTTPX_TRANSPORT",
        endpoint_classification=ep.endpoint_classification,
        effective_endpoint=ep.effective_endpoint,
        genuine_transport_dispatched=True,
        official_vendor_dispatch=True,
        vendor_execution_verified=resp_corroborated,
        vendor_execution_provenance=(
            "VENDOR_RESPONSE_CORROBORATED" if resp_corroborated else "OFFICIAL_VENDOR_TRANSPORT_PENDING_OR_UNCORROBORATED"
        ),
        reason=ep.reason,
    )


def assess_openai_transport_origin(
    *,
    injected_client: Any,
    active_client: Any,
    base_url: Optional[str] = None,
    provider_trusted_external: bool = True,
    response_obj: Any = None,
) -> TransportOriginAssessment:
    """Assess OpenAI SDK transport path, endpoint target, and response provenance."""
    import openai

    ep = classify_endpoint_target(
        provider_vendor="openai",
        base_url=base_url,
        active_client=active_client if injected_client is None else injected_client,
    )

    if active_client is None or isinstance(active_client, NonCallableMock):
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            reason="Mock or absent OpenAI client.",
        )

    if type(active_client) is not openai.OpenAI:
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            reason=f"Non-OpenAI SDK client type '{type(active_client).__name__}'.",
        )

    responses_attr = getattr(active_client, "responses", None)
    parse_attr = getattr(responses_attr, "parse", None) if responses_attr is not None else None
    if (
        responses_attr is None
        or isinstance(responses_attr, NonCallableMock)
        or parse_attr is None
        or isinstance(parse_attr, NonCallableMock)
        or hasattr(parse_attr, "assert_called")
    ):
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            reason="Mocked or patched responses.parse client interface.",
        )

    inner_client = getattr(active_client, "_client", None)
    if inner_client is not None and (
        isinstance(inner_client, NonCallableMock)
        or (hasattr(inner_client, "send") and isinstance(getattr(inner_client, "send"), NonCallableMock))
    ):
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            reason="Mocked internal SDK HTTP client.",
        )

    # Also verify inner transport is a genuine real HTTPTransport (httpx or openai's httpx2) and never MockTransport
    inner_tx = getattr(inner_client, "_transport", None) if inner_client is not None else None
    if inner_tx is not None:
        import httpx

        tx_cls = type(inner_tx)
        is_genuine_tx = (
            not isinstance(inner_tx, NonCallableMock)
            and (
                tx_cls is httpx.HTTPTransport
                or (getattr(tx_cls, "__module__", "") == "httpx2" and getattr(tx_cls, "__name__", "") == "HTTPTransport")
            )
        )
        if not is_genuine_tx:
            return TransportOriginAssessment(
                execution_origin="MOCKED_EXTERNAL_TRANSPORT",
                transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
                endpoint_classification=ep.endpoint_classification,
                effective_endpoint=ep.effective_endpoint,
                genuine_transport_dispatched=False,
                official_vendor_dispatch=False,
                vendor_execution_verified=False,
                vendor_execution_provenance="MOCKED_NOT_VENDOR",
                reason=f"Injected non-HTTPTransport inside OpenAI SDK client ('{tx_cls.__name__}').",
            )

    if injected_client is not None and type(injected_client) is not openai.OpenAI:
        return TransportOriginAssessment(
            execution_origin="MOCKED_EXTERNAL_TRANSPORT",
            transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=False,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="MOCKED_NOT_VENDOR",
            reason="Injected non-OpenAI SDK client.",
        )

    if response_obj is not None:
        resp_mod = getattr(type(response_obj), "__module__", "")
        if isinstance(response_obj, NonCallableMock) or isinstance(response_obj, dict) or not resp_mod.startswith("openai."):
            return TransportOriginAssessment(
                execution_origin="MOCKED_EXTERNAL_TRANSPORT",
                transport_kind="MOCKED_CLIENT_OR_TRANSPORT",
                endpoint_classification=ep.endpoint_classification,
                effective_endpoint=ep.effective_endpoint,
                genuine_transport_dispatched=False,
                official_vendor_dispatch=False,
                vendor_execution_verified=False,
                vendor_execution_provenance="MOCKED_NOT_VENDOR",
                reason="Non-SDK or mock response object.",
            )

    if ep.is_loopback:
        return TransportOriginAssessment(
            execution_origin="SIMULATED_LOCAL_ENDPOINT",
            transport_kind="GENUINE_OPENAI_SDK_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=True,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="LOCAL_SIMULATION_NOT_VENDOR",
            reason=ep.reason,
        )

    if not ep.is_official_vendor:
        return TransportOriginAssessment(
            execution_origin="CUSTOM_UNVERIFIED_ENDPOINT",
            transport_kind="GENUINE_OPENAI_SDK_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=True,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="CUSTOM_ENDPOINT_UNVERIFIED",
            reason=ep.reason,
        )

    if not provider_trusted_external:
        return TransportOriginAssessment(
            execution_origin="UNKNOWN_UNVERIFIED",
            transport_kind="GENUINE_OPENAI_SDK_TRANSPORT",
            endpoint_classification=ep.endpoint_classification,
            effective_endpoint=ep.effective_endpoint,
            genuine_transport_dispatched=True,
            official_vendor_dispatch=False,
            vendor_execution_verified=False,
            vendor_execution_provenance="UNTRUSTED_PROVIDER_IDENTITY",
            reason="Provider instance failed exact trusted implementation check.",
        )

    resp_corroborated = _check_openai_response_provenance(response_obj) if response_obj is not None else False
    return TransportOriginAssessment(
        execution_origin="ACTUAL_EXTERNAL_TRANSPORT",
        transport_kind="GENUINE_OPENAI_SDK_TRANSPORT",
        endpoint_classification=ep.endpoint_classification,
        effective_endpoint=ep.effective_endpoint,
        genuine_transport_dispatched=True,
        official_vendor_dispatch=True,
        vendor_execution_verified=resp_corroborated,
        vendor_execution_provenance=(
            "VENDOR_RESPONSE_CORROBORATED" if resp_corroborated else "OFFICIAL_VENDOR_TRANSPORT_PENDING_OR_UNCORROBORATED"
        ),
        reason=ep.reason,
    )


def compute_scientific_eligibility(
    *,
    execution_origin: str,
    execution_status: str,
    trusted_external: bool,
    external_execution_verified: bool,
    endpoint_classification: Optional[str] = None,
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
    if execution_origin == "SIMULATED_LOCAL_ENDPOINT" or endpoint_classification == "LOCAL_LOOPBACK_ENDPOINT":
        return "INELIGIBLE_LOCAL_LOOPBACK"
    if execution_origin == "CUSTOM_UNVERIFIED_ENDPOINT" or endpoint_classification in (
        "CUSTOM_UNVERIFIED_ENDPOINT",
        "SYNTHETIC_OR_INVALID_ENDPOINT",
    ):
        return "INELIGIBLE_CUSTOM_ENDPOINT"
    if execution_origin == "ACTUAL_EXTERNAL_TRANSPORT":
        if (
            trusted_external
            and external_execution_verified
            and execution_status == "SUCCEEDED"
            and endpoint_classification == "OFFICIAL_VENDOR_ENDPOINT"
        ):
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
    endpoint_classification: Optional[str] = Field(default=None)
    http_status: Optional[int] = Field(default=None)
    provider_request_id: Optional[str] = Field(default=None)
    retry_after_seconds: Optional[float] = Field(default=None)
    applied_backoff_seconds: Optional[float] = Field(default=None)
    elapsed_ms: int = Field(default=0, ge=0)
    sanitized_error_code: Optional[str] = Field(default=None)
    sanitized_error_message: Optional[str] = Field(default=None)
    provider_error_type: Optional[str] = Field(default=None)
    provider_error_code: Optional[str] = Field(default=None)
    provider_error_param: Optional[str] = Field(default=None)
    diagnostic_availability_status: Optional[str] = Field(default=None)


class ProviderExecutionTelemetry(BaseModel):
    """Immutable, request-scoped provider execution provenance record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    telemetry_schema_version: str = Field(default="1.2")
    invocation_id: str = Field(...)
    generation_run_id: Optional[str] = Field(default=None)
    invocation_purpose: str = Field(default="SPEC_DRAFT")
    provider_class: str = Field(...)
    provider_vendor: Optional[str] = Field(default=None)
    provider_mode: str = Field(...)
    provider_trusted_external: bool = Field(default=False)
    provider_identity_source: str = Field(default="UNVERIFIED_UNKNOWN")
    execution_origin: str = Field(default="UNKNOWN_UNVERIFIED")
    transport_kind: str = Field(default="UNKNOWN")
    endpoint_classification: str = Field(default="UNVERIFIED_ENDPOINT")
    effective_endpoint: Optional[str] = Field(default=None)
    vendor_execution_provenance: str = Field(default="UNKNOWN_UNVERIFIED")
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
    transport_dispatch_count: Optional[int] = Field(
        default=0,
        description="Genuine unmocked HTTP/SDK network dispatches (includes local loopback/custom endpoints; 0 on mocked/controlled).",
    )
    transport_response_count: Optional[int] = Field(
        default=0,
        description="HTTP/SDK responses received over genuine unmocked transport.",
    )
    actual_external_dispatch_count: Optional[int] = Field(
        default=0,
        description="Dispatches to verified official external LLM vendor endpoints only (0 on loopback/custom/mocked/controlled).",
    )
    external_response_count: Optional[int] = Field(
        default=0,
        description="Corroborated vendor responses from official external LLM vendor endpoints only (0 on loopback/custom/mocked/controlled).",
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
    provider_error_type: Optional[str] = Field(default=None)
    provider_error_code: Optional[str] = Field(default=None)
    provider_error_param: Optional[str] = Field(default=None)
    diagnostic_availability_status: Optional[str] = Field(default=None)
    structured_output_mode: Optional[str] = Field(default=None)
    structured_output_mode_version: Optional[str] = Field(default=None)
    effective_transport_mode: Optional[str] = Field(default=None)
    proxy_detected: Optional[bool] = Field(default=None)
    custom_mount_detected: Optional[bool] = Field(default=None)
    redirects_enabled: Optional[bool] = Field(default=None)
    tls_verify_enabled: Optional[bool] = Field(default=None)
    trust_env_enabled: Optional[bool] = Field(default=None)
    model_mismatch: Optional[bool] = Field(default=None)
    scientific_cohort_eligible: Optional[bool] = Field(default=None)
    sdk_invocation_count: Optional[int] = Field(default=None)
    budget_reservation_count: Optional[int] = Field(default=None)
    http_response_received: Optional[bool] = Field(default=None)
    parsed_response_ok: Optional[bool] = Field(default=None)
    actual_request_url: Optional[str] = Field(default=None)
    invocation_correlated: Optional[bool] = Field(default=None)

    @field_validator("external_execution_verified", "provider_trusted_external", mode="before")
    @classmethod
    def _reject_non_bool_provenance(cls, value: Any) -> bool:
        return isinstance(value, bool) and value

    @model_validator(mode="after")
    def _enforce_verified_external_invariant(self) -> "ProviderExecutionTelemetry":
        transport_disqualified = (
            self.effective_transport_mode in (
                "PROXY_ROUTED",
                "CUSTOM_MOUNT",
                "INSECURE_TLS",
                "REDIRECTS_ENABLED",
                "MOCKED_TRANSPORT",
                "MISMATCHED_CLIENT_TRANSPORT",
                "SDK_RETRIES_ENABLED",
            )
            or self.proxy_detected is True
            or self.custom_mount_detected is True
            or self.redirects_enabled is True
            or self.tls_verify_enabled is False
        )
        corr_ok = (
            (self.invocation_correlated is True and self.effective_transport_mode == "DIRECT_VENDOR_TLS")
            if self.provider_vendor == "groq"
            else (self.invocation_correlated is not False)
        )
        valid_verified = (
            not transport_disqualified
            and corr_ok
            and self.external_execution_verified is True
            and self.provider_mode == "EXTERNAL_LIVE_PROVIDER"
            and self.provider_trusted_external is True
            and self.execution_origin == "ACTUAL_EXTERNAL_TRANSPORT"
            and self.endpoint_classification == "OFFICIAL_VENDOR_ENDPOINT"
            and self.execution_status == "SUCCEEDED"
            and isinstance(self.actual_external_dispatch_count, int)
            and self.actual_external_dispatch_count >= 1
            and isinstance(self.external_response_count, int)
            and self.external_response_count >= 1
        )
        if self.external_execution_verified and not valid_verified:
            object.__setattr__(self, "external_execution_verified", False)
        if not self.external_execution_verified:
            if self.scientific_eligibility == "ELIGIBLE_EXTERNAL_VERIFIED":
                object.__setattr__(self, "scientific_eligibility", "INELIGIBLE_UNKNOWN_ORIGIN")
            if self.scientific_cohort_eligible is True:
                object.__setattr__(self, "scientific_cohort_eligible", False)
        if (self.model_mismatch is True or not self.runtime_model) and self.scientific_cohort_eligible is True:
            object.__setattr__(self, "scientific_cohort_eligible", False)
        return self


class ProviderInvocationResult(BaseModel):
    """Typed wrapper pairing generated output payload with request-scoped telemetry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    output: Any = Field(...)
    telemetry: ProviderExecutionTelemetry = Field(...)
