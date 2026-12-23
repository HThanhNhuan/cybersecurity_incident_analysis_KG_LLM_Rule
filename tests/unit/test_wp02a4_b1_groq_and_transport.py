"""AW09-WP02A.4-B1 Offline Tests for GroqProvider, Effective Transport, Budget Guard & Readiness."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import openai
import pytest

from backend.api.routes.system import get_capabilities
from backend.application.integration.llm_runtime_factory import (
    LLMConfigurationConflictError,
    LLMRuntimeFactory,
)
from backend.detection_spec.groq_provider import (
    GroqAuthenticationError,
    GroqBudgetExceededError,
    GroqKeyMissingError,
    GroqLiveDisabledError,
    GroqMalformedResponseError,
    GroqModelMissingError,
    GroqPermissionDeniedError,
    GroqProvider,
    GroqQuotaError,
    GroqRateLimitError,
    GroqServerError,
    GroqTimeoutError,
    PilotDispatchBudgetGuard,
)
from backend.detection_spec.provider_telemetry import (
    assess_groq_transport_origin,
    resolve_provider_identity,
)


def _valid_draft_payload() -> dict:
    return {
        "title": "Test PowerShell Encoded",
        "detection_objective": "Detect encoded PowerShell execution.",
        "attack_techniques": [],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "service": None,
            "dataset": None,
            "source_evidence_ids": ["EV-01"],
        },
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_1",
                "field": "Image",
                "operator": "endswith",
                "value": "powershell.exe",
                "evidence_ids": ["EV-01"],
                "rationale": "Grounded PowerShell image.",
            }
        ],
        "filters": [],
        "condition": "sel_1",
        "rationale": "Test rule.",
        "evidence_ids": ["EV-01"],
        "model_confidence": 0.9,
        "limitations": [],
    }


def test_groq_runtime_factory_strict_selection_and_readiness(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_EXECUTION_POLICY", "external_strict")
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_LIVE_ENABLED", "true")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_secret_1234567890")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-20b")
    monkeypatch.delenv("GEMINI_LIVE_ENABLED", raising=False)
    monkeypatch.delenv("OPENAI_LIVE_ENABLED", raising=False)
    monkeypatch.delenv("CONTROLLED_LLM_ENABLED", raising=False)

    detail = LLMRuntimeFactory.probe_readiness_detail()
    assert detail["status"] == "AVAILABLE"
    assert detail["readiness_state"] == "configured_unverified"
    assert detail["selected_provider"] == "groq"
    assert detail["configured_model"] == "openai/gpt-oss-20b"
    assert detail["external_execution_verified"] is False

    prov = LLMRuntimeFactory.get_llm_provider()
    assert isinstance(prov, GroqProvider)
    ident = resolve_provider_identity(prov)
    assert ident.trusted_external is True
    assert ident.provider_vendor == "groq"

    # Conflicting dual live flags fail closed
    monkeypatch.setenv("GEMINI_LIVE_ENABLED", "true")
    with pytest.raises(LLMConfigurationConflictError):
        LLMRuntimeFactory.get_llm_provider()

    # Controlled_only rejects groq
    monkeypatch.delenv("GEMINI_LIVE_ENABLED", raising=False)
    monkeypatch.setenv("LLM_EXECUTION_POLICY", "controlled_only")
    with pytest.raises(LLMConfigurationConflictError):
        LLMRuntimeFactory.get_llm_provider()


def test_groq_safety_switches_and_secret_redaction() -> None:
    secret = "gsk_super_secret_token_987654321"
    p_disabled = GroqProvider(model="openai/gpt-oss-20b", api_key=secret, live_enabled=False)
    with pytest.raises(GroqLiveDisabledError) as exc_dis:
        p_disabled.generate_with_telemetry("sys", "user")
    assert exc_dis.value.telemetry is not None
    assert exc_dis.value.telemetry.attempt_count == 0
    assert exc_dis.value.telemetry.execution_status == "NOT_DISPATCHED_CONFIG_ERROR"
    assert secret not in repr(p_disabled)

    p_nokey = GroqProvider(model="openai/gpt-oss-20b", api_key="", live_enabled=True)
    with pytest.raises(GroqKeyMissingError):
        p_nokey.generate_with_telemetry("sys", "user")

    p_nomodel = GroqProvider(model="", api_key=secret, live_enabled=True)
    with pytest.raises(GroqModelMissingError):
        p_nomodel.generate_with_telemetry("sys", "user")

    sanitized = p_disabled._sanitize(f"Authorization: Bearer {secret} failed at https://api.groq.com/openai/v1?key={secret}")
    assert secret not in sanitized
    assert "gsk_" not in sanitized


def test_groq_structured_output_modes_fingerprint_and_no_silent_switch() -> None:
    p_schema = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_test_1234567890",
        live_enabled=True,
        structured_output_mode="json_schema",
        strict_json_schema=True,
    )
    p_obj = GroqProvider(
        model="llama-3.3-70b-versatile",
        api_key="gsk_test_1234567890",
        live_enabled=True,
        structured_output_mode="json_object",
    )

    # Local transport mock returning valid JSON via SDK-like object
    def _make_mock_sdk(content_str: str, resp_model: str = "openai/gpt-oss-20b"):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        msg = SimpleNamespace(content=content_str)
        choice = SimpleNamespace(message=msg)
        usage = SimpleNamespace(prompt_tokens=10, completion_tokens=20, total_tokens=30)
        mock_sdk.chat.completions.create.return_value = SimpleNamespace(
            id="chatcmpl-test-123",
            model=resp_model,
            choices=[choice],
            usage=usage,
        )
        return mock_sdk

    p_schema._client = _make_mock_sdk(json.dumps(_valid_draft_payload()), "openai/gpt-oss-20b")
    res1 = p_schema.generate_with_telemetry("sys", "usr")
    assert res1.telemetry.structured_output_mode == "json_schema"
    assert res1.telemetry.external_execution_verified is False  # Mocked client NEVER verified

    p_obj._client = _make_mock_sdk(json.dumps(_valid_draft_payload()), "llama-3.3-70b-versatile")
    res2 = p_obj.generate_with_telemetry("sys", "usr")
    assert res2.telemetry.structured_output_mode == "json_object"
    assert res1.telemetry.request_fingerprint_sha256 != res2.telemetry.request_fingerprint_sha256

    # BadRequestError must NOT silently switch output modes
    mock_bad = MagicMock(spec=openai.OpenAI)
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    resp = httpx.Response(400, request=req)
    mock_bad.chat.completions.create.side_effect = openai.BadRequestError(
        "json_schema unsupported", response=resp, body=None
    )
    p_schema._client = mock_bad
    with pytest.raises(GroqMalformedResponseError):
        p_schema.generate_with_telemetry("sys", "usr")
    assert mock_bad.chat.completions.create.call_count == 1


def test_groq_typed_errors_and_bounded_retries() -> None:
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    secret = "gsk_secret_err_1234567890"

    def _run_with_side_effect(exc_or_list, max_retries=1):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.chat.completions.create.side_effect = exc_or_list
        p = GroqProvider(
            model="openai/gpt-oss-20b",
            api_key=secret,
            live_enabled=True,
            max_retries=max_retries,
            client=mock_sdk,
            sleep_fn=lambda _s: None,
        )
        return p, mock_sdk

    # 401 -> 0 retries
    p_auth, sdk_auth = _run_with_side_effect(
        openai.AuthenticationError(f"Invalid key {secret}", response=httpx.Response(401, request=req), body=None)
    )
    with pytest.raises(GroqAuthenticationError) as e_auth:
        p_auth.generate_with_telemetry("s", "u")
    assert sdk_auth.chat.completions.create.call_count == 1
    assert secret not in str(e_auth.value)

    # 403 -> 0 retries
    p_perm, sdk_perm = _run_with_side_effect(
        openai.PermissionDeniedError("Denied", response=httpx.Response(403, request=req), body=None)
    )
    with pytest.raises(GroqPermissionDeniedError):
        p_perm.generate_with_telemetry("s", "u")
    assert sdk_perm.chat.completions.create.call_count == 1

    # Quota 429 -> 0 retries
    p_quota, sdk_quota = _run_with_side_effect(
        openai.RateLimitError("insufficient_quota exceeded", response=httpx.Response(429, request=req), body=None)
    )
    with pytest.raises(GroqQuotaError):
        p_quota.generate_with_telemetry("s", "u")
    assert sdk_quota.chat.completions.create.call_count == 1

    # Transient 429 -> max 1 retry (2 calls total)
    p_rl, sdk_rl = _run_with_side_effect(
        openai.RateLimitError("rate limit", response=httpx.Response(429, headers={"Retry-After": "1"}, request=req), body=None)
    )
    with pytest.raises(GroqRateLimitError) as e_rl:
        p_rl.generate_with_telemetry("s", "u")
    assert sdk_rl.chat.completions.create.call_count == 2
    assert e_rl.value.telemetry.attempt_count == 2

    # Timeout -> max 1 retry
    p_to, sdk_to = _run_with_side_effect(openai.APITimeoutError(request=req))
    with pytest.raises(GroqTimeoutError):
        p_to.generate_with_telemetry("s", "u")
    assert sdk_to.chat.completions.create.call_count == 2

    # 500 -> max 1 retry
    p_5xx, sdk_5xx = _run_with_side_effect(
        openai.InternalServerError("server error", response=httpx.Response(500, request=req), body=None)
    )
    with pytest.raises(GroqServerError):
        p_5xx.generate_with_telemetry("s", "u")
    assert sdk_5xx.chat.completions.create.call_count == 2


def test_effective_transport_proxy_mounts_redirects_loopback_and_model_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. MockTransport must be rejected
    mock_http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})), trust_env=False)
    sdk_mock_tx = openai.OpenAI(api_key="gsk_test_1234567890", base_url="https://api.groq.com/openai/v1", http_client=mock_http, max_retries=0)
    tx_mock = assess_groq_transport_origin(
        injected_client=sdk_mock_tx,
        injected_http_client=mock_http,
        active_client=sdk_mock_tx,
        base_url="https://api.groq.com/openai/v1",
        provider_trusted_external=True,
    )
    assert tx_mock.execution_origin == "MOCKED_EXTERNAL_TRANSPORT"
    assert tx_mock.vendor_execution_verified is False
    mock_http.close()

    # 2. Custom mount must fail closed (never DIRECT_VENDOR_TLS)
    mounted_http = httpx.Client(mounts={"https://": httpx.HTTPTransport()}, trust_env=False)
    sdk_mounted = openai.OpenAI(api_key="gsk_test_1234567890", base_url="https://api.groq.com/openai/v1", http_client=mounted_http, max_retries=0)
    tx_mount = assess_groq_transport_origin(
        injected_client=sdk_mounted,
        injected_http_client=mounted_http,
        active_client=sdk_mounted,
        base_url="https://api.groq.com/openai/v1",
        provider_trusted_external=True,
    )
    assert tx_mount.custom_mount_detected is True
    assert tx_mount.effective_transport_mode == "CUSTOM_MOUNT"
    assert tx_mount.vendor_execution_verified is False
    mounted_http.close()

    # 3. Proxy routed when trust_env=True and HTTPS_PROXY is set
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:24223")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    proxy_http = httpx.Client(trust_env=True, follow_redirects=False)
    sdk_proxy = openai.OpenAI(api_key="gsk_test_1234567890", base_url="https://api.groq.com/openai/v1", http_client=proxy_http, max_retries=0)
    tx_proxy = assess_groq_transport_origin(
        injected_client=sdk_proxy,
        injected_http_client=proxy_http,
        active_client=sdk_proxy,
        base_url="https://api.groq.com/openai/v1",
        provider_trusted_external=True,
    )
    assert tx_proxy.proxy_detected is True
    assert tx_proxy.effective_transport_mode == "PROXY_ROUTED"
    assert tx_proxy.vendor_execution_verified is False
    proxy_http.close()

    # 4. Direct TLS default (trust_env=False, follow_redirects=False) ignores HTTPS_PROXY
    direct_http = httpx.Client(trust_env=False, follow_redirects=False, verify=True)
    sdk_direct = openai.OpenAI(api_key="gsk_test_1234567890", base_url="https://api.groq.com/openai/v1", http_client=direct_http, max_retries=0)
    tx_direct = assess_groq_transport_origin(
        injected_client=sdk_direct,
        injected_http_client=direct_http,
        active_client=sdk_direct,
        base_url="https://api.groq.com/openai/v1",
        provider_trusted_external=True,
    )
    assert tx_direct.proxy_detected is False
    assert tx_direct.effective_transport_mode == "DIRECT_VENDOR_TLS"
    assert tx_direct.official_vendor_dispatch is True
    assert tx_direct.vendor_execution_verified is False  # No response_obj yet
    direct_http.close()

    # 5. Loopback endpoint -> SIMULATED_LOCAL_ENDPOINT
    loop_http = httpx.Client(trust_env=False, follow_redirects=False)
    sdk_loop = openai.OpenAI(api_key="gsk_test_1234567890", base_url="http://127.0.0.1:9999/v1", http_client=loop_http, max_retries=0)
    tx_loop = assess_groq_transport_origin(
        injected_client=sdk_loop,
        injected_http_client=loop_http,
        active_client=sdk_loop,
        base_url="http://127.0.0.1:9999/v1",
        provider_trusted_external=True,
    )
    assert tx_loop.execution_origin == "SIMULATED_LOCAL_ENDPOINT"
    assert tx_loop.vendor_execution_verified is False
    loop_http.close()


def test_pilot_dispatch_budget_guard_cap_and_concurrency() -> None:
    guard = PilotDispatchBudgetGuard(max_dispatches=10, max_primary=10)

    def _try_reserve(idx: int) -> bool:
        try:
            guard.reserve_dispatch(invocation_id=f"inv-{idx}", purpose="SPEC_DRAFT", attempt_number=1)
            return True
        except GroqBudgetExceededError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_try_reserve, range(15)))

    assert sum(1 for r in results if r) == 10
    assert sum(1 for r in results if not r) == 5
    assert guard.used_dispatches == 10
    assert guard.remaining_dispatches == 0


def test_capabilities_endpoint_groq_readiness_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory

    monkeypatch.setattr(ResearchRuntimeFactory, "probe_retrieval_status", staticmethod(lambda: "AVAILABLE"))
    monkeypatch.setattr(ResearchRuntimeFactory, "probe_graph_status", staticmethod(lambda: "AVAILABLE"))
    monkeypatch.setattr(ResearchRuntimeFactory, "probe_grounding_status", staticmethod(lambda: "AVAILABLE"))
    monkeypatch.setenv("LLM_EXECUTION_POLICY", "external_strict")
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_LIVE_ENABLED", "true")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-20b")

    caps = get_capabilities()
    assert caps.live_generation["status"] == "AVAILABLE"
    assert caps.live_generation["readiness_state"] == "configured_unverified"
    assert caps.live_generation["configured_provider"] == "groq"
    assert caps.live_generation["configured_model"] == "openai/gpt-oss-20b"
    assert caps.live_generation["external_execution_verified"] is False
    assert caps.live_generation["fallback_policy"] == "NO_SILENT_CROSS_VENDOR_FALLBACK"
