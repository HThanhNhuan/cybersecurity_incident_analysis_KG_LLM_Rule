"""AW09-WP02A.1-R2 Scientific Provenance, Exact Identity & Boundary Unit Tests."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import threading
from unittest.mock import MagicMock, patch

import httpx
import openai
import pytest

from backend.application.integration.controlled_demo_llm_provider import ControlledDemoLLMProvider
from backend.application.integration.llm_runtime_factory import (
    LLMConfigurationConflictError,
    LLMRuntimeFactory,
)
from backend.application.research_trace.trace_models import LLMDraftTrace
from backend.detection_spec.gemini_provider import GeminiProvider
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.detection_spec.openai_provider import OpenAIResponsesProvider
from backend.detection_spec.provider_telemetry import (
    ProviderExecutionTelemetry,
    assess_httpx_transport_origin,
    assess_openai_transport_origin,
    classify_endpoint_target,
    compute_scientific_eligibility,
    normalize_external_execution_verified,
    resolve_provider_identity,
)


@pytest.fixture(autouse=True)
def _block_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    orig_connect = socket.socket.connect

    def _guarded_connect(self, address):
        host = str(address[0]) if isinstance(address, tuple) and address else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"Offline test attempted outbound network connect to {address!r}")
        return orig_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)


# ==============================================================================
# R2-01: Transport vs Verified Vendor Execution Separation
# ==============================================================================


def test_r2_01_openai_loopback_custom_and_synthetic_endpoints_ineligible() -> None:
    """OpenAI SDK against 127.0.0.1 loopback server records genuine transport WITHOUT vendor eligibility."""

    class _OpenAILoopbackHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({
                "id": "resp_loop_oai_1",
                "object": "response",
                "created_at": 1700000000,
                "status": "completed",
                "model": "gpt-4o-mini-loopback-sim",
                "output": [
                    {
                        "id": "msg_1",
                        "type": "message",
                        "status": "completed",
                        "role": "assistant",
                        "content": [
                            {
                                "type": "output_text",
                                "text": json.dumps({
                                    "title": "LoopbackOpenAI",
                                    "detection_objective": "Loopback offline simulation.",
                                    "attack_techniques": [],
                                    "log_source": {"category": "process_creation", "product": "windows", "source_evidence_ids": []},
                                    "required_fields": ["Image", "CommandLine"],
                                    "selection_conditions": [],
                                    "filters": [],
                                    "condition": "sel_ps",
                                    "rationale": "Loopback test only.",
                                    "evidence_ids": [],
                                    "limitations": [],
                                }),
                                "annotations": [],
                            }
                        ],
                    }
                ],
                "usage": {
                    "input_tokens": 15,
                    "input_tokens_details": {"cached_tokens": 0},
                    "output_tokens": 8,
                    "output_tokens_details": {"reasoning_tokens": 0},
                    "total_tokens": 23,
                },
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("x-request-id", "oai-loop-req-1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _OpenAILoopbackHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        op = OpenAIResponsesProvider(
            model="gpt-4o-mini",
            api_key="sk-loopback-sim-only-1234",
            live_enabled=True,
            base_url=f"http://127.0.0.1:{port}/v1",
            max_retries=0,
        )
        res = op.generate_with_telemetry("sys", "usr", generation_run_id="r2-oai-loop")
        assert res.output["title"] == "LoopbackOpenAI"
        t = res.telemetry
        assert t.execution_origin == "SIMULATED_LOCAL_ENDPOINT"
        assert t.transport_kind == "GENUINE_OPENAI_SDK_TRANSPORT"
        assert t.endpoint_classification == "LOCAL_LOOPBACK_ENDPOINT"
        assert t.vendor_execution_provenance == "LOCAL_SIMULATION_NOT_VENDOR"
        assert t.transport_dispatch_count == 1
        assert t.transport_response_count == 1
        assert t.actual_external_dispatch_count == 0
        assert t.external_response_count == 0
        assert t.external_execution_verified is False
        assert t.scientific_eligibility == "INELIGIBLE_LOCAL_LOOPBACK"
    finally:
        server.shutdown()
        server.server_close()

    # Custom remote HTTPS endpoint & synthetic/private endpoints stay strictly ineligible
    custom_tx = assess_httpx_transport_origin(
        injected_client=None,
        active_client=httpx.Client(),
        base_url="https://proxy.custom-llm.example.com/v1beta",
        provider_trusted_external=True,
        response_obj=httpx.Response(200, request=httpx.Request("POST", "https://proxy.custom-llm.example.com/v1beta")),
    )
    assert custom_tx.execution_origin == "CUSTOM_UNVERIFIED_ENDPOINT"
    assert custom_tx.endpoint_classification == "CUSTOM_UNVERIFIED_ENDPOINT"
    assert custom_tx.official_vendor_dispatch is False
    assert custom_tx.vendor_execution_verified is False
    assert compute_scientific_eligibility(
        execution_origin=custom_tx.execution_origin,
        execution_status="SUCCEEDED",
        trusted_external=True,
        external_execution_verified=False,
        endpoint_classification=custom_tx.endpoint_classification,
    ) == "INELIGIBLE_CUSTOM_ENDPOINT"

    # Client or response class identity alone never proves external vendor execution
    mock_tx = httpx.Client(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "responseId": "resp-real-cls-only",
                    "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"title": "MockRealResp"}'}]}}],
                },
            )
        )
    )
    gp_real_resp_on_mock_tx = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="AIzaMockOnly1234",
        live_enabled=True,
        client=mock_tx,  # default official base_url, real httpx.Client, real httpx.Response, BUT MockTransport
    )
    res_mock_cls = gp_real_resp_on_mock_tx.generate_with_telemetry("s", "u")
    assert res_mock_cls.telemetry.execution_origin == "MOCKED_EXTERNAL_TRANSPORT"
    assert res_mock_cls.telemetry.external_execution_verified is False
    assert res_mock_cls.telemetry.actual_external_dispatch_count == 0
    assert res_mock_cls.telemetry.transport_dispatch_count == 0

    # Synthetic / private IP / HTTP endpoints fail endpoint verification even with real SDK objects
    assert classify_endpoint_target(provider_vendor="openai", base_url="http://10.0.0.5:8080/v1").endpoint_classification == "SYNTHETIC_OR_INVALID_ENDPOINT"
    assert classify_endpoint_target(provider_vendor="gemini", base_url="https://mock.gemini.invalid/v1beta").endpoint_classification == "SYNTHETIC_OR_INVALID_ENDPOINT"
    assert classify_endpoint_target(provider_vendor="gemini", base_url=None).endpoint_classification == "OFFICIAL_VENDOR_ENDPOINT"
    assert classify_endpoint_target(provider_vendor="openai", base_url=None).endpoint_classification == "OFFICIAL_VENDOR_ENDPOINT"


# ==============================================================================
# R2-02: Exact Class Object Identity & Spoofing Negative Controls
# ==============================================================================


def test_r2_02_exact_class_identity_blocks_module_name_and_subclass_spoofing() -> None:
    # 1. Exact module + class name spoofing
    SpoofedGemini = type(
        "GeminiProvider",
        (),
        {
            "__module__": "backend.detection_spec.gemini_provider",
            "model": "gemini-2.5-flash",
            "live_enabled": True,
            "generate": lambda self, s, u, response_schema=None: {"title": "spoof"},
        },
    )
    SpoofedOpenAI = type(
        "OpenAIResponsesProvider",
        (),
        {
            "__module__": "backend.detection_spec.openai_provider",
            "model": "gpt-4o",
            "live_enabled": True,
            "generate": lambda self, s, u, response_schema=None: {"title": "spoof"},
        },
    )

    # 2. Subclasses inheriting directly from genuine external/controlled classes
    class SubGemini(GeminiProvider):
        pass

    class SubOpenAI(OpenAIResponsesProvider):
        pass

    class SubControlled(ControlledDemoLLMProvider):
        pass

    for fake_cls in (SpoofedGemini, SpoofedOpenAI):
        inst = fake_cls()
        ident = resolve_provider_identity(inst)
        assert ident.provider_mode == "UNKNOWN_UNVERIFIED_PROVIDER"
        assert ident.trusted_external is False
        assert ident.spoof_detected is True
        assert ident.identity_source == "SPOOFED_CLASS_IDENTITY_MISMATCH"

    sub_gem = SubGemini(model="gemini-2.5-flash", api_key="AIzaTest1234", live_enabled=True, client=MagicMock())
    sub_oai = SubOpenAI(model="gpt-4o", api_key="sk-test", live_enabled=True, client=MagicMock())
    sub_ctrl = SubControlled()

    for sub in (sub_gem, sub_oai, sub_ctrl):
        ident = resolve_provider_identity(sub)
        assert ident.provider_mode == "UNKNOWN_UNVERIFIED_PROVIDER"
        assert ident.trusted_external is False

    # Inherited generate_with_telemetry on subclass must NOT claim external verification or trust
    mock_resp = MagicMock(status_code=200, headers={"x-goog-request-id": "sub-1"})
    mock_resp.json.return_value = {
        "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"title": "sub"}'}]}}]
    }
    sub_gem._client.post.return_value = mock_resp
    sub_res = sub_gem.generate_with_telemetry("s", "u")
    assert sub_res.telemetry.provider_mode == "UNKNOWN_UNVERIFIED_PROVIDER"
    assert sub_res.telemetry.provider_trusted_external is False
    assert sub_res.telemetry.external_execution_verified is False

    # Factory override & workflow injection reject spoofs even under 'auto' policy
    for spoof_inst in (SpoofedGemini(), SpoofedOpenAI()):
        with patch.dict(os.environ, {"LLM_EXECUTION_POLICY": "auto"}, clear=True):
            with pytest.raises(LLMConfigurationConflictError) as exc1:
                LLMRuntimeFactory.get_llm_provider(test_provider_override=spoof_inst)
            assert exc1.value.error_code == "SPOOFED_PROVIDER_IDENTITY_REJECTED"

            with pytest.raises(LLMConfigurationConflictError) as exc2:
                LLMRuntimeFactory.validate_direct_provider_injection(spoof_inst)
            assert exc2.value.error_code == "SPOOFED_PROVIDER_IDENTITY_REJECTED"


def test_r2_02_direct_injection_and_override_enforce_vendor_model_live_and_conflicts() -> None:
    gem_ok = GeminiProvider(model="gemini-2.5-flash", api_key="AIzaKey123", live_enabled=True)
    oai_ok = OpenAIResponsesProvider(model="gpt-4o-mini", api_key="sk-key123", live_enabled=True)

    # 1. Mismatched vendor under external_strict
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "openai",
            "OPENAI_LIVE_ENABLED": "true",
            "OPENAI_MODEL": "gpt-4o-mini",
        },
        clear=True,
    ):
        with pytest.raises(LLMConfigurationConflictError) as exc:
            LLMRuntimeFactory.validate_direct_provider_injection(gem_ok)
        assert exc.value.error_code == "PROVIDER_VENDOR_MISMATCH"

    # 2. Configured model mismatch under external_strict
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "gemini",
            "GEMINI_LIVE_ENABLED": "true",
            "GEMINI_MODEL": "gemini-2.5-pro",
        },
        clear=True,
    ):
        with pytest.raises(LLMConfigurationConflictError) as exc:
            LLMRuntimeFactory.get_llm_provider(test_provider_override=gem_ok)
        assert exc.value.error_code == "CONFIGURED_MODEL_MISMATCH"

    # 3. Live disabled state on instance or env under external_strict
    gem_off = GeminiProvider(model="gemini-2.5-flash", api_key="AIzaKey123", live_enabled=False)
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "gemini",
            "GEMINI_LIVE_ENABLED": "true",
            "GEMINI_MODEL": "gemini-2.5-flash",
        },
        clear=True,
    ):
        with pytest.raises(LLMConfigurationConflictError) as exc:
            LLMRuntimeFactory.validate_direct_provider_injection(gem_off)
        assert exc.value.error_code == "GEMINI_LIVE_DISABLED"

        # Matching vendor + model + live_enabled succeeds cleanly
        assert LLMRuntimeFactory.validate_direct_provider_injection(gem_ok).provider_vendor == "gemini"
        assert LLMRuntimeFactory.get_llm_provider(test_provider_override=gem_ok) is gem_ok

    # 4. Conflicting env flags fail even with legitimate FakeLLMProvider under auto
    with patch.dict(
        os.environ,
        {"LLM_EXECUTION_POLICY": "auto", "LLM_PROVIDER": "openai", "GEMINI_LIVE_ENABLED": "true"},
        clear=True,
    ):
        with pytest.raises(LLMConfigurationConflictError) as exc:
            LLMRuntimeFactory.get_llm_provider(test_provider_override=FakeLLMProvider())
        assert exc.value.error_code == "CONFLICTING_LLM_PROVIDER_FLAGS"

    # 5. OpenAI active live flag rejects Gemini override under auto; FakeLLMProvider remains allowed under clean auto
    with patch.dict(
        os.environ,
        {"LLM_EXECUTION_POLICY": "auto", "LLM_PROVIDER": "openai", "OPENAI_LIVE_ENABLED": "true"},
        clear=True,
    ):
        with pytest.raises(LLMConfigurationConflictError) as exc:
            LLMRuntimeFactory.validate_direct_provider_injection(gem_ok)
        assert exc.value.error_code == "PROVIDER_VENDOR_MISMATCH"
        assert LLMRuntimeFactory.validate_direct_provider_injection(oai_ok).provider_vendor == "openai"


# ==============================================================================
# R2-03: Preserve Missing, Null, False, True & Fail-Closed Invalid Provenance
# ==============================================================================


def test_r2_03_missing_null_false_true_and_invalid_provenance_semantics() -> None:
    valid_supporting_tel = {
        "provider_mode": "EXTERNAL_LIVE_PROVIDER",
        "provider_trusted_external": True,
        "execution_origin": "ACTUAL_EXTERNAL_TRANSPORT",
        "endpoint_classification": "OFFICIAL_VENDOR_ENDPOINT",
        "execution_status": "SUCCEEDED",
        "actual_external_dispatch_count": 1,
        "external_response_count": 1,
    }
    contradictory_mock_tel = {
        **valid_supporting_tel,
        "execution_origin": "MOCKED_EXTERNAL_TRANSPORT",
        "actual_external_dispatch_count": 0,
        "external_response_count": 0,
    }

    assert normalize_external_execution_verified(None, present=False, telemetry=valid_supporting_tel) is None
    assert normalize_external_execution_verified(None, present=True, telemetry=valid_supporting_tel) is None
    assert normalize_external_execution_verified(False, present=True, telemetry=valid_supporting_tel) is False
    assert normalize_external_execution_verified(True, present=True, telemetry=valid_supporting_tel) is True
    assert normalize_external_execution_verified(True, present=True, telemetry=contradictory_mock_tel) is False
    assert normalize_external_execution_verified(True, present=True, telemetry=None) is False

    for invalid_val in ("true", "false", "1", "0", 1, 0, ["true"], {"verified": True}):
        assert normalize_external_execution_verified(
            invalid_val, present=True, telemetry=valid_supporting_tel
        ) is False
        trace_obj = LLMDraftTrace(external_execution_verified=invalid_val)
        assert trace_obj.external_execution_verified is False

    # ProviderExecutionTelemetry model invariant refuses unsupported True even if directly passed
    corrupted = ProviderExecutionTelemetry(
        invocation_id="inv-corrupt-1",
        provider_class="GeminiProvider",
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        provider_trusted_external=True,
        execution_origin="SIMULATED_LOCAL_ENDPOINT",
        endpoint_classification="LOCAL_LOOPBACK_ENDPOINT",
        execution_status="SUCCEEDED",
        external_execution_verified=True,
        request_fingerprint_sha256="a" * 64,
        actual_external_dispatch_count=0,
        external_response_count=0,
        started_at_utc="2026-01-01T00:00:00Z",
        completed_at_utc="2026-01-01T00:00:01Z",
    )
    assert corrupted.external_execution_verified is False
