"""AW09-WP02A.1-R1 Offline Unit Tests & Negative Controls (R1-01, R1-02, R1-04, R1-05).

Executes 100% offline with a global non-localhost socket blocker. Any loopback HTTP
fixture simulating real HTTPX transport is explicitly labeled SIMULATED and bound to 127.0.0.1.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import threading
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import httpx
import openai
from pydantic import BaseModel
import pytest

from backend.application.integration.controlled_demo_llm_provider import ControlledDemoLLMProvider
from backend.application.integration.llm_runtime_factory import (
    LLMConfigurationConflictError,
    LLMRuntimeFactory,
)
from backend.detection_spec.gemini_provider import GeminiProvider
from backend.detection_spec.llm_provider import FakeLLMProvider, invoke_provider_with_telemetry
from backend.detection_spec.openai_provider import OpenAIResponsesProvider
from backend.detection_spec.provider_telemetry import resolve_provider_identity


@pytest.fixture(autouse=True)
def _block_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject any non-localhost TCP connection to guarantee zero external traffic."""
    orig_connect = socket.socket.connect

    def _guarded_connect(self, address):
        host = str(address[0]) if isinstance(address, tuple) and address else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"Offline test attempted outbound network connect to {address!r}")
        return orig_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)


# ==============================================================================
# R1-01: Provider Identity & Policy Negative Controls
# ==============================================================================


class GeminiSpoofProvider:
    """Negative control class whose name deliberately contains 'Gemini' without being GeminiProvider."""

    model = "gemini-spoof-v1"

    def generate(self, system_prompt: str, user_prompt: str, response_schema=None):
        return {"title": "spoofed"}


class CustomOpenAIAdapter:
    """Negative control class whose name deliberately contains 'OpenAI'."""

    model = "gpt-spoof"

    def generate(self, system_prompt: str, user_prompt: str, response_schema=None):
        return {"title": "spoofed"}


class CompletelyUnknownProvider:
    """Anonymous custom provider with no vendor keywords."""

    def generate(self, system_prompt: str, user_prompt: str, response_schema=None):
        return {"title": "unknown"}


def test_r1_01_unknown_and_spoofed_providers_never_classify_as_external() -> None:
    for spoof in (GeminiSpoofProvider(), CustomOpenAIAdapter(), CompletelyUnknownProvider()):
        ident = resolve_provider_identity(spoof)
        assert ident.provider_mode == "UNKNOWN_UNVERIFIED_PROVIDER"
        assert ident.provider_vendor is None
        assert ident.trusted_external is False
        assert ident.identity_source == "UNVERIFIED_UNKNOWN"
        assert ident.default_execution_origin == "UNKNOWN_UNVERIFIED"

    # Authentic external classes stay trusted via explicit allowlist
    with patch.dict(os.environ, {}, clear=True):
        gem_ident = resolve_provider_identity(GeminiProvider(model="m", api_key="k", live_enabled=False))
        oai_ident = resolve_provider_identity(OpenAIResponsesProvider(model="m", api_key="k", live_enabled=False))
    assert gem_ident.trusted_external is True
    assert gem_ident.provider_vendor == "gemini"
    assert oai_ident.trusted_external is True
    assert oai_ident.provider_vendor == "openai"


def test_r1_01_strict_policies_reject_overrides_and_direct_injections() -> None:
    disallowed_for_external_strict = [
        ControlledDemoLLMProvider(),
        FakeLLMProvider(canned_response={"title": "x"}),
        GeminiSpoofProvider(),
        CustomOpenAIAdapter(),
        CompletelyUnknownProvider(),
        MagicMock(),
    ]
    with patch.dict(os.environ, {"LLM_EXECUTION_POLICY": "external_strict"}, clear=True):
        for prov in disallowed_for_external_strict:
            with pytest.raises(LLMConfigurationConflictError) as ov_exc:
                LLMRuntimeFactory.get_llm_provider(test_provider_override=prov)
            assert ov_exc.value.telemetry is not None
            assert ov_exc.value.telemetry.execution_origin == "PRE_DISPATCH_CONFIG_ERROR"
            assert ov_exc.value.telemetry.actual_external_dispatch_count == 0

            with pytest.raises(LLMConfigurationConflictError) as dir_exc:
                LLMRuntimeFactory.validate_direct_provider_injection(prov)
            assert dir_exc.value.telemetry is not None
            assert dir_exc.value.telemetry.attempt_count == 0

        # Conflicting CONTROLLED_LLM_ENABLED=true fails even with authentic GeminiProvider direct injection
        with patch.dict(
            os.environ,
            {"LLM_EXECUTION_POLICY": "external_strict", "CONTROLLED_LLM_ENABLED": "true"},
            clear=True,
        ):
            with pytest.raises(LLMConfigurationConflictError):
                LLMRuntimeFactory.validate_direct_provider_injection(
                    GeminiProvider(model="m", api_key="k", live_enabled=True)
                )

    # controlled_only rejects external providers AND unknown providers
    with patch.dict(os.environ, {"LLM_EXECUTION_POLICY": "controlled_only"}, clear=True):
        ext = GeminiProvider(model="m", api_key="k", live_enabled=False)
        with pytest.raises(LLMConfigurationConflictError):
            LLMRuntimeFactory.get_llm_provider(test_provider_override=ext)
        with pytest.raises(LLMConfigurationConflictError):
            LLMRuntimeFactory.validate_direct_provider_injection(ext)
        with pytest.raises(LLMConfigurationConflictError):
            LLMRuntimeFactory.validate_direct_provider_injection(CompletelyUnknownProvider())
        # ControlledDemoLLMProvider succeeds
        assert LLMRuntimeFactory.validate_direct_provider_injection(ControlledDemoLLMProvider()).provider_vendor == "controlled"


# ==============================================================================
# R1-02 & R1-04: Execution Origin Separation & Simulated Actual Transport
# ==============================================================================


def test_r1_02_execution_origin_matrix_and_fail_closed_unknown() -> None:
    # 1. Unknown provider via wrapper -> UNKNOWN_UNVERIFIED, None external dispatches, INELIGIBLE_UNKNOWN_ORIGIN
    res_unk = invoke_provider_with_telemetry(
        CompletelyUnknownProvider(),
        system_prompt="s",
        user_prompt="u",
        generation_run_id="run-unk",
    )
    assert res_unk.telemetry.provider_mode == "UNKNOWN_UNVERIFIED_PROVIDER"
    assert res_unk.telemetry.execution_origin == "UNKNOWN_UNVERIFIED"
    assert res_unk.telemetry.scientific_eligibility == "INELIGIBLE_UNKNOWN_ORIGIN"
    assert res_unk.telemetry.external_execution_verified is False
    assert res_unk.telemetry.actual_external_dispatch_count is None
    assert res_unk.telemetry.external_response_count is None

    # 2. Fake provider -> FAKE_TEST_PROVIDER, 0 external dispatches
    res_fake = invoke_provider_with_telemetry(
        FakeLLMProvider(canned_response={"title": "ok"}),
        system_prompt="s",
        user_prompt="u",
    )
    assert res_fake.telemetry.execution_origin == "FAKE_TEST_PROVIDER"
    assert res_fake.telemetry.scientific_eligibility == "INELIGIBLE_FAKE_TEST"
    assert res_fake.telemetry.actual_external_dispatch_count == 0
    assert res_fake.telemetry.external_execution_verified is False

    # 3. httpx.MockTransport injected into GeminiProvider -> MOCKED_EXTERNAL_TRANSPORT
    def _mock_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "modelVersion": "gemini-mock-transport",
                "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"title": "MockTx"}'}]}}],
            },
        )

    mock_tx_client = httpx.Client(transport=httpx.MockTransport(_mock_handler))
    gp_tx = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="AIzaOfflineMockTx123456",
        live_enabled=True,
        client=mock_tx_client,
    )
    res_mtx = gp_tx.generate_with_telemetry("s", "u")
    assert res_mtx.telemetry.provider_class == "GeminiProvider"
    assert res_mtx.telemetry.provider_mode == "EXTERNAL_LIVE_PROVIDER"
    assert res_mtx.telemetry.execution_origin == "MOCKED_EXTERNAL_TRANSPORT"
    assert res_mtx.telemetry.external_execution_verified is False
    assert res_mtx.telemetry.actual_external_dispatch_count == 0
    assert res_mtx.telemetry.external_response_count == 0
    assert res_mtx.telemetry.scientific_eligibility == "INELIGIBLE_MOCKED_TRANSPORT"


def test_r1_02_simulated_actual_httpx_loopback_transport_classification() -> None:
    """R2-01: Local 127.0.0.1 loopback server exercises genuine HTTPX transport WITHOUT vendor eligibility."""

    class _LoopbackHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({
                "responseId": "sim-loopback-resp-1",
                "modelVersion": "simulated-gemini-loopback-1",
                "usageMetadata": {"promptTokenCount": 21, "candidatesTokenCount": 9, "totalTokenCount": 30},
                "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"title": "LoopbackSim"}'}]}}],
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("x-goog-request-id", "sim-req-loop-1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _LoopbackHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        gp_sim = GeminiProvider(
            model="gemini-2.5-flash",
            api_key="AIzaSimulatedLoopbackKeyOnly1234",
            live_enabled=True,
            base_url=f"http://127.0.0.1:{port}",
            client=None,  # Uses genuine internal httpx.Client + httpx.HTTPTransport against localhost loopback
        )
        res = gp_sim.generate_with_telemetry("sys-sim", "usr-sim", generation_run_id="sim-loopback-run")
        assert res.telemetry.execution_origin == "SIMULATED_LOCAL_ENDPOINT"
        assert res.telemetry.transport_kind == "GENUINE_HTTPX_TRANSPORT"
        assert res.telemetry.endpoint_classification == "LOCAL_LOOPBACK_ENDPOINT"
        assert res.telemetry.vendor_execution_provenance == "LOCAL_SIMULATION_NOT_VENDOR"
        assert res.telemetry.transport_dispatch_count == 1
        assert res.telemetry.transport_response_count == 1
        assert res.telemetry.external_execution_verified is False
        assert res.telemetry.actual_external_dispatch_count == 0
        assert res.telemetry.external_response_count == 0
        assert res.telemetry.scientific_eligibility == "INELIGIBLE_LOCAL_LOOPBACK"
        assert res.telemetry.runtime_model == "simulated-gemini-loopback-1"
    finally:
        server.shutdown()
        server.server_close()


def test_r1_04_independent_request_fingerprint_verification_gemini_and_openai() -> None:
    """Independently reconstruct canonical effective request SHA-256 without importing production helper."""
    # 1. Gemini capture & independent hash reconstruction
    captured_gemini: Dict[str, Any] = {}

    def _capture_post(url, headers=None, json=None, timeout=None):
        captured_gemini["url"] = url
        captured_gemini["payload"] = json
        resp = MagicMock(status_code=200, headers={})
        resp.json.return_value = {
            "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"title": "FP_G"}'}]}}]
        }
        return resp

    mock_g_client = MagicMock()
    mock_g_client.post.side_effect = _capture_post
    schema_obj = {"type": "object", "properties": {"title": {"type": "string"}}}
    gp = GeminiProvider(
        model="gemini-2.5-pro",
        api_key="AIzaDoNotHashThisSecretKey999",
        live_enabled=True,
        client=mock_g_client,
        temperature=0.35,
        max_output_tokens=1536,
    )
    res_g = gp.generate_with_telemetry("sys_fp_g", "usr_fp_g", response_schema=schema_obj)

    p = captured_gemini["payload"]
    independent_g_payload = {
        "provider_vendor": "gemini",
        "requested_model": "gemini-2.5-pro",
        "invocation_purpose": "SPEC_DRAFT",
        "system_prompt": p["system_instruction"]["parts"][0]["text"],
        "user_prompt": p["contents"][0]["parts"][0]["text"],
        "response_schema": schema_obj,
        "temperature": p["generationConfig"]["temperature"],
        "max_output_tokens": p["generationConfig"]["maxOutputTokens"],
    }
    independent_g_hash = hashlib.sha256(
        json.dumps(independent_g_payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    assert res_g.telemetry.request_fingerprint_sha256 == independent_g_hash
    assert res_g.telemetry.fingerprint_scope == "CANONICAL_EFFECTIVE_REQUEST_PARAMETERS"

    # 2. OpenAI capture & independent hash reconstruction over effective text_format schema
    class _CustomSchema(BaseModel):
        title: str

    captured_oai: Dict[str, Any] = {}

    def _capture_parse(**kwargs):
        captured_oai["kwargs"] = kwargs
        return MagicMock(id="r_fp", status="completed", usage=None, output_parsed={"title": "FP_O"})

    mock_o_client = MagicMock()
    mock_o_client.responses.parse.side_effect = _capture_parse
    op = OpenAIResponsesProvider(
        model="gpt-4o-mini",
        api_key="sk-do-not-hash-secret",
        live_enabled=True,
        client=mock_o_client,
        max_output_tokens=2048,
    )
    res_o = op.generate_with_telemetry("sys_fp_o", "usr_fp_o", response_schema=_CustomSchema)

    okw = captured_oai["kwargs"]
    independent_o_payload = {
        "provider_vendor": "openai",
        "requested_model": okw["model"],
        "invocation_purpose": "SPEC_DRAFT",
        "system_prompt": okw["instructions"],
        "user_prompt": okw["input"],
        "response_schema": okw["text_format"].model_json_schema(),
        "temperature": None,
        "max_output_tokens": okw["max_output_tokens"],
    }
    independent_o_hash = hashlib.sha256(
        json.dumps(independent_o_payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    assert res_o.telemetry.request_fingerprint_sha256 == independent_o_hash


# ==============================================================================
# R1-05: Exception Isolation, Reused Exception Negative Control, Redaction
# ==============================================================================


def test_r1_05_reused_exception_instance_and_concurrent_failure_isolation() -> None:
    """Same exception instance reused sequentially or across threads must never reuse stale telemetry."""
    shared_exc = ValueError("Failure with secret AIzaReusedExceptionSecret12345 and ya29.secret_oauth_tok")
    fake = FakeLLMProvider(raise_exception=shared_exc)

    with pytest.raises(ValueError) as exc1:
        invoke_provider_with_telemetry(
            fake,
            system_prompt="s1",
            user_prompt="u1",
            generation_run_id="run-seq-1",
            invocation_id="inv-seq-1",
        )
    t1 = exc1.value.telemetry
    assert t1.invocation_id == "inv-seq-1"
    assert t1.generation_run_id == "run-seq-1"
    assert "AIzaReusedExceptionSecret" not in (t1.sanitized_error_message or "")
    assert "ya29.secret_oauth_tok" not in (t1.sanitized_error_message or "")

    # Second call raises THE EXACT SAME shared_exc object
    with pytest.raises(ValueError) as exc2:
        invoke_provider_with_telemetry(
            fake,
            system_prompt="s2",
            user_prompt="u2",
            generation_run_id="run-seq-2",
            invocation_id="inv-seq-2",
        )
    t2 = exc2.value.telemetry
    assert t2.invocation_id == "inv-seq-2"
    assert t2.generation_run_id == "run-seq-2"
    assert t2.request_fingerprint_sha256 != t1.request_fingerprint_sha256

    # Concurrent failures across 8 threads sharing one GeminiProvider with transient+auth failures
    mock_client = MagicMock()

    def _failing_post(url, headers=None, json=None, timeout=None):
        user_txt = json["contents"][0]["parts"][0]["text"]
        idx = user_txt.split("::")[-1]
        return MagicMock(
            status_code=401,
            text=f"Auth failed for worker {idx} with Bearer sk-concurrent-{idx}-secret",
            headers={"x-goog-request-id": f"err-req-{idx}"},
        )

    mock_client.post.side_effect = _failing_post
    gp = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="AIzaConcurrentFailKey1234567890",
        live_enabled=True,
        client=mock_client,
    )

    def _fail_worker(i: int):
        try:
            gp.generate_with_telemetry("sys", f"fail::{i}", generation_run_id=f"c-run-{i}")
        except Exception as exc:
            return i, exc.telemetry

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_fail_worker, range(8)))

    seen = set()
    for i, tel in outcomes:
        assert tel.generation_run_id == f"c-run-{i}"
        assert tel.provider_request_id == f"err-req-{i}"
        assert tel.attempt_count == 1
        assert tel.actual_external_dispatch_count == 0
        assert tel.execution_origin == "MOCKED_EXTERNAL_TRANSPORT"
        assert tel.external_execution_verified is False
        assert f"sk-concurrent-{i}-secret" not in (tel.sanitized_error_message or "")
        assert "AIzaConcurrentFailKey" not in (tel.sanitized_error_message or "")
        assert tel.invocation_id not in seen
        seen.add(tel.invocation_id)
