"""AW09-WP02A.4-B1-R1 Targeted Correction Tests (B1-F01 through B1-F06)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import MagicMock

import httpx
import openai
from openai.types.chat import ChatCompletion, ChatCompletionMessage
from openai.types.chat.chat_completion import Choice
from openai.types.completion_usage import CompletionUsage
import pytest

from backend.application.integration.grounding_contract_adapter import GroundingContractAdapter
from backend.application.integration.llm_runtime_factory import (
    LLMConfigurationConflictError,
    LLMRuntimeFactory,
)
from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
from backend.detection_spec.gemini_provider import GeminiProvider
from backend.detection_spec.groq_provider import (
    GroqBudgetExceededError,
    GroqBudgetGuardMissingError,
    GroqProvider,
    GroqServerError,
    GroqTimeoutError,
    PilotExecutionContext,
    SharedPilotBudgetGuard,
)
from backend.detection_spec.openai_provider import OpenAIResponsesProvider
from backend.detection_spec.provider_telemetry import (
    ProviderExecutionTelemetry,
    assess_groq_transport_origin,
)
from backend.tickets.observable_extractor import ObservableExtractor
from backend.tickets.observable_normalizer import ObservableNormalizer


def _valid_draft_json() -> str:
    return json.dumps(
        {
            "title": "Test Rule",
            "detection_objective": "Detect PowerShell.",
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
                    "rationale": "Grounded.",
                }
            ],
            "filters": [],
            "condition": "sel_1",
            "rationale": "Test.",
            "evidence_ids": ["EV-01"],
            "model_confidence": 0.9,
            "limitations": [],
        }
    )


def _start_loopback_server(handler_cls: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, t


def test_b1_f01_actual_transport_boundary_accounting_and_failures() -> None:
    # 1. Pre-transport SDK failure -> 0 actual transport dispatches
    mock_sdk_pre = MagicMock(spec=openai.OpenAI)
    mock_sdk_pre.max_retries = 0
    mock_sdk_pre.chat.completions.create.side_effect = openai.APIConnectionError(
        request=httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    )
    p_pre = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_test_1234567890",
        live_enabled=True,
        max_retries=0,
        client=mock_sdk_pre,
    )
    with pytest.raises(GroqServerError) as e_pre:
        p_pre.generate_with_telemetry("sys", "usr")
    assert e_pre.value.telemetry.sdk_invocation_count == 1
    assert e_pre.value.telemetry.transport_dispatch_count == 0
    assert e_pre.value.telemetry.actual_external_dispatch_count == 0
    assert e_pre.value.telemetry.http_response_received is False
    assert e_pre.value.telemetry.external_execution_verified is False

    # 2. Real ChatCompletion constructed offline without HTTP execution -> 0 transport dispatches
    offline_cc = ChatCompletion(
        id="chatcmpl-offline-fake",
        choices=[
            Choice(
                finish_reason="stop",
                index=0,
                message=ChatCompletionMessage(content=_valid_draft_json(), role="assistant"),
            )
        ],
        created=1700000000,
        model="openai/gpt-oss-20b",
        object="chat.completion",
        usage=CompletionUsage(completion_tokens=10, prompt_tokens=10, total_tokens=20),
    )
    mock_sdk_fab = MagicMock(spec=openai.OpenAI)
    mock_sdk_fab.max_retries = 0
    mock_sdk_fab.chat.completions.create.return_value = offline_cc
    p_fab = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_test_1234567890",
        live_enabled=True,
        client=mock_sdk_fab,
    )
    res_fab = p_fab.generate_with_telemetry("sys", "usr")
    assert res_fab.telemetry.sdk_invocation_count == 1
    assert res_fab.telemetry.transport_dispatch_count == 0
    assert res_fab.telemetry.http_response_received is False
    assert res_fab.telemetry.external_execution_verified is False

    # 3. Real loopback HTTP server (200 OK, 500, and Timeout) via genuine httpx.Client
    mode_holder = {"mode": "ok", "hits": 0}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            mode_holder["hits"] += 1
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if mode_holder["mode"] == "timeout":
                time.sleep(0.35)
                return
            if mode_holder["mode"] == "error500":
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": {"message": "server error"}}')
                return
            body = json.dumps(
                {
                    "id": "chatcmpl-loopback-1",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "openai/gpt-oss-20b",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": _valid_draft_json()},
                        }
                    ],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("x-request-id", "req-loopback-1")
            self.end_headers()
            self.wfile.write(body)

    srv, _ = _start_loopback_server(_Handler)
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}/v1"
        p_ok = GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            base_url=base,
            max_retries=1,
            sleep_fn=lambda _s: None,
        )
        res_ok = p_ok.generate_with_telemetry("sys", "usr")
        assert res_ok.telemetry.transport_dispatch_count == 1
        assert res_ok.telemetry.transport_response_count == 1
        assert res_ok.telemetry.http_response_received is True
        assert res_ok.telemetry.parsed_response_ok is True
        assert res_ok.telemetry.actual_external_dispatch_count == 0
        assert res_ok.telemetry.external_execution_verified is False

        mode_holder["mode"] = "error500"
        with pytest.raises(GroqServerError) as e_500:
            p_ok.generate_with_telemetry("sys", "usr")
        assert e_500.value.telemetry.transport_dispatch_count == 2
        assert e_500.value.telemetry.http_response_received is True
        assert e_500.value.telemetry.parsed_response_ok is False
        assert e_500.value.telemetry.external_execution_verified is False

        mode_holder["mode"] = "timeout"
        fast_http = httpx.Client(timeout=0.1, trust_env=False, follow_redirects=False)
        fast_sdk = openai.OpenAI(
            api_key="gsk_test_1234567890",
            base_url=base,
            http_client=fast_http,
            timeout=0.1,
            max_retries=0,
        )
        p_to = GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            base_url=base,
            client=fast_sdk,
            http_client=fast_http,
            max_retries=1,
            sleep_fn=lambda _s: None,
        )
        try:
            with pytest.raises(GroqTimeoutError) as e_to:
                p_to.generate_with_telemetry("sys", "usr")
            assert e_to.value.telemetry.transport_dispatch_count == 2
            assert e_to.value.telemetry.http_response_received is False
            assert e_to.value.telemetry.parsed_response_ok is False
            assert e_to.value.telemetry.external_execution_verified is False
        finally:
            fast_http.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_b1_f02_mandatory_shared_pilot_budget_across_instances_and_paths() -> None:
    # 1. pilot_mode=True without guard fails closed
    p_noguard = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_test_1234567890",
        live_enabled=True,
        pilot_mode=True,
    )
    with pytest.raises(GroqBudgetGuardMissingError):
        p_noguard.generate_with_telemetry("sys", "usr")

    # 2. Shared PilotExecutionContext across multiple provider instances & primary/repair/retry
    hits = {"count": 0, "fail_next": False}

    class _BudgetHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            hits["count"] += 1
            _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if hits["fail_next"]:
                hits["fail_next"] = False
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"{}")
                return
            body = json.dumps(
                {
                    "id": f"chatcmpl-{hits['count']}",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "openai/gpt-oss-20b",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": _valid_draft_json()},
                        }
                    ],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    srv, _ = _start_loopback_server(_BudgetHandler)
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}/v1"
        ctx = PilotExecutionContext(
            pilot_id="test-pilot",
            budget_guard=SharedPilotBudgetGuard(max_dispatches=10, max_primary=6, max_repair=2, max_retry=2),
        )
        # 5 primary calls across 2 reconstructed provider instances + 1 failing-then-retried primary (1 primary + 1 retry) + 2 repairs = 9; + 1 more retry = 10; 11th blocked!
        p1 = GroqProvider(model="openai/gpt-oss-20b", api_key="gsk_t_1234567890", live_enabled=True, base_url=base, pilot_context=ctx, sleep_fn=lambda _s: None)
        for i in range(5):
            p1.generate_with_telemetry("sys", f"usr-{i}", invocation_purpose="SPEC_DRAFT")

        # Reconstruct provider with same PilotExecutionContext (must NOT reset budget)
        p2 = GroqProvider(model="openai/gpt-oss-20b", api_key="gsk_t_1234567890", live_enabled=True, base_url=base, pilot_context=ctx, sleep_fn=lambda _s: None)
        hits["fail_next"] = True
        p2.generate_with_telemetry("sys", "usr-retry-1", invocation_purpose="SPEC_DRAFT")  # +1 primary, +1 retry => total 7
        p2.generate_with_telemetry("sys", "usr-repair-1", invocation_purpose="SPEC_REPAIR")  # +1 repair => total 8
        p2.generate_with_telemetry("sys", "usr-repair-2", invocation_purpose="SPEC_REPAIR")  # +1 repair => total 9
        # 7th primary must be rejected by max_primary=6!
        with pytest.raises(GroqBudgetExceededError):
            p2.generate_with_telemetry("sys", "usr-primary-7", invocation_purpose="SPEC_DRAFT")
        assert hits["count"] == 9  # Never reached transport!
    finally:
        srv.shutdown()
        srv.server_close()


def test_b1_f03_strict_provider_injection_parity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_EXECUTION_POLICY", "external_strict")
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.setenv("GROQ_LIVE_ENABLED", "true")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-20b")
    monkeypatch.delenv("GEMINI_LIVE_ENABLED", raising=False)
    monkeypatch.delenv("OPENAI_LIVE_ENABLED", raising=False)

    # Active vendor mismatch when only GROQ_LIVE_ENABLED is true
    gem = GeminiProvider(model="gemini-2.5-flash", api_key="AIza_test_1234567890", live_enabled=True)
    with pytest.raises(LLMConfigurationConflictError) as e_vm:
        LLMRuntimeFactory.validate_direct_provider_injection(gem)
    assert e_vm.value.error_code == "PROVIDER_VENDOR_MISMATCH"

    # Explicit LLM_PROVIDER=groq mismatch
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    oai = OpenAIResponsesProvider(model="gpt-4o", api_key="sk-test-1234567890", live_enabled=True)
    with pytest.raises(LLMConfigurationConflictError):
        LLMRuntimeFactory.get_llm_provider(test_provider_override=oai)

    # Disabled Groq instance rejected
    groq_dis = GroqProvider(model="openai/gpt-oss-20b", api_key="gsk_test_1234567890", live_enabled=False)
    with pytest.raises(LLMConfigurationConflictError) as e_dis:
        LLMRuntimeFactory.validate_direct_provider_injection(groq_dis)
    assert e_dis.value.error_code == "GROQ_LIVE_DISABLED"

    # Missing pinned model rejected
    groq_nomodel = GroqProvider(model="", api_key="gsk_test_1234567890", live_enabled=True)
    with pytest.raises(LLMConfigurationConflictError) as e_nm:
        LLMRuntimeFactory.validate_direct_provider_injection(groq_nomodel)
    assert e_nm.value.error_code == "GROQ_MODEL_MISSING"

    # Configured model mismatch rejected
    groq_mismatch = GroqProvider(model="llama-3.3-70b-versatile", api_key="gsk_test_1234567890", live_enabled=True)
    with pytest.raises(LLMConfigurationConflictError) as e_mm:
        LLMRuntimeFactory.validate_direct_provider_injection(groq_mismatch)
    assert e_mm.value.error_code == "CONFIGURED_MODEL_MISMATCH"

    # Valid matching GroqProvider accepted
    groq_ok = GroqProvider(model="openai/gpt-oss-20b", api_key="gsk_test_1234567890", live_enabled=True)
    ident = LLMRuntimeFactory.validate_direct_provider_injection(groq_ok)
    assert ident.provider_vendor == "groq"


def test_b1_f04_differential_fingerprints_and_strict_schema_normalization() -> None:
    def _fp(mode="json_schema", strict=False, max_tok=None, prompt="usr", schema=None):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        mock_sdk.chat.completions.create.return_value = SimpleNamespace(
            id="chatcmpl-1",
            model="openai/gpt-oss-20b",
            choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json()))],
        )
        p = GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode=mode,
            strict_json_schema=strict,
            max_output_tokens=max_tok,
            client=mock_sdk,
        )
        res = p.generate_with_telemetry("sys", prompt, response_schema=schema)
        assert res.telemetry.fingerprint_scope == "CANONICAL_EFFECTIVE_REQUEST_PARAMETERS"
        return res.telemetry.request_fingerprint_sha256

    fp_base = _fp()
    assert fp_base != _fp(mode="json_object")
    assert fp_base != _fp(strict=True)
    assert fp_base != _fp(max_tok=512)
    assert fp_base != _fp(prompt="usr-changed")
    alt_schema = dict(LLMDetectionSpecificationDraft.model_json_schema())
    alt_schema["title"] = "ModifiedTitle"
    assert fp_base != _fp(schema=alt_schema)

    # Verify strict schema transformation populates all root required fields
    raw_schema = LLMDetectionSpecificationDraft.model_json_schema()
    norm_schema = GroqProvider._normalize_strict_schema_node(raw_schema)
    assert set(norm_schema["required"]) == set(norm_schema["properties"].keys())
    assert norm_schema["additionalProperties"] is False


def test_b1_f05_transport_negative_controls_and_model_eligibility() -> None:
    # 1. TLS verify=False -> INSECURE_TLS, verified=False
    insecure_http = httpx.Client(verify=False, trust_env=False, follow_redirects=False)
    sdk_insec = openai.OpenAI(api_key="gsk_test_1234567890", base_url="https://api.groq.com/openai/v1", http_client=insecure_http, max_retries=0)
    tx_insec = assess_groq_transport_origin(
        injected_client=sdk_insec,
        injected_http_client=insecure_http,
        active_client=sdk_insec,
        base_url="https://api.groq.com/openai/v1",
        provider_trusted_external=True,
    )
    assert tx_insec.tls_verify_enabled is False
    assert tx_insec.effective_transport_mode == "INSECURE_TLS"
    assert tx_insec.vendor_execution_verified is False
    insecure_http.close()

    # 2. follow_redirects=True -> REDIRECTS_ENABLED, verified=False
    redir_http = httpx.Client(verify=True, trust_env=False, follow_redirects=True)
    sdk_redir = openai.OpenAI(api_key="gsk_test_1234567890", base_url="https://api.groq.com/openai/v1", http_client=redir_http, max_retries=0)
    tx_redir = assess_groq_transport_origin(
        injected_client=sdk_redir,
        injected_http_client=redir_http,
        active_client=sdk_redir,
        base_url="https://api.groq.com/openai/v1",
        provider_trusted_external=True,
    )
    assert tx_redir.redirects_enabled is True
    assert tx_redir.effective_transport_mode == "REDIRECTS_ENABLED"
    assert tx_redir.vendor_execution_verified is False
    redir_http.close()

    # 3. Mismatched SDK client & separately supplied http_client
    h1 = httpx.Client(trust_env=False, follow_redirects=False)
    h2 = httpx.Client(trust_env=False, follow_redirects=False)
    sdk_mism = openai.OpenAI(api_key="gsk_test_1234567890", base_url="https://api.groq.com/openai/v1", http_client=h1, max_retries=0)
    tx_mism = assess_groq_transport_origin(
        injected_client=sdk_mism,
        injected_http_client=h2,
        active_client=sdk_mism,
        base_url="https://api.groq.com/openai/v1",
        provider_trusted_external=True,
    )
    assert tx_mism.effective_transport_mode == "MISMATCHED_CLIENT_TRANSPORT"
    assert tx_mism.vendor_execution_verified is False
    h1.close()
    h2.close()

    # 4. SDK automatic retries enabled (max_retries=2)
    h_ret = httpx.Client(trust_env=False, follow_redirects=False)
    sdk_ret = openai.OpenAI(api_key="gsk_test_1234567890", base_url="https://api.groq.com/openai/v1", http_client=h_ret, max_retries=2)
    tx_ret = assess_groq_transport_origin(
        injected_client=sdk_ret,
        injected_http_client=h_ret,
        active_client=sdk_ret,
        base_url="https://api.groq.com/openai/v1",
        provider_trusted_external=True,
    )
    assert tx_ret.effective_transport_mode == "SDK_RETRIES_ENABLED"
    assert tx_ret.vendor_execution_verified is False
    h_ret.close()

    # 5. Model mismatch & missing runtime model fail closed for scientific_cohort_eligible
    tel_mismatch = ProviderExecutionTelemetry(
        invocation_id="inv-1",
        provider_class="GroqProvider",
        provider_vendor="groq",
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        provider_trusted_external=True,
        execution_origin="ACTUAL_EXTERNAL_TRANSPORT",
        endpoint_classification="OFFICIAL_VENDOR_ENDPOINT",
        scientific_eligibility="ELIGIBLE_EXTERNAL_VERIFIED",
        requested_model="openai/gpt-oss-20b",
        runtime_model="llama-3.3-70b-versatile",
        execution_status="SUCCEEDED",
        external_execution_verified=True,
        request_fingerprint_sha256="abc",
        actual_external_dispatch_count=1,
        external_response_count=1,
        started_at_utc="2026-01-01T00:00:00Z",
        completed_at_utc="2026-01-01T00:00:01Z",
        model_mismatch=True,
        scientific_cohort_eligible=True,
    )
    assert tel_mismatch.scientific_cohort_eligible is False

    tel_nomodel = tel_mismatch.model_copy(update={"runtime_model": None, "model_mismatch": None})
    tel_nomodel_checked = ProviderExecutionTelemetry.model_validate(tel_nomodel.model_dump())
    assert tel_nomodel_checked.scientific_cohort_eligible is False


def test_b1_f06_negated_fields_platforms_and_file_event_controls() -> None:
    ex = ObservableExtractor()
    nm = ObservableNormalizer()

    def _ground(text: str, attacks: List[str]):
        cands = ex.extract_from_text(text, source_label="raw_text")
        norm_items = [r[0] for r in (nm.normalize_candidate(c) for c in cands) if r[0] is not None]
        norm_obs, _ = nm.deduplicate(norm_items)
        ticket = SimpleNamespace(
            title="Control",
            description=text,
            raw_text=text,
            observables=norm_obs,
            grounded_attacks=[SimpleNamespace(attack_id=a) for a in attacks],
            attack_references=[],
        )
        bundle = SimpleNamespace(
            observables=[],
            attack_techniques=list(attacks),
            detection_context=SimpleNamespace(attack_techniques=list(attacks)),
            ticket_summary=SimpleNamespace(raw_text=text),
        )
        GroundingContractAdapter().apply_grounding(bundle, ticket)
        ctx = bundle.detection_context
        return (
            list(getattr(ctx, "required_log_sources", []) or []),
            list(getattr(ctx, "actually_grounded_fields", []) or []),
            list(getattr(ctx, "platforms", []) or []),
        )

    # Negative-only file_event with T1105
    cats_f, fields_f, plats_f = _ground(r"No file_event C:\Temp\evil.exe was dropped on Windows.", ["T1105"])
    assert cats_f == []
    assert fields_f == []
    assert plats_f == []

    # Mixed positive/negative: network_connection selected via 198.51.100.77, while port :4444 is explicitly negated
    cats_m, fields_m, _ = _ground(
        "Outbound network_connection contacted 198.51.100.77; however, no port :4444 was observed.",
        ["T1071.001"],
    )
    assert cats_m == ["network_connection"]
    assert "DestinationIp" in fields_m
    assert "DestinationPort" not in fields_m
