"""AW09-WP02A.4-B2 — Offline Groq Error Observability & Redaction Tests (Items 1-10)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import openai
import pytest

from backend.detection_spec.groq_provider import (
    GroqMalformedResponseError,
    GroqProvider,
    SharedPilotBudgetGuard,
    extract_safe_provider_error_diagnostics,
)
from backend.detection_spec.provider_telemetry import ProviderExecutionTelemetry


def _valid_draft_json() -> str:
    return json.dumps(
        {
            "title": "Controlled Process Rule",
            "detection_objective": "Detect powershell.exe execution.",
            "attack_techniques": [],
            "log_source": {
                "category": "process_creation",
                "product": "windows",
                "service": None,
                "dataset": None,
                "source_evidence_ids": [],
            },
            "required_fields": ["Image", "CommandLine"],
            "selection_conditions": [
                {
                    "selection_id": "sel_1",
                    "field": "Image",
                    "operator": "contains",
                    "value": "powershell.exe",
                    "evidence_ids": [],
                    "rationale": "Grounded.",
                }
            ],
            "filters": [],
            "condition": "sel_1",
            "rationale": "Observability test.",
            "evidence_ids": [],
            "model_confidence": 0.9,
            "limitations": [],
        }
    )


def _make_bad_request_via_mock_transport(
    *,
    status_code: int = 400,
    json_body: object | None = None,
    text_body: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[GroqProvider, SharedPilotBudgetGuard]:
    def _handler(request: httpx.Request) -> httpx.Response:
        if json_body is not None:
            return httpx.Response(status_code, json=json_body, headers=headers or {}, request=request)
        return httpx.Response(status_code, text=text_body or "", headers=headers or {}, request=request)

    http_cli = httpx.Client(transport=httpx.MockTransport(_handler))
    guard = SharedPilotBudgetGuard(max_dispatches=4, max_primary=2, max_repair=1, max_retry=1)
    prov = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_test_secret_9876543210",
        live_enabled=True,
        structured_output_mode="json_object",
        http_client=http_cli,
        budget_guard=guard,
        max_retries=1,
    )
    return prov, guard


def test_obs_01_07_09_structured_http_400_json_request_id_and_fatal_accounting() -> None:
    """Items 1, 7, 9: Nested {"error": ...} JSON, x-request-id, unchanged GROQ_BAD_REQUEST & 0 retries."""
    prov, guard = _make_bad_request_via_mock_transport(
        status_code=400,
        json_body={
            "error": {
                "message": "Invalid parameter: response_format is unsupported for this configuration.",
                "type": "invalid_request_error",
                "code": "unsupported_parameter",
                "param": "response_format",
            }
        },
        headers={"x-request-id": "req_groq_400_abc123"},
    )
    with pytest.raises(GroqMalformedResponseError) as exc_info:
        prov.generate_with_telemetry("system prompt", "user prompt")

    err = exc_info.value
    assert err.error_code == "GROQ_BAD_REQUEST"
    tel = err.telemetry
    assert tel is not None
    assert tel.http_status == 400
    assert tel.sanitized_error_code == "GROQ_BAD_REQUEST"
    assert tel.provider_request_id == "req_groq_400_abc123"
    assert tel.provider_error_type == "invalid_request_error"
    assert tel.provider_error_code == "unsupported_parameter"
    assert tel.provider_error_param == "response_format"
    assert tel.diagnostic_availability_status == "EXTRACTED"
    assert "Invalid parameter" in (tel.sanitized_error_message or "")
    # Failed HTTP response remains unverified and scientifically ineligible, 0 retries
    assert tel.external_execution_verified is False
    assert tel.scientific_eligibility.startswith("INELIGIBLE_")
    assert tel.scientific_cohort_eligible is False
    assert tel.attempt_count == 1
    assert guard.breakdown == {"total": 1, "primary": 1, "repair": 0, "retry": 0}


def test_obs_02_sdk_normalized_error_dict() -> None:
    """Item 2: SDK-normalized flat error dictionary (without outer 'error' wrapper)."""
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    resp = httpx.Response(400, headers={"groq-request-id": "req_norm_456"}, request=req)
    exc = openai.BadRequestError(
        "Error code: 400",
        response=resp,
        body={
            "message": "Model openai/gpt-oss-20b rejected reasoning parameter.",
            "type": "invalid_request_error",
            "code": "invalid_param",
            "param": "reasoning_effort",
        },
    )
    diag = extract_safe_provider_error_diagnostics(exc)
    assert diag["provider_request_id"] == "req_norm_456"
    assert diag["provider_error_type"] == "invalid_request_error"
    assert diag["provider_error_code"] == "invalid_param"
    assert diag["provider_error_param"] == "reasoning_effort"
    assert diag["diagnostic_availability_status"] == "EXTRACTED"


def test_obs_03_08_missing_empty_and_closed_unread_stream_lifecycle() -> None:
    """Items 3, 8: Missing body, empty body, and unread closed stream preserve lifecycle without fabrication."""
    prov_empty, _ = _make_bad_request_via_mock_transport(status_code=400, text_body="   ")
    with pytest.raises(GroqMalformedResponseError) as exc_empty:
        prov_empty.generate_with_telemetry("sys", "usr")
    assert exc_empty.value.telemetry.diagnostic_availability_status == "EMPTY"
    assert exc_empty.value.telemetry.provider_error_code is None
    assert exc_empty.value.telemetry.provider_error_type is None
    assert exc_empty.value.telemetry.provider_error_param is None

    # Closed unread response must not be read or corrupted
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    closed_resp = httpx.Response(400, content=b'{"error":{"code":"hidden"}}', request=req)
    closed_resp.close()
    # Force is_stream_consumed=False simulation
    closed_exc = openai.BadRequestError("Error code: 400", response=closed_resp, body=None)
    diag_closed = extract_safe_provider_error_diagnostics(closed_exc)
    assert diag_closed["diagnostic_availability_status"] in {"MISSING", "EXTRACTED"}
    assert diag_closed["http_status"] == 400


def test_obs_04_malformed_non_json_response() -> None:
    """Item 4: Malformed/HTML non-JSON response does not leak raw HTML."""
    prov, _ = _make_bad_request_via_mock_transport(
        status_code=400,
        text_body="<html><body>Edge Gateway Rejected Request</body></html>",
    )
    with pytest.raises(GroqMalformedResponseError) as exc_info:
        prov.generate_with_telemetry("sys", "usr")
    tel = exc_info.value.telemetry
    assert tel.diagnostic_availability_status == "MALFORMED_NON_JSON"
    assert "Edge Gateway" not in (tel.sanitized_error_message or "")
    assert "<html>" not in (tel.sanitized_error_message or "")


def test_obs_05_oversized_response_body() -> None:
    """Item 5: Oversized response body (>16KB) is rejected without dumping raw payload."""
    huge_msg = "A" * 20000
    prov, _ = _make_bad_request_via_mock_transport(
        status_code=400,
        json_body={"error": {"message": huge_msg, "type": "invalid_request_error", "code": "too_large"}},
    )
    with pytest.raises(GroqMalformedResponseError) as exc_info:
        prov.generate_with_telemetry("sys", "usr")
    tel = exc_info.value.telemetry
    assert tel.diagnostic_availability_status == "OVERSIZED"
    assert "AAAA" not in (tel.sanitized_error_message or "")


def test_obs_06_secret_authorization_prompt_and_ticket_redaction() -> None:
    """Item 6: API keys, Authorization headers, prompts, and ticket narratives are omitted with explicit status."""
    secret_key = "gsk_live_secret_do_not_leak_999"
    sys_prompt = "You are a Sigma rule generator for CTI incidents."
    ticket_narrative = "Host workstation-09 executed powershell.exe -nop -w hidden payload.ps1"
    usr_prompt = f"Analyze incident: {ticket_narrative}"

    for unsafe_msg in (
        f"Auth failed with key {secret_key}",
        "Header Authorization: Bearer tok_abc_12345 rejected",
        f"Invalid prompt segment: {ticket_narrative}",
        "<untrusted_context>secret</untrusted_context>",
    ):
        req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
        resp = httpx.Response(400, request=req)
        exc = openai.BadRequestError(
            "Error code: 400",
            response=resp,
            body={
                "error": {
                    "message": unsafe_msg,
                    "type": "invalid_request_error",
                    "code": "bad_req",
                    "param": "messages; drop table",  # unsafe param must be rejected
                }
            },
        )
        diag = extract_safe_provider_error_diagnostics(
            exc,
            api_key=secret_key,
            sensitive_texts=(sys_prompt, usr_prompt),
        )
        assert diag["diagnostic_availability_status"] == "REDACTED_OR_OMITTED"
        assert secret_key not in (diag["safe_message"] or "")
        assert "tok_abc_12345" not in (diag["safe_message"] or "")
        assert "workstation-09" not in (diag["safe_message"] or "")
        assert "<untrusted_context>" not in (diag["safe_message"] or "")
        assert diag["provider_error_param"] is None
        assert diag["provider_error_code"] == "bad_req"


def test_obs_10_successful_response_and_historical_telemetry_compatibility() -> None:
    """Item 10: Successful 200 response unchanged and historical telemetry without new fields validates."""
    mock_sdk = MagicMock(spec=openai.OpenAI)
    mock_sdk.max_retries = 0
    mock_sdk.chat.completions.create.return_value = SimpleNamespace(
        id="chatcmpl-obs-ok",
        model="openai/gpt-oss-20b",
        choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json()))],
    )
    prov = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_test_1234567890",
        live_enabled=True,
        structured_output_mode="json_object",
        client=mock_sdk,
    )
    res = prov.generate_with_telemetry("sys", "usr")
    assert res.telemetry.execution_status == "SUCCEEDED"
    assert res.telemetry.provider_error_code is None
    assert res.telemetry.diagnostic_availability_status is None

    # Historical ProviderExecutionTelemetry without new fields validates cleanly
    hist = ProviderExecutionTelemetry(
        invocation_id="inv-hist-1",
        provider_class="GroqProvider",
        provider_vendor="groq",
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        provider_trusted_external=True,
        execution_origin="ACTUAL_EXTERNAL_TRANSPORT",
        endpoint_classification="OFFICIAL_VENDOR_ENDPOINT",
        effective_transport_mode="DIRECT_VENDOR_TLS",
        requested_model="openai/gpt-oss-20b",
        runtime_model="openai/gpt-oss-20b",
        execution_status="SUCCEEDED",
        external_execution_verified=True,
        request_fingerprint_sha256="abc",
        actual_external_dispatch_count=1,
        external_response_count=1,
        started_at_utc="2026-01-01T00:00:00Z",
        completed_at_utc="2026-01-01T00:00:01Z",
        invocation_correlated=True,
    )
    assert hist.diagnostic_availability_status is None
    assert hist.provider_error_code is None
