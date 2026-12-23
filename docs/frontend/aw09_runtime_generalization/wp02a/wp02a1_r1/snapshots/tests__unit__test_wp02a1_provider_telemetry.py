"""WP02A.1 Offline Tests for CHG-03 (Request-Scoped Provider Telemetry & Retry Semantics)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import socket
import threading
import time
from typing import Any, Dict, List
from unittest.mock import MagicMock

import httpx
import openai
import pytest

from backend.detection_spec.gemini_provider import (
    GeminiAuthenticationError,
    GeminiMalformedResponseError,
    GeminiPermissionDeniedError,
    GeminiProvider,
    GeminiProviderError,
    GeminiQuotaError,
    GeminiRateLimitError,
    GeminiTimeoutError,
)
from backend.detection_spec.openai_provider import (
    OpenAIAuthenticationError,
    OpenAIMalformedResponseError,
    OpenAIPermissionDeniedError,
    OpenAIProviderError,
    OpenAIQuotaError,
    OpenAIRateLimitError,
    OpenAIResponsesProvider,
)
from backend.detection_spec.provider_telemetry import compute_request_fingerprint


@pytest.fixture(autouse=True)
def _block_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    orig_connect = socket.socket.connect

    def _guarded_connect(self, address):
        host = str(address[0]) if isinstance(address, tuple) and address else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"Offline test attempted outbound network connect to {address!r}")
        return orig_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)


def _http_resp(status_code: int, *, headers: Dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(
        status_code=status_code,
        headers=headers or {},
        request=httpx.Request("POST", "https://example.invalid/v1"),
    )


def test_gemini_request_scoped_telemetry_extracts_runtime_model_without_fallback() -> None:
    mock_client = MagicMock()
    resp_with_model = MagicMock(
        status_code=200,
        headers={"x-goog-request-id": "goog-req-101"},
    )
    resp_with_model.json.return_value = {
        "responseId": "resp_g_101",
        "modelVersion": "gemini-2.5-flash-001",
        "usageMetadata": {"promptTokenCount": 120, "candidatesTokenCount": 45, "totalTokenCount": 165},
        "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": json.dumps({"title": "A"})}]}}],
    }
    resp_without_model_or_usage = MagicMock(
        status_code=200,
        headers={},
    )
    resp_without_model_or_usage.json.return_value = {
        "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": json.dumps({"title": "B"})}]}}],
    }
    mock_client.post.side_effect = [resp_with_model, resp_without_model_or_usage]

    provider = GeminiProvider(
        model="gemini-requested-alias",
        api_key="AIzaFakeTestSecretKey1234567890",
        live_enabled=True,
        client=mock_client,
    )

    res1 = provider.generate_with_telemetry(
        "sys1",
        "usr1",
        generation_run_id="run-1",
        invocation_purpose="SPEC_DRAFT",
    )
    assert res1.telemetry.requested_model == "gemini-requested-alias"
    assert res1.telemetry.runtime_model == "gemini-2.5-flash-001"
    assert res1.telemetry.provider_request_id == "goog-req-101"
    assert res1.telemetry.prompt_tokens == 120
    assert res1.telemetry.completion_tokens == 45
    assert res1.telemetry.total_tokens == 165
    assert res1.telemetry.generation_run_id == "run-1"
    # R1-02 correction: MagicMock transport MUST NEVER be recorded as external_execution_verified=True
    assert res1.telemetry.execution_origin == "MOCKED_EXTERNAL_TRANSPORT"
    assert res1.telemetry.external_execution_verified is False
    assert res1.telemetry.actual_external_dispatch_count == 0
    assert res1.telemetry.external_response_count == 0
    assert res1.telemetry.scientific_eligibility == "INELIGIBLE_MOCKED_TRANSPORT"

    res2 = provider.generate_with_telemetry("sys2", "usr2", generation_run_id="run-2")
    assert res2.telemetry.requested_model == "gemini-requested-alias"
    # Critical invariant: never fallback-copy requested_model into runtime_model, never fabricate 0 usage
    assert res2.telemetry.runtime_model is None
    assert res2.telemetry.prompt_tokens is None
    assert res2.telemetry.completion_tokens is None
    assert res2.telemetry.total_tokens is None
    assert res2.telemetry.invocation_id != res1.telemetry.invocation_id


def test_openai_runtime_model_extraction_and_sdk_max_retries_enforced() -> None:
    # Real SDK client configured with max_retries=4 must be wrapped to max_retries=0
    sdk_client = openai.OpenAI(api_key="sk-test-fake", max_retries=4)
    p_real = OpenAIResponsesProvider(
        model="gpt-4o",
        api_key="sk-test-fake",
        live_enabled=True,
        client=sdk_client,
    )
    resolved_client = p_real._get_client()
    assert resolved_client.max_retries == 0

    # Mock response checking explicit runtime_model vs absent runtime_model
    mock_client = MagicMock()
    r1 = MagicMock(
        id="resp_oai_1",
        model="gpt-4o-2024-08-06",
        status="completed",
        usage=MagicMock(input_tokens=50, output_tokens=20, total_tokens=70),
        output_parsed={"title": "R1"},
    )
    r2 = MagicMock(
        id="resp_oai_2",
        status="completed",
        usage=None,
        output_parsed={"title": "R2"},
    )
    del r2.model  # ensure getattr(r2, "model", None) is None
    mock_client.responses.parse.side_effect = [r1, r2]

    provider = OpenAIResponsesProvider(
        model="gpt-4o",
        api_key="sk-test-fake",
        live_enabled=True,
        client=mock_client,
    )
    out1 = provider.generate_with_telemetry("s", "u1", generation_run_id="run-o1")
    out2 = provider.generate_with_telemetry("s", "u2", generation_run_id="run-o2")

    assert out1.telemetry.requested_model == "gpt-4o"
    assert out1.telemetry.runtime_model == "gpt-4o-2024-08-06"
    assert out1.telemetry.total_tokens == 70
    assert out2.telemetry.requested_model == "gpt-4o"
    assert out2.telemetry.runtime_model is None
    assert out2.telemetry.prompt_tokens is None
    assert out2.telemetry.total_tokens is None


def test_concurrent_shared_provider_has_zero_telemetry_cross_talk() -> None:
    """Thread-safety proof: 8 concurrent calls sharing one GeminiProvider keep isolated request telemetry."""

    class _ThreadSafeClient:
        def post(self, url, headers=None, json=None, timeout=None):
            user_text = json["contents"][0]["parts"][0]["text"]
            idx = user_text.split("::")[-1]
            # Deliberately interleave timing to force overlapping execution windows
            time.sleep(0.005 if int(idx) % 2 == 0 else 0.001)
            resp = MagicMock(
                status_code=200,
                headers={"x-goog-request-id": f"req-{idx}"},
            )
            resp.json.return_value = {
                "responseId": f"resp-{idx}",
                "modelVersion": f"gemini-worker-{idx}",
                "usageMetadata": {
                    "promptTokenCount": 100 + int(idx),
                    "candidatesTokenCount": 10 + int(idx),
                    "totalTokenCount": 110 + 2 * int(idx),
                },
                "candidates": [
                    {"finishReason": "STOP", "content": {"parts": [{"text": f'{{"title": "T{idx}"}}'}]}}
                ],
            }
            return resp

    shared_provider = GeminiProvider(
        model="gemini-shared",
        api_key="AIzaConcurrentKeySecret1234567890",
        live_enabled=True,
        client=_ThreadSafeClient(),
    )

    def _worker(i: int):
        res = shared_provider.generate_with_telemetry(
            "sys-shared",
            f"prompt::{i}",
            generation_run_id=f"run-{i}",
        )
        return i, res

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_worker, range(8)))

    seen_inv_ids = set()
    for i, res in results:
        t = res.telemetry
        assert res.output["title"] == f"T{i}"
        assert t.generation_run_id == f"run-{i}"
        assert t.runtime_model == f"gemini-worker-{i}"
        assert t.provider_request_id == f"req-{i}"
        assert t.prompt_tokens == 100 + i
        assert t.completion_tokens == 10 + i
        expected_fp = compute_request_fingerprint(
            provider_vendor="gemini",
            requested_model="gemini-shared",
            invocation_purpose="SPEC_DRAFT",
            system_prompt="sys-shared",
            user_prompt=f"prompt::{i}",
            temperature=0.0,
        )
        assert t.request_fingerprint_sha256 == expected_fp
        assert t.invocation_id not in seen_inv_ids
        seen_inv_ids.add(t.invocation_id)


def test_sequential_stale_metadata_negative_control() -> None:
    """Call 1 succeeds -> Call 2 fails: Call 2 telemetry must NEVER contain Call 1 runtime_model/tokens."""
    mock_client = MagicMock()
    ok_resp = MagicMock(status_code=200, headers={"x-goog-request-id": "req-good-1"})
    ok_resp.json.return_value = {
        "responseId": "resp-good-1",
        "modelVersion": "gemini-2.5-flash-live-999",
        "usageMetadata": {"promptTokenCount": 999, "candidatesTokenCount": 88, "totalTokenCount": 1087},
        "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"title": "Good"}'}]}}],
    }
    fail_resp = MagicMock(
        status_code=401,
        text="Unauthorized AIzaShouldBeRedacted1234567890",
        headers={"x-goog-request-id": "req-fail-2"},
    )
    mock_client.post.side_effect = [ok_resp, fail_resp]

    provider = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="AIzaShouldBeRedacted1234567890",
        live_enabled=True,
        client=mock_client,
    )

    res1 = provider.generate_with_telemetry("sys1", "usr1", generation_run_id="run-good")
    assert res1.telemetry.runtime_model == "gemini-2.5-flash-live-999"

    with pytest.raises(GeminiAuthenticationError) as exc_info:
        provider.generate_with_telemetry("sys2", "usr2", generation_run_id="run-fail")

    t2 = exc_info.value.telemetry
    assert t2 is not None
    assert t2.execution_status == "FAILED"
    assert t2.generation_run_id == "run-fail"
    assert t2.invocation_id != res1.telemetry.invocation_id
    assert t2.runtime_model is None
    assert t2.prompt_tokens is None
    assert t2.total_tokens is None
    assert t2.provider_request_id == "req-fail-2"
    assert t2.attempt_count == 1
    assert "AIzaShouldBeRedacted" not in (t2.sanitized_error_message or "")
    assert "[REDACTED]" in (t2.sanitized_error_message or "")


def test_retry_policy_bounds_and_retry_after_cap() -> None:
    recorded_sleeps: List[float] = []

    # 1. Gemini transient 429 with huge Retry-After=120s capped to max_retry_after_seconds=2.5s, retries once
    mock_g = MagicMock()
    r429 = MagicMock(status_code=429, text="Slow down", headers={"Retry-After": "120", "x-goog-request-id": "g-1"})
    r200 = MagicMock(status_code=200, headers={"x-goog-request-id": "g-2"})
    r200.json.return_value = {
        "modelVersion": "gemini-2.5-flash-002",
        "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"title": "Recovered"}'}]}}],
    }
    mock_g.post.side_effect = [r429, r200]

    gp = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="AIzaTestKey123456",
        live_enabled=True,
        client=mock_g,
        max_retries=1,
        max_retry_after_seconds=2.5,
        sleep_fn=recorded_sleeps.append,
    )
    res = gp.generate_with_telemetry("sys", "usr")
    assert res.telemetry.attempt_count == 2
    assert res.telemetry.retry_reasons == ["HTTP_429_RATE_LIMIT"]
    assert res.telemetry.attempt_outcomes[0].retry_after_seconds == 120.0
    assert res.telemetry.attempt_outcomes[0].applied_backoff_seconds == 2.5
    assert recorded_sleeps == [2.5]
    assert mock_g.post.call_count == 2

    # 2. Malformed output on HTTP 200 -> 0 retries!
    mock_mal = MagicMock()
    rmal = MagicMock(status_code=200, headers={"x-goog-request-id": "g-mal"})
    rmal.json.return_value = {
        "modelVersion": "gemini-2.5-flash-002",
        "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "NOT_JSON{{{"}]}}],
    }
    mock_mal.post.return_value = rmal
    gp_mal = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="AIzaTestKey123456",
        live_enabled=True,
        client=mock_mal,
        max_retries=1,
    )
    with pytest.raises(GeminiMalformedResponseError) as exc_info:
        gp_mal.generate_with_telemetry("sys", "usr")
    assert mock_mal.post.call_count == 1
    assert exc_info.value.telemetry.attempt_count == 1
    assert exc_info.value.telemetry.http_status == 200
    assert exc_info.value.telemetry.error_category == "MALFORMED_OUTPUT"

    # 3. Gemini Quota 429 & 404 invalid model -> 0 retries
    mock_q = MagicMock()
    mock_q.post.return_value = MagicMock(status_code=429, text="RESOURCE_EXHAUSTED quota exceeded", headers={})
    with pytest.raises(GeminiQuotaError) as q_exc:
        GeminiProvider(model="m", api_key="AIzaTest1234", live_enabled=True, client=mock_q, max_retries=1).generate_with_telemetry("s", "u")
    assert mock_q.post.call_count == 1
    assert q_exc.value.telemetry.attempt_count == 1

    mock_404 = MagicMock()
    mock_404.post.return_value = MagicMock(status_code=404, text="Model missing", headers={})
    with pytest.raises(GeminiPermissionDeniedError) as nf_exc:
        GeminiProvider(model="bad-model", api_key="AIzaTest1234", live_enabled=True, client=mock_404, max_retries=1).generate_with_telemetry("s", "u")
    assert mock_404.post.call_count == 1
    assert nf_exc.value.telemetry.error_category == "MODEL_NOT_FOUND"

    # 4. OpenAI malformed output & bad request 400 -> 0 retries
    oai_mal = MagicMock()
    oai_mal.responses.parse.return_value = MagicMock(id="r-mal", status="completed", output_parsed=None, output_text="bad-json")
    with pytest.raises(OpenAIMalformedResponseError) as oai_m_exc:
        OpenAIResponsesProvider(model="gpt-4o", api_key="sk-test", live_enabled=True, client=oai_mal, max_retries=1).generate_with_telemetry("s", "u")
    assert oai_mal.responses.parse.call_count == 1
    assert oai_m_exc.value.telemetry.attempt_count == 1

    oai_400 = MagicMock()
    oai_400.responses.parse.side_effect = openai.BadRequestError("Invalid model parameter sk-secret999999", response=_http_resp(400), body=None)
    with pytest.raises(OpenAIProviderError) as oai_b_exc:
        OpenAIResponsesProvider(model="gpt-bad", api_key="sk-secret999999", live_enabled=True, client=oai_400, max_retries=1).generate_with_telemetry("s", "u")
    assert oai_400.responses.parse.call_count == 1
    assert "sk-secret999999" not in str(oai_b_exc.value)
    assert "sk-secret999999" not in (oai_b_exc.value.telemetry.sanitized_error_message or "")


def test_request_fingerprint_excludes_secrets_and_reflects_parameters() -> None:
    fp_base = compute_request_fingerprint(
        provider_vendor="gemini",
        requested_model="gemini-2.5-flash",
        invocation_purpose="SPEC_DRAFT",
        system_prompt="sys",
        user_prompt="usr",
        response_schema={"type": "object"},
        temperature=0.0,
        max_output_tokens=1024,
    )
    fp_diff_model = compute_request_fingerprint(
        provider_vendor="gemini",
        requested_model="gemini-2.5-pro",
        invocation_purpose="SPEC_DRAFT",
        system_prompt="sys",
        user_prompt="usr",
        response_schema={"type": "object"},
        temperature=0.0,
        max_output_tokens=1024,
    )
    fp_diff_temp = compute_request_fingerprint(
        provider_vendor="gemini",
        requested_model="gemini-2.5-flash",
        invocation_purpose="SPEC_DRAFT",
        system_prompt="sys",
        user_prompt="usr",
        response_schema={"type": "object"},
        temperature=0.2,
        max_output_tokens=1024,
    )
    fp_diff_limit = compute_request_fingerprint(
        provider_vendor="gemini",
        requested_model="gemini-2.5-flash",
        invocation_purpose="SPEC_DRAFT",
        system_prompt="sys",
        user_prompt="usr",
        response_schema={"type": "object"},
        temperature=0.0,
        max_output_tokens=2048,
    )
    assert len({fp_base, fp_diff_model, fp_diff_temp, fp_diff_limit}) == 4
