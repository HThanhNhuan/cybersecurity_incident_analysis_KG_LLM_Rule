"""Mocked Unit Tests for Phase LLM-1.2A: OpenAIResponsesProvider & Smoke Harness.

Guarantees 100% mocked offline execution:
- ZERO network access
- Strict fail-closed safety switches
- Secret redaction and protection
- Responses API structured output mapping
- Bounded transient retries (max 1 retry for production default; 0 for smoke)
- Synthetic ticket & bundle offline assembly compatibility
- Dry-run mode execution with NETWORK_CALLS=0
- FakeLLMProvider regression integrity
"""

import json
from unittest.mock import MagicMock, patch
import httpx
import pytest

from backend.detection_spec.detection_spec_models import (
    AttackTechniqueReference,
    DetectionFilter,
    DetectionLogSource,
    DetectionSelection,
    LLMDetectionSpecificationDraft,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.detection_spec_service import DetectionSpecificationService
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.detection_spec.openai_provider import (
    OpenAIAuthenticationError,
    OpenAIKeyMissingError,
    OpenAILiveDisabledError,
    OpenAIMalformedResponseError,
    OpenAIModelMissingError,
    OpenAIPermissionDeniedError,
    OpenAIProviderError,
    OpenAIQuotaError,
    OpenAIRateLimitError,
    OpenAIResponsesProvider,
    OpenAIServerError,
    OpenAITimeoutError,
    SafeProviderMetadata,
)
import openai


# ==============================================================================
# FIXTURES & HELPERS
# ==============================================================================


@pytest.fixture
def valid_draft_data() -> dict:
    """Return dictionary representing a valid model draft."""
    return {
        "title": "Suspicious Encoded PowerShell Execution",
        "detection_objective": "Detects encoded PowerShell executions in process commandline telemetry.",
        "attack_techniques": [
            {
                "attack_id": "T1059.001",
                "technique_name": "PowerShell",
                "subtechnique": True,
                "parent_technique_id": "T1059",
                "evidence_ids": ["ev_ps_001"],
                "revoked": False,
                "deprecated": False,
            }
        ],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "service": "sysmon",
            "dataset": "eid_1",
            "source_evidence_ids": ["ev_ps_001"],
        },
        "required_fields": ["Image", "CommandLine", "ProcessId"],
        "selection_conditions": [
            {
                "selection_id": "sel_encoded_ps",
                "field": "CommandLine",
                "operator": "contains",
                "value": "-EncodedCommand",
                "evidence_ids": ["ev_ps_001"],
                "rationale": "Flags base64 execution flag.",
            }
        ],
        "filters": [
            {
                "filter_id": "flt_admin_script",
                "field": "Image",
                "operator": "equals",
                "value": "C:\\Windows\\System32\\cmd.exe",
                "reason": "Exclude benign cmd wrappers.",
                "evidence_ids": ["ev_ps_001"],
            }
        ],
        "condition": "sel_encoded_ps and not flt_admin_script",
        "rationale": "Detects obfuscated PowerShell commands as evidenced in ev_ps_001.",
        "evidence_ids": ["ev_ps_001"],
        "model_confidence": 0.95,
        "limitations": ["May not detect alternative obfuscation like -e or variable concatenation."],
    }


def make_http_response(status_code: int) -> httpx.Response:
    """Helper to construct dummy HTTP response for OpenAI exceptions."""
    return httpx.Response(
        status_code=status_code,
        request=httpx.Request("POST", "https://api.openai.com/v1/responses"),
    )


# ==============================================================================
# REQUIRED MOCKED UNIT TESTS
# ==============================================================================


def test_live_provider_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test 1: Provider refuses to call network when OPENAI_LIVE_ENABLED != 'true'."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "false")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-mock-key-1234567890")
    monkeypatch.setenv("OPENAI_MODEL", "test-model")

    provider = OpenAIResponsesProvider()
    assert provider.live_enabled is False

    with pytest.raises(OpenAILiveDisabledError) as exc_info:
        provider.generate("System prompt", "User prompt")

    assert "disabled" in str(exc_info.value).lower()


def test_live_provider_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test 2: Provider fails closed when OPENAI_API_KEY is missing or empty."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "true")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_MODEL", "test-model")

    # Implicit from environment
    provider_env = OpenAIResponsesProvider()
    with pytest.raises(OpenAIKeyMissingError) as exc_info:
        provider_env.generate("System prompt", "User prompt")
    assert "OPENAI_API_KEY is not configured" in str(exc_info.value)

    # Explicit empty string
    provider_arg = OpenAIResponsesProvider(api_key="")
    with pytest.raises(OpenAIKeyMissingError) as exc_info2:
        provider_arg.generate("System prompt", "User prompt")
    assert "OPENAI_API_KEY is not configured" in str(exc_info2.value)


def test_live_provider_requires_model(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test 3: Provider fails closed when OPENAI_MODEL is missing or empty."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-mock-key-1234567890")
    monkeypatch.delenv("OPENAI_MODEL", raising=False)

    # Implicit from environment
    provider_env = OpenAIResponsesProvider()
    with pytest.raises(OpenAIModelMissingError) as exc_info:
        provider_env.generate("System prompt", "User prompt")
    assert "OPENAI_MODEL is not configured" in str(exc_info.value)

    # Explicit empty string
    provider_arg = OpenAIResponsesProvider(model="")
    with pytest.raises(OpenAIModelMissingError) as exc_info2:
        provider_arg.generate("System prompt", "User prompt")
    assert "OPENAI_MODEL is not configured" in str(exc_info2.value)


def test_openai_provider_uses_configured_model() -> None:
    """Test 4: Provider passes the exact configured model to the Responses API."""
    target_model = "test-pilot-model-v1"
    mock_client = MagicMock()
    mock_usage = MagicMock(input_tokens=10, output_tokens=20, total_tokens=30)
    mock_response = MagicMock(
        id="resp_model_test",
        status="completed",
        usage=mock_usage,
        output_parsed={"title": "Test Title"},
    )
    mock_client.responses.parse.return_value = mock_response

    provider = OpenAIResponsesProvider(
        model=target_model,
        api_key="sk-mock-valid-key",
        live_enabled=True,
        client=mock_client,
    )

    provider.generate("System prompt", "User prompt")

    mock_client.responses.parse.assert_called_once()
    _, kwargs = mock_client.responses.parse.call_args
    assert kwargs["model"] == target_model
    assert kwargs["instructions"] == "System prompt"
    assert kwargs["input"] == "User prompt"
    assert "temperature" not in kwargs


def test_openai_provider_does_not_send_temperature_by_default() -> None:
    """Verify provider does not send 'temperature' parameter by default (model-agnostic compatibility)."""
    mock_client = MagicMock()
    mock_response = MagicMock(
        id="resp_temp_test",
        status="completed",
        usage=MagicMock(input_tokens=10, output_tokens=10, total_tokens=20),
        output_parsed={"title": "No Temperature Test"},
    )
    mock_client.responses.parse.return_value = mock_response

    provider = OpenAIResponsesProvider(
        model="gpt-6-luna",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
    )

    provider.generate("System prompt", "User prompt")

    mock_client.responses.parse.assert_called_once()
    _, kwargs = mock_client.responses.parse.call_args
    assert "temperature" not in kwargs
    assert kwargs["model"] == "gpt-6-luna"
    assert kwargs["instructions"] == "System prompt"
    assert kwargs["input"] == "User prompt"
    assert kwargs["text_format"] == LLMDetectionSpecificationDraft


def test_response_schema_passed_to_openai_adapter() -> None:
    """Test 5: Explicit response schema is converted and passed to Responses API."""
    mock_client = MagicMock()
    mock_response = MagicMock(
        id="resp_schema_test",
        status="completed",
        usage=MagicMock(input_tokens=5, output_tokens=5, total_tokens=10),
        output_parsed={"title": "Schema Test"},
    )
    mock_client.responses.parse.return_value = mock_response

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
    )

    schema_dict = LLMDetectionSpecificationDraft.model_json_schema()
    provider.generate("System prompt", "User prompt", response_schema=schema_dict)

    mock_client.responses.parse.assert_called_once()
    _, kwargs = mock_client.responses.parse.call_args
    assert kwargs["text_format"] == LLMDetectionSpecificationDraft


def test_structured_response_mapped_to_draft_dict(valid_draft_data: dict) -> None:
    """Test 6: Valid structured output is mapped to a dict and metadata is recorded."""
    draft_obj = LLMDetectionSpecificationDraft.model_validate(valid_draft_data)

    mock_client = MagicMock()
    mock_usage = MagicMock(input_tokens=250, output_tokens=120, total_tokens=370)
    mock_response = MagicMock(
        id="resp_live_abc123",
        status="completed",
        usage=mock_usage,
        output_parsed=draft_obj,
    )
    mock_client.responses.parse.return_value = mock_response

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key-testing",
        live_enabled=True,
        client=mock_client,
    )

    result = provider.generate("System prompt", "User prompt")

    assert isinstance(result, dict)
    assert result["title"] == "Suspicious Encoded PowerShell Execution"
    assert result["condition"] == "sel_encoded_ps and not flt_admin_script"
    assert len(result["selection_conditions"]) == 1

    # Check safe metadata capture
    meta = provider.get_last_metadata()
    assert meta is not None
    assert meta.provider == "openai"
    assert meta.model == "test-model"
    assert meta.api_family == "responses"
    assert meta.response_id == "resp_live_abc123"
    assert meta.status == "completed"
    assert meta.input_tokens == 250
    assert meta.output_tokens == 120
    assert meta.total_tokens == 370
    assert meta.latency_ms is not None
    assert meta.latency_ms >= 0.0


def test_api_key_never_exposed_in_error() -> None:
    """Test 7: Secret API keys are never leaked in exceptions, str, or repr."""
    secret_key = "sk-super-secret-production-key-998877665544"
    mock_client = MagicMock()

    # Simulate an OpenAI exception whose message includes the raw key
    http_resp = make_http_response(401)
    mock_client.responses.parse.side_effect = openai.AuthenticationError(
        f"Invalid token provided: {secret_key}",
        response=http_resp,
        body=None,
    )

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key=secret_key,
        live_enabled=True,
        client=mock_client,
    )

    # 1. Check repr and str never expose key
    assert secret_key not in repr(provider)
    assert secret_key not in str(provider)
    assert "***" in repr(provider)

    # 2. Check exception text never exposes key
    with pytest.raises(OpenAIAuthenticationError) as exc_info:
        provider.generate("System prompt", "User prompt")

    err_msg = str(exc_info.value)
    assert secret_key not in err_msg
    assert "[REDACTED]" in err_msg


def test_auth_error_fail_closed() -> None:
    """Test 8: Authentication error fails closed immediately with exactly 0 retries."""
    mock_client = MagicMock()
    http_resp = make_http_response(401)
    mock_client.responses.parse.side_effect = openai.AuthenticationError(
        "Invalid authentication header",
        response=http_resp,
        body=None,
    )

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-bad-key",
        live_enabled=True,
        client=mock_client,
        max_retries=1,
    )

    with pytest.raises(OpenAIAuthenticationError):
        provider.generate("System prompt", "User prompt")

    # Fail closed with exactly 1 call (0 retries)
    assert mock_client.responses.parse.call_count == 1


def test_rate_limit_retry_is_bounded() -> None:
    """Test 9: Transient rate limits retry at most once (bounded), while quota fails closed."""
    # Subtest A: Transient rate limit retries exactly once (2 calls total)
    mock_client = MagicMock()
    http_resp = make_http_response(429)
    mock_client.responses.parse.side_effect = openai.RateLimitError(
        "Rate limit reached for requests per minute",
        response=http_resp,
        body=None,
    )

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
        max_retries=1,
    )

    with pytest.raises(OpenAIRateLimitError):
        provider.generate("System prompt", "User prompt")

    assert mock_client.responses.parse.call_count == 2

    # Subtest B: Quota / billing error fails closed immediately with 0 retries (1 call total)
    mock_client_quota = MagicMock()
    mock_client_quota.responses.parse.side_effect = openai.RateLimitError(
        "You exceeded your current quota, please check your plan and billing details.",
        response=http_resp,
        body=None,
    )

    provider_quota = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client_quota,
        max_retries=1,
    )

    with pytest.raises(OpenAIQuotaError):
        provider_quota.generate("System prompt", "User prompt")

    assert mock_client_quota.responses.parse.call_count == 1


def test_fake_provider_remains_unchanged(valid_draft_data: dict) -> None:
    """Test 10: FakeLLMProvider remains the default deterministic provider for tests."""
    fake = FakeLLMProvider(canned_response=valid_draft_data)
    service = DetectionSpecificationService(provider=fake)

    assert isinstance(service.provider, FakeLLMProvider)
    output = service.provider.generate("Sys", "User")
    assert output == valid_draft_data
    assert fake.call_count == 1


# ==============================================================================
# ADDITIONAL DEFENSIVE & SMOKE FIXTURE TESTS
# ==============================================================================


def test_provider_max_retries_zero_enforces_single_attempt() -> None:
    """Verify max_retries=0 limits execution to exactly one attempt with zero retries."""
    mock_client = MagicMock()
    http_resp = make_http_response(429)
    mock_client.responses.parse.side_effect = openai.RateLimitError(
        "Rate limit reached for requests per minute",
        response=http_resp,
        body=None,
    )

    # Smoke setting: max_retries=0
    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
        max_retries=0,
    )

    with pytest.raises(OpenAIRateLimitError):
        provider.generate("System prompt", "User prompt")

    assert mock_client.responses.parse.call_count == 1


def test_timeout_retry_is_bounded() -> None:
    """Verify timeout errors retry at most once before raising OpenAITimeoutError."""
    mock_client = MagicMock()
    mock_client.responses.parse.side_effect = openai.APITimeoutError(
        request=httpx.Request("POST", "https://api.openai.com/v1/responses")
    )

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
        max_retries=1,
    )

    with pytest.raises(OpenAITimeoutError):
        provider.generate("System prompt", "User prompt")

    assert mock_client.responses.parse.call_count == 2


def test_server_error_retry_is_bounded() -> None:
    """Verify 500 server errors retry at most once before raising OpenAIServerError."""
    mock_client = MagicMock()
    http_resp = make_http_response(500)
    mock_client.responses.parse.side_effect = openai.InternalServerError(
        "Internal server error",
        response=http_resp,
        body=None,
    )

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
        max_retries=1,
    )

    with pytest.raises(OpenAIServerError):
        provider.generate("System prompt", "User prompt")

    assert mock_client.responses.parse.call_count == 2


def test_permission_denied_fail_closed() -> None:
    """Verify 403 / 404 errors fail closed with zero retries."""
    mock_client = MagicMock()
    http_resp = make_http_response(403)
    mock_client.responses.parse.side_effect = openai.PermissionDeniedError(
        "Project does not have access to model test-model",
        response=http_resp,
        body=None,
    )

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
        max_retries=1,
    )

    with pytest.raises(OpenAIPermissionDeniedError):
        provider.generate("System prompt", "User prompt")

    assert mock_client.responses.parse.call_count == 1


def test_bad_request_unsupported_parameter_fail_closed() -> None:
    """Verify HTTP 400 with unsupported parameters fails closed with clear sanitized message."""
    mock_client = MagicMock()
    http_resp = make_http_response(400)
    mock_client.responses.parse.side_effect = openai.BadRequestError(
        "Unsupported parameter: 'temperature' is not supported with this model.",
        response=http_resp,
        body=None,
    )

    provider = OpenAIResponsesProvider(
        model="gpt-6-luna",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
        max_retries=1,
    )

    with pytest.raises(OpenAIProviderError) as exc_info:
        provider.generate("System prompt", "User prompt")

    err_str = str(exc_info.value)
    assert "invalid/unsupported API parameters" in err_str
    assert "temperature" in err_str
    assert mock_client.responses.parse.call_count == 1  # 0 retries


def test_malformed_response_handling() -> None:
    """Verify missing parsed and text response raises OpenAIMalformedResponseError."""
    mock_client = MagicMock()
    mock_response = MagicMock(
        id="resp_empty",
        status="completed",
        usage=None,
        output_parsed=None,
        output_text=None,
    )
    mock_client.responses.parse.return_value = mock_response

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
    )

    with pytest.raises(OpenAIMalformedResponseError):
        provider.generate("System prompt", "User prompt")


def test_fallback_output_text_parsing(valid_draft_data: dict) -> None:
    """Verify markdown-fenced output_text is parsed if output_parsed is None."""
    mock_client = MagicMock()
    mock_response = MagicMock(
        id="resp_text_fallback",
        status="completed",
        usage=MagicMock(input_tokens=50, output_tokens=30, total_tokens=80),
        output_parsed=None,
        output_text=f"```json\n{json.dumps(valid_draft_data)}\n```",
    )
    mock_client.responses.parse.return_value = mock_response

    provider = OpenAIResponsesProvider(
        model="test-model",
        api_key="sk-mock-key",
        live_enabled=True,
        client=mock_client,
    )

    result = provider.generate("System prompt", "User prompt")
    assert result["title"] == "Suspicious Encoded PowerShell Execution"
    assert provider.get_last_metadata().response_id == "resp_text_fallback"


def test_offline_smoke_fixture_build() -> None:
    """Verify smoke test synthetic fixtures assemble valid context and prompts offline (0 network)."""
    from scratch.run_live_llm_smoke import build_synthetic_ticket, build_synthetic_bundle
    from backend.detection_spec import DetectionContextAssembler, DetectionPromptBuilder

    ticket = build_synthetic_ticket()
    bundle = build_synthetic_bundle()

    assert ticket.ticket_id == bundle.ticket_id
    assert ticket.ticket_id == "TICKET-SMOKE-001"
    assert bundle.bundle_id == "BUNDLE-SMOKE-001"

    assembler = DetectionContextAssembler()
    context = assembler.assemble(ticket, bundle)

    assert context.ticket.ticket_id == ticket.ticket_id
    assert len(context.evidence_items) > 0

    prompt_builder = DetectionPromptBuilder()
    system_prompt, user_prompt = prompt_builder.build_prompt(context)

    assert len(system_prompt) > 0
    assert len(user_prompt) > 0
    assert "TICKET-SMOKE-001" in user_prompt
    assert "ev_ps_001" in user_prompt


def test_offline_smoke_dry_run_execution(capsys: pytest.CaptureFixture) -> None:
    """Verify smoke script dry-run mode executes cleanly with NETWORK_CALLS=0."""
    from scratch.run_live_llm_smoke import run_dry_run

    run_dry_run()
    captured = capsys.readouterr().out
    assert "OFFLINE DRY-RUN EXECUTION SUMMARY" in captured
    assert "Ticket ID:                TICKET-SMOKE-001" in captured
    assert "Bundle ID:                BUNDLE-SMOKE-001" in captured
    assert "Response Schema Valid:    True" in captured
    assert "NETWORK_CALLS=0" in captured
