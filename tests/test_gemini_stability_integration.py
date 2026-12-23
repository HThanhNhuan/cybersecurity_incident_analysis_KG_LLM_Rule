"""Unit tests for Gemini Developer API Provider Integration in SigmaGen.

Strict methodological tests verifying:
1. Gemini provider returns schema-valid dict
2. Malformed Gemini response -> STRUCTURED_OUTPUT_FAILED
3. API/network failure -> GENERATION_FAILED
4. Gemini key missing -> fail closed
5. Provider factory resolves Gemini correctly
6. Provider metadata serialized correctly
7. Gemini experiment does not identify itself as OpenAI
8. Context fingerprint invariant unchanged
9. No secrets in artifacts

Zero live external API calls are executed in this test suite.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict
from unittest.mock import MagicMock, patch

import pytest

from backend.analysis.llm_stability_evaluator import (
    LLMStabilityExperimentRunner,
    StabilityExperimentSummary,
    compute_context_fingerprint,
)
from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory
from backend.detection_spec.context_models import (
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
from backend.detection_spec.gemini_provider import (
    GeminiAuthenticationError,
    GeminiKeyMissingError,
    GeminiLiveDisabledError,
    GeminiMalformedResponseError,
    GeminiModelMissingError,
    GeminiProvider,
    GeminiProviderMetadata,
    GeminiQuotaError,
    GeminiServerError,
)


def _make_mock_detection_context(ticket_id: str = "TICKET-LLM-001") -> DetectionGenerationContext:
    ticket_summary = ContextTicketSummary(
        ticket_id=ticket_id,
        title="Suspicious Encoded PowerShell Execution",
        severity="high",
        source="CTI_OBSERVABLE",
    )
    return DetectionGenerationContext(
        ticket=ticket_summary,
        evidence_bundle_summary={"bundle_id": "bundle-gemini-test"},
        evidence_items=[],
        detection_context={
            "target_behavior": "powershell_encoded_command",
            "required_fields": ["Image", "CommandLine"],
            "required_log_sources": [{"category": "process_creation", "product": "windows"}],
            "attack_techniques": ["T1059.001"],
            "authoritative_evidence_citations": ["ev-win-001"],
        },
        context_provenance={
            "ticket_id": ticket_id,
            "bundle_id": "bundle-gemini-test",
            "generation_architecture": "KG_ASSISTED",
            "retrieval_mode": "HYBRID_BM25_DENSE_RRF",
            "kg_mode": "EXECUTED",
            "kg_contributed_to_fusion": True,
        },
    )


def _make_schema_valid_draft_dict() -> Dict[str, Any]:
    return {
        "title": "Suspicious PowerShell Encoded Execution",
        "detection_objective": "Detects encoded PowerShell commands",
        "attack_techniques": [
            {
                "attack_id": "T1059.001",
                "technique_name": "PowerShell",
                "subtechnique": True,
                "evidence_ids": ["ev-win-001"],
            }
        ],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "service": None,
            "dataset": None,
            "source_evidence_ids": ["ev-win-001"],
        },
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_1",
                "field": "CommandLine",
                "operator": "contains",
                "value": "-enc",
                "evidence_ids": ["ev-win-001"],
            }
        ],
        "filters": [],
        "condition": "sel_1",
        "evidence_ids": ["ev-win-001"],
        "rationale": "Grounded in ticket indicators",
    }


def _make_gemini_api_response_body(
    text_content: str,
    prompt_tokens: int = 150,
    candidate_tokens: int = 80,
    total_tokens: int = 230,
) -> Dict[str, Any]:
    return {
        "candidates": [
            {
                "content": {
                    "parts": [{"text": text_content}],
                    "role": "model",
                },
                "finishReason": "STOP",
                "index": 0,
            }
        ],
        "usageMetadata": {
            "promptTokenCount": prompt_tokens,
            "candidatesTokenCount": candidate_tokens,
            "totalTokenCount": total_tokens,
        },
        "modelVersion": "gemini-2.5-flash",
    }


# ==============================================================================
# TEST 1: Gemini provider returns schema-valid dict
# ==============================================================================


def test_gemini_provider_returns_schema_valid_dict():
    """Test 1: Gemini provider parses HTTP 200 response into schema-valid dictionary."""
    valid_draft = _make_schema_valid_draft_dict()
    body = _make_gemini_api_response_body(json.dumps(valid_draft))

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = body
    mock_client.post.return_value = mock_resp

    provider = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="mock-gemini-key",
        live_enabled=True,
        client=mock_client,
    )

    result = provider.generate(
        system_prompt="system",
        user_prompt="user",
        response_schema=LLMDetectionSpecificationDraft,
    )

    assert isinstance(result, dict)
    assert result["title"] == "Suspicious PowerShell Encoded Execution"
    assert result["required_fields"] == ["Image", "CommandLine"]
    # Verify Pydantic schema validation succeeds
    draft_obj = LLMDetectionSpecificationDraft.model_validate(result)
    assert draft_obj.title == "Suspicious PowerShell Encoded Execution"


# ==============================================================================
# TEST 2: Malformed Gemini response -> STRUCTURED_OUTPUT_FAILED
# ==============================================================================


def test_gemini_malformed_response_structured_output_failed(tmp_path: Path):
    """Test 2: Malformed JSON from Gemini is classified as STRUCTURED_OUTPUT_FAILED."""
    body = _make_gemini_api_response_body("{ invalid json content: true, ")

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = body
    mock_client.post.return_value = mock_resp

    provider = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="mock-gemini-key",
        live_enabled=True,
        client=mock_client,
    )

    ctx = _make_mock_detection_context("TICKET-LLM-001")
    runner = LLMStabilityExperimentRunner(
        provider=provider,
        runs_per_ticket=1,
        output_dir=tmp_path,
    )

    summary = runner.execute_experiment({"TICKET-LLM-001": {"context": ctx, "ticket_id": "TICKET-LLM-001"}})

    assert summary.total_attempted_calls == 1
    assert summary.successful_provider_responses == 1
    assert summary.structured_output_failures == 1
    assert summary.overall_status_distribution["STRUCTURED_OUTPUT_FAILED"] == 1
    assert summary.overall_status_distribution["GENERATION_FAILED"] == 0


# ==============================================================================
# TEST 3: API/network failure -> GENERATION_FAILED
# ==============================================================================


def test_gemini_api_network_failure_generation_failed(tmp_path: Path):
    """Test 3: Gemini HTTP 503 server error is classified as GENERATION_FAILED."""
    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 503
    mock_resp.text = "Service Unavailable"
    mock_client.post.return_value = mock_resp

    provider = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="mock-gemini-key",
        live_enabled=True,
        max_retries=0,
        client=mock_client,
    )

    ctx = _make_mock_detection_context("TICKET-LLM-001")
    runner = LLMStabilityExperimentRunner(
        provider=provider,
        runs_per_ticket=1,
        output_dir=tmp_path,
    )

    summary = runner.execute_experiment({"TICKET-LLM-001": {"context": ctx, "ticket_id": "TICKET-LLM-001"}})

    assert summary.total_attempted_calls == 1
    assert summary.successful_provider_responses == 0
    assert summary.failed_api_calls == 1
    assert summary.overall_status_distribution["GENERATION_FAILED"] == 1
    assert summary.overall_status_distribution["STRUCTURED_OUTPUT_FAILED"] == 0


# ==============================================================================
# TEST 4: Gemini key missing -> fail closed
# ==============================================================================


def test_gemini_key_missing_fails_closed():
    """Test 4: Missing GEMINI_API_KEY causes probe_readiness to return NOT_CONFIGURED and fail closed."""
    with patch.dict(os.environ, {"LLM_PROVIDER": "gemini", "GEMINI_API_KEY": "", "GEMINI_MODEL": "gemini-2.5-flash"}):
        readiness = LLMRuntimeFactory.probe_readiness()
        assert readiness == "NOT_CONFIGURED"

        provider = GeminiProvider(api_key="", model="gemini-2.5-flash", live_enabled=True)
        with pytest.raises(GeminiKeyMissingError):
            provider._check_safety_switch()


# ==============================================================================
# TEST 5: Provider factory resolves Gemini correctly
# ==============================================================================


def test_provider_factory_resolves_gemini_correctly():
    """Test 5: LLMRuntimeFactory resolves GeminiProvider when LLM_PROVIDER=gemini."""
    with patch.dict(
        os.environ,
        {
            "LLM_PROVIDER": "gemini",
            "GEMINI_API_KEY": "AIzaSyFakeTestKey12345",
            "GEMINI_MODEL": "gemini-2.5-flash",
            "GEMINI_LIVE_ENABLED": "true",
        },
    ):
        provider_type = LLMRuntimeFactory.get_selected_provider_type()
        assert provider_type == "gemini"
        assert LLMRuntimeFactory.is_live_enabled() is True
        assert LLMRuntimeFactory.probe_readiness() == "AVAILABLE"

        provider = LLMRuntimeFactory.get_llm_provider()
        assert isinstance(provider, GeminiProvider)
        assert provider.model == "gemini-2.5-flash"


# ==============================================================================
# TEST 6: Provider metadata serialized correctly
# ==============================================================================


def test_gemini_provider_metadata_serialized_correctly():
    """Test 6: Token and latency metadata are recorded and exposed via get_last_metadata."""
    valid_draft = _make_schema_valid_draft_dict()
    body = _make_gemini_api_response_body(
        json.dumps(valid_draft),
        prompt_tokens=312,
        candidate_tokens=144,
        total_tokens=456,
    )

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = body
    mock_client.post.return_value = mock_resp

    provider = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="mock-gemini-key",
        live_enabled=True,
        client=mock_client,
    )

    provider.generate(system_prompt="sys", user_prompt="usr")
    meta = provider.get_last_metadata()

    assert meta is not None
    assert meta.provider == "gemini"
    assert meta.model == "gemini-2.5-flash"
    assert meta.input_tokens == 312
    assert meta.output_tokens == 144
    assert meta.total_tokens == 456
    assert meta.latency_ms is not None and meta.latency_ms >= 0


# ==============================================================================
# TEST 7: Gemini experiment does not identify itself as OpenAI
# ==============================================================================


def test_gemini_experiment_does_not_identify_itself_as_openai(tmp_path: Path):
    """Test 7: Summary report displays GeminiProvider and Gemini scientific statement."""
    valid_draft = _make_schema_valid_draft_dict()
    body = _make_gemini_api_response_body(json.dumps(valid_draft))

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = body
    mock_client.post.return_value = mock_resp

    provider = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="mock-gemini-key",
        live_enabled=True,
        client=mock_client,
    )

    ctx = _make_mock_detection_context("TICKET-LLM-001")
    runner = LLMStabilityExperimentRunner(
        provider=provider,
        runs_per_ticket=1,
        output_dir=tmp_path,
    )

    summary = runner.execute_experiment({"TICKET-LLM-001": {"context": ctx, "ticket_id": "TICKET-LLM-001"}})
    md_report = summary.to_markdown()

    assert "Provider Class | `GeminiProvider`" in md_report
    assert "Model Identifier | `gemini-2.5-flash`" in md_report
    assert "The stability experiment evaluates the selected Gemini model under the fixed SigmaGen grounded context." in md_report
    assert "OpenAIResponsesProvider" not in md_report


# ==============================================================================
# TEST 8: Context fingerprint invariant unchanged
# ==============================================================================


def test_gemini_context_fingerprint_invariant_unchanged(tmp_path: Path):
    """Test 8: Context fingerprint before and after remains identical across trials."""
    valid_draft = _make_schema_valid_draft_dict()
    body = _make_gemini_api_response_body(json.dumps(valid_draft))

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = body
    mock_client.post.return_value = mock_resp

    provider = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="mock-gemini-key",
        live_enabled=True,
        client=mock_client,
    )

    ctx = _make_mock_detection_context("TICKET-LLM-001")
    expected_fp = compute_context_fingerprint(ctx)

    runner = LLMStabilityExperimentRunner(
        provider=provider,
        runs_per_ticket=2,
        output_dir=tmp_path,
    )

    summary = runner.execute_experiment({"TICKET-LLM-001": {"context": ctx, "ticket_id": "TICKET-LLM-001"}})

    assert summary.all_contexts_fixed is True
    assert summary.context_fingerprints["TICKET-LLM-001"] == expected_fp


# ==============================================================================
# TEST 9: No secrets in artifacts
# ==============================================================================


def test_no_secrets_in_gemini_artifacts(tmp_path: Path):
    """Test 9: Secret API key is never leaked into disk artifacts."""
    secret_key = "AIzaSySuperSecretGeminiKeyDoNotLeak123456"
    valid_draft = _make_schema_valid_draft_dict()
    body = _make_gemini_api_response_body(json.dumps(valid_draft))

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = body
    mock_client.post.return_value = mock_resp

    provider = GeminiProvider(
        model="gemini-2.5-flash",
        api_key=secret_key,
        live_enabled=True,
        client=mock_client,
    )

    ctx = _make_mock_detection_context("TICKET-LLM-001")
    runner = LLMStabilityExperimentRunner(
        provider=provider,
        runs_per_ticket=1,
        output_dir=tmp_path,
    )

    runner.execute_experiment({"TICKET-LLM-001": {"context": ctx, "ticket_id": "TICKET-LLM-001"}})

    # Scan all generated files
    for path in tmp_path.rglob("*"):
        if path.is_file():
            content = path.read_text(encoding="utf-8", errors="ignore")
            assert secret_key not in content, f"Secret leaked in artifact: {path}"


# ==============================================================================
# TEST 10: Gemini sampling setting and temperature reporting
# ==============================================================================


def test_gemini_sampling_setting_and_temperature_reporting(tmp_path: Path):
    """Test 10: Gemini provider exposes temperature=0.0 and sampling_setting='temperature=0.0' in report."""
    provider = GeminiProvider(
        model="gemini-3.6-flash",
        api_key="mock-gemini-key",
        live_enabled=True,
        temperature=0.0,
        client=MagicMock(),
    )
    assert provider.temperature == 0.0
    assert provider.sampling_setting == "temperature=0.0"

    valid_draft = _make_schema_valid_draft_dict()
    body = _make_gemini_api_response_body(json.dumps(valid_draft))
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = body
    provider._client.post.return_value = mock_resp

    ctx = _make_mock_detection_context("TICKET-LLM-001")
    runner = LLMStabilityExperimentRunner(
        provider=provider,
        runs_per_ticket=1,
        output_dir=tmp_path,
    )

    summary = runner.execute_experiment({"TICKET-LLM-001": {"context": ctx, "ticket_id": "TICKET-LLM-001"}})
    assert summary.sampling_setting == "temperature=0.0"

    md_report = summary.to_markdown()
    assert "| Sampling Setting | `temperature=0.0` |" in md_report


# ==============================================================================
# TEST 11: Gemini structured output mode reporting
# ==============================================================================


def test_gemini_structured_output_mode_reporting(tmp_path: Path):
    """Test 11: Explicit JSON-mode generation with local Pydantic validation is reported (no native claim)."""
    provider = GeminiProvider(
        model="gemini-3.6-flash",
        api_key="mock-gemini-key",
        live_enabled=True,
        client=MagicMock(),
    )
    expected_mode = "JSON-mode generation with local Pydantic schema validation"
    assert provider.structured_output_mode == expected_mode

    valid_draft = _make_schema_valid_draft_dict()
    body = _make_gemini_api_response_body(json.dumps(valid_draft))
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = body
    provider._client.post.return_value = mock_resp

    ctx = _make_mock_detection_context("TICKET-LLM-001")
    runner = LLMStabilityExperimentRunner(
        provider=provider,
        runs_per_ticket=1,
        output_dir=tmp_path,
    )

    summary = runner.execute_experiment({"TICKET-LLM-001": {"context": ctx, "ticket_id": "TICKET-LLM-001"}})
    assert summary.structured_output_mode == expected_mode

    md_report = summary.to_markdown()
    assert f"| Structured Output Mode | `{expected_mode}` |" in md_report
    assert "native schema-constrained" not in md_report


# ==============================================================================
# TEST 12: Malformed response preserves diagnostic in validation_messages
# ==============================================================================


def test_malformed_response_preserves_error_diagnostic_in_validation_messages(tmp_path: Path):
    """Test 12: Runner preserves exact GeminiMalformedResponseError diagnostic instead of 'Empty draft payload'."""
    diagnostic_msg = "Failed to decode Gemini response as JSON: Expecting value: line 1 column 1 (char 0)"
    mock_provider = MagicMock(spec=GeminiProvider)
    mock_provider.model = "gemini-3.6-flash"
    mock_provider.sampling_setting = "temperature=0.0"
    mock_provider.structured_output_mode = "JSON-mode generation with local Pydantic schema validation"
    mock_provider.generate.side_effect = GeminiMalformedResponseError(diagnostic_msg)
    mock_provider.get_last_metadata.return_value = None

    ctx = _make_mock_detection_context("TICKET-LLM-001")
    runner = LLMStabilityExperimentRunner(
        provider=mock_provider,
        runs_per_ticket=1,
        output_dir=tmp_path,
    )

    summary = runner.execute_experiment({"TICKET-LLM-001": {"context": ctx, "ticket_id": "TICKET-LLM-001"}})
    assert len(summary.trials) == 1
    t = summary.trials[0]

    assert t.provider_call_status == "SUCCESS"
    assert t.structured_output_status == "FAILED"
    assert t.validation_status == "STRUCTURED_OUTPUT_FAILED"
    assert t.validation_messages == [diagnostic_msg]
    assert diagnostic_msg in t.validation_messages[0]
    assert "Empty draft payload" not in t.validation_messages

    # Also verify CSV row serialization contains validation_messages
    csv_row = t.to_csv_row()
    assert "validation_messages" in csv_row
    assert diagnostic_msg in csv_row["validation_messages"]


# ==============================================================================
# TEST 13: Specification identity binds to internal ctx.ticket.ticket_id
# ==============================================================================


def test_specification_identity_binds_to_internal_context_ticket_id(tmp_path: Path):
    """Test 13: External experiment ticket id != internal context ticket id, but spec binds to internal UUID without false ANTI_LEAKAGE."""
    external_ticket_id = "TICKET-LLM-001"
    internal_uuid = "a5d47ab9-9309-5320-8d3f-1eb354b3376d"
    assert external_ticket_id != internal_uuid

    # Create context with internal UUID
    ctx = _make_mock_detection_context(ticket_id=internal_uuid)
    assert ctx.ticket.ticket_id == internal_uuid

    valid_draft = _make_schema_valid_draft_dict()
    body = _make_gemini_api_response_body(json.dumps(valid_draft))
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = body

    mock_client = MagicMock()
    mock_client.post.return_value = mock_resp

    provider = GeminiProvider(
        model="gemini-3.6-flash",
        api_key="mock-gemini-key",
        live_enabled=True,
        client=mock_client,
    )

    # Use a spy validator to inspect the exact DetectionSpecification passed into validate()
    from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
    real_validator = DetectionSpecValidator()
    captured_specs = []

    original_validate = real_validator.validate

    def spy_validate(spec, context):
        captured_specs.append(spec)
        return original_validate(spec, context)

    real_validator.validate = spy_validate

    runner = LLMStabilityExperimentRunner(
        provider=provider,
        validator=real_validator,
        runs_per_ticket=1,
        output_dir=tmp_path,
    )

    summary = runner.execute_experiment({external_ticket_id: {"context": ctx, "ticket_id": external_ticket_id}})

    # 1. Verify trial records preserve external experiment ticket_id
    assert len(summary.trials) == 1
    trial = summary.trials[0]
    assert trial.ticket_id == external_ticket_id
    assert external_ticket_id in summary.ticket_metrics

    # 2. Verify DetectionSpecification.ticket_id was bound to ctx.ticket.ticket_id (internal UUID)
    assert len(captured_specs) == 1
    assert captured_specs[0].ticket_id == ctx.ticket.ticket_id
    assert captured_specs[0].ticket_id == internal_uuid
    assert captured_specs[0].ticket_id != external_ticket_id

    # 3. Verify no false ANTI_LEAKAGE identity mismatch error was generated
    assert "ANTI_LEAKAGE" not in trial.error_categories
    for msg in trial.validation_messages:
        assert "Ticket identity mismatch" not in msg
