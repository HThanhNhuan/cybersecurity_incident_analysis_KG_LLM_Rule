"""Unit tests for LLM Generation Stability Evaluator (Phase APP-5.6).

Verifies metric computation, three-tier failure decoupling, and pipeline context synchronization:
1. 5 identical drafts -> field Jaccard = 1.0, ATT&CK Jaccard = 1.0, logsource agreement = 1.0, condition agreement = 1.0
2. Distinct required_fields -> Jaccard computed correctly
3. Distinct ATT&CK techniques -> Jaccard computed correctly
4. Condition with different whitespace and boolean casing -> normalized agreement = 1.0
5. Case A (API timeout/error) -> GENERATION_FAILED, not counted as REJECTED
6. Case B (Malformed structured output) -> STRUCTURED_OUTPUT_FAILED, not counted as validator rejection
7. Case C (Schema-valid draft, validator reject) -> REJECTED
8. Case D (Schema-valid draft, validator revision) -> NEEDS_REVISION
9. Case E (KG-assisted context metadata verification) -> generation_architecture = KG_ASSISTED, kg_mode = EXECUTED
10. Case F (Flat retrieval fallback) -> generation_architecture = FLAT_RETRIEVAL_NO_KG
11. Context fingerprint mismatch across trials -> flags CONTEXT_NOT_FIXED
12. Selection values with sorted list normalization -> Jaccard computed correctly
13. CSV, JSON, and Markdown report serialization integrity
"""

from __future__ import annotations

import json
from typing import Any, Dict, List
import pytest

from backend.analysis.llm_stability_evaluator import (
    LLMStabilityEvaluator,
    StabilityTrialRecord,
    normalize_condition,
    pairwise_exact_agreement,
    pairwise_jaccard,
)


def _make_base_draft(
    title: str = "Test Rule",
    required_fields: List[str] = None,
    attack_techniques: List[Dict[str, Any]] = None,
    category: str = "process_creation",
    product: str = "windows",
    service: str = None,
    condition: str = "sel_1",
    selection_conditions: List[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "title": title,
        "detection_objective": "Test objective",
        "attack_techniques": attack_techniques or [{"technique_id": "T1059.001", "name": "PowerShell"}],
        "log_source": {
            "category": category,
            "product": product,
            "service": service,
        },
        "required_fields": required_fields or ["Image", "CommandLine"],
        "selection_conditions": selection_conditions or [
            {"selection_id": "sel_1", "field": "CommandLine", "operator": "contains", "value": "-enc"}
        ],
        "filters": [],
        "condition": condition,
        "evidence_ids": ["ev_1"],
    }


def _make_trial(
    ticket_id: str = "TICKET-1",
    rep: int = 1,
    status: str = "VERIFIED",
    provider_call_status: str = "SUCCESS",
    structured_output_status: str = "SUCCESS",
    validator_status: str = "VERIFIED",
    draft: Dict[str, Any] = None,
    fingerprint: str = "fp_fixed_12345",
    latency_ms: float = 1200.0,
    input_tokens: int = 500,
    output_tokens: int = 150,
    total_tokens: int = 650,
    messages: List[str] = None,
    gen_error: str = None,
) -> StabilityTrialRecord:
    return StabilityTrialRecord(
        experiment_id="exp_test_unit",
        trial_id=f"trial_{ticket_id}_rep{rep}",
        ticket_id=ticket_id,
        repetition_index=rep,
        model_identifier="gpt-4o",
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        started_at="2026-11-13T20:00:00Z",
        context_fingerprint=fingerprint,
        provider_call_status=provider_call_status,
        structured_output_status=structured_output_status,
        validation_status=status,
        validator_status=validator_status,
        latency_ms=latency_ms,
        structured_draft=draft,
        validated_confidence=0.95 if status == "VERIFIED" else 0.5,
        validation_messages=messages or [],
        error_categories=["FIELD_GROUNDING"] if status == "NEEDS_REVISION" else [],
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=total_tokens,
        generation_error=gen_error,
    )


# ==============================================================================
# TEST CASES
# ==============================================================================


def test_five_identical_drafts():
    """5 identical drafts -> all stability metrics must be strictly 1.0 (100%)."""
    base_draft = _make_base_draft()
    trials = [_make_trial(ticket_id="TICKET-A", rep=i, draft=base_draft) for i in range(1, 6)]

    evaluator = LLMStabilityEvaluator(
        experiment_id="exp_identical",
        model_identifier="gpt-4o",
    )
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-A"]
    assert tm.runs == 5
    assert tm.successful_provider_calls == 5
    assert tm.failed_provider_calls == 0
    assert tm.schema_valid_responses == 5
    assert tm.structured_output_failures == 0
    assert tm.verified_count == 5
    assert tm.provider_success_rate == 1.0
    assert tm.structured_output_success_rate == 1.0
    assert tm.verification_pass_rate == 1.0
    assert tm.validation_failure_rate == 0.0

    # Jaccard and agreement metrics
    assert tm.required_fields_jaccard["mean"] == 1.0
    assert tm.attack_jaccard["mean"] == 1.0
    assert tm.log_source_agreement_rate == 1.0
    assert tm.log_source_all_identical is True
    assert tm.condition_agreement_rate == 1.0
    assert tm.condition_all_identical is True
    assert tm.selection_fields_jaccard["mean"] == 1.0
    assert tm.selection_values_jaccard["mean"] == 1.0


def test_different_required_fields():
    """Distinct required_fields -> pairwise Jaccard correctly computed."""
    d1 = _make_base_draft(required_fields=["Image", "CommandLine"])
    d2 = _make_base_draft(required_fields=["CommandLine", "ParentImage"])
    # Intersection = 1, Union = 3 -> J = 1/3 = 0.3333

    trials = [
        _make_trial(ticket_id="TICKET-B", rep=1, draft=d1),
        _make_trial(ticket_id="TICKET-B", rep=2, draft=d2),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_rf", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-B"]
    assert tm.required_fields_jaccard["mean"] == pytest.approx(1 / 3, abs=1e-3)


def test_different_attack_techniques():
    """Distinct ATT&CK techniques -> pairwise Jaccard correctly computed."""
    d1 = _make_base_draft(attack_techniques=[{"technique_id": "T1059.001"}, {"technique_id": "T1059.003"}])
    d2 = _make_base_draft(attack_techniques=[{"technique_id": "T1059.001"}])
    # Intersection = 1, Union = 2 -> J = 0.5

    trials = [
        _make_trial(ticket_id="TICKET-C", rep=1, draft=d1),
        _make_trial(ticket_id="TICKET-C", rep=2, draft=d2),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_att", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-C"]
    assert tm.attack_jaccard["mean"] == 0.5


def test_condition_whitespace_and_boolean_casing_normalization():
    """Conditions differing only in whitespace or boolean casing match after normalization."""
    d1 = _make_base_draft(condition="sel_1   AND   sel_2")
    d2 = _make_base_draft(condition="sel_1 and sel_2")
    d3 = _make_base_draft(condition="  sel_1 And sel_2  ")

    trials = [
        _make_trial(ticket_id="TICKET-D", rep=1, draft=d1),
        _make_trial(ticket_id="TICKET-D", rep=2, draft=d2),
        _make_trial(ticket_id="TICKET-D", rep=3, draft=d3),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_cond", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-D"]
    assert tm.condition_agreement_rate == 1.0
    assert tm.condition_all_identical is True


def test_case_a_api_timeout_generation_failed():
    """Case A: API timeout/network failure -> GENERATION_FAILED, not counted as REJECTED."""
    d_verified = _make_base_draft()
    trials = [
        _make_trial(ticket_id="TICKET-A1", rep=1, status="VERIFIED", draft=d_verified),
        _make_trial(
            ticket_id="TICKET-A1",
            rep=2,
            status="GENERATION_FAILED",
            provider_call_status="FAILED",
            structured_output_status="NOT_APPLICABLE",
            validator_status="NOT_APPLICABLE",
            draft=None,
            gen_error="API Request Timed Out (APITimeoutError)",
        ),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_timeout", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-A1"]
    assert tm.runs == 2
    assert tm.successful_provider_calls == 1
    assert tm.failed_provider_calls == 1
    assert tm.schema_valid_responses == 1
    assert tm.verified_count == 1
    assert tm.rejected_count == 0  # CRITICAL: not rejected
    assert tm.provider_success_rate == 0.5
    assert tm.structured_output_success_rate == 1.0
    # Verification pass rate strictly over validator-evaluated drafts (1/1 = 1.0)
    assert tm.verification_pass_rate == 1.0

    dist = summary.overall_status_distribution
    assert dist["GENERATION_FAILED"] == 1
    assert dist["VERIFIED"] == 1
    assert dist["REJECTED"] == 0


def test_case_b_malformed_structured_output_failed():
    """Case B: Malformed structured output -> STRUCTURED_OUTPUT_FAILED, not counted as validator rejection."""
    d_verified = _make_base_draft()
    trials = [
        _make_trial(ticket_id="TICKET-B1", rep=1, status="VERIFIED", draft=d_verified),
        _make_trial(
            ticket_id="TICKET-B1",
            rep=2,
            status="STRUCTURED_OUTPUT_FAILED",
            provider_call_status="SUCCESS",
            structured_output_status="FAILED",
            validator_status="NOT_APPLICABLE",
            draft=None,
            messages=["Failed to decode response as JSON: Unterminated string"],
        ),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_struct_fail", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-B1"]
    assert tm.runs == 2
    assert tm.successful_provider_calls == 2
    assert tm.failed_provider_calls == 0
    assert tm.structured_output_failures == 1
    assert tm.schema_valid_responses == 1
    assert tm.verified_count == 1
    assert tm.rejected_count == 0  # CRITICAL: schema failure is NOT a validator rejection!
    assert tm.provider_success_rate == 1.0
    assert tm.structured_output_success_rate == 0.5
    # Verification pass rate on drafts that reached validator (1/1 = 1.0)
    assert tm.verification_pass_rate == 1.0

    dist = summary.overall_status_distribution
    assert dist["STRUCTURED_OUTPUT_FAILED"] == 1
    assert dist["VERIFIED"] == 1
    assert dist["REJECTED"] == 0


def test_case_c_schema_valid_validator_rejected():
    """Case C: Schema-valid draft but validator rejected -> REJECTED."""
    d_rejected = _make_base_draft()
    trials = [
        _make_trial(
            ticket_id="TICKET-C1",
            rep=1,
            status="REJECTED",
            provider_call_status="SUCCESS",
            structured_output_status="SUCCESS",
            validator_status="REJECTED",
            draft=d_rejected,
            messages=["Log source category 'unknown_cat' is not grounded in detection context"],
        ),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_val_rej", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-C1"]
    assert tm.runs == 1
    assert tm.successful_provider_calls == 1
    assert tm.schema_valid_responses == 1
    assert tm.rejected_count == 1
    assert tm.verification_pass_rate == 0.0
    assert tm.validation_failure_rate == 1.0


def test_case_d_schema_valid_validator_needs_revision():
    """Case D: Schema-valid draft but validator returned NEEDS_REVISION."""
    d_rev = _make_base_draft()
    trials = [
        _make_trial(
            ticket_id="TICKET-D1",
            rep=1,
            status="NEEDS_REVISION",
            provider_call_status="SUCCESS",
            structured_output_status="SUCCESS",
            validator_status="NEEDS_REVISION",
            draft=d_rev,
            messages=["Field 'CommandLine' is not grounded in required_fields"],
        ),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_val_rev", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-D1"]
    assert tm.runs == 1
    assert tm.needs_revision_count == 1
    assert tm.rejected_count == 0
    assert tm.verification_pass_rate == 0.0
    assert tm.validation_failure_rate == 1.0


def test_case_e_kg_assisted_context_metadata():
    """Case E: When runtime KG is available and contributes data, metadata proves KG_ASSISTED and EXECUTED."""
    d = _make_base_draft()
    trials = [_make_trial(ticket_id="TICKET-E1", rep=1, draft=d)]

    context_meta = {
        "TICKET-E1": {
            "generation_architecture": "KG_ASSISTED",
            "kg_mode": "EXECUTED",
            "kg_contributed_to_fusion": True,
            "kg_candidate_count": 3,
            "kg_path_count": 15,
        }
    }

    evaluator = LLMStabilityEvaluator(experiment_id="exp_kg_meta", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials, context_metadata=context_meta)

    tm = summary.ticket_metrics["TICKET-E1"]
    assert tm.generation_architecture == "KG_ASSISTED"
    assert tm.kg_mode == "EXECUTED"
    assert tm.kg_contributed_to_fusion is True
    assert summary.context_architectures["TICKET-E1"] == "KG_ASSISTED"


def test_case_f_flat_retrieval_fallback():
    """Case F: When KG is unavailable, report must declare FLAT_RETRIEVAL_NO_KG without claiming KG."""
    d = _make_base_draft()
    trials = [_make_trial(ticket_id="TICKET-F1", rep=1, draft=d)]

    context_meta = {
        "TICKET-F1": {
            "generation_architecture": "FLAT_RETRIEVAL_NO_KG",
            "kg_mode": "NOT_AVAILABLE",
            "kg_contributed_to_fusion": False,
            "kg_candidate_count": 0,
            "kg_path_count": 0,
        }
    }

    evaluator = LLMStabilityEvaluator(experiment_id="exp_flat_meta", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials, context_metadata=context_meta)

    tm = summary.ticket_metrics["TICKET-F1"]
    assert tm.generation_architecture == "FLAT_RETRIEVAL_NO_KG"
    assert tm.kg_mode == "NOT_AVAILABLE"
    assert tm.kg_contributed_to_fusion is False


def test_context_fingerprint_mismatch_flags_context_not_fixed():
    """If context fingerprints differ across trials, must flag CONTEXT_NOT_FIXED."""
    d1 = _make_base_draft()
    d2 = _make_base_draft()
    trials = [
        _make_trial(ticket_id="TICKET-G", rep=1, draft=d1, fingerprint="fp_hash_aaa"),
        _make_trial(ticket_id="TICKET-G", rep=2, draft=d2, fingerprint="fp_hash_bbb"),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_ctx", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-G"]
    assert tm.context_fixed is False
    assert summary.all_contexts_fixed is False

    md = summary.to_markdown()
    assert "CONTEXT_NOT_FIXED DETECTED" in md


def test_selection_values_normalized_list_sorting():
    """Selection values containing lists are normalized by sorting before comparison."""
    d1 = _make_base_draft(
        selection_conditions=[
            {"selection_id": "sel_img", "field": "Image", "operator": "endswith", "value": ["powershell.exe", "pwsh.exe"]}
        ]
    )
    d2 = _make_base_draft(
        selection_conditions=[
            {"selection_id": "sel_img", "field": "Image", "operator": "endswith", "value": ["pwsh.exe", "powershell.exe"]}
        ]
    )

    trials = [
        _make_trial(ticket_id="TICKET-H", rep=1, draft=d1),
        _make_trial(ticket_id="TICKET-H", rep=2, draft=d2),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_norm", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-H"]
    assert tm.selection_values_jaccard["mean"] == 1.0


def test_serialization_integrity():
    """Verify CSV, JSON, and Markdown serialization integrity."""
    d = _make_base_draft()
    trials = [
        _make_trial(ticket_id="TICKET-I", rep=1, draft=d),
        _make_trial(ticket_id="TICKET-I", rep=2, draft=d),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_ser", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    # JSON
    j_dict = summary.to_dict()
    assert j_dict["experiment_id"] == "exp_ser"
    assert j_dict["overall_verification_pass_rate"] == 1.0
    assert "TICKET-I" in j_dict["ticket_metrics"]

    # CSV
    csv_str = summary.to_csv()
    csv_lines = csv_str.strip().split("\n")
    assert len(csv_lines) == 3  # Header + 2 trials
    assert "provider_call_status,structured_output_status,validation_status" in csv_lines[0]
    assert "TICKET-I" in csv_lines[1]

    # Markdown
    md_str = summary.to_markdown()
    assert "# LLM Generation Stability Experiment Summary" in md_str
    assert "| `TICKET-I` |" in md_str


def test_validator_execution_failed_not_counted_as_rejected():
    """Schema-valid draft + unexpected validator execution exception -> VALIDATOR_EXECUTION_FAILED.

    Methodological invariant:
    - VALIDATOR_EXECUTION_FAILED must NOT be mapped to REJECTED.
    - rejected_count must be 0.
    - validator_execution_failures must be 1.
    - verification_pass_rate is evaluated only on completed validations (1/1 = 1.0).
    - validator_execution_success_rate = 1/2 = 0.5.
    """
    d_verified = _make_base_draft()
    d_failed_exec = _make_base_draft()

    trials = [
        _make_trial(
            ticket_id="TICKET-VAL-ERR",
            rep=1,
            status="VERIFIED",
            provider_call_status="SUCCESS",
            structured_output_status="SUCCESS",
            validator_status="VERIFIED",
            draft=d_verified,
        ),
        _make_trial(
            ticket_id="TICKET-VAL-ERR",
            rep=2,
            status="VALIDATOR_EXECUTION_FAILED",
            provider_call_status="SUCCESS",
            structured_output_status="SUCCESS",
            validator_status="EXECUTION_FAILED",
            draft=d_failed_exec,
            messages=["Validator execution exception: RuntimeError('Unexpected internal validator bug')"],
        ),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_val_exec_fail", model_identifier="gpt-4o")
    summary = evaluator.evaluate_trials(trials)

    tm = summary.ticket_metrics["TICKET-VAL-ERR"]
    assert tm.runs == 2
    assert tm.successful_provider_calls == 2
    assert tm.failed_provider_calls == 0
    assert tm.schema_valid_responses == 2
    assert tm.structured_output_failures == 0
    assert tm.validator_execution_failures == 1
    assert tm.successful_validator_executions == 1
    assert tm.verified_count == 1
    assert tm.needs_revision_count == 0
    assert tm.rejected_count == 0  # CRITICAL: Execution error is NEVER counted as REJECTED!

    assert tm.provider_success_rate == 1.0
    assert tm.structured_output_success_rate == 1.0
    assert tm.validator_execution_success_rate == 0.5
    # Verification pass rate strictly on evaluated drafts (1 verified / 1 evaluated = 1.0)
    assert tm.verification_pass_rate == 1.0
    assert tm.validation_failure_rate == 0.0

    dist = summary.overall_status_distribution
    assert dist["VALIDATOR_EXECUTION_FAILED"] == 1
    assert dist["VERIFIED"] == 1
    assert dist["REJECTED"] == 0
    assert dist["NEEDS_REVISION"] == 0

    assert summary.validator_execution_failures == 1
    assert summary.successful_validator_executions == 1
    assert summary.overall_validator_execution_success_rate == 0.5
    assert summary.overall_verification_pass_rate == 1.0


def test_runner_handles_validator_exception_as_validator_execution_failed(tmp_path):
    """When DetectionSpecValidator.validate raises an exception, runner records VALIDATOR_EXECUTION_FAILED."""
    from unittest.mock import MagicMock
    from backend.analysis.llm_stability_evaluator import LLMStabilityExperimentRunner
    from backend.detection_spec.context_models import (
        ContextTicketSummary,
        DetectionGenerationContext,
    )

    mock_provider = MagicMock()
    mock_provider.model = "gpt-4o"
    mock_provider.generate.return_value = {
        "title": "Test Rule",
        "detection_objective": "Test objective",
        "attack_techniques": [{"attack_id": "T1059.001", "technique_name": "PowerShell"}],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "service": None,
        },
        "required_fields": ["CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_1",
                "field": "CommandLine",
                "operator": "contains",
                "value": "-enc",
                "evidence_ids": ["ev_1"],
            }
        ],
        "filters": [],
        "condition": "sel_1",
        "rationale": "Test rationale grounded in evidence",
        "evidence_ids": ["ev_1"],
    }

    mock_validator = MagicMock()
    mock_validator.validate.side_effect = RuntimeError("Simulated crash in validator internals")

    # Create dummy context
    ticket_summary = ContextTicketSummary(
        ticket_id="TICKET-RUNNER-TEST",
        title="Test Ticket",
        description="Test narrative",
        severity="medium",
        source="CTI_OBSERVABLE",
    )
    ctx = DetectionGenerationContext(
        ticket=ticket_summary,
        evidence_bundle_summary={"bundle_id": "bundle-test-123"},
        evidence_items=[],
        detection_context={
            "required_fields": ["CommandLine"],
            "required_log_sources": [{"category": "process_creation", "product": "windows"}],
            "attack_techniques": ["T1059.001"],
        },
    )

    context_items = {
        "TICKET-RUNNER-TEST": {
            "ticket_id": "TICKET-RUNNER-TEST",
            "context": ctx,
            "generation_architecture": "KG_ASSISTED",
            "retrieval_mode": "HYBRID_BM25_DENSE_RRF",
            "kg_mode": "EXECUTED",
            "kg_candidate_count": 5,
            "kg_path_count": 10,
            "bundle_id": "bundle-test-123",
        }
    }

    runner = LLMStabilityExperimentRunner(
        provider=mock_provider,
        validator=mock_validator,
        runs_per_ticket=2,
        output_dir=tmp_path / "out",
        experiment_id="exp_runner_val_err",
    )

    summary = runner.execute_experiment(context_items)

    assert len(summary.trials) == 2
    for trial in summary.trials:
        assert trial.provider_call_status == "SUCCESS"
        assert trial.structured_output_status == "SUCCESS"
        assert trial.validation_status == "VALIDATOR_EXECUTION_FAILED"
        assert trial.validator_status == "EXECUTION_FAILED"
        assert "Simulated crash in validator internals" in trial.validation_messages[0]

    tm = summary.ticket_metrics["TICKET-RUNNER-TEST"]
    assert tm.validator_execution_failures == 2
    assert tm.successful_validator_executions == 0
    assert tm.rejected_count == 0
    assert tm.verified_count == 0
    assert tm.validator_execution_success_rate == 0.0
    assert tm.verification_pass_rate == 0.0


def test_generation_workflow_build_generation_context():
    """Verify GenerationWorkflowService.build_generation_context produces fully synchronized, valid frozen context."""
    from backend.persistence.database import get_session
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    import os
    from pathlib import Path

    os.environ["RESEARCH_RUNTIME_ENABLED"] = "true"
    repo_root = Path(__file__).resolve().parent.parent
    runtime = ResearchRuntimeFactory.get_research_runtime(repo_root=repo_root)

    with get_session() as session:
        wf = GenerationWorkflowService(
            session=session,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            repo_root=repo_root,
        )
        ticket_rec = wf.ticket_repo.get_by_ticket_id("TICKET-LLM-001")
        assert ticket_rec is not None, "TICKET-LLM-001 should exist in seeded database"

        result = wf.build_generation_context(ticket_rec)

        assert result["ticket_id"] == "TICKET-LLM-001"
        assert result["generation_architecture"] == "KG_ASSISTED"
        assert result["retrieval_mode"] == "HYBRID_BM25_DENSE_RRF"
        assert result["kg_mode"] == "EXECUTED"
        assert result["kg_candidate_count"] > 0
        assert result["kg_path_count"] > 0
        assert len(result["context_fingerprint"]) == 64
        assert result["context"] is not None
        assert result["bundle"] is not None

        # Verify context provenance has identical synchronization
        prov = result["context"].context_provenance
        assert prov["generation_architecture"] == "KG_ASSISTED"
        assert prov["retrieval_mode"] == "HYBRID_BM25_DENSE_RRF"
        assert prov["kg_mode"] == "EXECUTED"
        assert prov["kg_contributed_to_fusion"] is True
        assert prov["bundle_id"] == result["bundle_id"]


def test_workflow_context_case_a_kg_empty_outputs_flat_architecture():
    """Case A: KG service ran, but candidate/path/edge outputs are empty:
    kg_mode = EXECUTED, kg_contributed_to_fusion = false, generation_architecture = FLAT_RETRIEVAL_NO_KG.
    """
    from unittest.mock import MagicMock
    from backend.persistence.database import get_session
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    import os
    from pathlib import Path

    os.environ["RESEARCH_RUNTIME_ENABLED"] = "true"
    repo_root = Path(__file__).resolve().parent.parent
    runtime = ResearchRuntimeFactory.get_research_runtime(repo_root=repo_root)

    mock_kg = MagicMock()
    mock_kg.expand.return_value = {
        "discovered_evidence_ids": [],
        "path_explanations": [],
        "traversed_edges": [],
        "method_d_candidates": [],
    }

    with get_session() as session:
        wf = GenerationWorkflowService(
            session=session,
            retriever=runtime.retriever,
            graph_service=mock_kg,
            grounding_adapter=runtime.grounding_adapter,
            repo_root=repo_root,
        )
        ticket_rec = wf.ticket_repo.get_by_ticket_id("TICKET-LLM-001")
        result = wf.build_generation_context(ticket_rec)

        assert result["kg_mode"] == "EXECUTED"
        assert result["kg_contributed_to_fusion"] is False
        assert result["generation_architecture"] == "FLAT_RETRIEVAL_NO_KG"

        prov = result["context"].context_provenance
        assert prov["kg_mode"] == "EXECUTED"
        assert prov["kg_contributed_to_fusion"] is False
        assert prov["generation_architecture"] == "FLAT_RETRIEVAL_NO_KG"


def test_workflow_context_case_b_kg_non_empty_outputs_kg_assisted():
    """Case B: KG service ran and contributed actual evidence/paths to fusion:
    kg_mode = EXECUTED, kg_contributed_to_fusion = true, generation_architecture = KG_ASSISTED.
    """
    from backend.persistence.database import get_session
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    import os
    from pathlib import Path

    os.environ["RESEARCH_RUNTIME_ENABLED"] = "true"
    repo_root = Path(__file__).resolve().parent.parent
    runtime = ResearchRuntimeFactory.get_research_runtime(repo_root=repo_root)

    with get_session() as session:
        wf = GenerationWorkflowService(
            session=session,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            repo_root=repo_root,
        )
        ticket_rec = wf.ticket_repo.get_by_ticket_id("TICKET-LLM-001")
        result = wf.build_generation_context(ticket_rec)

        assert result["kg_mode"] == "EXECUTED"
        assert result["kg_contributed_to_fusion"] is True
        assert result["generation_architecture"] == "KG_ASSISTED"

        prov = result["context"].context_provenance
        assert prov["kg_mode"] == "EXECUTED"
        assert prov["kg_contributed_to_fusion"] is True
        assert prov["generation_architecture"] == "KG_ASSISTED"


def test_workflow_context_case_c_retrieval_mode_not_reported():
    """Case C: Retrieval trace does not have mode -> retrieval_mode = RETRIEVAL_MODE_NOT_REPORTED."""
    from backend.persistence.database import get_session
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    import os
    from pathlib import Path

    os.environ["RESEARCH_RUNTIME_ENABLED"] = "true"
    repo_root = Path(__file__).resolve().parent.parent
    runtime = ResearchRuntimeFactory.get_research_runtime(repo_root=repo_root)

    class TraceWithoutModeRetriever:
        def retrieve(self, query_text: str = "", **kwargs):
            real_res, _ = runtime.retriever.retrieve(query_text=query_text, **kwargs)
            return (real_res, {})

    mock_retriever = TraceWithoutModeRetriever()

    with get_session() as session:
        wf = GenerationWorkflowService(
            session=session,
            retriever=mock_retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            repo_root=repo_root,
        )
        ticket_rec = wf.ticket_repo.get_by_ticket_id("TICKET-LLM-001")
        result = wf.build_generation_context(ticket_rec)

        assert result["retrieval_mode"] == "RETRIEVAL_MODE_NOT_REPORTED"
        assert result["context"].context_provenance["retrieval_mode"] == "RETRIEVAL_MODE_NOT_REPORTED"


def test_workflow_context_case_d_retrieval_mode_hybrid_rrf():
    """Case D: Retrieval trace confirms hybrid RRF -> retrieval_mode = HYBRID_BM25_DENSE_RRF."""
    from backend.persistence.database import get_session
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    import os
    from pathlib import Path

    os.environ["RESEARCH_RUNTIME_ENABLED"] = "true"
    repo_root = Path(__file__).resolve().parent.parent
    runtime = ResearchRuntimeFactory.get_research_runtime(repo_root=repo_root)

    class TraceWithHybridRRFRetriever:
        def retrieve(self, query_text: str = "", **kwargs):
            real_res, _ = runtime.retriever.retrieve(query_text=query_text, **kwargs)
            return (real_res, {"mode": "hybrid_rrf"})

    mock_retriever = TraceWithHybridRRFRetriever()

    with get_session() as session:
        wf = GenerationWorkflowService(
            session=session,
            retriever=mock_retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            repo_root=repo_root,
        )
        ticket_rec = wf.ticket_repo.get_by_ticket_id("TICKET-LLM-001")
        result = wf.build_generation_context(ticket_rec)

        assert result["retrieval_mode"] == "HYBRID_BM25_DENSE_RRF"
        assert result["context"].context_provenance["retrieval_mode"] == "HYBRID_BM25_DENSE_RRF"


# ==============================================================================
# STATISTICAL INTERPRETATION TESTS (APP-5.6 / CLEANUP)
# ==============================================================================


def test_statistical_interpretation_case_a_zero_successful_drafts():
    """Case A: 0 successful drafts -> stability metrics = NOT_EVALUABLE / None (not 1.0 / 100%)."""
    trials = [
        _make_trial(
            ticket_id="TICKET-ZERO",
            rep=i,
            status="GENERATION_FAILED",
            provider_call_status="FAILED",
            structured_output_status="NOT_APPLICABLE",
            validator_status="NOT_APPLICABLE",
            draft=None,
            gen_error="API Request Timed Out",
            latency_ms=60000.0,
        )
        for i in range(1, 4)
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_zero", model_identifier="gemini-3.6-flash")
    summary = evaluator.evaluate_trials(trials)

    assert "TICKET-ZERO" in summary.tickets_not_evaluable_for_stability
    assert "TICKET-ZERO" not in summary.tickets_evaluable_for_stability

    tm = summary.ticket_metrics["TICKET-ZERO"]
    assert tm.runs == 3
    assert tm.successful_provider_calls == 0
    assert tm.schema_valid_responses == 0
    assert tm.stability_evaluable is False
    assert tm.stability_status == "NOT_EVALUABLE_INSUFFICIENT_SAMPLES"

    # All stability metrics must be None, NOT 1.0 / 100%
    assert tm.required_fields_jaccard is None
    assert tm.attack_jaccard is None
    assert tm.selection_fields_jaccard is None
    assert tm.selection_values_jaccard is None
    assert tm.log_source_agreement_rate is None
    assert tm.log_source_all_identical is None
    assert tm.condition_agreement_rate is None
    assert tm.condition_all_identical is None

    # Overall summary means must be None (no evaluable tickets)
    assert summary.mean_field_jaccard is None
    assert summary.mean_attack_jaccard is None
    assert summary.mean_log_source_agreement is None
    assert summary.mean_condition_agreement is None

    # Markdown format should render N/A
    md = summary.to_markdown()
    assert "| `TICKET-ZERO` |" in md
    assert "N/A" in md


def test_statistical_interpretation_case_b_single_successful_draft():
    """Case B: 1 successful draft (< 2) -> stability metrics = NOT_EVALUABLE / None (not 1.0 / 100%)."""
    d_verified = _make_base_draft()
    trials = [
        _make_trial(ticket_id="TICKET-SINGLE", rep=1, status="VERIFIED", draft=d_verified, latency_ms=1500.0),
        _make_trial(
            ticket_id="TICKET-SINGLE",
            rep=2,
            status="GENERATION_FAILED",
            provider_call_status="FAILED",
            structured_output_status="NOT_APPLICABLE",
            validator_status="NOT_APPLICABLE",
            draft=None,
            gen_error="API Request Timed Out",
            latency_ms=60000.0,
        ),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_single", model_identifier="gemini-3.6-flash")
    summary = evaluator.evaluate_trials(trials)

    assert "TICKET-SINGLE" in summary.tickets_not_evaluable_for_stability
    assert "TICKET-SINGLE" not in summary.tickets_evaluable_for_stability

    tm = summary.ticket_metrics["TICKET-SINGLE"]
    assert tm.runs == 2
    assert tm.successful_provider_calls == 1
    assert tm.schema_valid_responses == 1
    assert tm.stability_evaluable is False
    assert tm.stability_status == "NOT_EVALUABLE_INSUFFICIENT_SAMPLES"

    assert tm.required_fields_jaccard is None
    assert tm.attack_jaccard is None
    assert tm.selection_fields_jaccard is None
    assert tm.selection_values_jaccard is None
    assert tm.log_source_agreement_rate is None
    assert tm.condition_agreement_rate is None


def test_statistical_interpretation_case_c_two_identical_drafts():
    """Case C: 2 identical drafts (>= 2) -> stability metrics are evaluable and exactly 1.0."""
    d = _make_base_draft()
    trials = [
        _make_trial(ticket_id="TICKET-PAIR", rep=1, status="VERIFIED", draft=d),
        _make_trial(ticket_id="TICKET-PAIR", rep=2, status="VERIFIED", draft=d),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_pair", model_identifier="gemini-3.6-flash")
    summary = evaluator.evaluate_trials(trials)

    assert "TICKET-PAIR" in summary.tickets_evaluable_for_stability
    assert "TICKET-PAIR" not in summary.tickets_not_evaluable_for_stability

    tm = summary.ticket_metrics["TICKET-PAIR"]
    assert tm.stability_evaluable is True
    assert tm.stability_status == "EVALUABLE"
    assert tm.required_fields_jaccard["mean"] == 1.0
    assert tm.attack_jaccard["mean"] == 1.0
    assert tm.selection_fields_jaccard["mean"] == 1.0
    assert tm.selection_values_jaccard["mean"] == 1.0
    assert tm.log_source_agreement_rate == 1.0
    assert tm.log_source_all_identical is True
    assert tm.condition_agreement_rate == 1.0
    assert tm.condition_all_identical is True


def test_statistical_interpretation_case_d_overall_mean_excludes_non_evaluable():
    """Case D: Overall mean strictly excludes non-evaluable tickets from denominator."""
    d = _make_base_draft()
    trials = [
        # Ticket 1: 2 identical successful drafts -> metrics = 1.0
        _make_trial(ticket_id="TICKET-VALID", rep=1, status="VERIFIED", draft=d),
        _make_trial(ticket_id="TICKET-VALID", rep=2, status="VERIFIED", draft=d),
        # Ticket 2: 3 failed calls -> 0 drafts (non-evaluable)
        _make_trial(
            ticket_id="TICKET-FAIL",
            rep=1,
            status="GENERATION_FAILED",
            provider_call_status="FAILED",
            structured_output_status="NOT_APPLICABLE",
            validator_status="NOT_APPLICABLE",
            draft=None,
        ),
        _make_trial(
            ticket_id="TICKET-FAIL",
            rep=2,
            status="GENERATION_FAILED",
            provider_call_status="FAILED",
            structured_output_status="NOT_APPLICABLE",
            validator_status="NOT_APPLICABLE",
            draft=None,
        ),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_exclude", model_identifier="gemini-3.6-flash")
    summary = evaluator.evaluate_trials(trials)

    assert summary.tickets_evaluable_for_stability == ["TICKET-VALID"]
    assert summary.tickets_not_evaluable_for_stability == ["TICKET-FAIL"]

    # Mean must be 1.0 (from TICKET-VALID), NOT (1.0 + None) or divided by 2
    assert summary.mean_field_jaccard == 1.0
    assert summary.mean_attack_jaccard == 1.0
    assert summary.mean_selection_fields_jaccard == 1.0
    assert summary.mean_selection_values_jaccard == 1.0
    assert summary.mean_log_source_agreement == 1.0
    assert summary.mean_condition_agreement == 1.0


def test_statistical_interpretation_case_e_latency_partitioning():
    """Case E: Latency statistics separate all attempts, successful generations, and failed attempts."""
    d = _make_base_draft()
    trials = [
        # 2 Successful calls: 1000ms, 2000ms
        _make_trial(ticket_id="TICKET-LAT", rep=1, status="VERIFIED", draft=d, latency_ms=1000.0),
        _make_trial(ticket_id="TICKET-LAT", rep=2, status="VERIFIED", draft=d, latency_ms=2000.0),
        # 2 Failed calls: 5000ms, 7000ms
        _make_trial(
            ticket_id="TICKET-LAT",
            rep=3,
            status="GENERATION_FAILED",
            provider_call_status="FAILED",
            structured_output_status="NOT_APPLICABLE",
            validator_status="NOT_APPLICABLE",
            draft=None,
            latency_ms=5000.0,
        ),
        _make_trial(
            ticket_id="TICKET-LAT",
            rep=4,
            status="GENERATION_FAILED",
            provider_call_status="FAILED",
            structured_output_status="NOT_APPLICABLE",
            validator_status="NOT_APPLICABLE",
            draft=None,
            latency_ms=7000.0,
        ),
    ]

    evaluator = LLMStabilityEvaluator(experiment_id="exp_lat", model_identifier="gemini-3.6-flash")
    summary = evaluator.evaluate_trials(trials)

    lat_sum = summary.latency_summary
    # All 4 attempts: (1000 + 2000 + 5000 + 7000) / 4 = 3750.0
    assert lat_sum["all_attempts"]["mean"] == 3750.0
    assert lat_sum["all_attempts"]["min"] == 1000.0
    assert lat_sum["all_attempts"]["max"] == 7000.0

    # Successful: (1000 + 2000) / 2 = 1500.0
    assert lat_sum["successful_generations"]["mean"] == 1500.0
    assert lat_sum["successful_generations"]["min"] == 1000.0
    assert lat_sum["successful_generations"]["max"] == 2000.0

    # Failed: (5000 + 7000) / 2 = 6000.0
    assert lat_sum["failed_attempts"]["mean"] == 6000.0
    assert lat_sum["failed_attempts"]["min"] == 5000.0
    assert lat_sum["failed_attempts"]["max"] == 7000.0

    # Also verified on ticket metrics
    tm = summary.ticket_metrics["TICKET-LAT"]
    assert tm.latency_stats["successful_generations"]["mean"] == 1500.0
    assert tm.latency_stats["failed_attempts"]["mean"] == 6000.0




