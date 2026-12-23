"""Focused Scientific Validity & Negative Control Tests for APP-4.4B Paired Ablation.

Verifies the 8 mandatory negative controls and scientific validity invariants:
1. Missing labelled telemetry must not produce numeric F1 (must be null and DETECTION_EFFECTIVENESS_NOT_EVALUATED).
2. A compiled rule without replay must not produce a match count (flat_rule_matches and kg_rule_matches must be null).
3. Missing holdout artifact must not become zero improvement (must be NOT_EVALUATED_ARTIFACT_MISSING with null deltas).
4. A deliberately changed Sigma predicate must be classified as changed (DIFFERENT_DETECTION_LOGIC) even when context IDs are identical.
5. A genuinely identical normalized Sigma predicate must remain identical (SAME_CONTEXT_SAME_RULE) despite metadata differences (id, title, date, author, description).
6. Different retrieval effects and downstream effects must not collapse into a misleading single verdict (must compute dimension-specific verdicts and return MIXED_BY_METRIC / INSUFFICIENT_EVIDENCE).
7. Failed arms must remain in experiment records (BOTH_ARMS_FAILED and ONE_ARM_FAILED preserved with null downstream metrics).
8. Archived experiment links must resolve correctly or be marked archived (flat_run_live_in_db / kg_run_live_in_db false when absent from active DB, with complete flat_arm_archive and kg_arm_archive payloads).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.run_app44b_paired_ablation import (
    REPO_ROOT,
    compare_sigma_pair_logic,
    compute_holdout_retrieval_summary,
    compute_latency_statistics,
    compute_scientific_verdicts,
    evaluate_pair_telemetry,
    normalize_sigma_detection_logic,
    run_provider_sensitivity_validation,
)


def _make_dummy_spec_and_rule(image_val: str = "powershell.exe", cmd_val: str = "-enc", log_cat: str = "process_creation"):
    spec = SimpleNamespace(
        title=f"Detection for {image_val}",
        log_source={"category": log_cat, "product": "windows"},
        selection_conditions=[
            {
                "selection_id": "sel_image",
                "field": "Image",
                "operator": "endswith",
                "value": image_val,
                "evidence_ids": ["ev-001"],
                "rationale": "Image match",
            },
            {
                "selection_id": "sel_cmd",
                "field": "CommandLine",
                "operator": "contains",
                "value": cmd_val,
                "evidence_ids": ["ev-001"],
                "rationale": "Cmd match",
            },
        ],
        condition="sel_image and sel_cmd",
    )
    rule = SimpleNamespace(
        id="rule-uuid-001",
        logical_rule_id="SIGMA-TEST-001",
        title=f"Detection for {image_val}",
        sigma_yaml=f"""title: Detection for {image_val}
id: 11111111-2222-3333-4444-555555555555
status: experimental
logsource:
  category: {log_cat}
  product: windows
detection:
  sel_image:
    Image|endswith: {image_val}
  sel_cmd:
    CommandLine|contains: {cmd_val}
  condition: sel_image and sel_cmd
level: high
""",
    )
    return spec, rule


def test_negative_control_1_missing_labelled_telemetry_produces_null_f1():
    """NC-1: Missing labelled telemetry must not produce numeric F1, precision, recall, FPR, or TP/FP counts."""
    spec_flat, rule_flat = _make_dummy_spec_and_rule()
    spec_kg, rule_kg = _make_dummy_spec_and_rule()

    # Pass benchmark_events=None (no labelled ground truth)
    res = evaluate_pair_telemetry(
        tid="TICKET-LIVE-E2E-002",
        spec_flat=spec_flat,
        spec_kg=spec_kg,
        rule_flat=rule_flat,
        rule_kg=rule_kg,
        flat_spec_status="VERIFIED",
        kg_spec_status="VERIFIED",
        flat_rejection_reasons=[],
        kg_rejection_reasons=[],
        benchmark_events=None,
        mde_process_events=None,
        execute_replay=False,
    )

    assert res["status"] == "DETECTION_EFFECTIVENESS_NOT_EVALUATED"
    assert res["labelled_ground_truth_available"] is False
    assert res["f1_delta"] is None
    assert res["precision_delta"] is None
    assert res["recall_delta"] is None
    assert res["fpr_delta"] is None
    le = res["labelled_evaluation"]
    assert le["status"] == "DETECTION_EFFECTIVENESS_NOT_EVALUATED"
    assert le["flat_metrics"]["f1_score"] is None
    assert le["kg_metrics"]["f1_score"] is None
    assert le["flat_confusion_matrix"]["tp"] is None
    assert le["kg_confusion_matrix"]["tp"] is None


def test_negative_control_2_compiled_rule_without_replay_produces_null_match_count():
    """NC-2: A compiled rule without replay execution must not fabricate a match count (must be null, never 1 or 0)."""
    spec_flat, rule_flat = _make_dummy_spec_and_rule()
    spec_kg, rule_kg = _make_dummy_spec_and_rule()

    res = evaluate_pair_telemetry(
        tid="TICKET-LLM-001",
        spec_flat=spec_flat,
        spec_kg=spec_kg,
        rule_flat=rule_flat,
        rule_kg=rule_kg,
        flat_spec_status="VERIFIED",
        kg_spec_status="VERIFIED",
        flat_rejection_reasons=[],
        kg_rejection_reasons=[],
        benchmark_events=None,
        mde_process_events=None,
        execute_replay=False,
    )

    assert res["flat_rule_matches"] is None
    assert res["kg_rule_matches"] is None
    assert res["unlabelled_replay"]["status"] == "REPLAY_NOT_EXECUTED"
    assert res["unlabelled_replay"]["flat_rule_matches"] is None
    assert res["unlabelled_replay"]["kg_rule_matches"] is None
    assert res["unlabelled_replay"]["match_count_delta"] is None


def test_negative_control_3_missing_holdout_artifact_does_not_become_zero_improvement(tmp_path: Path):
    """NC-3: Missing holdout artifact must return NOT_EVALUATED_ARTIFACT_MISSING and null metrics, never 0.0."""
    non_existent = tmp_path / "missing_kg_eval_metrics.json"
    summary = compute_holdout_retrieval_summary(non_existent, None)

    assert summary["status"] == "NOT_EVALUATED_ARTIFACT_MISSING"
    assert summary["improved_queries"] is None
    assert summary["unchanged_queries"] is None
    assert summary["degraded_queries"] is None
    assert summary["delta_mean_precision_at_10"] is None
    assert summary["delta_mean_recall_at_10"] is None
    assert summary["flat_mean_recall_at_10"] is None
    assert summary["kg_mean_recall_at_10"] is None


def test_negative_control_4_changed_sigma_predicate_detected_even_when_context_identical():
    """NC-4: A deliberately changed Sigma predicate must be classified as DIFFERENT_DETECTION_LOGIC even when context IDs are identical."""
    yaml_a = """title: Rule A
id: 11111111-1111-1111-1111-111111111111
logsource:
  category: process_creation
  product: windows
detection:
  sel_image:
    Image|endswith: powershell.exe
  sel_cmd:
    CommandLine|contains: -enc
  condition: sel_image and sel_cmd
"""
    yaml_b = """title: Rule A
id: 11111111-1111-1111-1111-111111111111
logsource:
  category: process_creation
  product: windows
detection:
  sel_image:
    Image|endswith: powershell.exe
  sel_cmd:
    CommandLine|contains: -EncodedCommand
  condition: sel_image and sel_cmd
"""
    identical_context = ["ev-001", "ev-002", "ev-003"]
    cmp_res = compare_sigma_pair_logic(
        flat_yaml=yaml_a,
        kg_yaml=yaml_b,
        flat_spec_status="VERIFIED",
        kg_spec_status="VERIFIED",
        flat_context_eids=identical_context,
        kg_context_eids=identical_context,
    )

    assert cmp_res["pair_classification"] == "DIFFERENT_DETECTION_LOGIC"
    assert cmp_res["logic_equivalence"] == "DIVERGENT_EXECUTABLE_LOGIC"
    assert cmp_res["flat_detection_fingerprint"] != cmp_res["kg_detection_fingerprint"]
    assert "selections" in cmp_res["differences"]


def test_negative_control_5_identical_sigma_predicate_preserved_despite_metadata_differences():
    """NC-5: A genuinely identical normalized Sigma predicate must remain identical despite metadata differences."""
    yaml_a = """title: Flat Rule Title
id: aaaaaaaa-1111-2222-3333-444444444444
author: Flat Generator
date: '2026-10-01'
description: Flat description text
status: experimental
tags:
  - attack.t1059
logsource:
  product: Windows
  category: process_creation
detection:
  sel_cmd:
    CommandLine|contains: -enc
  sel_image:
    Image|endswith: powershell.exe
  condition:   sel_image   and   sel_cmd  
level: medium
"""
    yaml_b = """title: KG Enriched Rule Title
id: bbbbbbbb-9999-8888-7777-666666666666
author: KG Generator
date: '2026-11-16'
description: Different description with KG lineage notes
status: test
tags:
  - attack.t1059.001
  - attack.execution
logsource:
  category: PROCESS_CREATION
  product: windows
detection:
  sel_image:
    Image|ENDSWITH: powershell.exe
  sel_cmd:
    CommandLine|Contains: -enc
  condition: sel_image and sel_cmd
level: high
"""
    cmp_res = compare_sigma_pair_logic(
        flat_yaml=yaml_a,
        kg_yaml=yaml_b,
        flat_spec_status="VERIFIED",
        kg_spec_status="VERIFIED",
        flat_context_eids=["ev-001"],
        kg_context_eids=["ev-001"],
    )

    assert cmp_res["pair_classification"] == "SAME_CONTEXT_SAME_RULE"
    assert cmp_res["logic_equivalence"] == "IDENTICAL_EXECUTABLE_LOGIC"
    assert cmp_res["flat_detection_fingerprint"] == cmp_res["kg_detection_fingerprint"]
    assert cmp_res["differences"] is None


def test_negative_control_6_disagreeing_dimensions_do_not_collapse_into_uniform_verdict():
    """NC-6: Different retrieval effects and downstream effects must not collapse into a single misleading verdict."""
    results_path = REPO_ROOT / "docs" / "frontend" / "app44_scientific_completeness" / "kg_paired_ablation_results.json"
    assert results_path.is_file(), "kg_paired_ablation_results.json must exist"
    data = json.loads(results_path.read_text(encoding="utf-8"))

    dims = data["scientific_dimensions"]
    required_dims = {
        "RETRIEVAL_EFFECTIVENESS",
        "KG_FUSION_CONTRIBUTION",
        "CONTEXT_SELECTION_EFFECT",
        "SPECIFICATION_EFFECT",
        "SIGMA_DETECTION_LOGIC_EFFECT",
        "EMPIRICAL_DETECTION_EFFECTIVENESS",
        "LATENCY_OVERHEAD",
    }
    assert set(dims.keys()) == required_dims

    assert dims["RETRIEVAL_EFFECTIVENESS"]["verdict"] == "MEASURABLE_REGRESSION"
    assert dims["SIGMA_DETECTION_LOGIC_EFFECT"]["verdict"] == "NO_OBSERVED_DIFFERENCE"
    assert dims["EMPIRICAL_DETECTION_EFFECTIVENESS"]["verdict"] == "INSUFFICIENT_EVIDENCE"
    assert dims["LATENCY_OVERHEAD"]["verdict"] == "INSUFFICIENT_EVIDENCE"

    # Because dimensions disagree, overall verdict must be MIXED_BY_METRIC, never NO_MEASURABLE_DIFFERENCE
    assert data["overall_scientific_verdict"] == "MIXED_BY_METRIC"


def test_negative_control_7_failed_arms_retained_with_null_downstream_metrics():
    """NC-7: Failed arms must remain in experiment records with BOTH_ARMS_FAILED and null downstream detection metrics."""
    results_path = REPO_ROOT / "docs" / "frontend" / "app44_scientific_completeness" / "kg_paired_ablation_results.json"
    data = json.loads(results_path.read_text(encoding="utf-8"))

    failed_tids = {"TICKET-ST2-002", "TICKET-LIVE-E2E-003", "TICKET-DEMO-FINAL-001"}
    found_failed = [p for p in data["pairs"] if p["ticket_id"] in failed_tids]
    assert len(found_failed) == 3

    for p in found_failed:
        assert p["pair_classification"] == "BOTH_ARMS_FAILED"
        assert p["sigma_logic_comparison"]["flat_detection_fingerprint"] is None
        assert p["sigma_logic_comparison"]["kg_detection_fingerprint"] is None
        assert p["telemetry_evaluation"]["status"] == "DETECTION_EFFECTIVENESS_NOT_EVALUATED"
        assert p["telemetry_evaluation"]["flat_rule_matches"] is None
        assert p["telemetry_evaluation"]["kg_rule_matches"] is None
        assert p["telemetry_evaluation"]["f1_delta"] is None
        assert "RULE_COMPILED" in p["timings"]["flat_missing_stages"]
        assert "RULE_COMPILED" in p["timings"]["kg_missing_stages"]


def test_negative_control_8_archived_experiment_records_and_provider_sensitivity():
    """NC-8: Archived experiment records must be self-contained, marked archived when absent from active DB, and sensitivity verified."""
    results_path = REPO_ROOT / "docs" / "frontend" / "app44_scientific_completeness" / "kg_paired_ablation_results.json"
    data = json.loads(results_path.read_text(encoding="utf-8"))

    # Verify snapshot DB exists and matches recorded SHA-256
    repro = data["reproducibility_package"]
    snap_path = REPO_ROOT / repro["isolated_snapshot_db_path"]
    assert snap_path.is_file(), f"Snapshot DB missing at {snap_path}"
    assert hashlib.sha256(snap_path.read_bytes()).hexdigest() == repro["isolated_snapshot_db_sha256"]

    # Verify authoritative data/app.db invariant
    app_db = REPO_ROOT / "data" / "app.db"
    assert hashlib.sha256(app_db.read_bytes()).hexdigest() == "10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec"

    # Verify provider sensitivity audit
    sens = run_provider_sensitivity_validation()
    assert sens["measured_sensitivity"]["predicate_sensitive_to_additional_relevant_evidence"] is False
    assert sens["measured_sensitivity"]["citation_sensitive_to_non_first_evidence"] is False
    assert sens["measured_sensitivity"]["citation_sensitive_to_first_slot_swap"] is True

    # Verify every pair has complete flat_arm_archive and kg_arm_archive
    for p in data["pairs"]:
        assert p["flat_run_live_in_db"] is False
        assert p["kg_run_live_in_db"] is False
        assert p["execution_persistence_mode"] == "ISOLATED_ARCHIVED_SNAPSHOT"
        assert p["flat_arm_archive"]["run_id"] == p["flat_run_id"]
        assert p["kg_arm_archive"]["run_id"] == p["kg_run_id"]
        assert len(p["flat_arm_archive"]["steps"]) >= 7
        assert len(p["kg_arm_archive"]["steps"]) >= 8


def _make_synthetic_pair(
    tid: str = "SYNTH-001",
    pair_classification: str = "SAME_CONTEXT_SAME_RULE",
    logic_equivalence: str = "IDENTICAL_EXECUTABLE_LOGIC",
    flat_spec_status: str = "VERIFIED",
    kg_spec_status: str = "VERIFIED",
    kg_only_fusion_count: int = 0,
    kg_only_context_count: int = 0,
    kg_cited: bool = False,
    labelled_eval_status: str = "EVALUATED_CONTROLLED_FIXTURE",
    f1_delta: float | None = 0.0,
) -> dict:
    return {
        "ticket_id": tid,
        "pair_classification": pair_classification,
        "metrics": {
            "flat": {"spec_verification_status": flat_spec_status},
            "kg": {"spec_verification_status": kg_spec_status},
        },
        "evidence_difference": {"kg_only_fusion_evidence_count": kg_only_fusion_count},
        "context_difference": {"kg_only_context_count": kg_only_context_count},
        "trace_hierarchy": {"level_6_kg_influenced_specification_citation": kg_cited},
        "sigma_logic_comparison": {"logic_equivalence": logic_equivalence},
        "telemetry_evaluation": {
            "status": (
                "EVALUATED_CONTROLLED_FIXTURE"
                if labelled_eval_status == "EVALUATED_CONTROLLED_FIXTURE"
                else "DETECTION_EFFECTIVENESS_NOT_EVALUATED"
            ),
            "labelled_evaluation": {"status": labelled_eval_status},
            "f1_delta": f1_delta,
        },
        "timings": {
            "flat_ms": {"RETRIEVAL_COMPLETED": 15, "FUSION_COMPLETED": 3, "RULE_VALIDATED": 10},
            "kg_ms": {"RETRIEVAL_COMPLETED": 15, "KG_COMPLETED": 1, "FUSION_COMPLETED": 3, "RULE_VALIDATED": 10},
            "flat_total_step_ms": 28,
            "kg_total_step_ms": 29,
        },
    }


def test_derived_verdict_retrieval_improvement_with_downstream_tie():
    """Task 3.1: Retrieval improvement with downstream tie must compute MEASURABLE_IMPROVEMENT in retrieval and MIXED_BY_METRIC overall."""
    pair = _make_synthetic_pair()
    holdout = {
        "status": "EVALUATED",
        "improved_queries": 3,
        "degraded_queries": 0,
        "unchanged_queries": 7,
        "flat_mean_precision_at_10": 0.23,
        "kg_mean_precision_at_10": 0.28,
        "delta_mean_precision_at_10": 0.05,
        "flat_mean_recall_at_10": 0.80,
        "kg_mean_recall_at_10": 0.92,
        "delta_mean_recall_at_10": 0.12,
    }
    lat = compute_latency_statistics([pair], execution_order_confounded=True)
    res = compute_scientific_verdicts([pair], holdout, lat, {})

    assert res["scientific_dimensions"]["RETRIEVAL_EFFECTIVENESS"]["verdict"] == "MEASURABLE_IMPROVEMENT"
    assert res["scientific_dimensions"]["SIGMA_DETECTION_LOGIC_EFFECT"]["verdict"] == "NO_OBSERVED_DIFFERENCE"
    assert res["scientific_dimensions"]["EMPIRICAL_DETECTION_EFFECTIVENESS"]["verdict"] == "NO_OBSERVED_DIFFERENCE"
    assert res["overall_scientific_verdict"] == "MIXED_BY_METRIC"


def test_derived_verdict_retrieval_regression_with_downstream_tie():
    """Task 3.2: Retrieval regression with downstream tie must compute MEASURABLE_REGRESSION in retrieval and MIXED_BY_METRIC overall."""
    pair = _make_synthetic_pair()
    holdout = {
        "status": "EVALUATED",
        "improved_queries": 0,
        "degraded_queries": 2,
        "unchanged_queries": 8,
        "flat_mean_precision_at_10": 0.25,
        "kg_mean_precision_at_10": 0.20,
        "delta_mean_precision_at_10": -0.05,
        "flat_mean_recall_at_10": 0.80,
        "kg_mean_recall_at_10": 0.70,
        "delta_mean_recall_at_10": -0.10,
    }
    lat = compute_latency_statistics([pair], execution_order_confounded=True)
    res = compute_scientific_verdicts([pair], holdout, lat, {})

    assert res["scientific_dimensions"]["RETRIEVAL_EFFECTIVENESS"]["verdict"] == "MEASURABLE_REGRESSION"
    assert res["scientific_dimensions"]["SIGMA_DETECTION_LOGIC_EFFECT"]["verdict"] == "NO_OBSERVED_DIFFERENCE"
    assert res["overall_scientific_verdict"] == "MIXED_BY_METRIC"


def test_derived_verdict_all_metrics_missing():
    """Task 3.3: All metrics missing must return NOT_EVALUATED across all dimensions and never convert missing values to 0."""
    holdout = compute_holdout_retrieval_summary(None, None)
    lat = compute_latency_statistics([], execution_order_confounded=True)
    res = compute_scientific_verdicts([], holdout, lat, {})

    assert holdout["delta_mean_recall_at_10"] is None
    assert holdout["improved_queries"] is None
    assert lat["kg_expansion_stage_overhead"]["median_ms"] is None
    for dim_key, dim_val in res["scientific_dimensions"].items():
        assert dim_val["verdict"] == "NOT_EVALUATED", f"Expected NOT_EVALUATED for {dim_key}, got {dim_val['verdict']}"
    assert res["overall_scientific_verdict"] == "NOT_EVALUATED"


def test_derived_verdict_both_arms_failing():
    """Task 3.4: Both arms failing must mark SIGMA_DETECTION_LOGIC_EFFECT and EMPIRICAL_DETECTION_EFFECTIVENESS as NOT_EVALUATED."""
    failed_pair = _make_synthetic_pair(
        pair_classification="BOTH_ARMS_FAILED",
        logic_equivalence="NOT_APPLICABLE_BOTH_FAILED",
        flat_spec_status="NEEDS_REVISION",
        kg_spec_status="NEEDS_REVISION",
        labelled_eval_status="DETECTION_EFFECTIVENESS_NOT_EVALUATED",
        f1_delta=None,
    )
    holdout = compute_holdout_retrieval_summary(None, None)
    lat = compute_latency_statistics([failed_pair], execution_order_confounded=True)
    res = compute_scientific_verdicts([failed_pair], holdout, lat, {})

    assert res["scientific_dimensions"]["SIGMA_DETECTION_LOGIC_EFFECT"]["verdict"] == "NOT_EVALUATED"
    assert res["scientific_dimensions"]["EMPIRICAL_DETECTION_EFFECTIVENESS"]["verdict"] == "NOT_EVALUATED"


def test_derived_verdict_one_arm_differing_sigma_logic():
    """Task 3.5: Divergent Sigma detection logic must not be classified as NO_OBSERVED_DIFFERENCE."""
    div_pair = _make_synthetic_pair(
        pair_classification="DIFFERENT_DETECTION_LOGIC",
        logic_equivalence="DIVERGENT_EXECUTABLE_LOGIC",
        kg_only_context_count=1,
        kg_cited=True,
    )
    holdout = compute_holdout_retrieval_summary(None, None)
    lat = compute_latency_statistics([div_pair], execution_order_confounded=True)
    res = compute_scientific_verdicts([div_pair], holdout, lat, {})

    assert res["scientific_dimensions"]["SIGMA_DETECTION_LOGIC_EFFECT"]["verdict"] == "MIXED_BY_METRIC"
    assert res["scientific_dimensions"]["SPECIFICATION_EFFECT"]["verdict"] == "MIXED_BY_METRIC"


def test_derived_verdict_missing_labelled_telemetry():
    """Task 3.6: Missing labelled telemetry on compiled rules must yield NOT_EVALUATED, never NO_OBSERVED_DIFFERENCE."""
    unlabelled_pair = _make_synthetic_pair(
        labelled_eval_status="DETECTION_EFFECTIVENESS_NOT_EVALUATED",
        f1_delta=None,
    )
    holdout = compute_holdout_retrieval_summary(None, None)
    lat = compute_latency_statistics([unlabelled_pair], execution_order_confounded=True)
    res = compute_scientific_verdicts([unlabelled_pair], holdout, lat, {})

    assert res["scientific_dimensions"]["EMPIRICAL_DETECTION_EFFECTIVENESS"]["verdict"] == "NOT_EVALUATED"


def test_restricted_controlled_provider_fallback_fails_closed(monkeypatch: pytest.MonkeyPatch):
    """Task 4: run_research_ablation must fail closed with LLM_GENERATION_DISABLED when flag is unset and no runtime provider exists."""
    from backend.api.errors import ConflictException
    from backend.api.routes.tickets import run_research_ablation
    from backend.application.integration import LLMRuntimeFactory, ResearchRuntimeFactory

    monkeypatch.setenv("ALLOW_CONTROLLED_ABLATION_PROVIDER", "false")
    monkeypatch.setattr(ResearchRuntimeFactory, "is_enabled", classmethod(lambda cls: True))
    monkeypatch.setattr(LLMRuntimeFactory, "get_llm_provider", classmethod(lambda cls: None))

    dummy_ticket = SimpleNamespace(id="uuid-1", ticket_id="TICKET-LLM-001")
    dummy_repo = SimpleNamespace(get_by_id=lambda _: dummy_ticket, get_by_ticket_id=lambda _: dummy_ticket)
    dummy_req = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(ablation_llm_provider=None)))

    with pytest.raises(ConflictException) as exc_info:
        run_research_ablation(
            ticket_id="TICKET-LLM-001",
            request=dummy_req,
            experiment_id=None,
            repo=dummy_repo,
            db=None,
        )
    assert exc_info.value.code == "LLM_GENERATION_DISABLED"
