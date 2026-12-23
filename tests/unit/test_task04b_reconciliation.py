"""Task 04B Scientific Reconciliation Unit Tests (P50 & P51 edge cases)."""

from __future__ import annotations

import pytest

from scripts.run_task04b_reconciliation import (
    compute_conditional_metrics,
    reconcile_benign_cell,
    reconcile_sied_cell,
)


def test_p50_unknown_skipped_indeterminate_missing_and_negative_control():
    gt = [
        {"event_uid": "e1", "final_label": "ATTACK", "final_variant_kind": "EXACT"},
        {"event_uid": "e2", "final_label": "BENIGN", "final_variant_kind": "BENIGN"},
        {"event_uid": "e3", "final_label": "UNKNOWN", "final_variant_kind": "UNK"},
        {"event_uid": "e4", "final_label": "ATTACK", "final_variant_kind": "VAR"},
        {"event_uid": "e5", "final_label": "BENIGN", "final_variant_kind": "BENIGN"},
        {"event_uid": "e6", "final_label": "ATTACK", "final_variant_kind": "VAR"},
    ]
    traces = [
        {"event_id": "e1", "status": "MATCH"},
        {"event_id": "e2", "status": "NO_MATCH"},
        {"event_id": "e3", "status": "NO_MATCH"},
        {"event_id": "e4", "status": "SKIPPED"},
        {"event_id": "e5", "status": "INDETERMINATE"},
    ]
    rows, counts = reconcile_sied_cell(
        config="D-A",
        source_e2_config="M2_A",
        case_id="case_x",
        case_role="POSITIVE_CASE",
        compiled_sigma=True,
        gt_events=gt,
        sied_traces=traces,
    )
    assert len(rows) == 6
    assert counts["TP"] == 1
    assert counts["TN"] == 1
    assert counts["FP"] == 0
    assert counts["FN"] == 0
    assert counts["EVALUATED"] == 2
    assert counts["UNKNOWN_LABEL"] == 1
    assert counts["SKIPPED"] == 1
    assert counts["INDETERMINATE"] == 1
    assert counts["MISSING_TRACE"] == 1

    # Negative control never enters TP/FP/TN/FN
    _, neg_counts = reconcile_sied_cell(
        config="D-A",
        source_e2_config="M2_A",
        case_id="syn_08",
        case_role="CONTROL_CASE",
        compiled_sigma=False,
        gt_events=gt[:2],
        sied_traces=None,
    )
    assert neg_counts["NEGATIVE_CONTROL"] == 2
    assert neg_counts["EVALUATED"] == 0


def test_p50_zero_denominators_return_na_and_foreign_trace_raises():
    m = compute_conditional_metrics(
        {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "EVALUATED": 0, "ATTACK_TOTAL_IN_POSITIVE": 0}
    )
    assert m["conditional_precision"] == "N/A"
    assert m["conditional_recall"] == "N/A"
    assert m["conditional_f1"] == "N/A"
    assert m["conditional_fpr"] == "N/A"
    assert m["end_to_end_attack_recall"] == "N/A"

    with pytest.raises(ValueError, match="Foreign trace"):
        reconcile_sied_cell(
            config="D-A",
            source_e2_config="M2_A",
            case_id="case_x",
            case_role="POSITIVE_CASE",
            compiled_sigma=True,
            gt_events=[{"event_uid": "e1", "final_label": "ATTACK"}],
            sied_traces=[{"event_id": "foreign_99", "status": "MATCH"}],
        )


def test_p51_nested_confusion_matrix_verification_and_missing_error():
    traces = [
        {"event_id": "b1", "ground_truth_label": "BENIGN", "status": "MATCH"},
        {"event_id": "b2", "ground_truth_label": "BENIGN", "status": "NO_MATCH"},
    ]
    res = reconcile_benign_cell(
        compiled_sigma=True,
        benign_metrics={"confusion_matrix": {"tp": 0, "fp": 1, "tn": 1, "fn": 0}},
        benign_traces=traces,
    )
    assert res["benign_fp"] == 1
    assert res["benign_tn"] == 1
    assert res["benign_fpr"] == 0.5
    assert res["nested_cm_verified"] is True

    with pytest.raises(ValueError, match="Missing nested confusion_matrix"):
        reconcile_benign_cell(compiled_sigma=True, benign_metrics={}, benign_traces=traces)
