import pytest

from backend.rule_evaluation.app44d_metrics_adapter import (
    aggregate_replay_traces,
)


def trace(event_id, status, label):
    return {
        "event_id": event_id,
        "status": status,
        "ground_truth_label": label,
        "matched_selections": [],
    }


def test_confusion_matrix():
    rows = [
        trace("tp", "MATCH", "ATTACK"),
        trace("fn", "NO_MATCH", "ATTACK"),
        trace("fp", "MATCH", "BENIGN"),
        trace("tn", "NO_MATCH", "BENIGN"),
    ]

    result = aggregate_replay_traces(rows)
    cm = result["confusion_matrix"]

    assert cm["tp"] == 1
    assert cm["fn"] == 1
    assert cm["fp"] == 1
    assert cm["tn"] == 1
    assert result["evaluated_events"] == 4
    assert result["evaluation_coverage"] == 1.0


def test_non_evaluated_events_excluded():
    rows = [
        trace("tp", "MATCH", "ATTACK"),
        trace("ind", "INDETERMINATE", "ATTACK"),
        trace("skip", "SKIPPED", "BENIGN"),
        trace("error", "ERROR", "ATTACK"),
        trace("unknown", "MATCH", "UNKNOWN"),
    ]

    result = aggregate_replay_traces(rows)

    assert result["evaluated_events"] == 1
    assert result["total_events"] == 5
    assert result["evaluation_coverage"] == 0.2
    assert result["confusion_matrix"]["tp"] == 1

    assert result["accounting"]["indeterminate_events"] == 1
    assert result["accounting"]["skipped_events"] == 1
    assert result["accounting"]["errored_events"] == 1
    assert result["accounting"]["unknown_label_events"] == 1


def test_empty_dataset():
    result = aggregate_replay_traces([])

    assert result["total_events"] == 0
    assert result["evaluation_coverage"] is None
    assert result["metrics"]["precision"] is None


def test_duplicate_event_id_rejected():
    rows = [
        trace("same", "MATCH", "ATTACK"),
        trace("same", "NO_MATCH", "BENIGN"),
    ]

    with pytest.raises(ValueError, match="DUPLICATE_EVENT_ID"):
        aggregate_replay_traces(rows)


def test_invalid_ground_truth_rejected():
    with pytest.raises(ValueError, match="INVALID_GROUND_TRUTH"):
        aggregate_replay_traces([
            trace("event1", "MATCH", "SUSPICIOUS")
        ])


def test_invalid_status_rejected():
    with pytest.raises(ValueError, match="INVALID_REPLAY_STATUS"):
        aggregate_replay_traces([
            trace("event1", "MAYBE", "ATTACK")
        ])
