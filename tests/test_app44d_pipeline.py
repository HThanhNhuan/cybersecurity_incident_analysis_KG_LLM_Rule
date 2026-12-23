import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from backend.rule_execution.execution_models import (
    ExecutablePredicate,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_execution.app44d_pipeline import (
    App44DReplayError,
    load_validated_rule,
    replay_events,
)


def make_rule():
    return SimpleNamespace(
        case_id="case_test",
        logsource={"category": "process_creation"},
        predicates=[
            ExecutablePredicate(
                selection_id="sel_image",
                field="Image",
                operator=PredicateOperator.ENDSWITH,
                expected_value="powershell.exe",
            )
        ],
        condition=SimpleNamespace(
            ast_node=parse_condition("sel_image")
        ),
    )


def make_event(event_id, fields, targets=None):
    return SimpleNamespace(
        benchmark_event_id=event_id,
        normalized_fields=fields,
        ground_truth_label="ATTACK",
        target_case_ids=targets or [],
    )


def test_raw_invalid_operator_rejected_before_extraction(tmp_path):
    folder = (
        tmp_path / "outputs" / "rule_generation"
        / "examples" / "case_test"
    )
    folder.mkdir(parents=True)

    (folder / "detection_specification.json").write_text(
        json.dumps({
            "selection_conditions": [{
                "selection_id": "sel_image",
                "field": "Image",
                "operator": "approximately",
                "value": "powershell.exe",
            }]
        }),
        encoding="utf-8",
    )

    with patch(
        "backend.rule_execution.app44d_pipeline."
        "ReplayRunner.extract_executable_rule"
    ) as extractor:
        with pytest.raises(
            App44DReplayError, match="RAW_SPEC_REJECTED"
        ):
            load_validated_rule(tmp_path, "case_test")

        extractor.assert_not_called()


def test_valid_raw_rule_passes_both_gates(tmp_path):
    folder = (
        tmp_path / "outputs" / "rule_generation"
        / "examples" / "case_test"
    )
    folder.mkdir(parents=True)

    (folder / "detection_specification.json").write_text(
        json.dumps({
            "selection_conditions": [{
                "selection_id": "sel_image",
                "field": "Image",
                "operator": "endswith",
                "value": "powershell.exe",
            }]
        }),
        encoding="utf-8",
    )

    with patch(
        "backend.rule_execution.app44d_pipeline."
        "ReplayRunner.extract_executable_rule",
        return_value=make_rule(),
    ) as extractor:
        rule = load_validated_rule(tmp_path, "case_test")

    extractor.assert_called_once()
    assert rule.case_id == "case_test"


def test_replay_trace_statuses():
    rule = make_rule()

    events = [
        make_event("attack", {"Image": "powershell.exe"}),
        make_event("benign", {"Image": "cmd.exe"}),
        make_event("missing", {}),
        make_event("wrong-source", {"Image": "powershell.exe"}),
        make_event(
            "other-case",
            {"Image": "powershell.exe"},
            ["case_other"],
        ),
    ]

    def source(event):
        category = (
            "network_connection"
            if event.benchmark_event_id == "wrong-source"
            else "process_creation"
        )
        return {"category": category}

    results = replay_events(rule, events, source)
    statuses = {r["event_id"]: r["status"] for r in results}

    assert statuses == {
        "attack": "MATCH",
        "benign": "NO_MATCH",
        "missing": "INDETERMINATE",
        "wrong-source": "SKIPPED",
        "other-case": "SKIPPED",
    }


def test_missing_logsource_is_skipped():
    results = replay_events(
        make_rule(),
        [make_event("missing-source", {"Image": "powershell.exe"})],
        lambda event: None,
    )
    assert results[0]["status"] == "SKIPPED"
    assert results[0]["reason"] == "EVENT_LOGSOURCE_UNAVAILABLE"


def test_event_exception_has_trace():
    event = make_event(
        "broken", {"Image": "powershell.exe"}
    )
    event.normalized_fields = "invalid"

    results = replay_events(
        make_rule(),
        [event],
        lambda event: {"category": "process_creation"},
    )

    assert results[0]["status"] == "ERROR"
    assert "INVALID_NORMALIZED_FIELDS" in results[0]["reason"]
