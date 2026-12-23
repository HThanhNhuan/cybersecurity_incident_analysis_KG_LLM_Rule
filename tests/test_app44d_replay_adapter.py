from types import SimpleNamespace
from unittest.mock import patch

import pytest

from backend.rule_execution.predicate_evaluator import (
    parse_condition,
)
from backend.rule_execution.app44d_replay_adapter import (
    evaluate_event_tristate,
)


def make_rule(expression, fields):
    predicates = [
        SimpleNamespace(
            selection_id=selection,
            field=field,
            expected_value="expected",
        )
        for selection, field in fields.items()
    ]

    return SimpleNamespace(
        predicates=predicates,
        condition=SimpleNamespace(
            ast_node=parse_condition(expression)
        ),
    )


@pytest.mark.parametrize(
    "expression,event,expected",
    [
        ("a or b", {"Image": "expected"}, "MATCH"),
        ("a or b", {"Image": "wrong"}, "INDETERMINATE"),
        ("a and b", {"Image": "wrong"}, "NO_MATCH"),
        ("a and b", {"Image": "expected"}, "INDETERMINATE"),
        ("not a", {}, "INDETERMINATE"),
        ("not a", {"Image": "wrong"}, "MATCH"),
        ("not a", {"Image": "expected"}, "NO_MATCH"),
        (
            "a and b",
            {"Image": "expected", "CommandLine": "expected"},
            "MATCH",
        ),
        (
            "a or b",
            {"Image": "wrong", "CommandLine": "wrong"},
            "NO_MATCH",
        ),
    ],
)
def test_event_decisions(expression, event, expected):
    rule = make_rule(
        expression,
        {"a": "Image", "b": "CommandLine"},
    )

    def compare(pred, values):
        return values[pred.field] == pred.expected_value

    with patch(
        "backend.rule_execution.app44d_replay_adapter.evaluate_predicate",
        side_effect=compare,
    ):
        result = evaluate_event_tristate(rule, event)

    assert result.status == expected


def test_undefined_selection_fails_closed():
    rule = make_rule("a and missing", {"a": "Image"})
    result = evaluate_event_tristate(
        rule, {"Image": "expected"}
    )
    assert result.status == "ERROR"
    assert "Undefined selections" in result.reason


def test_predicate_exception_recorded():
    rule = make_rule("a", {"a": "Image"})

    with patch(
        "backend.rule_execution.app44d_replay_adapter.evaluate_predicate",
        side_effect=ValueError("Invalid operator"),
    ):
        result = evaluate_event_tristate(
            rule, {"Image": "expected"}
        )

    assert result.status == "ERROR"
    assert "Invalid operator" in result.reason


def test_missing_telemetry_reason():
    rule = make_rule("a", {"a": "Image"})
    result = evaluate_event_tristate(rule, {})

    assert result.status == "INDETERMINATE"
    assert result.reason == "INSUFFICIENT_TELEMETRY"
    assert result.missing_fields == ("Image",)


def test_duplicate_selection_rejected():
    rule = make_rule("a", {"a": "Image"})
    rule.predicates.append(rule.predicates[0])

    result = evaluate_event_tristate(
        rule, {"Image": "expected"}
    )
    assert result.status == "ERROR"
    assert "Duplicate" in result.reason
