from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from backend.rule_execution.execution_models import (
    ExecutablePredicate,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import (
    evaluate_predicate,
    parse_condition,
)
from backend.rule_execution.app44d_replay_adapter import (
    evaluate_event_tristate,
)


def pred(selection, field, operator, expected, case_sensitive=False):
    return ExecutablePredicate(
        selection_id=selection,
        field=field,
        operator=operator,
        expected_value=expected,
        case_sensitive=case_sensitive,
    )


def rule(expression, predicates):
    return SimpleNamespace(
        predicates=predicates,
        condition=SimpleNamespace(
            ast_node=parse_condition(expression)
        ),
    )


@pytest.mark.parametrize(
    "operator,actual,expected,want,case_sensitive",
    [
        (PredicateOperator.EQUALS, "PowerShell", "powershell", True, False),
        (PredicateOperator.EQUALS, "cmd.exe", "powershell.exe", False, False),
        (PredicateOperator.CONTAINS, "powershell.exe -enc ABC", "-enc", True, False),
        (PredicateOperator.STARTSWITH, "C:\\Windows\\System32", "C:\\Windows", True, False),
        (PredicateOperator.ENDSWITH, "C:\\Windows\\powershell.exe", "powershell.exe", True, False),
        (PredicateOperator.REGEX, "powershell.exe -enc ABC", r"\s-enc\s", True, False),
        (PredicateOperator.REGEX, "cmd.exe /c dir", r"\s-enc\s", False, False),
        (PredicateOperator.EQUALS, 443, "443", True, False),
        (PredicateOperator.EQUALS, "PowerShell", "powershell", False, True),
        (PredicateOperator.CONTAINS, "PowerShell -ENC ABC", "-enc", True, False),
    ],
)
def test_real_predicate_operators(
    operator, actual, expected, want, case_sensitive
):
    p = pred("a", "Field", operator, expected, case_sensitive)
    assert evaluate_predicate(p, {"Field": actual}) is want


def test_list_values_or_semantics():
    p = pred(
        "a", "Image", PredicateOperator.ENDSWITH,
        ["cmd.exe", "powershell.exe"]
    )
    assert evaluate_predicate(
        p, {"Image": "C:\\Windows\\powershell.exe"}
    ) is True


@pytest.mark.parametrize(
    "expression,fields,expected_status",
    [
        (
            "a or b",
            {"Image": "C:\\Windows\\powershell.exe"},
            "MATCH",
        ),
        (
            "a and b",
            {"Image": "cmd.exe"},
            "NO_MATCH",
        ),
        (
            "not a",
            {},
            "INDETERMINATE",
        ),
        (
            "not a",
            {"Image": "cmd.exe"},
            "MATCH",
        ),
    ],
)
def test_real_predicate_replay(
    expression, fields, expected_status
):
    r = rule(
        expression,
        [
            pred("a", "Image", PredicateOperator.ENDSWITH, "powershell.exe"),
            pred("b", "CommandLine", PredicateOperator.CONTAINS, "-enc"),
        ],
    )
    decision = evaluate_event_tristate(r, fields)
    assert decision.status == expected_status, decision.reason


def test_unsupported_operator_rejected_by_model():
    with pytest.raises(ValidationError):
        pred("a", "Image", "invalid_operator", "powershell.exe")


def test_malformed_regex_current_behavior():
    # Documents legacy behavior; this is NOT a safety guarantee.
    p = pred("a", "CommandLine", PredicateOperator.REGEX, "[")
    assert evaluate_predicate(
        p, {"CommandLine": "powershell.exe -enc ABC"}
    ) is False
