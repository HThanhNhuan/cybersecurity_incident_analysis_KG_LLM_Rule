import pytest
from types import SimpleNamespace

from backend.rule_execution.predicate_evaluator import (
    parse_condition,
    evaluate_condition_ast,
    evaluate_predicate,
    extract_selection_identifiers,
)


def test_and_both_true():
    ast = parse_condition("sel_a and sel_b")
    assert evaluate_condition_ast(
        ast, {"sel_a": True, "sel_b": True}
    ) is True


def test_and_one_false():
    ast = parse_condition("sel_a and sel_b")
    assert evaluate_condition_ast(
        ast, {"sel_a": True, "sel_b": False}
    ) is False


def test_or_one_true():
    ast = parse_condition("sel_a or sel_b")
    assert evaluate_condition_ast(
        ast, {"sel_a": True, "sel_b": False}
    ) is True


def test_not_false():
    ast = parse_condition("not sel_a")
    assert evaluate_condition_ast(
        ast, {"sel_a": False}
    ) is True


def test_missing_field_returns_false():
    predicate = SimpleNamespace(
        field="Image",
        expected_value="powershell.exe",
        operator="endswith",
        case_sensitive=False,
    )
    assert evaluate_predicate(
        predicate, {"CommandLine": "test"}
    ) is False


def test_selection_identifiers():
    ast = parse_condition("sel_a and (sel_b or sel_c)")
    assert extract_selection_identifiers(ast) == {
        "sel_a", "sel_b", "sel_c"
    }


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Known gap: missing selection is treated as False, "
        "so NOT missing incorrectly evaluates to True."
    ),
)
def test_not_missing_must_not_match():
    ast = parse_condition("not sel_a")

    # Missing identifier represents unavailable telemetry.
    result = evaluate_condition_ast(ast, {})

    assert result is False
