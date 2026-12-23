from types import SimpleNamespace

from backend.rule_execution.execution_models import (
    ExecutablePredicate,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_execution.app44d_rule_preflight import (
    validate_replay_rule,
)


def make_rule(expression="a", operator=PredicateOperator.CONTAINS,
              expected="-enc"):
    predicate = ExecutablePredicate(
        selection_id="a",
        field="CommandLine",
        operator=operator,
        expected_value=expected,
    )
    return SimpleNamespace(
        predicates=[predicate],
        condition=SimpleNamespace(
            ast_node=parse_condition(expression)
        ),
    )


def test_valid_rule_passes_preflight():
    assert validate_replay_rule(make_rule()) == ()


def test_invalid_regex_rejected():
    rule = make_rule(
        operator=PredicateOperator.REGEX,
        expected="[",
    )
    errors = validate_replay_rule(rule)
    assert any("INVALID_REGEX" in error for error in errors)


def test_valid_regex_accepted():
    rule = make_rule(
        operator=PredicateOperator.REGEX,
        expected=r"\s-enc\s",
    )
    assert validate_replay_rule(rule) == ()


def test_unsupported_operator_rejected():
    rule = make_rule()
    rule.predicates = [
        SimpleNamespace(
            selection_id="a",
            field="CommandLine",
            operator="unsupported",
            expected_value="-enc",
        )
    ]
    errors = validate_replay_rule(rule)
    assert any("UNSUPPORTED_OPERATOR" in error for error in errors)


def test_undefined_selection_rejected():
    rule = make_rule(expression="a and b")
    errors = validate_replay_rule(rule)
    assert any("UNDEFINED_SELECTIONS" in error for error in errors)


def test_duplicate_selection_rejected():
    rule = make_rule()
    rule.predicates.append(rule.predicates[0])
    errors = validate_replay_rule(rule)
    assert "DUPLICATE_SELECTION_IDS" in errors


def test_empty_predicates_rejected():
    rule = make_rule()
    rule.predicates = []
    errors = validate_replay_rule(rule)
    assert "EMPTY_PREDICATES" in errors
