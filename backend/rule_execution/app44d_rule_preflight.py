import re
from typing import Any

from backend.rule_execution.execution_models import PredicateOperator
from backend.rule_execution.predicate_evaluator import (
    extract_selection_identifiers,
)


def validate_replay_rule(rule: Any) -> tuple[str, ...]:
    """Validate an executable rule before APP-4.4D replay.

    Returns an empty tuple for a valid rule.
    Does not modify legacy RULE-4/RULE-5 execution.
    """
    errors = []

    try:
        predicates = list(rule.predicates)
        ast_node = rule.condition.ast_node
    except (AttributeError, TypeError) as exc:
        return (f"INVALID_RULE_STRUCTURE: {exc}",)

    if not predicates:
        errors.append("EMPTY_PREDICATES")

    selection_ids = []

    for pred in predicates:
        sid = getattr(pred, "selection_id", None)
        field = getattr(pred, "field", None)
        operator = getattr(pred, "operator", None)
        expected = getattr(pred, "expected_value", None)

        if not isinstance(sid, str) or not sid.strip():
            errors.append("INVALID_SELECTION_ID")
        else:
            selection_ids.append(sid)

        if not isinstance(field, str) or not field.strip():
            errors.append(f"INVALID_FIELD: {sid}")

        if not isinstance(operator, PredicateOperator):
            errors.append(f"UNSUPPORTED_OPERATOR: {sid}: {operator!r}")
            continue

        if expected is None:
            errors.append(f"NULL_EXPECTED_VALUE: {sid}")
            continue

        if isinstance(expected, (list, tuple, set)) and not expected:
            errors.append(f"EMPTY_EXPECTED_VALUES: {sid}")
            continue

        if operator == PredicateOperator.REGEX:
            patterns = (
                expected
                if isinstance(expected, (list, tuple, set))
                else [expected]
            )

            for pattern in patterns:
                if not isinstance(pattern, str):
                    errors.append(f"INVALID_REGEX_TYPE: {sid}")
                    continue

                try:
                    re.compile(pattern)
                except re.error as exc:
                    errors.append(f"INVALID_REGEX: {sid}: {exc}")

    if len(selection_ids) != len(set(selection_ids)):
        errors.append("DUPLICATE_SELECTION_IDS")

    try:
        referenced = extract_selection_identifiers(ast_node)
        undefined = referenced - set(selection_ids)

        if undefined:
            errors.append(
                f"UNDEFINED_SELECTIONS: {sorted(undefined)}"
            )

        unused = set(selection_ids) - referenced
        if unused:
            errors.append(
                f"UNUSED_SELECTIONS: {sorted(unused)}"
            )

        if not referenced:
            errors.append("EMPTY_CONDITION_REFERENCES")

    except (AttributeError, TypeError, ValueError) as exc:
        errors.append(f"INVALID_CONDITION_AST: {exc}")

    return tuple(errors)
