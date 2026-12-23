from typing import Any

from backend.rule_execution.execution_models import PredicateOperator


ALLOWED_OPERATORS = {
    operator.value for operator in PredicateOperator
}


def validate_raw_specification(spec: Any) -> tuple[str, ...]:
    """Validate source operators before legacy extraction.

    Does not modify the specification or legacy replay code.
    """

    if not isinstance(spec, dict):
        return ("INVALID_SPECIFICATION_TYPE",)

    selections = spec.get("selection_conditions")

    if not isinstance(selections, list) or not selections:
        return ("INVALID_SELECTION_CONDITIONS",)

    errors = []

    for index, selection in enumerate(selections):
        if not isinstance(selection, dict):
            errors.append(f"INVALID_SELECTION: {index}")
            continue

        selection_id = selection.get("selection_id", index)
        operator = selection.get("operator")

        if not isinstance(operator, str):
            errors.append(
                f"MISSING_OR_INVALID_OPERATOR: {selection_id}"
            )
            continue

        if operator not in ALLOWED_OPERATORS:
            errors.append(
                f"UNSUPPORTED_RAW_OPERATOR: "
                f"{selection_id}: {operator!r}"
            )

    return tuple(errors)
