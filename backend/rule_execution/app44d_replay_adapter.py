from dataclasses import dataclass
from typing import Any, Mapping

from backend.rule_execution.predicate_evaluator import (
    evaluate_predicate,
    extract_selection_identifiers,
)
from backend.rule_execution.tristate_evaluator import (
    TruthValue,
    evaluate_condition_tristate,
)


@dataclass
class ReplayDecision:
    status: str
    reason: str
    missing_fields: tuple[str, ...]
    matched_selections: tuple[str, ...]


def evaluate_event_tristate(
    rule: Any,
    fields: Mapping[str, Any],
) -> ReplayDecision:
    """APP-4.4D event-level replay.

    This is specification-level replay, not SIEM execution.
    It does not mutate legacy RULE-4/RULE-5 modules.
    """

    results = {}
    missing = []
    matched = []

    try:
        referenced = extract_selection_identifiers(
            rule.condition.ast_node
        )

        predicates = list(rule.predicates)
        selection_ids = [
            p.selection_id for p in predicates
        ]

        if len(selection_ids) != len(set(selection_ids)):
            raise ValueError("Duplicate selection identifiers")

        undefined = referenced - set(selection_ids)
        if undefined:
            raise ValueError(
                f"Undefined selections: {sorted(undefined)}"
            )

        for pred in predicates:
            if pred.selection_id not in referenced:
                continue

            value = fields.get(pred.field)

            if value is None:
                results[pred.selection_id] = None
                missing.append(pred.field)
                continue

            result = evaluate_predicate(pred, dict(fields))

            results[pred.selection_id] = result

            if result:
                matched.append(pred.selection_id)

        verdict = evaluate_condition_tristate(
            rule.condition.ast_node,
            results,
        )

        status_map = {
            TruthValue.TRUE: "MATCH",
            TruthValue.FALSE: "NO_MATCH",
            TruthValue.UNKNOWN: "INDETERMINATE",
        }

        return ReplayDecision(
            status=status_map[verdict],
            reason=(
                "INSUFFICIENT_TELEMETRY"
                if verdict == TruthValue.UNKNOWN
                else "CONDITION_EVALUATED"
            ),
            missing_fields=tuple(sorted(set(missing))),
            matched_selections=tuple(matched),
        )

    except Exception as exc:
        return ReplayDecision(
            status="ERROR",
            reason=f"{type(exc).__name__}: {exc}",
            missing_fields=tuple(sorted(set(missing))),
            matched_selections=tuple(matched),
        )
