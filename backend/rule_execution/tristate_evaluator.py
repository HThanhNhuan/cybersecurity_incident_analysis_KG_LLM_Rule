from enum import Enum
from typing import Mapping, Optional

from backend.rule_execution.predicate_evaluator import ConditionNodeType


class TruthValue(str, Enum):
    TRUE = "TRUE"
    FALSE = "FALSE"
    UNKNOWN = "UNKNOWN"


def evaluate_condition_tristate(
    node,
    selection_results: Mapping[str, Optional[bool]],
) -> TruthValue:
    """Evaluate a Boolean condition with three-valued logic.

    Missing selection -> UNKNOWN.
    Does not use Python eval().
    """

    if node.node_type == ConditionNodeType.IDENTIFIER:
        identifier = node.identifier
        if not identifier or identifier not in selection_results:
            return TruthValue.UNKNOWN

        value = selection_results[identifier]

        if value is True:
            return TruthValue.TRUE
        if value is False:
            return TruthValue.FALSE
        if value is None:
            return TruthValue.UNKNOWN

        raise TypeError(
            f"Invalid selection result for {identifier}: {value!r}"
        )

    if node.node_type == ConditionNodeType.NOT:
        if len(node.children) != 1:
            raise ValueError("NOT requires exactly one child")

        result = evaluate_condition_tristate(
            node.children[0], selection_results
        )

        if result == TruthValue.TRUE:
            return TruthValue.FALSE
        if result == TruthValue.FALSE:
            return TruthValue.TRUE
        return TruthValue.UNKNOWN

    if node.node_type == ConditionNodeType.AND:
        if not node.children:
            raise ValueError("AND requires children")

        results = [
            evaluate_condition_tristate(child, selection_results)
            for child in node.children
        ]

        if TruthValue.FALSE in results:
            return TruthValue.FALSE
        if TruthValue.UNKNOWN in results:
            return TruthValue.UNKNOWN
        return TruthValue.TRUE

    if node.node_type == ConditionNodeType.OR:
        if not node.children:
            raise ValueError("OR requires children")

        results = [
            evaluate_condition_tristate(child, selection_results)
            for child in node.children
        ]

        if TruthValue.TRUE in results:
            return TruthValue.TRUE
        if TruthValue.UNKNOWN in results:
            return TruthValue.UNKNOWN
        return TruthValue.FALSE

    raise ValueError(f"Unsupported AST node type: {node.node_type}")
