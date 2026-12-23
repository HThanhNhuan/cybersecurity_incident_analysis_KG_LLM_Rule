import pytest

from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_execution.tristate_evaluator import (
    TruthValue,
    evaluate_condition_tristate,
)


@pytest.mark.parametrize(
    "expression,values,expected",
    [
        ("sel_a or sel_b",
         {"sel_a": True}, TruthValue.TRUE),

        ("sel_a or sel_b",
         {"sel_a": False}, TruthValue.UNKNOWN),

        ("sel_a and sel_b",
         {"sel_a": False}, TruthValue.FALSE),

        ("sel_a and sel_b",
         {"sel_a": True}, TruthValue.UNKNOWN),

        ("not sel_a",
         {}, TruthValue.UNKNOWN),

        ("not sel_a",
         {"sel_a": False}, TruthValue.TRUE),

        ("not sel_a",
         {"sel_a": True}, TruthValue.FALSE),

        ("sel_a and sel_b",
         {"sel_a": True, "sel_b": True}, TruthValue.TRUE),

        ("sel_a or sel_b",
         {"sel_a": False, "sel_b": False}, TruthValue.FALSE),

        ("sel_a or sel_b",
         {"sel_a": None, "sel_b": False}, TruthValue.UNKNOWN),

        ("sel_a and (sel_b or sel_c)",
         {"sel_a": True, "sel_b": False, "sel_c": True},
         TruthValue.TRUE),

        ("sel_a and (sel_b or sel_c)",
         {"sel_a": True, "sel_b": False},
         TruthValue.UNKNOWN),
    ],
)
def test_tristate_conditions(expression, values, expected):
    ast_node = parse_condition(expression)
    result = evaluate_condition_tristate(ast_node, values)
    assert result == expected


def test_invalid_selection_value_rejected():
    ast_node = parse_condition("sel_a")

    with pytest.raises(TypeError):
        evaluate_condition_tristate(
            ast_node, {"sel_a": "true"}
        )
