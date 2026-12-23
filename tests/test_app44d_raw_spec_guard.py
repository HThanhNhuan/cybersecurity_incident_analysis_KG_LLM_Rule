from backend.rule_execution.app44d_raw_spec_guard import (
    validate_raw_specification,
)


def make_spec(operator):
    return {
        "selection_conditions": [
            {
                "selection_id": "sel_image",
                "field": "Image",
                "operator": operator,
                "value": "powershell.exe",
            }
        ]
    }


def test_valid_operator_accepted():
    assert validate_raw_specification(
        make_spec("endswith")
    ) == ()


def test_unsupported_operator_rejected():
    errors = validate_raw_specification(
        make_spec("approximately")
    )

    assert any(
        "UNSUPPORTED_RAW_OPERATOR" in error
        for error in errors
    )


def test_missing_operator_rejected():
    spec = make_spec("equals")
    del spec["selection_conditions"][0]["operator"]

    errors = validate_raw_specification(spec)

    assert any(
        "MISSING_OR_INVALID_OPERATOR" in error
        for error in errors
    )


def test_empty_selections_rejected():
    assert validate_raw_specification(
        {"selection_conditions": []}
    ) == ("INVALID_SELECTION_CONDITIONS",)


def test_invalid_specification_type_rejected():
    assert validate_raw_specification(None) == (
        "INVALID_SPECIFICATION_TYPE",
    )


def test_all_supported_operators():
    for operator in (
        "equals",
        "contains",
        "startswith",
        "endswith",
        "regex",
    ):
        assert validate_raw_specification(
            make_spec(operator)
        ) == ()
