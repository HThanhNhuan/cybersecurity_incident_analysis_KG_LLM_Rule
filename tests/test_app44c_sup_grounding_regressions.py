import pytest

from backend.detection_spec.draft_revision import (
    parse_draft_output,
    validate_spec,
)
from scripts.app44c_sup_fixtures import (
    build_corpus,
    build_fixture_context,
    TICKET_ID,
    BUNDLE_ID,
)

CASES = {item["sample_id"]: item for item in build_corpus()}


@pytest.mark.parametrize(
    "sample_id",
    ["I11", "I12", "I13", "I14"],
)
def test_invalid_grounding_must_not_be_verified(sample_id):
    sample = CASES[sample_id]

    spec, boundary, error = parse_draft_output(
        sample["raw"], TICKET_ID, BUNDLE_ID
    )

    assert boundary == "PARSED", (sample_id, error)
    assert spec is not None

    result = validate_spec(spec, build_fixture_context())

    assert result["status"] != "VERIFIED", (
        f"{sample_id}: expected "
        f"{sample['expected_error_type']} to be detected, "
        f"but validator returned VERIFIED"
    )


def test_filter_unsupported_grounding_must_not_be_accepted():
    sample = CASES["I12"]

    spec, boundary, error = parse_draft_output(
        sample["raw"], TICKET_ID, BUNDLE_ID
    )

    assert boundary == "PARSED", error

    result = validate_spec(spec, build_fixture_context())

    filters = [
        d for d in result["field_decisions"]
        if d.get("component_type") == "filter"
    ]

    assert filters

    for decision in filters:
        if decision.get("grounding_status") == "UNSUPPORTED":
            assert decision["decision"] == "REJECTED"


def test_contradictory_equals_endswith_not_verified():
    sample = CASES["I14"]

    spec, boundary, error = parse_draft_output(
        sample["raw"], TICKET_ID, BUNDLE_ID
    )

    assert boundary == "PARSED", error

    result = validate_spec(spec, build_fixture_context())

    assert result["status"] != "VERIFIED"

def test_v03_grounded_schtasks_detection_is_verified():
    sample = CASES["V03"]

    spec, boundary, error = parse_draft_output(
        sample["raw"], TICKET_ID, BUNDLE_ID
    )

    assert boundary == "PARSED", error
    assert spec is not None

    result = validate_spec(spec, build_fixture_context())

    assert result["status"] == "VERIFIED", result["messages"]
