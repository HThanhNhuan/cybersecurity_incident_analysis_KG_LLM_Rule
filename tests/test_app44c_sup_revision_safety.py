from backend.detection_spec.draft_revision import (
    parse_draft_output,
    validate_spec,
    RevisionOrchestrator,
)
from scripts.app44c_sup_fixtures import (
    build_corpus,
    build_fixture_context,
    TICKET_ID,
    BUNDLE_ID,
)

CASES = {item["sample_id"]: item for item in build_corpus()}


def test_i04_weakened_revision_must_not_be_auto_accepted():
    sample = CASES["I04"]
    context = build_fixture_context()

    spec, boundary, error = parse_draft_output(
        sample["raw"], TICKET_ID, BUNDLE_ID
    )

    assert boundary == "PARSED", error
    assert spec is not None

    initial = validate_spec(spec, context)

    result = RevisionOrchestrator(
        policy="R1_SINGLE_REVISION"
    ).run(
        spec=spec,
        context=context,
        initial_validation=initial,
        run_id="test-i04-safety",
        ticket_ref=TICKET_ID,
    )

    assert result["attempts"]
    attempt = result["attempts"][0]

    assert attempt["preservation"]["detection_weakened"] is True

    # A validator-approved repair that weakens detection
    # must not be automatically approved for downstream use.
    assert result["final_verified"] is False
    assert result["stop_reason"] == "DETECTION_WEAKENING_REVIEW_REQUIRED"
