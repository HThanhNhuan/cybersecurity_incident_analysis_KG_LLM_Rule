from scripts.app44c_sup_fixtures import (
    build_corpus,
    build_fixture_context,
)
from backend.detection_spec.detection_spec_models import (
    DetectionSpecification,
)
from backend.detection_spec.detection_spec_validator import (
    DetectionSpecValidator,
)
from backend.detection_spec.draft_revision import (
    ControlledDeterministicRepairEngine,
    build_structured_feedback,
    predicate_preservation,
)


def prepare_i03():
    sample = next(
        s for s in build_corpus()
        if s["sample_id"] == "I03"
    )

    context = build_fixture_context()

    spec_data = {
        **sample["spec"],
        "ticket_id": context.ticket.ticket_id,
        "evidence_bundle_id": context.evidence_bundle_summary["bundle_id"],
    }

    spec = DetectionSpecification.model_validate(spec_data)

    status, messages, confidence = (
        DetectionSpecValidator().validate(spec, context)
    )

    status_text = getattr(status, "value", str(status))

    assert status_text == "NEEDS_REVISION", (
        status_text, messages
    )

    feedback = build_structured_feedback(
        attempt_index=1,
        spec=spec,
        context=context,
        validation={
            "status": status_text,
            "messages": messages,
            "confidence": confidence,
        },
        preserve_keys=[],
    )

    return spec, context, feedback


def reassignment_for(result, selector_id):
    return [
        t for t in result.get("transformations", [])
        if t.get("type") == "REASSIGN_CITATION_LEXICAL"
        and t.get("target") == selector_id
    ]


def test_negative_evidence_not_reassigned():
    spec, context, feedback = prepare_i03()

    negative_context = context.model_copy(deep=True)

    negative_text = (
        "PowerShell is mentioned only as an unrelated example. "
        "No PowerShell process execution was observed. "
        "No encoded-command execution was observed."
    )

    # All candidate evidence texts are negative controls.
    # Preserve IDs and metadata to test the citation selector itself.
    negative_context.evidence_items = [
        e.model_copy(update={
            "normalized_value": "Unrelated example",
            "raw_value": "Unrelated example",
            "context": negative_text,
        })
        for e in negative_context.evidence_items
    ]

    result = ControlledDeterministicRepairEngine().repair(
        spec,
        negative_context,
        feedback,
    )

    reassigned = reassignment_for(result, "sel_image")

    assert not reassigned, (
        "Negative evidence was selected as replacement citation",
        reassigned,
    )

    revised = result.get("spec")

    if revised is not None:
        status, messages, _ = (
            DetectionSpecValidator().validate(
                revised, negative_context
            )
        )

        status_text = getattr(status, "value", str(status))

        assert status_text != "VERIFIED", (
            "Negative evidence produced a verified specification",
            messages,
        )


def test_positive_evidence_reassigned_and_verified():
    spec, context, feedback = prepare_i03()

    result = ControlledDeterministicRepairEngine().repair(
        spec,
        context,
        feedback,
    )

    reassigned = reassignment_for(result, "sel_image")

    assert len(reassigned) == 1, reassigned
    assert reassigned[0]["after"] == ["ev-proc-ps"]

    revised = result.get("spec")

    assert revised is not None

    status, messages, _ = (
        DetectionSpecValidator().validate(revised, context)
    )

    status_text = getattr(status, "value", str(status))

    assert status_text == "VERIFIED", messages

    metrics = predicate_preservation(
        spec, revised, context
    )

    assert metrics["invalid_predicates_still_invalid"] == 0
    assert metrics["invalid_predicates_repaired_in_place"] >= 1
    assert metrics["detection_weakened"] is False
