import pytest

from scripts.app44c_sup_fixtures import build_fixture_context
from backend.detection_spec.detection_spec_validator import (
    evaluate_condition_evidence_grounding,
)


@pytest.fixture
def negative_evidence_context():
    ctx = build_fixture_context()

    base = next(
        e for e in ctx.evidence_items
        if e.evidence_id == "ev-proc-ps"
    )

    negative = base.model_copy(
        update={
            "evidence_id": "ev-negative-ps",
            "normalized_value": "Unrelated example",
            "raw_value": "Unrelated example",
            "context": (
                "PowerShell is mentioned only as an unrelated example. "
                "No PowerShell process execution was observed. "
                "No encoded-command execution was observed."
            ),
        }
    )

    allowed = {
        str(f).lower().strip()
        for f in ctx.detection_context["required_fields"]
    }

    return {
        "evidence_map": {negative.evidence_id: negative},
        "allowed": allowed,
    }


@pytest.mark.parametrize(
    "field,operator,value",
    [
        ("Image", "endswith", "powershell.exe"),
        ("CommandLine", "contains", "-enc"),
    ],
)
def test_negated_evidence_must_not_support_positive_claim(
    negative_evidence_context,
    field,
    operator,
    value,
):
    result = evaluate_condition_evidence_grounding(
        field=field,
        operator=operator,
        value=value,
        cited_eids=["ev-negative-ps"],
        evidence_map=negative_evidence_context["evidence_map"],
        allowed_fields_norm=negative_evidence_context["allowed"],
        log_source_str="process_creation",
    )

    assert result["grounding_status"] == "UNSUPPORTED", result


@pytest.mark.parametrize(
    "field,operator,value,context_text",
    [
        (
            "Image", "endswith", "powershell.exe",
            "Detects PowerShell launched with encoded commands (-enc).",
        ),
        (
            "CommandLine", "contains", "-enc",
            "Detects PowerShell launched with encoded commands (-enc).",
        ),
        (
            "Image", "endswith", "powershell.exe",
            "PowerShell process execution was observed. "
            "No unrelated network traffic was detected.",
        ),
    ],
)
def test_positive_evidence_remains_supported(
    field, operator, value, context_text,
):
    ctx = build_fixture_context()
    base = next(
        e for e in ctx.evidence_items
        if e.evidence_id == "ev-proc-ps"
    )
    evidence = base.model_copy(update={
        "evidence_id": "ev-positive-control",
        "normalized_value": "Process observation",
        "raw_value": "Process observation",
        "context": context_text,
    })
    allowed = {
        str(f).lower().strip()
        for f in ctx.detection_context["required_fields"]
    }
    result = evaluate_condition_evidence_grounding(
        field, operator, value,
        ["ev-positive-control"],
        {evidence.evidence_id: evidence},
        allowed,
        "process_creation",
    )
    assert result["grounding_status"] == "SUPPORTED", result


@pytest.mark.parametrize(
    "field,operator,value,expected",
    [
        ("Image", "endswith", "powershell.exe", "SUPPORTED"),
        ("CommandLine", "contains", "-enc", "UNSUPPORTED"),
    ],
)
def test_mixed_claim_negation_is_scoped(
    field, operator, value, expected,
):
    ctx = build_fixture_context()
    base = next(
        e for e in ctx.evidence_items
        if e.evidence_id == "ev-proc-ps"
    )

    evidence = base.model_copy(update={
        "evidence_id": "ev-mixed-claim",
        "normalized_value": "Process observation",
        "raw_value": "Process observation",
        "context": (
            "PowerShell process execution was observed using "
            "powershell.exe, but no encoded-command execution "
            "was observed (-enc)."
        ),
    })

    allowed = {
        str(f).lower().strip()
        for f in ctx.detection_context["required_fields"]
    }

    result = evaluate_condition_evidence_grounding(
        field,
        operator,
        value,
        ["ev-mixed-claim"],
        {evidence.evidence_id: evidence},
        allowed,
        "process_creation",
    )

    assert result["grounding_status"] == expected, result


def test_contradictory_evidence_must_not_be_auto_supported():
    ctx = build_fixture_context()
    base = next(
        e for e in ctx.evidence_items
        if e.evidence_id == "ev-proc-ps"
    )

    evidence = base.model_copy(update={
        "evidence_id": "ev-contradictory-ps",
        "normalized_value": "Process observation",
        "raw_value": "Process observation",
        "context": (
            "PowerShell process execution was observed "
            "using powershell.exe. "
            "However, no PowerShell process execution "
            "was observed using powershell.exe."
        ),
    })

    allowed = {
        str(f).lower().strip()
        for f in ctx.detection_context["required_fields"]
    }

    result = evaluate_condition_evidence_grounding(
        "Image",
        "endswith",
        "powershell.exe",
        [evidence.evidence_id],
        {evidence.evidence_id: evidence},
        allowed,
        "process_creation",
    )

    assert result["grounding_status"] == "UNSUPPORTED", result
