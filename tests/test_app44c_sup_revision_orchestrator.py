"""APP-4.4C-SUP recovery: bounded revision tests and schema boundary tests.

This is a replacement *test module*, not a reproduction of any frozen experimental run.
It never relabels corpus samples or weakens validator logic.
"""
from __future__ import annotations

import json

import pytest

from backend.detection_spec.draft_revision import (
    REVISION_POLICIES, RevisionOrchestrator, ControlledDeterministicRepairEngine,
    build_structured_feedback, draft_sha256, parse_draft_output,
    predicate_preservation, spec_to_draft_dict, validate_spec,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification
from scripts.app44c_sup_fixtures import (
    AMBIGUOUS_DRAFTS, BUNDLE_ID, INVALID_DRAFTS, TICKET_ID,
    VALID_DRAFTS, build_corpus, build_fixture_context,
)

R0 = "R0_NO_REVISION"
R1 = "R1_SINGLE_REVISION"
R2 = "R2_MAX_THREE_REVISIONS"


def parsed(sample):
    spec, status, error = parse_draft_output(sample["raw"], TICKET_ID, BUNDLE_ID)
    assert status == "PARSED", (sample["sample_id"], status, error)
    assert isinstance(spec, DetectionSpecification)
    return spec


def invalid_but_parsed():
    # I02 cites an evidence ID absent from the authoritative fixture context.
    context = build_fixture_context()
    spec = parsed(INVALID_DRAFTS["I02"])
    validation = validate_spec(spec, context)
    assert validation["status"] != "VERIFIED"
    assert validation["messages"]
    return spec, context, validation


class NoCorrectionEngine:
    engine_class = "NoCorrectionEngine"
    execution_mode = "CONTROLLED_DETERMINISTIC_REPAIR"
    provenance_category = "CONTROLLED_TEST"

    def repair(self, spec, context, feedback):
        return {"spec": None, "transformations": [], "unrepairable": [],
                "reason": "NO_GROUNDED_CORRECTION_AVAILABLE"}


class SameHashEngine(NoCorrectionEngine):
    engine_class = "SameHashEngine"

    def repair(self, spec, context, feedback):
        return {"spec": spec.model_copy(deep=True), "transformations": [{"type": "NO_OP"}],
                "unrepairable": [], "reason": None}


class TitleOnlyEngine(NoCorrectionEngine):
    """Changes only the title, never fixes I02's unknown evidence ID."""
    engine_class = "TitleOnlyEngine"

    def __init__(self):
        self.calls = 0

    def repair(self, spec, context, feedback):
        self.calls += 1
        updated = spec.model_copy(deep=True)
        updated.title = f"{spec.title} [controlled attempt {self.calls}]"
        return {"spec": updated, "transformations": [{"type": "TEST_TITLE_CHANGE"}],
                "unrepairable": [], "reason": None}


def test_01_corpus_labels_and_integrity():
    corpus = build_corpus()
    assert len(corpus) == 27
    assert len(VALID_DRAFTS) == 6
    assert len(INVALID_DRAFTS) == 20
    assert list(AMBIGUOUS_DRAFTS) == ["V07"]
    assert "rationale" not in INVALID_DRAFTS["I01"]["raw"]
    with pytest.raises(json.JSONDecodeError):
        json.loads(INVALID_DRAFTS["I10"]["raw"])


def test_02_schema_rejections_never_enter_revision_loop():
    for sample_id in ("I01", "I07", "I10", "I20"):
        spec, status, message = parse_draft_output(
            INVALID_DRAFTS[sample_id]["raw"], TICKET_ID, BUNDLE_ID)
        assert spec is None, sample_id
        assert status == "SCHEMA_REJECTION", sample_id
        assert message, sample_id


def test_03_parser_returns_typed_spec_and_refuses_raw_hashing():
    spec = parsed(VALID_DRAFTS["V01"])
    assert draft_sha256(spec)
    assert spec_to_draft_dict(spec)["title"] == spec.title
    with pytest.raises(TypeError):
        spec_to_draft_dict(VALID_DRAFTS["V01"]["raw"])


def test_04_policy_names_and_limits():
    assert REVISION_POLICIES == {R0: 0, R1: 1, R2: 3}
    for policy, limit in REVISION_POLICIES.items():
        orchestrator = RevisionOrchestrator(policy=policy)
        assert orchestrator.max_attempts == limit
    with pytest.raises(ValueError, match="Unknown revision policy"):
        RevisionOrchestrator(policy="R2")


def test_05_r0_initially_invalid_produces_no_attempts():
    spec, context, validation = invalid_but_parsed()
    result = RevisionOrchestrator(R0).run(spec, context, validation, "run-r0", TICKET_ID)
    assert result["stop_reason"] == "POLICY_R0_NO_REVISION"
    assert result["attempts"] == []
    assert result["final_verified"] is False
    assert result["original_draft_sha256"] == draft_sha256(spec)


def test_06_initially_verified_skips_repairs():
    spec = parsed(VALID_DRAFTS["V01"])
    context = build_fixture_context()
    # Explicit branch test only: initial status here is a controlled input.
    result = RevisionOrchestrator(R2, repair_engine=NoCorrectionEngine()).run(
        spec, context, {"status": "VERIFIED", "messages": []})
    assert result["stop_reason"] == "INITIALLY_VERIFIED_NO_REVISION"
    assert result["attempts"] == []
    assert result["final_verified"] is True


def test_07_none_spec_fail_closed_when_revision_allowed():
    context = build_fixture_context()
    result = RevisionOrchestrator(R1).run(
        None, context, {"status": "REJECTED", "messages": ["Schema rejection"]})
    assert result["stop_reason"] == "NO_PARSED_DRAFT_TO_REVISE"
    assert result["attempts"] == []


def test_08_r1_no_grounded_correction_stops_once():
    spec, context, validation = invalid_but_parsed()
    result = RevisionOrchestrator(R1, repair_engine=NoCorrectionEngine()).run(
        spec, context, validation)
    assert len(result["attempts"]) == 1
    assert result["attempts"][0]["status"] == "FAILED_NO_GROUNDED_CORRECTION"
    assert result["stop_reason"] == "NO_GROUNDED_CORRECTION_AVAILABLE"
    assert result["final_verified"] is False


def test_09_r2_bounded_at_three_revalidations():
    spec, context, validation = invalid_but_parsed()
    engine = TitleOnlyEngine()
    result = RevisionOrchestrator(R2, repair_engine=engine).run(spec, context, validation)
    assert engine.calls == 3
    assert len(result["attempts"]) == 3
    assert result["stop_reason"] == "MAX_ATTEMPTS_REACHED"
    assert result["final_verified"] is False
    assert all(a["revalidation"]["status"] != "VERIFIED" for a in result["attempts"])
    assert all(a["preservation"] is not None for a in result["attempts"])


def test_10_identical_draft_hash_detected():
    spec, context, validation = invalid_but_parsed()
    result = RevisionOrchestrator(R2, repair_engine=SameHashEngine()).run(
        spec, context, validation)
    assert len(result["attempts"]) == 1
    assert result["stop_reason"] == "UNCHANGED_DRAFT_HASH"
    assert result["attempts"][0]["status"] == "FAILED_UNCHANGED_DRAFT_HASH"
    assert result["attempts"][0]["failure_reason"] == "REVISED_DRAFT_HASH_ALREADY_SEEN"


def test_11_feedback_uses_validator_messages_not_fabricated_error_codes():
    spec, context, validation = invalid_but_parsed()
    feedback = build_structured_feedback(1, spec, context, validation, [])
    assert len(feedback["items"]) == len(validation["messages"])
    assert feedback["validator_status"] == validation["status"]
    assert any(item["error_code"] == "E_UNKNOWN_EVIDENCE_ID" for item in feedback["items"])
    result = RevisionOrchestrator(R1, repair_engine=NoCorrectionEngine()).run(
        spec, context, validation)
    assert result["attempts"][0]["feedback_sha256"]
    assert "E_UNKNOWN_EVIDENCE_ID" in result["attempts"][0]["applied_error_codes"]


def test_12_predicate_preservation_is_non_vacuous():
    spec, context, validation = invalid_but_parsed()
    engine = TitleOnlyEngine()
    result = RevisionOrchestrator(R1, repair_engine=engine).run(spec, context, validation)
    assert len(result["attempts"]) == 1
    preservation = result["attempts"][0]["preservation"]
    assert preservation is not None
    assert preservation["selection_count_before"] == preservation["selection_count_after"]
    assert preservation["detection_weakened"] is False
    assert preservation["regressed_predicates"] == []


def test_13_real_controlled_repair_engine_preserves_revalidation_gate():
    spec, context, validation = invalid_but_parsed()
    result = RevisionOrchestrator(R1, repair_engine=ControlledDeterministicRepairEngine()).run(
        spec, context, validation)
    assert len(result["attempts"]) == 1
    attempt = result["attempts"][0]
    assert attempt["execution_mode"] == "CONTROLLED_DETERMINISTIC_REPAIR"
    if attempt["status"].startswith("REVALIDATED"):
        assert attempt["revalidation"] is not None
    else:
        assert attempt["status"] in ("FAILED_NO_GROUNDED_CORRECTION", "FAILED_UNCHANGED_DRAFT_HASH")
