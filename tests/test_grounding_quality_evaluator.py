"""Unit tests for Grounding Quality Evaluator (Phase APP-5.6).

Verifies:
- Case A: 1 VERIFIED draft -> pass rate = 1.0
- Case B: 1 VERIFIED + 1 NEEDS_REVISION field grounding error -> pass rate = 0.5, field grounding count = 1
- Case C: REJECTED because of unknown evidence ID -> mapped to EVIDENCE_CITATION category
- Case D: Draft with multiple errors -> multi-category attribution, draft counted once in total_drafts
- Case E: Controlled provider report contains mandatory warning against live-LLM claims
- Case F: Runs failing prior to Stage 8 are correctly excluded from total_drafts denominator
- Case G: CSV, JSON, and Markdown serialization integrity
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.analysis.grounding_quality_evaluator import (
    GroundingErrorCategory,
    GroundingQualityEvaluator,
    classify_validation_message,
    classify_validation_messages,
)
from backend.persistence.database import init_db
from backend.persistence.models import (
    GenerationRunRecord,
    GenerationStepRecord,
    SecurityTicketRecord,
)


@pytest.fixture
def memory_db():
    """In-memory SQLite session for clean, isolated evaluation tests."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    init_db(engine)
    session = sessionmaker(bind=engine, class_=Session)()
    yield session
    session.close()


def _create_ticket(session: Session, ticket_id: str) -> SecurityTicketRecord:
    rec = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id=ticket_id,
        title=f"Ticket {ticket_id}",
        severity="HIGH",
        status="INGESTED",
        raw_content="Sample raw content",
        raw_hash="hash123",
    )
    session.add(rec)
    session.flush()
    return rec


def _create_run_with_draft(
    session: Session,
    ticket: SecurityTicketRecord,
    provider_mode: str = "CONTROLLED_TEST_PROVIDER",
    model_identifier: str = "test-model-v1",
    validation_status: str = "VERIFIED",
    validation_messages: Optional[List[str]] = None,
    validated_confidence: Optional[float] = 0.95,
    has_stage8_draft: bool = True,
    run_status: str = "COMPLETED",
) -> GenerationRunRecord:
    run_id = str(uuid.uuid4())
    run = GenerationRunRecord(
        id=run_id,
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        status=run_status,
        current_stage="RULE_READY" if validation_status == "VERIFIED" else "SPEC_VERIFIED",
        started_at=datetime.now(timezone.utc),
    )
    session.add(run)

    messages = validation_messages or []

    if has_stage8_draft:
        draft_meta = {
            "provider_mode": provider_mode,
            "model_identifier": model_identifier,
            "draft_status": "UNVERIFIED",
            "validation_status": validation_status,
            "validation_messages": messages,
            "validated_confidence": validated_confidence,
            "draft": {
                "title": "Grounded Test Rule",
                "condition": "sel_1",
                "selection_conditions": [{"selection_id": "sel_1", "field": "CommandLine"}],
                "evidence_ids": ["ev_1"],
            },
        }
        step8 = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="DRAFT_GENERATED",
            step_order=8,
            status="SUCCESS",
            execution_mode="EXECUTED",
            step_metadata=draft_meta,
        )
        session.add(step8)

        step9 = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="SPEC_VERIFIED",
            step_order=9,
            status="SUCCESS" if validation_status == "VERIFIED" else "FAILED",
            execution_mode="EXECUTED",
            step_metadata={
                "validation_status": validation_status,
                "validation_messages": messages,
                "validated_confidence": validated_confidence,
            },
        )
        session.add(step9)
    else:
        # Step 8 failed before drafting
        step8 = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="DRAFT_GENERATED",
            step_order=8,
            status="FAILED",
            execution_mode="EXECUTED",
            step_metadata={"provider_mode": provider_mode, "error": "LLM generation disabled or failed"},
        )
        session.add(step8)

    session.commit()
    return run


def test_taxonomy_classification():
    """Verify that validator error strings map deterministically to the correct taxonomy categories."""
    assert classify_validation_message("Unknown evidence ID 'ev-999' cited in specification: not present in evidence bundle.") == GroundingErrorCategory.EVIDENCE_CITATION
    assert classify_validation_message("Top-level evidence_ids inconsistency: does not match union of constituent citations (missing from top-level: ['ev_1']).") == GroundingErrorCategory.EVIDENCE_CITATION
    assert classify_validation_message("Required field 'ParentImage' is not grounded in authoritative context required_fields: ['Image', 'CommandLine'].") == GroundingErrorCategory.FIELD_GROUNDING
    assert classify_validation_message("Selection condition 'sel_proc' references unknown telemetry field 'ProcessGuid'. Allowed fields: ['Image', 'CommandLine'].") == GroundingErrorCategory.FIELD_GROUNDING
    assert classify_validation_message("Hallucinated log source: product 'linux' is not supported by detection context platforms ['windows'].") == GroundingErrorCategory.LOG_SOURCE_GROUNDING
    assert classify_validation_message("Unsupported log source category 'network_traffic': not grounded in detection context ['process_creation'].") == GroundingErrorCategory.LOG_SOURCE_GROUNDING
    assert classify_validation_message("Unsupported ATT&CK technique ID 'T1078.001': not grounded in ticket or evidence bundle.") == GroundingErrorCategory.ATTACK_GROUNDING
    assert classify_validation_message("Malformed ATT&CK technique ID 'INVALID-ID': violates pattern ^T\\d{4}(?:\\.\\d{3})?$.") == GroundingErrorCategory.ATTACK_GROUNDING
    assert classify_validation_message("Condition expression references unknown identifier 'sel_missing'. Declared IDs: ['sel_1'].") == GroundingErrorCategory.CONDITION_REFERENCE
    assert classify_validation_message("Criterion 'sel_1' with operator 'equals' requires a scalar value, got list: ['a', 'b'].") == GroundingErrorCategory.OPERATOR_VALIDITY
    assert classify_validation_message("Criterion 'sel_1' with operator 'regex' contains invalid regex pattern '[unclosed': unterminated character set.") == GroundingErrorCategory.OPERATOR_VALIDITY
    assert classify_validation_message("Source context misuse: selector 'sel_1' uses value 'http://malicious.com' which exists only as reporting source_context (URL/domain) and is not an actionable security indicator.") == GroundingErrorCategory.INDICATOR_ACTIONABILITY
    assert classify_validation_message("Claim support mismatch: selector 'sel_cmd' for process field 'CommandLine' cites evidence ['ev_net'] lacking process or command execution claim support.") == GroundingErrorCategory.UNSUPPORTED_CLAIM
    assert classify_validation_message("Claim mismatch: technique 'T1059.001' cites evidence 'ev_2' which supports different technique 'T1082' (not claim-supporting).") == GroundingErrorCategory.UNSUPPORTED_CLAIM
    assert classify_validation_message("Forbidden evaluation metadata 'expected_attack_ids' detected in DetectionSpecification.") == GroundingErrorCategory.ANTI_LEAKAGE
    assert classify_validation_message("Something completely unexpected happened.") == GroundingErrorCategory.OTHER


def test_case_a_single_verified_draft(memory_db):
    """Case A: 1 VERIFIED draft -> pass rate = 1.0, 0 failures."""
    ticket = _create_ticket(memory_db, "TICKET-CASE-A")
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket,
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        validation_status="VERIFIED",
    )

    evaluator = GroundingQualityEvaluator(memory_db)
    reports = evaluator.evaluate()

    assert "EXTERNAL_LIVE_PROVIDER" in reports
    report = reports["EXTERNAL_LIVE_PROVIDER"]

    assert report.scope["total_drafts"] == 1
    assert report.validation_outcomes["verified_count"] == 1
    assert report.validation_outcomes["needs_revision_count"] == 0
    assert report.validation_outcomes["rejected_count"] == 0
    assert report.validation_outcomes["verification_pass_rate"] == 1.0
    assert report.validation_outcomes["validation_failure_rate"] == 0.0


def test_case_b_verified_plus_field_grounding_error(memory_db):
    """Case B: 1 VERIFIED + 1 NEEDS_REVISION field grounding error -> pass rate = 0.5, field grounding count = 1."""
    ticket1 = _create_ticket(memory_db, "TICKET-CASE-B-1")
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket1,
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        validation_status="VERIFIED",
    )

    ticket2 = _create_ticket(memory_db, "TICKET-CASE-B-2")
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket2,
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        validation_status="NEEDS_REVISION",
        validation_messages=[
            "Required field 'ParentImage' is not grounded in authoritative context required_fields: ['Image', 'CommandLine']."
        ],
        run_status="FAILED",
    )

    evaluator = GroundingQualityEvaluator(memory_db)
    reports = evaluator.evaluate(provider_mode_filter="EXTERNAL_LIVE_PROVIDER")
    report = reports["EXTERNAL_LIVE_PROVIDER"]

    assert report.scope["total_drafts"] == 2
    assert report.validation_outcomes["verified_count"] == 1
    assert report.validation_outcomes["needs_revision_count"] == 1
    assert report.validation_outcomes["rejected_count"] == 0
    assert report.validation_outcomes["verification_pass_rate"] == 0.5
    assert report.validation_outcomes["validation_failure_rate"] == 0.5
    assert report.error_counts["FIELD_GROUNDING"] == 1
    assert report.error_rates["field_grounding_failure_rate"] == 0.5


def test_case_c_rejected_unknown_evidence_id(memory_db):
    """Case C: REJECTED because of unknown evidence ID -> mapped to EVIDENCE_CITATION category."""
    ticket = _create_ticket(memory_db, "TICKET-CASE-C")
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket,
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        validation_status="REJECTED",
        validation_messages=[
            "Unknown evidence ID 'EID-FAKE-UNKNOWN-999' cited in specification: not present in evidence bundle."
        ],
        run_status="FAILED",
    )

    evaluator = GroundingQualityEvaluator(memory_db)
    reports = evaluator.evaluate()
    report = reports["EXTERNAL_LIVE_PROVIDER"]

    assert report.scope["total_drafts"] == 1
    assert report.validation_outcomes["rejected_count"] == 1
    assert report.validation_outcomes["verification_pass_rate"] == 0.0
    assert report.validation_outcomes["validation_failure_rate"] == 1.0
    assert report.error_counts["EVIDENCE_CITATION"] == 1
    assert report.error_rates["evidence_citation_failure_rate"] == 1.0


def test_case_d_multi_error_draft_single_denominator(memory_db):
    """Case D: A single draft with multiple errors belongs to multiple categories but is counted once in total_drafts."""
    ticket = _create_ticket(memory_db, "TICKET-CASE-D")
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket,
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        validation_status="REJECTED",
        validation_messages=[
            "Unknown evidence ID 'ev-999' cited in specification: not present in evidence bundle.",
            "Required field 'ParentImage' is not grounded in authoritative context required_fields: ['Image'].",
            "Hallucinated log source: product 'linux' is not supported by detection context platforms ['windows'].",
            "Criterion 'sel_1' with operator 'equals' requires a scalar value, got list: ['a'].",
        ],
        run_status="FAILED",
    )

    evaluator = GroundingQualityEvaluator(memory_db)
    reports = evaluator.evaluate()
    report = reports["EXTERNAL_LIVE_PROVIDER"]

    assert report.scope["total_drafts"] == 1  # Denominator remains 1
    assert report.validation_outcomes["rejected_count"] == 1
    assert report.validation_outcomes["validation_failure_rate"] == 1.0

    # Multi-category attribution
    assert report.error_counts["EVIDENCE_CITATION"] == 1
    assert report.error_counts["FIELD_GROUNDING"] == 1
    assert report.error_counts["LOG_SOURCE_GROUNDING"] == 1
    assert report.error_counts["OPERATOR_VALIDITY"] == 1
    assert report.error_counts["CONDITION_OPERATOR"] == 1


def test_case_e_controlled_provider_warning_notice(memory_db):
    """Case E: Controlled provider report must carry prominent warning against live-LLM claims."""
    ticket = _create_ticket(memory_db, "TICKET-CASE-E")
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket,
        provider_mode="CONTROLLED_TEST_PROVIDER",
        validation_status="VERIFIED",
    )

    evaluator = GroundingQualityEvaluator(memory_db)
    reports = evaluator.evaluate()
    report = reports["CONTROLLED_TEST_PROVIDER"]

    assert report.scope["eligible_for_live_llm_analysis"] is False
    assert "CONTROLLED TEST DATA – NOT VALID FOR LIVE LLM PERFORMANCE CLAIMS" in report.scope["scientific_notice"]

    # Verify Markdown output contains warning block
    md = report.to_markdown()
    assert "CONTROLLED TEST DATA – NOT VALID FOR LIVE LLM PERFORMANCE CLAIMS" in md
    assert "[!WARNING]" in md
    assert "| Eligible for Live LLM Analysis | `False` |" in md
    assert "| Unique Tickets in Cohort | 1 |" in md


def test_unknown_validation_status_calculation(memory_db):
    """1 VERIFIED + 1 UNKNOWN -> total_drafts = 2, verified_count = 1, unknown_count = 1, verification_pass_rate = 0.5, validation_failure_rate = 0.0."""
    ticket1 = _create_ticket(memory_db, "TICKET-CASE-UNK-1")
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket1,
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        validation_status="VERIFIED",
    )

    ticket2 = _create_ticket(memory_db, "TICKET-CASE-UNK-2")
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket2,
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        validation_status="CUSTOM_OR_UNCLASSIFIED_STATUS",
        run_status="RUNNING",
    )

    evaluator = GroundingQualityEvaluator(memory_db)
    reports = evaluator.evaluate(provider_mode_filter="EXTERNAL_LIVE_PROVIDER")
    report = reports["EXTERNAL_LIVE_PROVIDER"]

    assert report.scope["total_drafts"] == 2
    assert report.scope["eligible_for_live_llm_analysis"] is True
    assert report.scope["unique_tickets_in_cohort"] == 2
    assert report.validation_outcomes["total_drafts"] == 2
    assert report.validation_outcomes["verified_count"] == 1
    assert report.validation_outcomes["needs_revision_count"] == 0
    assert report.validation_outcomes["rejected_count"] == 0
    assert report.validation_outcomes["unknown_count"] == 1
    assert report.validation_outcomes["verification_pass_rate"] == 0.5
    assert report.validation_outcomes["validation_failure_rate"] == 0.0
    assert report.validation_outcomes["unknown_rate"] == 0.5

    # Mathematical invariant
    vo = report.validation_outcomes
    assert vo["total_drafts"] == vo["verified_count"] + vo["needs_revision_count"] + vo["rejected_count"] + vo["unknown_count"]

    # Verify raw status is preserved
    rec_unk = next(r for r in report.records if r.ticket_id == "TICKET-CASE-UNK-2")
    assert rec_unk.validation_status == "UNKNOWN"
    assert rec_unk.raw_validation_status == "CUSTOM_OR_UNCLASSIFIED_STATUS"


def test_case_f_excluded_runs_prior_to_stage8(memory_db):
    """Case F: Runs that fail or skip before Stage 8 are correctly excluded from total_drafts denominator."""
    ticket = _create_ticket(memory_db, "TICKET-CASE-F")

    # Run 1: Reaches stage 8
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket,
        provider_mode="CONTROLLED_TEST_PROVIDER",
        validation_status="VERIFIED",
        has_stage8_draft=True,
    )

    # Run 2: Fails at Stage 4 (no Stage 8 draft)
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket,
        provider_mode="CONTROLLED_TEST_PROVIDER",
        has_stage8_draft=False,
        run_status="FAILED",
    )

    evaluator = GroundingQualityEvaluator(memory_db)
    reports = evaluator.evaluate()
    report = reports["CONTROLLED_TEST_PROVIDER"]

    assert report.scope["total_generation_runs"] == 2
    assert report.scope["excluded_runs_count"] == 1
    assert report.scope["total_drafts"] == 1  # Denominator only counts runs that produced drafts


def test_case_g_serialization_formats(memory_db):
    """Case G: Verify JSON, CSV, and Markdown serialization integrity."""
    ticket = _create_ticket(memory_db, "TICKET-CASE-G")
    _create_run_with_draft(
        session=memory_db,
        ticket=ticket,
        provider_mode="CONTROLLED_TEST_PROVIDER",
        model_identifier="test-model-4o",
        validation_status="NEEDS_REVISION",
        validation_messages=["Required field 'BadField' is not grounded in authoritative context required_fields: ['Image']."],
    )

    evaluator = GroundingQualityEvaluator(memory_db)
    report = evaluator.evaluate()["CONTROLLED_TEST_PROVIDER"]

    # JSON
    d = report.to_dict()
    assert d["scope"]["provider_mode"] == "CONTROLLED_TEST_PROVIDER"
    assert d["validation_outcomes"]["needs_revision_count"] == 1
    assert "field_grounding_failure_rate" in d["error_rates"]

    # CSV
    csv_str = report.to_csv()
    lines = csv_str.strip().split("\n")
    assert len(lines) == 2  # header + 1 row
    assert "generation_run_id,ticket_id" in lines[0]
    assert "FIELD_GROUNDING" in lines[1]

    # Markdown
    md = report.to_markdown()
    assert "# Grounding Quality Evaluation Report" in md
    assert "| `FIELD_GROUNDING` | 1 | 100.0% |" in md
