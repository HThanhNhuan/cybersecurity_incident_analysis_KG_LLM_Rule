"""Integration tests verifying fail-closed invariants across the live research runtime."""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.services import GenerationWorkflowService
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository


@pytest.fixture
def persisted_test_ticket(test_db_session: Session) -> str:
    """Helper fixture to insert a valid SecurityTicketRecord."""
    import hashlib
    ticket_repo = SecurityTicketRepository(test_db_session)
    ticket_id = "TICKET-FAIL-CLOSED-001"
    raw_text = "process_creation event: command_line=powershell.exe -enc dGVzdA== T1059.001"
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-fail-001",
        ticket_id=ticket_id,
        title="Fail-Closed Test Alert",
        severity="HIGH",
        status="INGESTED",
        raw_content=raw_text,
        raw_hash=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)
    return ticket_id


def test_fail_closed_when_llm_generation_disabled(
    test_db_session: Session,
    persisted_test_ticket: str,
    monkeypatch,
):
    """Verify workflow fails closed with LLM_GENERATION_DISABLED when no LLM provider is supplied."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "false")
    runtime = ResearchRuntimeFactory.get_research_runtime()

    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=None,  # Disabled
    )

    gen_dto, rule_dto = workflow.run_generation(
        ticket_id=persisted_test_ticket,
        mode="LIVE_GENERATION",
    )

    assert gen_dto.status == "FAILED"
    assert gen_dto.current_stage == "DRAFT_GENERATED"
    assert rule_dto is None

    step_map = {s.stage_name: s for s in gen_dto.steps}
    draft_step = step_map["DRAFT_GENERATED"]
    assert draft_step.status == "FAILED"
    assert draft_step.step_metadata["error_code"] == "LLM_GENERATION_DISABLED"


def test_fail_closed_when_grounding_adapter_missing(
    test_db_session: Session,
    persisted_test_ticket: str,
):
    """Verify workflow fails closed with APPLICATION_INTEGRATION_BLOCKER when grounding adapter is None."""
    runtime = ResearchRuntimeFactory.get_research_runtime()

    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=None,  # Missing
        llm_provider=FakeLLMProvider(),
    )

    gen_dto, rule_dto = workflow.run_generation(
        ticket_id=persisted_test_ticket,
        mode="LIVE_GENERATION",
    )

    assert gen_dto.status == "FAILED"
    assert gen_dto.current_stage == "CONTEXT_BUILT"
    assert rule_dto is None

    step_map = {s.stage_name: s for s in gen_dto.steps}
    ctx_step = step_map["CONTEXT_BUILT"]
    assert ctx_step.status == "FAILED"
    assert ctx_step.step_metadata["error_code"] == "APPLICATION_INTEGRATION_BLOCKER"


def test_fail_closed_when_draft_specification_fails_verification(
    test_db_session: Session,
    persisted_test_ticket: str,
):
    """Verify workflow fails closed with DETECTION_SPEC_NOT_VERIFIED on invalid/hallucinated draft."""
    runtime = ResearchRuntimeFactory.get_research_runtime()

    # Draft with hallucinated ungrounded field
    bad_draft = {
        "title": "Invalid Draft Rule",
        "detection_objective": "Test rule with invalid condition",
        "attack_techniques": [],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "source_evidence_ids": [],
        },
        "required_fields": ["HallucinatedField123"],
        "selection_conditions": [
            {
                "selection_id": "sel1",
                "field": "HallucinatedField123",
                "operator": "equals",
                "value": "bad_value",
                "evidence_ids": ["unknown_ev_999"],
                "rationale": "Invalid",
            }
        ],
        "filters": [],
        "condition": "sel1",
        "rationale": "Invalid draft test",
        "evidence_ids": ["unknown_ev_999"],
        "limitations": [],
    }

    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=FakeLLMProvider(canned_response=bad_draft),
    )

    gen_dto, rule_dto = workflow.run_generation(
        ticket_id=persisted_test_ticket,
        mode="LIVE_GENERATION",
    )

    assert gen_dto.status == "FAILED"
    assert gen_dto.current_stage == "SPEC_VERIFIED"
    assert rule_dto is None

    step_map = {s.stage_name: s for s in gen_dto.steps}
    spec_step = step_map["SPEC_VERIFIED"]
    assert spec_step.status == "FAILED"
    assert spec_step.step_metadata["validation_status"] == "REJECTED"


def test_approved_flat_retrieval_fallback_when_graph_service_none(
    test_db_session: Session,
    persisted_test_ticket: str,
):
    """Verify approved FLAT_RETRIEVAL_NO_KG architecture fallback when graph_service is None."""
    runtime = ResearchRuntimeFactory.get_research_runtime()

    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=None,  # Fallback to flat retrieval
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=None,  # Fails at draft stage after demonstrating flat retrieval
    )

    gen_dto, rule_dto = workflow.run_generation(
        ticket_id=persisted_test_ticket,
        mode="LIVE_GENERATION",
    )

    # Reaches Stage 8 and fails due to LLM disabled, but KG stage executed flat fallback
    assert gen_dto.generation_architecture == "FLAT_RETRIEVAL_NO_KG"
    step_map = {s.stage_name: s for s in gen_dto.steps}
    kg_step = step_map["KG_COMPLETED"]
    assert kg_step.status == "NOT_AVAILABLE"
    assert kg_step.step_metadata["kg_mode"] == "NOT_AVAILABLE_FLAT_RETRIEVAL"
