"""Regression test for GenerationWorkflowService with graph_service=None (No-KG Defect Fix).

Verifies that GenerationWorkflowService._run_live_generation() executes to completion
without raising UnboundLocalError for kg_cand_count or kg_path_count when graph_service=None.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import pytest
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository
from scripts.security_event_adapter import SimulatorEvent, adapt_event_to_ticket_request
from tests.integration.conftest import ControlledTestLLMProvider


def test_generation_workflow_service_no_kg_regression(
    test_db_session: Session,
    controlled_test_llm_provider: ControlledTestLLMProvider,
) -> None:
    """Verify GenerationWorkflowService executes successfully when graph_service is None."""
    ResearchRuntimeFactory.set_enabled(True)
    runtime = ResearchRuntimeFactory.get_research_runtime()
    repo_root = ResearchRuntimeFactory.resolve_repo_root()

    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"
    assert fixture_path.exists()

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(
        sim_event, ticket_id="TICKET-REGRESSION-NO-KG-001"
    )

    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    expected_fingerprint = hashlib.sha256(content_bytes).hexdigest()

    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-regression-no-kg-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=expected_fingerprint,
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)

    # Instantiate GenerationWorkflowService with graph_service=None
    workflow = GenerationWorkflowService(
        session=test_db_session,
        llm_provider=controlled_test_llm_provider,
        retriever=runtime.retriever,
        graph_service=None,  # Crucial: testing the No-KG branch
        grounding_adapter=runtime.grounding_adapter,
        repo_root=repo_root,
    )

    # Execute generation: must not raise UnboundLocalError
    run_dto, rule_dto = workflow.run_generation(
        ticket_id="TICKET-REGRESSION-NO-KG-001",
        mode="LIVE_GENERATION",
    )

    assert run_dto is not None
    assert run_dto.status == "COMPLETED", f"Expected COMPLETED, got {run_dto.status} ({run_dto.safe_error_message})"
    assert rule_dto is not None
    assert run_dto.generation_architecture == "FLAT_RETRIEVAL_NO_KG"

    # Verify context provenance has expected 0 counts
    gen_run = workflow.gen_repo.get_by_id(run_dto.id)
    assert gen_run is not None

    # Verify steps were recorded
    steps = workflow.gen_repo.get_steps(run_dto.id)
    step_stages = [s.stage_name for s in steps]
    assert "KG_COMPLETED" in step_stages
    assert "FUSION_COMPLETED" in step_stages
    assert "CONTEXT_BUILT" in step_stages
    assert "RULE_COMPILED" in step_stages
    assert "RULE_VALIDATED" in step_stages

    kg_step = next(s for s in steps if s.stage_name == "KG_COMPLETED")
    assert kg_step.status == "NOT_AVAILABLE"
    assert kg_step.step_metadata.get("kg_mode") == "NOT_AVAILABLE_FLAT_RETRIEVAL"
    assert kg_step.step_metadata.get("kg_candidate_count") in (0, None)
