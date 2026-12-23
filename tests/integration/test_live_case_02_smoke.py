"""Smoke test verifying Case 02 (scheduled task) traversal through the live research pipeline.

Scientific Objective:
Demonstrate that the live research runtime integration is general and not hardcoded
specifically to Case 01 PowerShell artifacts:
- Ingests case_02_scheduled_task.json via SecurityEventAdapter
- Executes ST-1 (ingestion)
- Executes ST-2 (enrichment)
- Executes REAL Hybrid Retrieval across CTI evidence
- Executes REAL Runtime Knowledge Graph expansion
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.services import GenerationWorkflowService
from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository
from scripts.security_event_adapter import SimulatorEvent, adapt_event_to_ticket_request


def test_live_research_case_02_smoke(test_db_session: Session):
    """Verify Case 02 scheduled task security event traverses research pipeline through retrieval and KG."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_02_scheduled_task.json"
    assert fixture_path.exists(), f"Fixture missing at '{fixture_path}'"

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(
        sim_event, ticket_id="TICKET-LIVE-CASE-02-SMOKE"
    )

    import hashlib
    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-case-02-smoke",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=hashlib.sha256(content_bytes).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)

    runtime = ResearchRuntimeFactory.get_research_runtime()

    # Pass llm_provider=None to test through Retrieval and KG without needing LLM draft
    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=None,
        repo_root=repo_root,
    )

    gen_dto, rule_dto = workflow.run_generation(
        ticket_id=ticket_req["ticket_id"],
        mode="LIVE_GENERATION",
        logical_rule_id="LR-LIVE-CASE-02-SMOKE",
    )

    # Verifications through Stage 7
    step_map = {s.stage_name: s for s in gen_dto.steps}

    # ST-1 Succeeded
    assert step_map["TICKET_INGESTED"].status == "SUCCESS"
    assert step_map["TICKET_INGESTED"].step_metadata["observables_count"] >= 0

    # ST-2 Succeeded
    assert step_map["ENRICHMENT_COMPLETED"].status == "SUCCESS"

    # Real Retrieval Succeeded
    assert step_map["RETRIEVAL_COMPLETED"].status == "SUCCESS"
    assert step_map["RETRIEVAL_COMPLETED"].step_metadata["retrieved_count"] > 0

    # Real KG Expansion Succeeded
    assert step_map["KG_COMPLETED"].status == "SUCCESS"
    assert step_map["KG_COMPLETED"].step_metadata["kg_expanded"] is True

    # Real Evidence Fusion Succeeded
    assert step_map["FUSION_COMPLETED"].status == "SUCCESS"
    assert step_map["FUSION_COMPLETED"].step_metadata["supporting_evidence_count"] > 0

    # Context Assembly Succeeded
    assert step_map["CONTEXT_BUILT"].status == "SUCCESS"

    # Fails at DRAFT_GENERATED as expected with LLM_GENERATION_DISABLED
    assert gen_dto.status == "FAILED"
    assert gen_dto.current_stage == "DRAFT_GENERATED"
    assert step_map["DRAFT_GENERATED"].status == "FAILED"
    assert step_map["DRAFT_GENERATED"].step_metadata["error_code"] == "LLM_GENERATION_DISABLED"
    assert gen_dto.generation_architecture == "KG_ASSISTED"
