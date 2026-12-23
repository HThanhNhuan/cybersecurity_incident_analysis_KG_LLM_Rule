"""Full end-to-end live research integration test for Case 01-like metadata.

Scientific Objective:
Demonstrate that a NEW non-authoritative security ticket traverses the
EXISTING frozen research pipeline end-to-end:
Security Event -> TicketCreateRequest -> SecurityTicketRecord -> ST-1 -> ST-2 ->
REAL Hybrid Retrieval -> REAL Runtime KG -> REAL Evidence Fusion ->
Grounding Contract -> DetectionContextAssembler -> Controlled Test LLM Draft ->
Deterministic DetectionSpecValidator -> Deterministic Sigma Compiler ->
External pySigma Conformance -> RULE_READY.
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
from tests.integration.conftest import ControlledTestLLMProvider


def test_live_research_pipeline_traversal_case_01(
    test_db_session: Session,
    controlled_test_llm_provider: ControlledTestLLMProvider,
):
    """Verify complete live research pipeline execution on a new security event."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"
    assert fixture_path.exists(), f"Fixture missing at '{fixture_path}'"

    # 1. Adapt synthetic event into TicketCreateRequest
    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(
        sim_event, ticket_id="TICKET-LIVE-INTEGRATION-001"
    )

    # 2. Persist SecurityTicketRecord
    import hashlib
    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-live-001",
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

    # 3. Retrieve shared research runtime container
    runtime = ResearchRuntimeFactory.get_research_runtime()

    # 4. Instantiate GenerationWorkflowService with real research dependencies and controlled test LLM
    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=controlled_test_llm_provider,
        repo_root=repo_root,
    )

    # 5. Execute LIVE_GENERATION
    gen_dto, rule_dto = workflow.run_generation(
        ticket_id=ticket_req["ticket_id"],
        mode="LIVE_GENERATION",
        logical_rule_id="LR-LIVE-INTEGRATION-001",
    )

    # -------------------------------------------------------------
    # AUTHORITATIVE LIFECYCLE ASSERTIONS
    # -------------------------------------------------------------

    # Generation Run
    assert gen_dto.status == "COMPLETED"
    assert gen_dto.current_stage == "RULE_READY"
    assert gen_dto.mode == "LIVE_GENERATION"
    assert gen_dto.generation_architecture == "KG_ASSISTED"
    assert len(gen_dto.steps) == 12

    # Verify Step Progressions
    step_map = {s.stage_name: s for s in gen_dto.steps}

    # Stage 1: CREATED
    assert step_map["CREATED"].status == "SUCCESS"

    # Stage 2: TICKET_INGESTED (ST-1)
    assert step_map["TICKET_INGESTED"].status == "SUCCESS"
    assert step_map["TICKET_INGESTED"].step_metadata["observables_count"] >= 0

    # Stage 3: ENRICHMENT_COMPLETED (ST-2)
    assert step_map["ENRICHMENT_COMPLETED"].status == "SUCCESS"

    # Stage 4: RETRIEVAL_COMPLETED (Real Hybrid Retrieval)
    assert step_map["RETRIEVAL_COMPLETED"].status == "SUCCESS"
    assert step_map["RETRIEVAL_COMPLETED"].step_metadata["retrieved_count"] > 0

    # Stage 5: KG_COMPLETED (Real Graph Expansion)
    assert step_map["KG_COMPLETED"].status == "SUCCESS"
    assert step_map["KG_COMPLETED"].step_metadata["kg_expanded"] is True

    # Stage 6: FUSION_COMPLETED (Real Evidence Fusion)
    assert step_map["FUSION_COMPLETED"].status == "SUCCESS"
    assert step_map["FUSION_COMPLETED"].step_metadata["supporting_evidence_count"] > 0

    # Stage 7: CONTEXT_BUILT (Context Assembly & Grounding)
    assert step_map["CONTEXT_BUILT"].status == "SUCCESS"

    # Stage 8: DRAFT_GENERATED (Controlled LLM Provider)
    assert step_map["DRAFT_GENERATED"].status == "SUCCESS"
    assert controlled_test_llm_provider.call_count == 1

    # Stage 9: SPEC_VERIFIED (Deterministic Verification)
    assert step_map["SPEC_VERIFIED"].status == "SUCCESS"
    assert step_map["SPEC_VERIFIED"].step_metadata["validation_status"] == "VERIFIED"

    # Stage 10: RULE_COMPILED (Deterministic Compiler)
    assert step_map["RULE_COMPILED"].status == "SUCCESS"

    # Stage 11: RULE_VALIDATED (pySigma External Validation)
    assert step_map["RULE_VALIDATED"].status == "SUCCESS"

    # Stage 12: RULE_READY
    assert step_map["RULE_READY"].status == "SUCCESS"

    # Rule Record
    assert rule_dto is not None
    assert rule_dto.id is not None
    assert rule_dto.generation_run_id == gen_dto.id
    assert rule_dto.status == "ACTIVE"
    assert rule_dto.logical_rule_id == "LR-LIVE-INTEGRATION-001"
    assert rule_dto.version == 1
    assert "logsource:" in rule_dto.sigma_yaml
    assert "CommandLine|contains: -NoP" in rule_dto.sigma_yaml
    assert "Image|endswith: powershell.exe" in rule_dto.sigma_yaml

    # Provenance Anti-Substitution Invariant:
    # Rule must NOT be associated with frozen authoritative case
    assert rule_dto.authoritative_case_id is None
