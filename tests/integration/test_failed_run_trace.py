"""Integration test for ResearchIntegrationTrace generation on failed runs (Phase APP-3.6B)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.research_trace import ResearchTraceBuilder
from backend.application.services import GenerationWorkflowService
from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository
from scripts.security_event_adapter import SimulatorEvent, adapt_event_to_ticket_request


class RejectingTestLLMProvider:
    """Test LLM provider returning a specification with invalid ungrounded conditions to force validation failure."""

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return {
            "title": "Hallucinated Unverified Specification",
            "detection_objective": "Detects impossible telemetry.",
            "attack_techniques": [],
            "log_source": {
                "category": "process_creation",
                "product": "windows",
                "source_evidence_ids": ["ev_non_existent"],
            },
            "required_fields": ["Image"],
            "selection_conditions": [
                {
                    "selection_id": "sel_bad",
                    "field": "Image",
                    "operator": "endswith",
                    "value": "fake.exe",
                    "evidence_ids": ["ev_non_existent"],
                    "rationale": "Fabricated rationale.",
                }
            ],
            "filters": [],
            "condition": "sel_bad",
            "rationale": "Completely hallucinated spec.",
            "evidence_ids": ["ev_non_existent"],
            "limitations": [],
        }


def test_failed_run_trace_llm_disabled(test_db_session: Session):
    """Verify trace accurately records partial execution when LLM drafting is disabled."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-FAIL-LLM-001")

    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-fail-llm-001",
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
    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=None,  # Forces Stage 8 LLM_GENERATION_DISABLED failure
    )
    run_dto, _ = workflow.run_generation(ticket_id=ticket_req["ticket_id"], mode="LIVE_GENERATION")
    assert run_dto.status == "FAILED"

    builder = ResearchTraceBuilder(test_db_session)
    trace = builder.build_trace(run_dto.id)

    assert trace.generation_run_status == "FAILED"
    assert trace.failure is not None
    assert trace.failure.failed_stage == "DRAFT_GENERATED"
    assert trace.failure.public_error_code == "LLM_GENERATION_DISABLED"
    assert trace.failure.last_completed_stage == "CONTEXT_BUILT"
    assert trace.failure.public_reason != ""

    # Preceding stages succeeded and are preserved in trace
    assert trace.st1.observable_count >= 0
    assert trace.st2.enrichment_status == "SUCCESS"
    assert trace.retrieval.retrieved_count > 0
    assert trace.knowledge_graph.kg_execution_status == "EXECUTED"
    assert trace.fusion.fusion_status == "SUCCESS"
    assert trace.context.context_status == "SUCCESS"

    # Subsequent stages were not completed
    assert trace.llm_draft.draft_generated is False
    assert trace.llm_draft.provider_class == "None"
    assert trace.llm_draft.provider_mode == "NOT_AVAILABLE"
    assert trace.llm_draft.model_identifier is None
    assert trace.validation.validation_status in ("SKIPPED", "NOT_AVAILABLE")
    assert trace.sigma.rule_id is None


def test_failed_run_trace_spec_rejected(test_db_session: Session):
    """Verify trace accurately records failure when specification validator rejects draft."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-FAIL-SPEC-001")

    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-fail-spec-001",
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
    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=RejectingTestLLMProvider(),  # Forces Stage 9 failure
    )
    run_dto, _ = workflow.run_generation(ticket_id=ticket_req["ticket_id"], mode="LIVE_GENERATION")
    assert run_dto.status == "FAILED"

    builder = ResearchTraceBuilder(test_db_session)
    trace = builder.build_trace(run_dto.id)

    assert trace.generation_run_status == "FAILED"
    assert trace.failure is not None
    assert trace.failure.failed_stage == "SPEC_VERIFIED"
    assert trace.failure.public_error_code == "DETECTION_SPEC_NOT_VERIFIED"
    assert trace.failure.last_completed_stage == "DRAFT_GENERATED"
    assert trace.validation.validation_status == "REJECTED"
    assert trace.sigma.rule_id is None
