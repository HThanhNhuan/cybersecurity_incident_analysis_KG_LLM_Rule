"""Integration test for ResearchTraceBuilder and ResearchTraceSerializer (Phase APP-3.6B)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.research_trace import (
    ResearchIntegrationTrace,
    ResearchTraceBuilder,
    ResearchTraceSerializer,
    ResearchTraceService,
)
from backend.application.services import GenerationWorkflowService
from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository
from scripts.security_event_adapter import SimulatorEvent, adapt_event_to_ticket_request
from tests.integration.conftest import ControlledTestLLMProvider


def test_research_trace_builder_success_run(
    test_db_session: Session,
    controlled_test_llm_provider: ControlledTestLLMProvider,
    tmp_path: Path,
):
    """Verify ResearchTraceBuilder reconstructs an exhaustive, factual trace from a successful run."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"
    assert fixture_path.exists()

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(
        sim_event, ticket_id="TICKET-TRACE-TEST-001"
    )

    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-trace-001",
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
        llm_provider=controlled_test_llm_provider,
    )
    run_dto, _ = workflow.run_generation(
        ticket_id=ticket_req["ticket_id"],
        mode="LIVE_GENERATION",
    )
    assert run_dto.status == "COMPLETED"

    # Build Trace
    builder = ResearchTraceBuilder(test_db_session)
    trace = builder.build_trace(run_dto.id)

    # 1. Top-Level Metadata
    assert isinstance(trace, ResearchIntegrationTrace)
    assert trace.trace_version == "1.0.0"
    assert trace.generation_run_id == run_dto.id
    assert trace.ticket_id == "TICKET-TRACE-TEST-001"
    assert trace.mode == "LIVE_GENERATION"
    assert trace.generation_architecture == "KG_ASSISTED"
    assert trace.generation_run_status == "COMPLETED"
    assert trace.created_at != ""
    assert trace.failure is None

    # 2. ST-1 Trace
    assert trace.st1.observable_count >= 0
    assert trace.st1.severity.upper() == "HIGH"

    # 3. ST-2 Trace
    assert trace.st2.enrichment_status == "SUCCESS"
    assert trace.st2.query_text is not None
    assert trace.st2.grounded_reference_count >= 0

    # 4. Retrieval Trace
    assert trace.retrieval.retrieval_status == "SUCCESS"
    assert trace.retrieval.retrieved_count > 0
    assert len(trace.retrieval.top_evidence_ids) > 0
    assert len(trace.retrieval.evidence_items) > 0
    first_ret = trace.retrieval.evidence_items[0]
    assert first_ret.evidence_id != ""
    assert first_ret.rank == 1

    # 5. Knowledge Graph Trace
    assert trace.knowledge_graph.kg_execution_status == "EXECUTED"
    assert trace.knowledge_graph.edge_count > 0
    assert trace.knowledge_graph.path_count > 0
    assert trace.knowledge_graph.bounded_hop_depth == 2
    assert len(trace.knowledge_graph.traversed_edges) > 0

    # 6. Evidence Fusion Trace
    assert trace.fusion.fusion_status == "SUCCESS"
    assert trace.fusion.bundle_id is not None
    assert trace.fusion.selected_evidence_count > 0
    assert len(trace.fusion.supporting_evidence_ids) > 0

    # 7. Grounding Trace
    assert trace.grounding.grounding_status == "GROUNDED"
    assert "Image" in trace.grounding.required_fields
    assert "CommandLine" in trace.grounding.required_fields
    assert "process_creation" in trace.grounding.required_log_sources

    # 8. Context Trace
    assert trace.context.context_status == "SUCCESS"
    assert trace.context.evidence_item_count > 0
    assert len(trace.context.included_evidence_ids) > 0
    import re

    estimate = trace.context.bounded_token_estimate

    assert isinstance(estimate, str)
    assert re.fullmatch(r"~[1-9]\d* tokens", estimate), (
        f"Invalid bounded token estimate: {estimate!r}"
    )

    # 9. LLM Draft Trace (Scientific status is UNVERIFIED until/separate from deterministic validation)
    assert trace.llm_draft.draft_status == "UNVERIFIED"
    assert trace.llm_draft.draft_generated is True
    assert trace.llm_draft.provider_mode == "CONTROLLED_TEST_PROVIDER"
    assert trace.llm_draft.model_identifier is None  # Controlled provider never falls back to OpenAI model
    assert trace.llm_draft.draft_title is not None

    # 10. Validation Trace
    assert trace.validation.validation_status == "VERIFIED"
    assert trace.validation.confidence is not None
    assert trace.validation.confidence > 0.0

    # 11. Sigma Trace
    assert trace.sigma.rule_id is not None
    assert trace.sigma.logical_rule_id is not None
    assert trace.sigma.version == 1
    assert trace.sigma.status == "ACTIVE"

    # 12. Conformance Trace
    assert trace.conformance.external_validation_status == "CONFORMANCE_VERIFIED"
    assert trace.conformance.parser_status == "PASS"
    assert trace.conformance.schema_status == "PASS"

    # 13. Serialization and Persistence
    service = ResearchTraceService(test_db_session, output_dir=tmp_path)
    saved_path = service.save_trace(trace)
    assert saved_path.exists()
    assert saved_path.name == f"{run_dto.id}.json"

    with open(saved_path, "r", encoding="utf-8") as f:
        loaded_json = json.load(f)
    assert loaded_json["generation_run_id"] == run_dto.id
    assert loaded_json["mode"] == "LIVE_GENERATION"
    assert loaded_json["generation_architecture"] == "KG_ASSISTED"
