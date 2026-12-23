"""Integration tests for GroundingContractAdapter and anti-hardcoding verification."""

from __future__ import annotations

import pytest

from backend.application.integration.grounding_contract_adapter import GroundingContractAdapter
from backend.fusion.evidence_fusion_service import EvidenceFusionService
from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
from backend.tickets.ticket_ingestion_service import TicketIngestionService
from backend.tickets.ticket_models import RawSecurityTicketInput, TicketSeverity


def test_grounding_contract_adapter_process_telemetry():
    """Verify adapter populates schema for recognized process execution observables/techniques."""
    adapter = GroundingContractAdapter()

    raw_input = RawSecurityTicketInput(
        source="test_sensor",
        page_title="Process Execution Alert",
        raw_text="Suspicious command execution observed with technique T1059.001: powershell.exe -enc dGVzdA==",
        severity=TicketSeverity.HIGH,
    )
    norm_ticket = TicketIngestionService().ingest(raw_input)
    enriched_ticket = TicketEnrichmentService().enrich(norm_ticket)

    bundle = EvidenceFusionService().fuse(ticket=enriched_ticket)
    adapter.apply_grounding(bundle, enriched_ticket)

    assert "Image" in bundle.detection_context.required_fields
    assert "CommandLine" in bundle.detection_context.required_fields
    assert "process_creation" in bundle.detection_context.required_log_sources


def test_grounding_contract_adapter_anti_hardcoding_verification():
    """Verify adapter strictly provides schema only and never injects detection indicators."""
    adapter = GroundingContractAdapter(
        default_fields=["Image", "CommandLine"],
        default_log_sources=["process_creation"],
    )

    raw_input = RawSecurityTicketInput(
        source="test_monitor",
        page_title="Generic Service Alert",
        raw_text="Generic host anomaly: custom_service_foo started by local administrator",
        severity=TicketSeverity.MEDIUM,
    )
    norm_ticket = TicketIngestionService().ingest(raw_input)
    enriched_ticket = TicketEnrichmentService().enrich(norm_ticket)

    bundle = EvidenceFusionService().fuse(ticket=enriched_ticket)
    adapter.apply_grounding(bundle, enriched_ticket)

    # Check serialized detection context
    dump_str = str(bundle.detection_context.model_dump()).lower()

    # Anti-hardcoding assertions: detection values MUST NOT be introduced by the adapter
    assert "powershell.exe" not in dump_str
    assert "-enc" not in dump_str
    assert "schtasks.exe" not in dump_str
    assert "/create" not in dump_str
    assert "case_01" not in dump_str
    assert "case_02" not in dump_str
    assert "case_03" not in dump_str


def test_grounding_contract_adapter_network_telemetry():
    """Verify adapter populates network schema for recognized network observables/techniques."""
    adapter = GroundingContractAdapter()

    raw_input = RawSecurityTicketInput(
        source="firewall",
        page_title="Network Alert",
        raw_text="Outbound traffic connection to 198.51.100.42:443 detected",
        severity=TicketSeverity.HIGH,
    )
    norm_ticket = TicketIngestionService().ingest(raw_input)
    enriched_ticket = TicketEnrichmentService().enrich(norm_ticket)

    bundle = EvidenceFusionService().fuse(ticket=enriched_ticket)
    adapter.apply_grounding(bundle, enriched_ticket)

    assert "DestinationIp" in bundle.detection_context.required_fields
    assert "DestinationPort" in bundle.detection_context.required_fields
    assert "network_connection" in bundle.detection_context.required_log_sources


def test_grounding_contract_adapter_generic_unknown_input():
    """Verify generic/unknown ticket input does NOT receive a fabricated schema."""
    adapter = GroundingContractAdapter()

    raw_input = RawSecurityTicketInput(
        source="audit_log",
        page_title="Generic Audit Event",
        raw_text="Routine audit event logged for maintenance operation without process or network data",
        severity=TicketSeverity.LOW,
    )
    norm_ticket = TicketIngestionService().ingest(raw_input)
    enriched_ticket = TicketEnrichmentService().enrich(norm_ticket)

    bundle = EvidenceFusionService().fuse(ticket=enriched_ticket)
    adapter.apply_grounding(bundle, enriched_ticket)

    assert bundle.detection_context.required_fields == []
    assert bundle.detection_context.required_log_sources == []


def test_grounding_contract_adapter_unknown_input_must_not_receive_process_fields():
    """Verify unknown input strictly forbids inventing Image/CommandLine or process_creation."""
    adapter = GroundingContractAdapter()

    raw_input = RawSecurityTicketInput(
        source="system",
        page_title="Unrecognized Telemetry Alert",
        raw_text="Unrecognized hardware thermal warning threshold reached on cluster-node-7",
        severity=TicketSeverity.INFO,
    )
    norm_ticket = TicketIngestionService().ingest(raw_input)
    enriched_ticket = TicketEnrichmentService().enrich(norm_ticket)

    bundle = EvidenceFusionService().fuse(ticket=enriched_ticket)
    adapter.apply_grounding(bundle, enriched_ticket)

    assert "Image" not in bundle.detection_context.required_fields
    assert "CommandLine" not in bundle.detection_context.required_fields
    assert "process_creation" not in bundle.detection_context.required_log_sources


def test_grounding_contract_adapter_unknown_input_fails_closed_in_workflow(test_db_session):
    """Verify that an unknown/generic ticket running through live workflow fails closed at Stage 7."""
    import hashlib
    from backend.application.integration import ResearchRuntimeFactory
    from backend.application.services import GenerationWorkflowService
    from backend.persistence.models import SecurityTicketRecord
    from backend.persistence.repositories import SecurityTicketRepository

    ticket_repo = SecurityTicketRepository(test_db_session)
    raw_content = "Generic hardware temperature anomaly threshold exceeded on sensor-bay-4."
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-unknown-grounding-001",
        ticket_id="TICKET-UNKNOWN-GROUNDING-001",
        title="Hardware Anomaly Alert",
        severity="LOW",
        status="INGESTED",
        raw_content=raw_content,
        raw_hash=hashlib.sha256(raw_content.encode("utf-8")).hexdigest(),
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
        llm_provider=None,
    )

    gen_dto, rule_dto = workflow.run_generation(
        ticket_id="TICKET-UNKNOWN-GROUNDING-001",
        mode="LIVE_GENERATION",
    )

    # Workflow must stop at Stage 7 (CONTEXT_BUILT) with APPLICATION_INTEGRATION_BLOCKER
    assert gen_dto.status == "FAILED"
    assert gen_dto.current_stage == "CONTEXT_BUILT"
    assert rule_dto is None

    step_map = {s.stage_name: s for s in gen_dto.steps}
    ctx_step = step_map["CONTEXT_BUILT"]
    assert ctx_step.status == "FAILED"
    assert ctx_step.step_metadata["error_code"] == "APPLICATION_INTEGRATION_BLOCKER"
    assert ctx_step.step_metadata["reason"] == "RUNTIME_GROUNDING_CONTRACT_NOT_AVAILABLE"

