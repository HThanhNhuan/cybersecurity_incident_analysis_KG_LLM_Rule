"""Integration tests for fresh ticket ingestion and live grounding workflow (APP-5.7 / Section 18).

Verifies:
- POST /tickets continues exact 4-field contract (rejects extra fields).
- Ticket detail exposes persisted ST-1 observables and quality report.
- GroundingContractAdapter derives grounding dynamically without ticket ID hardcoding.
- Unsupported contexts fail closed.
- process_creation grounding strictly produces required_fields == {"Image", "CommandLine"}
  and required_log_sources == {"process_creation"}.
"""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from backend.api.main import app
from backend.application.integration.grounding_contract_adapter import GroundingContractAdapter
import uuid
from datetime import datetime, timezone
from backend.fusion.fusion_models import EvidenceBundle, DetectionContext, TicketSummary
from backend.models.security_ticket import TicketSeverity
from backend.tickets.enrichment.enrichment_models import EnrichedSecurityTicket
from backend.tickets.ticket_models import NormalizedSecurityTicket, TicketQualityReport, QualityStatus, IngestionProvenance


def test_post_tickets_rejects_extra_fields() -> None:
    """Verify that POST /api/v1/tickets strictly enforces 4-field contract and forbids extra fields."""
    client = TestClient(app)
    payload = {
        "ticket_id": "TICKET-EXTRA-FIELDS-001",
        "title": "Extra Fields Test",
        "severity": "HIGH",
        "raw_content": "Legitimate content",
        "log_source": "process_creation",  # Forbidden extra field
    }
    resp = client.post("/api/v1/tickets", json=payload)
    assert resp.status_code == 422


def test_post_tickets_persists_and_exposes_st1() -> None:
    """Verify newly ingested ticket exposes authentic ST-1 observables and quality report."""
    client = TestClient(app)
    ticket_id = f"TICKET-ST1-PERSIST-{uuid.uuid4().hex[:8]}"
    payload = {
        "ticket_id": ticket_id,
        "title": "Powershell Ingestion Test",
        "severity": "HIGH",
        "raw_content": "Threat actor executed powershell.exe with technique T1059.001 against host.",
    }
    resp = client.post("/api/v1/tickets", json=payload)
    assert resp.status_code == 201
    data = resp.json()

    assert data["ticket_id"] == ticket_id
    assert isinstance(data["observables"], list)
    assert len(data["observables"]) >= 1
    obs_types = [o["type"] for o in data["observables"]]
    assert "attack_technique_id" in obs_types

    assert isinstance(data["quality_gate_result"], dict)
    assert data["quality_gate_result"]["status"] in ("PASS", "PASS_WITH_WARNINGS")
    assert "quality_score" in data["quality_gate_result"]

    # Verify GET /tickets/{id} also returns the ST-1 data
    get_resp = client.get(f"/api/v1/tickets/{data['id']}")
    assert get_resp.status_code == 200
    get_data = get_resp.json()
    assert len(get_data["observables"]) == len(data["observables"])
    assert get_data["quality_gate_result"]["status"] == data["quality_gate_result"]["status"]


from backend.tickets.ticket_ingestion_service import TicketIngestionService
from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
from backend.tickets.ticket_models import RawSecurityTicketInput


def test_grounding_adapter_process_derivation_without_ticket_ids() -> None:
    """Verify GroundingContractAdapter dynamically resolves process schema without ticket ID hardcoding."""
    adapter = GroundingContractAdapter()

    raw_input = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Custom incident",
        raw_text="Suspicious execution observed: rundll32.exe /entry with technique T1218.011",
        severity=TicketSeverity.HIGH,
    )
    norm = TicketIngestionService().ingest(raw_input)
    ticket = TicketEnrichmentService().enrich(norm)

    ts = TicketSummary(
        ticket_id=ticket.ticket_id,
        title=ticket.title,
        description=ticket.description,
        observables=[],
        tags=[],
        severity="HIGH",
        source="manual",
    )
    bundle = EvidenceBundle(
        bundle_id="b-test-01",
        ticket_id=ticket.ticket_id,
        generated_at=datetime.now(timezone.utc).isoformat(),
        ticket_summary=ts,
        supporting_evidence=[],
        detection_context=DetectionContext(),
    )

    adapter.apply_grounding(bundle, ticket)

    assert set(bundle.detection_context.required_fields) == {"Image", "CommandLine"}
    assert set(bundle.detection_context.required_log_sources) == {"process_creation"}


def test_grounding_adapter_unsupported_context_fails_closed() -> None:
    """Verify GroundingContractAdapter leaves required fields empty for unsupported context."""
    adapter = GroundingContractAdapter()

    raw_input = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Vague general alert",
        raw_text="Something strange happened on server",
        severity=TicketSeverity.LOW,
    )
    norm = TicketIngestionService().ingest(raw_input)
    ticket = TicketEnrichmentService().enrich(norm)

    ts = TicketSummary(
        ticket_id=ticket.ticket_id,
        title=ticket.title,
        description=ticket.description,
        observables=[],
        tags=[],
        severity="LOW",
        source="manual",
    )
    bundle = EvidenceBundle(
        bundle_id="b-test-02",
        ticket_id=ticket.ticket_id,
        generated_at=datetime.now(timezone.utc).isoformat(),
        ticket_summary=ts,
        supporting_evidence=[],
        detection_context=DetectionContext(),
    )

    adapter.apply_grounding(bundle, ticket)

    assert bundle.detection_context.required_fields == []
    assert bundle.detection_context.required_log_sources == []
