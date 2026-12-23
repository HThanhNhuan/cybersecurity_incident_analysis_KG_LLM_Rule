"""Tests for REST Controlled Ablation endpoint (Phase APP-3.7)."""

from __future__ import annotations

from unittest.mock import patch
from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.research_trace.ablation_runner import AblationRunner
from backend.persistence.models import SecurityTicketRecord
from tests.integration.conftest import ControlledTestLLMProvider


@pytest.fixture(autouse=True)
def enable_research_runtime(monkeypatch: pytest.MonkeyPatch):
    """Enable research runtime for ablation endpoint tests."""
    monkeypatch.setenv("RESEARCH_RUNTIME_ENABLED", "true")
    ResearchRuntimeFactory.set_enabled(True)
    yield
    ResearchRuntimeFactory.set_enabled(None)


def test_research_ablation_ticket_not_found(client: TestClient) -> None:
    """POST /api/v1/tickets/{id}/research-ablation returns 404 for missing ticket."""
    resp = client.post("/api/v1/tickets/nonexistent-ticket/research-ablation")
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_research_ablation_fails_when_llm_disabled(
    client: TestClient, test_db_session: Session
) -> None:
    """POST /api/v1/tickets/{id}/research-ablation returns 409 LLM_GENERATION_DISABLED when no provider is injected."""
    ticket = test_db_session.query(SecurityTicketRecord).filter_by(ticket_id="TICKET-LLM-001").first()
    assert ticket is not None

    # Ensure app.state has no injected ablation provider
    client.app.state.ablation_llm_provider = None

    resp = client.post(f"/api/v1/tickets/{ticket.ticket_id}/research-ablation")
    assert resp.status_code == 409
    data = resp.json()
    assert data["error"]["code"] == "LLM_GENERATION_DISABLED"


def test_research_ablation_fails_when_runtime_blocked(
    client: TestClient, test_db_session: Session
) -> None:
    """POST /api/v1/tickets/{id}/research-ablation returns 409 APPLICATION_INTEGRATION_BLOCKER when runtime is disabled."""
    ticket = test_db_session.query(SecurityTicketRecord).filter_by(ticket_id="TICKET-LLM-001").first()
    assert ticket is not None

    client.app.state.ablation_llm_provider = ControlledTestLLMProvider()

    with patch.object(ResearchRuntimeFactory, "is_enabled", return_value=False):
        resp = client.post(f"/api/v1/tickets/{ticket.ticket_id}/research-ablation")
        assert resp.status_code == 409
        data = resp.json()
        assert data["error"]["code"] == "APPLICATION_INTEGRATION_BLOCKER"


def test_research_ablation_invariant_violation_returns_409(
    client: TestClient, test_db_session: Session
) -> None:
    """POST /api/v1/tickets/{id}/research-ablation returns 409 ABLATION_INVARIANT_VIOLATION if upstream invariant fails."""
    ticket = test_db_session.query(SecurityTicketRecord).filter_by(ticket_id="TICKET-LLM-001").first()
    assert ticket is not None

    client.app.state.ablation_llm_provider = ControlledTestLLMProvider()

    with patch.object(
        AblationRunner,
        "run_ablation",
        side_effect=ValueError("Controlled ablation experimental-invariant error: upstream flat retrieval results differ"),
    ):
        resp = client.post(f"/api/v1/tickets/{ticket.ticket_id}/research-ablation")
        assert resp.status_code == 409
        data = resp.json()
        assert data["error"]["code"] == "ABLATION_INVARIANT_VIOLATION"


def test_research_ablation_success_with_injected_provider(
    client: TestClient, test_db_session: Session
) -> None:
    """POST /api/v1/tickets/{id}/research-ablation returns 200 with complete AblationComparison."""
    ticket = test_db_session.query(SecurityTicketRecord).filter_by(ticket_id="TICKET-LLM-001").first()
    assert ticket is not None

    client.app.state.ablation_llm_provider = ControlledTestLLMProvider()

    resp = client.post(
        f"/api/v1/tickets/{ticket.ticket_id}/research-ablation",
        params={"experiment_id": "exp-api-test-01"},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["experiment_id"] == "exp-api-test-01"
    assert data["ticket_id"] == ticket.ticket_id
    assert "ticket_fingerprint" in data
    assert "flat_metrics" in data
    assert "kg_metrics" in data
    assert "evidence_difference" in data
    assert "scientific_claims_supported" in data

    # Verify metrics structure
    assert "spec_verification_status" in data["flat_metrics"]
    assert "spec_verification_status" in data["kg_metrics"]
    assert data["evidence_difference"]["upstream_retrieval_identical"] is True

