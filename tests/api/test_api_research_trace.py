"""Tests for REST Research Integration Trace endpoint (Phase APP-3.7)."""

from __future__ import annotations

from unittest.mock import patch
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.application.research_trace.trace_builder import (
    FORBIDDEN_LEAKAGE_TERMS,
    FORBIDDEN_PRIVACY_TERMS,
    ResearchTraceBuilder,
)
from backend.persistence.models import GenerationRunRecord


def test_get_research_trace_success(client: TestClient, test_db_session: Session) -> None:
    """GET /api/v1/generation-runs/{id}/research-trace returns 200 with structured ResearchIntegrationTrace."""
    seeded_run = (
        test_db_session.query(GenerationRunRecord)
        .filter_by(authoritative_case_id="case_01_powershell_encoded")
        .first()
    )
    assert seeded_run is not None

    resp = client.get(f"/api/v1/generation-runs/{seeded_run.id}/research-trace")
    assert resp.status_code == 200
    data = resp.json()

    # Structural assertions
    assert data["trace_version"] == "1.0.0"
    assert data["generation_run_id"] == seeded_run.id
    assert data["ticket_id"] == seeded_run.ticket.ticket_id
    assert data["generation_run_status"] == "COMPLETED"

    # Stage trace assertions
    assert "st1" in data and data["st1"] is not None
    assert "st2" in data and data["st2"] is not None
    assert "retrieval" in data and data["retrieval"] is not None
    assert "fusion" in data and data["fusion"] is not None
    assert "grounding" in data and data["grounding"] is not None
    assert "context" in data and data["context"] is not None
    assert "llm_draft" in data and data["llm_draft"] is not None
    assert "validation" in data and data["validation"] is not None
    assert "sigma" in data and data["sigma"] is not None
    assert "conformance" in data and data["conformance"] is not None

    # Anti-leakage assertions: no evaluation label contamination
    raw_str = str(data).lower()
    for term in FORBIDDEN_LEAKAGE_TERMS:
        assert term not in raw_str, f"Leakage term '{term}' exposed in API response"

    # Privacy assertions: no private chain-of-thought or model reasoning
    for term in FORBIDDEN_PRIVACY_TERMS:
        assert term not in raw_str, f"Privacy violation term '{term}' exposed in API response"


def test_get_research_trace_not_found(client: TestClient) -> None:
    """GET /api/v1/generation-runs/{id}/research-trace returns 404 for nonexistent run ID."""
    resp = client.get("/api/v1/generation-runs/nonexistent-run-uuid-0000/research-trace")
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_get_research_trace_isolation_violation_returns_500(
    client: TestClient, test_db_session: Session
) -> None:
    """GET /api/v1/generation-runs/{id}/research-trace returns 500 when evaluation leakage is detected."""
    seeded_run = (
        test_db_session.query(GenerationRunRecord)
        .filter_by(authoritative_case_id="case_01_powershell_encoded")
        .first()
    )
    assert seeded_run is not None

    with patch.object(
        ResearchTraceBuilder,
        "verify_evaluation_isolation",
        side_effect=ValueError("Zero-fabrication boundary violated: ground_truth_label detected in trace"),
    ):
        resp = client.get(f"/api/v1/generation-runs/{seeded_run.id}/research-trace")
        assert resp.status_code == 500
        data = resp.json()
        assert data["error"]["code"] == "RESEARCH_TRACE_ISOLATION_VIOLATION"
