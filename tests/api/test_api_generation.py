"""Tests for Generation API endpoints: live runs and execution history."""

from __future__ import annotations

from unittest.mock import MagicMock
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.api.dependencies import get_generation_workflow
from backend.application.dto import GenerationRunDTO, SigmaRuleDTO
from backend.application.services import GenerationWorkflowService
from backend.persistence.models import (
    EvaluationRunRecord,
    GenerationRunRecord,
    ReplayRunRecord,
)


def test_start_generation_run_ticket_not_found(client: TestClient) -> None:
    """POST /api/v1/tickets/{ticket_id}/generation-runs returns 404 for unknown ticket."""
    resp = client.post(
        "/api/v1/tickets/TICKET-UNKNOWN-999/generation-runs",
        json={"logical_rule_id": "LR-TEST-001"},
    )
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_start_generation_run_fail_closed_unconfigured_adapters(client: TestClient) -> None:
    """POST /api/v1/tickets/{ticket_id}/generation-runs fails closed with 409 and persists run."""
    # Running live generation without injected retriever/adapters triggers APPLICATION_INTEGRATION_BLOCKER
    resp = client.post(
        "/api/v1/tickets/TICKET-LLM-001/generation-runs",
        json={"logical_rule_id": "LR-FAIL-CLOSED-001"},
    )
    assert resp.status_code == 409
    data = resp.json()

    assert data["error"]["code"] == "APPLICATION_INTEGRATION_BLOCKER"
    assert data["error"]["stage"] == "RETRIEVAL_COMPLETED"
    assert "generation_run_id" in data
    assert len(data["generation_run_id"]) == 36
    # Verify internal debug trace is NOT exposed
    assert "internal_debug_trace" not in str(data)


def test_start_generation_run_success_with_injected_workflow(
    client: TestClient, test_db_session: Session
) -> None:
    """POST /api/v1/tickets/{ticket_id}/generation-runs returns 201 on successful execution."""
    # Obtain a seeded run DTO to simulate a successful generation run
    seeded_run = test_db_session.query(GenerationRunRecord).filter_by(authoritative_case_id="case_01_powershell_encoded").first()
    assert seeded_run is not None

    mock_run_dto = GenerationRunDTO.from_record(seeded_run)
    mock_workflow = MagicMock(spec=GenerationWorkflowService)
    mock_workflow.run_generation.return_value = (mock_run_dto, None)

    client.app.dependency_overrides[get_generation_workflow] = lambda: mock_workflow
    try:
        resp = client.post(
            "/api/v1/tickets/TICKET-LLM-001/generation-runs",
            json={"logical_rule_id": "LR-MOCK-SUCCESS-001"},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["id"] == seeded_run.id
        assert data["status"] == "COMPLETED"
        assert data["mode"] == "FROZEN_DEMO"
        assert len(data["steps"]) == 12
    finally:
        client.app.dependency_overrides.pop(get_generation_workflow, None)


def test_get_generation_run_success(client: TestClient, test_db_session: Session) -> None:
    """GET /api/v1/generation-runs/{run_id} retrieves 12-stage audit trail."""
    seeded_run = test_db_session.query(GenerationRunRecord).filter_by(authoritative_case_id="case_01_powershell_encoded").first()
    assert seeded_run is not None

    resp = client.get(f"/api/v1/generation-runs/{seeded_run.id}")
    assert resp.status_code == 200
    data = resp.json()

    assert data["id"] == seeded_run.id
    assert data["current_stage"] == "RULE_READY"
    assert len(data["steps"]) == 12
    # Verify dual-error sanitization: internal_debug_trace is not exposed
    assert "internal_debug_trace" not in data


def test_get_generation_run_not_found(client: TestClient) -> None:
    """GET /api/v1/generation-runs/{run_id} returns 404 for unknown run ID."""
    resp = client.get("/api/v1/generation-runs/99999999-9999-9999-9999-999999999999")
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_generation_pipeline_boundary_does_not_trigger_replay_or_evaluation(
    client: TestClient, test_db_session: Session
) -> None:
    """POST /generation-runs strictly terminates at RULE_READY without executing replay or evaluation.

    Pipeline Boundary Architectural Invariant:
    A successful generation run does not create ReplayRunRecord or EvaluationRunRecord rows.
    Replay and Evaluation are downstream workflows triggered exclusively via their own dedicated endpoints.
    """
    initial_replays = test_db_session.query(ReplayRunRecord).count()
    initial_evals = test_db_session.query(EvaluationRunRecord).count()

    seeded_run = test_db_session.query(GenerationRunRecord).filter_by(
        authoritative_case_id="case_01_powershell_encoded"
    ).first()
    assert seeded_run is not None

    mock_run_dto = GenerationRunDTO.from_record(seeded_run)
    mock_workflow = MagicMock(spec=GenerationWorkflowService)
    mock_workflow.run_generation.return_value = (mock_run_dto, None)

    client.app.dependency_overrides[get_generation_workflow] = lambda: mock_workflow
    try:
        resp = client.post(
            "/api/v1/tickets/TICKET-LLM-001/generation-runs",
            json={"logical_rule_id": "LR-PIPELINE-BOUNDARY-001"},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["current_stage"] == "RULE_READY"
        assert data["status"] == "COMPLETED"

        # Invariant: Replay and Evaluation record counts must be completely unchanged
        final_replays = test_db_session.query(ReplayRunRecord).count()
        final_evals = test_db_session.query(EvaluationRunRecord).count()
        assert final_replays == initial_replays, "Generation run incorrectly created ReplayRunRecord!"
        assert final_evals == initial_evals, "Generation run incorrectly created EvaluationRunRecord!"
    finally:
        client.app.dependency_overrides.pop(get_generation_workflow, None)


