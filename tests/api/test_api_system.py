"""Tests for System API endpoints: /health and /capabilities."""

from __future__ import annotations

from unittest.mock import MagicMock
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.api.dependencies import get_db


def test_health_check_success(client: TestClient) -> None:
    """GET /api/v1/health returns 200 with operational checkpoints."""
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()

    assert data["status"] == "HEALTHY"
    assert data["application"] == "Grounded CTI Detection Engineering Demonstrator"
    assert data["api_version"] == "v1"
    assert data["research_checkpoint"] == "f38dd00"
    assert data["app_checkpoint"] == "2ff3ad7"
    assert data["database"] == "CONNECTED"
    assert data["frozen_demo_available"] is True


def test_health_check_database_failure(client: TestClient) -> None:
    """GET /api/v1/health returns 500 DATABASE_UNAVAILABLE when database ping fails."""
    # Mock session to simulate database error on execute
    mock_session = MagicMock(spec=Session)
    mock_session.execute.side_effect = RuntimeError("Simulated DB connection failure")

    def _broken_db():
        yield mock_session

    client.app.dependency_overrides[get_db] = _broken_db
    try:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 500
        data = resp.json()
        assert "error" in data
        assert data["error"]["code"] == "DATABASE_UNAVAILABLE"
        assert data["error"]["message"] == "Database connection is unavailable."
        # Ensure no internal stack trace or DB URL is leaked
        assert "Simulated DB connection failure" not in str(data)
        assert "sqlite" not in str(data).lower()
    finally:
        client.app.dependency_overrides.clear()


def test_capabilities_inspection(client: TestClient) -> None:
    """GET /api/v1/capabilities inspects runtime adapters and scientific scope."""
    resp = client.get("/api/v1/capabilities")
    assert resp.status_code == 200
    data = resp.json()

    assert data["frozen_demo"]["status"] == "AVAILABLE"
    assert data["live_generation"]["status"] == "LIMITED"
    assert data["replay"]["status"] == "AVAILABLE"
    assert data["controlled_evaluation"]["status"] == "AVAILABLE"
    assert data["controlled_evaluation"]["scope"] == "authoritative frozen cases only"

    components = data["components"]
    assert components["retrieval"] == "NOT_CONFIGURED"
    assert components["knowledge_graph"] == "NOT_CONFIGURED"
    assert components["grounding_adapter"] == "NOT_CONFIGURED"
    assert components["llm_drafting"] in ("AVAILABLE", "DISABLED")

