"""Tests for Replay API endpoints: telemetry execution and alert inspection."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.persistence.models import ReplayRunRecord, SigmaRuleRecord


def test_create_replay_run_case_02_matches(client: TestClient, test_db_session: Session) -> None:
    """POST /api/v1/rules/{rule_id}/replay-runs executes replay and classifies alerts as UNKNOWN."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-SCHTASKS-002").first()
    assert rule is not None

    resp = client.post(f"/api/v1/rules/{rule.id}/replay-runs")
    assert resp.status_code == 201
    data = resp.json()

    assert data["rule_id"] == rule.id
    assert data["replay_status"] == "PASS"
    assert data["match_count"] == 17
    assert data["events_evaluated"] > 0
    assert len(data["raw_matches"]) == 17

    # Critical scientific claim constraint: alert_classification is UNKNOWN
    for match in data["raw_matches"]:
        assert match["alert_classification"] == "UNKNOWN"
        assert "TP" not in match["alert_classification"]
        assert "FP" not in match["alert_classification"]


def test_create_replay_run_case_03_tool_error(client: TestClient, test_db_session: Session) -> None:
    """POST /api/v1/rules/{rule_id}/replay-runs records TOOL_ERROR for missing telemetry."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-NET-C2-003").first()
    assert rule is not None

    resp = client.post(f"/api/v1/rules/{rule.id}/replay-runs")
    assert resp.status_code == 201
    data = resp.json()

    assert data["rule_id"] == rule.id
    assert data["replay_status"] == "TOOL_ERROR"
    assert data["execution_error_count"] >= 1


def test_create_replay_run_rule_not_found(client: TestClient) -> None:
    """POST /api/v1/rules/{rule_id}/replay-runs returns 404 for unknown rule."""
    resp = client.post("/api/v1/rules/00000000-0000-0000-0000-000000000000/replay-runs")
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_list_and_get_replay_runs(client: TestClient, test_db_session: Session) -> None:
    """GET /api/v1/rules/{rule_id}/replay-runs and /replay-runs/{run_id} retrieve historical runs."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-SCHTASKS-002").first()
    assert rule is not None

    # List by rule
    resp_list = client.get(f"/api/v1/rules/{rule.id}/replay-runs")
    assert resp_list.status_code == 200
    runs = resp_list.json()
    assert len(runs) >= 1
    run_id = runs[0]["id"]

    # Get single run
    resp_single = client.get(f"/api/v1/replay-runs/{run_id}")
    assert resp_single.status_code == 200
    single_data = resp_single.json()
    assert single_data["id"] == run_id
    assert single_data["rule_id"] == rule.id


def test_get_replay_run_not_found(client: TestClient) -> None:
    """GET /api/v1/replay-runs/{run_id} returns 404 for unknown run."""
    resp = client.get("/api/v1/replay-runs/00000000-0000-0000-0000-000000000000")
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "RESOURCE_NOT_FOUND"

