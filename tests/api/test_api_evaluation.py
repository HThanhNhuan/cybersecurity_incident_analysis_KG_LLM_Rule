"""Tests for Evaluation API endpoints: controlled benchmarks and evidence cards."""

from __future__ import annotations

import uuid
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.persistence.models import SigmaRuleRecord


def test_create_evaluation_run_case_01(client: TestClient, test_db_session: Session) -> None:
    """POST /api/v1/rules/{rule_id}/evaluation-runs evaluates Case 01 on controlled benchmark."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-PS-001").first()
    assert rule is not None

    resp = client.post(f"/api/v1/rules/{rule.id}/evaluation-runs", json={"case_id": "case_01_powershell_encoded"})
    assert resp.status_code == 201
    data = resp.json()

    assert data["rule_id"] == rule.id
    assert data["ground_truth_status"] == "AVAILABLE"
    assert data["benchmark_type"] == "CONTROLLED_PROCEDURE_DERIVED"
    assert data["tp"] == 3
    assert data["fp"] == 0
    assert data["tn"] == 3
    assert data["fn"] == 0
    assert data["precision"] == 1.0
    assert data["recall"] == 1.0
    assert data["f1_score"] == 1.0
    assert data["false_positive_rate"] == 0.0
    assert data["leakage_status"] == "UNRESOLVED"
    assert data["evidence_card_json"] is not None


def test_create_evaluation_run_case_02(client: TestClient, test_db_session: Session) -> None:
    """POST /api/v1/rules/{rule_id}/evaluation-runs evaluates Case 02 with FP=1 from Office C2R task."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-SCHTASKS-002").first()
    assert rule is not None

    resp = client.post(f"/api/v1/rules/{rule.id}/evaluation-runs", json={"case_id": "case_02_scheduled_task"})
    assert resp.status_code == 201
    data = resp.json()

    assert data["rule_id"] == rule.id
    assert data["ground_truth_status"] == "AVAILABLE"
    assert data["benchmark_type"] == "CONTROLLED_PROCEDURE_DERIVED"
    assert data["tp"] == 2
    assert data["fp"] == 1
    assert data["tn"] == 2
    assert data["fn"] == 0
    assert round(data["precision"], 4) == 0.6667
    assert data["recall"] == 1.0
    assert round(data["f1_score"], 4) == 0.8
    assert round(data["false_positive_rate"], 4) == 0.3333
    assert data["leakage_status"] == "UNRESOLVED"
    assert data["evidence_card_json"] is not None


def test_create_evaluation_run_case_03_partial_evaluation(
    client: TestClient, test_db_session: Session
) -> None:
    """POST /api/v1/rules/{rule_id}/evaluation-runs evaluates Case 03 with ground truth AVAILABLE."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-NET-C2-003").first()
    assert rule is not None

    resp = client.post(f"/api/v1/rules/{rule.id}/evaluation-runs", json={"case_id": "case_03_c2_network_connection"})
    assert resp.status_code == 201
    data = resp.json()

    assert data["rule_id"] == rule.id
    assert data["evaluation_status"] == "PARTIALLY_EVALUATED"
    assert data["ground_truth_status"] == "AVAILABLE"
    assert data["tp"] == 2
    assert data["fp"] == 0
    assert data["tn"] == 2
    assert data["fn"] == 0
    assert data["precision"] == 1.0
    assert data["recall"] == 1.0


def test_create_evaluation_run_custom_rule_null_metrics(
    client: TestClient, test_db_session: Session
) -> None:
    """POST /api/v1/rules/{rule_id}/evaluation-runs fails closed for unannotated custom rules."""
    custom_rule = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-CUSTOM-TEST-001",
        version=1,
        title="Custom Uncharacterized Rule",
        level="medium",
        sigma_yaml="title: Custom Rule\nlogsource:\n  category: process_creation",
        artifact_sha256="0000000000000000000000000000000000000000000000000000000000000000",
        authoritative_case_id=None,
        status="ACTIVE",
    )
    test_db_session.add(custom_rule)
    test_db_session.commit()

    resp = client.post(f"/api/v1/rules/{custom_rule.id}/evaluation-runs")
    assert resp.status_code == 201
    data = resp.json()

    assert data["evaluation_status"] == "GROUND_TRUTH_UNAVAILABLE"
    assert data["ground_truth_status"] == "GROUND_TRUTH_UNAVAILABLE"
    assert data["benchmark_type"] == "NONE"
    assert data["leakage_status"] == "UNRESOLVED"

    # Strictly null metrics: Never default to 0.0!
    assert data["tp"] is None
    assert data["fp"] is None
    assert data["tn"] is None
    assert data["fn"] is None
    assert data["precision"] is None
    assert data["recall"] is None
    assert data["f1_score"] is None
    assert data["false_positive_rate"] is None
    assert data["evidence_card_json"] is None


def test_list_and_get_evaluation_runs(client: TestClient, test_db_session: Session) -> None:
    """GET /api/v1/rules/{rule_id}/evaluation-runs and /evaluation-runs/{run_id} retrieve historical runs."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-PS-001").first()
    assert rule is not None

    # List by rule
    resp_list = client.get(f"/api/v1/rules/{rule.id}/evaluation-runs")
    assert resp_list.status_code == 200
    runs = resp_list.json()
    assert len(runs) >= 1
    run_id = runs[0]["id"]

    # Get single run
    resp_single = client.get(f"/api/v1/evaluation-runs/{run_id}")
    assert resp_single.status_code == 200
    single_data = resp_single.json()
    assert single_data["id"] == run_id
    assert single_data["rule_id"] == rule.id


def test_get_evaluation_run_not_found(client: TestClient) -> None:
    """GET /api/v1/evaluation-runs/{run_id} returns 404 for unknown run."""
    resp = client.get("/api/v1/evaluation-runs/00000000-0000-0000-0000-000000000000")
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "RESOURCE_NOT_FOUND"

