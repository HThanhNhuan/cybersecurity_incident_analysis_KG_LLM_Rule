"""Tests for Rules API endpoints: catalog, detail, validations, and translations."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.persistence.models import SigmaRuleRecord


def test_list_rules_with_filters(client: TestClient) -> None:
    """GET /api/v1/rules supports pagination and filtering by logical ID, status, case ID."""
    # List all
    resp = client.get("/api/v1/rules")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 3
    assert len(data["items"]) >= 3

    # Filter by logical_rule_id
    resp_lr = client.get("/api/v1/rules?logical_rule_id=LR-WIN-PS-001")
    assert resp_lr.status_code == 200
    data_lr = resp_lr.json()
    assert data_lr["total"] == 1
    assert data_lr["items"][0]["logical_rule_id"] == "LR-WIN-PS-001"

    # Filter by authoritative_case_id
    resp_case = client.get("/api/v1/rules?authoritative_case_id=case_02_scheduled_task")
    assert resp_case.status_code == 200
    data_case = resp_case.json()
    assert data_case["total"] == 1
    assert data_case["items"][0]["authoritative_case_id"] == "case_02_scheduled_task"

    # Filter by status
    resp_status = client.get("/api/v1/rules?status=ACTIVE")
    assert resp_status.status_code == 200
    assert all(r["status"] == "ACTIVE" for r in resp_status.json()["items"])


def test_get_rule_detail_success(client: TestClient, test_db_session: Session) -> None:
    """GET /api/v1/rules/{rule_id} retrieves full detail, YAML, validations, and translations."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-PS-001").first()
    assert rule is not None

    resp = client.get(f"/api/v1/rules/{rule.id}")
    assert resp.status_code == 200
    data = resp.json()

    assert data["id"] == rule.id
    assert data["logical_rule_id"] == "LR-WIN-PS-001"
    assert "title: Suspicious Encoded PowerShell Execution" in data["sigma_yaml"]
    assert len(data["artifact_sha256"]) == 64
    assert len(data["validations"]) >= 1
    assert len(data["translations"]) >= 1

    # Check relative POSIX path format
    if data.get("artifact_path"):
        assert not data["artifact_path"].startswith("C:")
        assert "\\" not in data["artifact_path"]


def test_get_rule_detail_not_found(client: TestClient) -> None:
    """GET /api/v1/rules/{rule_id} returns 404 for unknown rule UUID."""
    resp = client.get("/api/v1/rules/00000000-0000-0000-0000-000000000000")
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_get_rule_validations_and_translations(client: TestClient, test_db_session: Session) -> None:
    """GET /api/v1/rules/{rule_id}/validations and /translations retrieve sub-histories."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-PS-001").first()
    assert rule is not None

    # Validations
    resp_val = client.get(f"/api/v1/rules/{rule.id}/validations")
    assert resp_val.status_code == 200
    val_data = resp_val.json()
    assert len(val_data) >= 1
    assert val_data[0]["conformance_status"] == "CONFORMANCE_VERIFIED"
    assert val_data[0]["pysigma_valid"] is True
    assert val_data[0]["schema_valid"] is True

    # Translations
    resp_trans = client.get(f"/api/v1/rules/{rule.id}/translations")
    assert resp_trans.status_code == 200
    trans_data = resp_trans.json()
    assert len(trans_data) >= 1
    assert trans_data[0]["target_backend"] == "splunk"
    assert trans_data[0]["conversion_status"] == "SUCCESS"


def test_get_validations_not_found(client: TestClient) -> None:
    """GET /api/v1/rules/{rule_id}/validations returns 404 for unknown rule."""
    resp = client.get("/api/v1/rules/00000000-0000-0000-0000-000000000000/validations")
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_get_translations_not_found(client: TestClient) -> None:
    """GET /api/v1/rules/{rule_id}/translations returns 404 for unknown rule."""
    resp = client.get("/api/v1/rules/00000000-0000-0000-0000-000000000000/translations")
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "RESOURCE_NOT_FOUND"

