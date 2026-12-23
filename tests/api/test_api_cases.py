"""Tests for Authoritative Cases API endpoints: discovery, detail, and idempotent projection."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.persistence.models import (
    EvaluationRunRecord,
    GenerationRunRecord,
    ReplayRunRecord,
    SigmaRuleRecord,
    TranslationRunRecord,
    ValidationRunRecord,
)


def test_list_authoritative_cases(client: TestClient) -> None:
    """GET /api/v1/cases/authoritative lists 3 frozen cases with factual provenance."""
    resp = client.get("/api/v1/cases/authoritative")
    assert resp.status_code == 200
    cases = resp.json()

    assert len(cases) == 3
    cases_by_id = {c["case_id"]: c for c in cases}

    # Case 01
    c1 = cases_by_id["case_01_powershell_encoded"]
    assert c1["ticket_id"] == "TICKET-LLM-001"
    assert c1["logical_rule_id"] == "LR-WIN-PS-001"
    assert c1["severity"] == "HIGH"
    assert c1["research_checkpoint"] == "f38dd00"
    assert c1["replay_status"] == "NO_MATCH"
    assert c1["evaluation_status"] == "EVALUATED"
    assert c1["cti_sources"] == ["CTI_REPORT_OBSERVABLE", "MITRE_ATTACK_T1059.001"]
    assert "attack_techniques" not in c1  # Strictly omitted from summary

    # Case 02
    c2 = cases_by_id["case_02_scheduled_task"]
    assert c2["ticket_id"] == "TICKET-ST2-002"
    assert c2["logical_rule_id"] == "LR-WIN-SCHTASKS-002"
    assert c2["severity"] == "MEDIUM"
    assert c2["replay_status"] == "PASS"
    assert c2["evaluation_status"] == "EVALUATED"
    assert c2["cti_sources"] == ["CTI_REPORT_OBSERVABLE", "MITRE_ATTACK_T1053.005"]

    # Case 03
    c3 = cases_by_id["case_03_c2_network_connection"]
    assert c3["ticket_id"] == "TICKET-DS-003"
    assert c3["logical_rule_id"] == "LR-NET-C2-003"
    assert c3["severity"] == "HIGH"
    assert c3["replay_status"] == "TOOL_ERROR"
    assert c3["evaluation_status"] == "PARTIALLY_EVALUATED"
    assert c3["cti_sources"] == ["DIGITALSIDE_IOC_FEED", "MITRE_ATTACK_T1071.001"]


def test_get_authoritative_case_detail_case_01(client: TestClient) -> None:
    """GET /api/v1/cases/authoritative/{case_id} retrieves detail and limitations for Case 01."""
    resp = client.get("/api/v1/cases/authoritative/case_01_powershell_encoded")
    assert resp.status_code == 200
    data = resp.json()

    assert data["case_id"] == "case_01_powershell_encoded"
    assert data["ticket_id"] == "TICKET-LLM-001"
    assert data["threat_behavior"] == "Adversary executes obfuscated base64 encoded PowerShell commands to evade CLI monitoring."
    assert data["research_checkpoint"] == "f38dd00"
    assert data["generation_architecture"] == "FROZEN_DEMO"
    assert data["replay_status"] == "NO_MATCH"
    assert data["evaluation_status"] == "EVALUATED"
    assert len(data["known_scientific_limitations"]) > 0


def test_get_authoritative_case_detail_case_03_tool_error(client: TestClient) -> None:
    """GET /api/v1/cases/authoritative/case_03_c2_network_connection reports TOOL_ERROR honestly."""
    resp = client.get("/api/v1/cases/authoritative/case_03_c2_network_connection")
    assert resp.status_code == 200
    data = resp.json()

    assert data["case_id"] == "case_03_c2_network_connection"
    assert data["replay_status"] == "TOOL_ERROR"
    assert data["evaluation_status"] == "PARTIALLY_EVALUATED"
    assert data["cti_sources"] == ["DIGITALSIDE_IOC_FEED", "MITRE_ATTACK_T1071.001"]

    limitations = " ".join(data["known_scientific_limitations"])
    assert "TOOL_ERROR" in limitations
    assert "controlled procedure-derived benchmark" in limitations.lower()


def test_get_authoritative_case_not_found(client: TestClient) -> None:
    """GET /api/v1/cases/authoritative/{case_id} returns 404 for invalid case ID."""
    resp = client.get("/api/v1/cases/authoritative/case_99_nonexistent")
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_open_frozen_case_idempotence(client: TestClient, test_db_session: Session) -> None:
    """POST /api/v1/cases/authoritative/{case_id}/open is idempotent across multiple calls."""
    initial_runs = test_db_session.query(GenerationRunRecord).count()
    initial_rules = test_db_session.query(SigmaRuleRecord).count()

    # First call
    resp1 = client.post("/api/v1/cases/authoritative/case_01_powershell_encoded/open")
    assert resp1.status_code == 200
    data1 = resp1.json()
    assert data1["case_id"] == "case_01_powershell_encoded"
    assert data1["generation_run"]["mode"] == "FROZEN_DEMO"
    assert data1["generation_run"]["status"] == "COMPLETED"
    assert len(data1["generation_run"]["steps"]) == 12
    assert data1["rule"]["logical_rule_id"] == "LR-WIN-PS-001"

    # Second call (idempotent)
    resp2 = client.post("/api/v1/cases/authoritative/case_01_powershell_encoded/open")
    assert resp2.status_code == 200
    data2 = resp2.json()
    assert data1["generation_run"]["id"] == data2["generation_run"]["id"]
    assert data1["rule"]["id"] == data2["rule"]["id"]

    # Verify zero duplicate rows created in database
    final_runs = test_db_session.query(GenerationRunRecord).count()
    final_rules = test_db_session.query(SigmaRuleRecord).count()
    assert final_runs == initial_runs
    assert final_rules == initial_rules


def test_open_frozen_case_not_found(client: TestClient) -> None:
    """POST /api/v1/cases/authoritative/{case_id}/open returns 404 for invalid case ID."""
    resp = client.post("/api/v1/cases/authoritative/case_99_invalid/open")
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_authoritative_case_dynamic_projection_and_stable_scientific_status(
    client: TestClient, test_db_session: Session
) -> None:
    """Verify authoritative cases dynamically reflect projection IDs while maintaining frozen scientific status.

    Semantic Invariants:
    1. Dynamic Relational Projection:
       - rule_id and generation_run_id are dynamically resolved from persisted records.
    2. Frozen Scientific Status Stability:
       - Authoritative Case API reports validated case-level scientific interpretation
         (Case 01: NO_MATCH / EVALUATED, Case 02: PASS / EVALUATED, Case 03: TOOL_ERROR / PARTIALLY_EVALUATED).
       - Arbitrary mutation of raw/historical persisted evaluation records does NOT redefine
         authoritative case-level status.
    3. Structural Resilience:
       - Deleting projection records dynamically updates IDs to None without altering
         canonical metadata, title, severity, threat behavior, or scientific status.
    """
    rule1 = test_db_session.query(SigmaRuleRecord).filter_by(
        authoritative_case_id="case_01_powershell_encoded"
    ).first()
    gen_run1 = test_db_session.query(GenerationRunRecord).filter_by(
        authoritative_case_id="case_01_powershell_encoded"
    ).first()
    assert rule1 is not None
    assert gen_run1 is not None

    # 1. Verify dynamic projection IDs and stable canonical scientific status
    resp = client.get("/api/v1/cases/authoritative/case_01_powershell_encoded")
    assert resp.status_code == 200
    data = resp.json()
    assert data["rule_id"] == rule1.id
    assert data["generation_run_id"] == gen_run1.id
    assert data["replay_status"] == "NO_MATCH"
    assert data["evaluation_status"] == "EVALUATED"

    # 2. Mutating persisted EvaluationRunRecord status does not tamper with authoritative case interpretation
    eval_rec = test_db_session.query(EvaluationRunRecord).filter_by(rule_id=rule1.id).first()
    if eval_rec:
        eval_rec.evaluation_status = "GROUND_TRUTH_UNAVAILABLE"
        test_db_session.commit()

    resp_after_mutation = client.get("/api/v1/cases/authoritative/case_01_powershell_encoded")
    assert resp_after_mutation.json()["evaluation_status"] == "EVALUATED"

    # 3. Deleting projection records dynamically updates IDs to None but preserves canonical frozen metadata
    for child in test_db_session.query(EvaluationRunRecord).filter_by(rule_id=rule1.id).all():
        test_db_session.delete(child)
    for child in test_db_session.query(ReplayRunRecord).filter_by(rule_id=rule1.id).all():
        test_db_session.delete(child)
    for child in test_db_session.query(ValidationRunRecord).filter_by(rule_id=rule1.id).all():
        test_db_session.delete(child)
    for child in test_db_session.query(TranslationRunRecord).filter_by(rule_id=rule1.id).all():
        test_db_session.delete(child)
    test_db_session.delete(rule1)
    test_db_session.commit()

    resp_after_deletion = client.get("/api/v1/cases/authoritative/case_01_powershell_encoded")
    data_after = resp_after_deletion.json()
    assert data_after["rule_id"] is None
    assert data_after["generation_run_id"] == gen_run1.id
    assert data_after["replay_status"] == "NO_MATCH"
    assert data_after["evaluation_status"] == "EVALUATED"
    assert data_after["title"] == "Suspicious Encoded PowerShell Execution"
    assert data_after["severity"] == "HIGH"

