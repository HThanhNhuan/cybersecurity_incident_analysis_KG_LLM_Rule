"""Tests for the generalized application evaluation input boundary and status contract."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.api.main import create_app
from backend.api.dependencies import get_db
from backend.application.services.application_evaluation_dataset import (
    load_approved_dataset,
    parse_sigma_yaml_to_executable_rule,
    validate_rule_dataset_compatibility,
)
from backend.application.services.evaluation_workflow_service import EvaluationWorkflowService
from backend.persistence.database import Base
from backend.persistence.models import (
    GenerationRunRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

SMOKE_003_YAML = """title: Suspicious PowerShell Hidden Window Execution
id: 1df7adf8-87f0-54c9-80e0-b89a00013cb6
status: experimental
description: Detect execution of powershell.exe with the -WindowStyle Hidden command-line switch.
author: CTI-Detection-Engineering-Pipeline
logsource:
  category: process_creation
  product: windows
detection:
  can_0015702332:
    Image|endswith: \\powershell.exe
  can_537c93bf6f:
    CommandLine|contains: -WindowStyle
  condition: can_0015702332 and can_537c93bf6f
level: informational
"""

NETWORK_YAML = """title: Network Rule
id: 22222222-2222-4222-8222-222222222222
status: experimental
logsource:
  category: network_connection
  product: windows
detection:
  sel_ip:
    DestinationIp|equals: 1.2.3.4
  condition: sel_ip
level: medium
"""


@pytest.fixture()
def db_session():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = Session()
    try:
        yield session
    finally:
        session.close()


def _seed_rule(session, sigma_yaml: str = SMOKE_003_YAML, logical_id: str = "LR-TEST-003") -> tuple[str, str]:
    ticket_pk = str(uuid.uuid4())
    ticket_id = f"TKT-TEST-{uuid.uuid4().hex[:6]}"
    run_id = str(uuid.uuid4())
    rule_id = str(uuid.uuid4())
    session.add(
        SecurityTicketRecord(
            id=ticket_pk,
            ticket_id=ticket_id,
            title="Test Ticket",
            severity="high",
            status="NEW",
            raw_content="powershell.exe -WindowStyle Hidden",
            raw_hash="b" * 64,
            observables=[],
            quality_gate_result={},
        )
    )
    session.add(
        GenerationRunRecord(
            id=run_id,
            ticket_id=ticket_pk,
            mode="ollama",
            status="COMPLETED",
            current_stage="RULE_READY",
            generation_architecture="task03j_e2_brgdg_v1",
        )
    )
    session.add(
        SigmaRuleRecord(
            id=rule_id,
            logical_rule_id=logical_id,
            version=1,
            generation_run_id=run_id,
            title="Test Rule",
            level="informational",
            sigma_yaml=sigma_yaml,
            manifest={},
            artifact_sha256="a" * 64,
            authoritative_case_id=None,
            status="ACTIVE",
        )
    )
    session.commit()
    return run_id, rule_id


def test_approved_dataset_evaluation_and_api_continuity(db_session, tmp_path):
    run_id, rule_id = _seed_rule(db_session)

    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session
    client = TestClient(app)

    # Pre-evaluation: e2-investigation reports NOT_EVALUATED
    inv_before = client.get(f"/api/v1/generation-runs/{run_id}/e2-investigation")
    assert inv_before.status_code == 200
    assert inv_before.json()["evaluation_status"] == "NOT_EVALUATED"

    # Approved dataset registry endpoint returns app_eval_smoke003_hidden_window_v1 without filesystem paths
    ds_resp = client.get("/api/v1/evaluation-datasets")
    assert ds_resp.status_code == 200
    ds_list = ds_resp.json()
    assert any(d["dataset_id"] == "app_eval_smoke003_hidden_window_v1" and d["version"] == "1.0.0" for d in ds_list)
    assert all("path" not in json.dumps(d).lower() for d in ds_list)

    # Execute approved dataset evaluation via API
    resp = client.post(
        f"/api/v1/rules/{rule_id}/evaluation-runs",
        json={"dataset_id": "app_eval_smoke003_hidden_window_v1", "dataset_version": "1.0.0"},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["evaluation_status"] == "EVALUATED"
    assert body["ground_truth_status"] == "AVAILABLE"
    assert body["benchmark_type"] == "SYNTHETIC_APPLICATION_APPROVED"
    assert body["leakage_status"] == "CLEAN"
    assert body["dataset_id"] == "app_eval_smoke003_hidden_window_v1"
    assert body["dataset_version"] == "1.0.0"
    assert body["dataset_name"] == "app_eval_smoke003_hidden_window_v1@1.0.0"

    # Determinate events: EV-01..EV-07 (7 total), EV-08 is UNKNOWN/missing CommandLine
    assert body["tp"] == 2
    assert body["fp"] == 2  # EV-03 (-WindowStyle Normal) and EV-04 (-WindowStyle Minimized)
    assert body["tn"] == 3  # EV-05 (cmd.exe), EV-06 (benign ps), EV-07 (svchost.exe)
    assert body["fn"] == 0
    assert body["precision"] == pytest.approx(0.5)
    assert body["recall"] == pytest.approx(1.0)
    assert body["false_positive_rate"] == pytest.approx(0.4)

    card = body["evidence_card_json"]
    assert card["events_evaluated"] == 7
    assert card["total_fixture_events"] == 8
    assert card["non_determinate_event_count"] == 1

    ev8 = next(item for item in card["event_results"] if item["event_id"] == "EV-08")
    assert ev8["ground_truth_label"] == "UNKNOWN"
    assert ev8["determinate_eligible"] is False
    assert ev8["missing_fields"] == ["CommandLine"]
    assert ev8["engine_status"] == "INDETERMINATE"

    # Artifact persisted on disk
    artifact_file = REPO_ROOT / card["artifacts"]["evaluation_result_artifact"]
    assert artifact_file.is_file()
    # Cleanup test artifact so only live run artifacts remain in outputs/application_evaluations
    artifact_file.unlink()
    artifact_file.parent.rmdir()

    # Post-evaluation: e2-investigation reflects EVALUATED
    inv_after = client.get(f"/api/v1/generation-runs/{run_id}/e2-investigation")
    assert inv_after.status_code == 200
    assert inv_after.json()["evaluation_status"] == "EVALUATED"


def test_rejects_unsupported_dataset_path_traversal_and_incompatible_logsource(db_session):
    _, ps_rule_id = _seed_rule(db_session, SMOKE_003_YAML, "LR-PS")
    _, net_rule_id = _seed_rule(db_session, NETWORK_YAML, "LR-NET")

    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session
    client = TestClient(app)

    # Unsupported dataset
    r1 = client.post(
        f"/api/v1/rules/{ps_rule_id}/evaluation-runs",
        json={"dataset_id": "nonexistent_dataset"},
    )
    assert r1.status_code == 404

    # Path traversal rejected
    r2 = client.post(
        f"/api/v1/rules/{ps_rule_id}/evaluation-runs",
        json={"dataset_id": "../secret"},
    )
    assert r2.status_code == 422

    # Version mismatch rejected
    r3 = client.post(
        f"/api/v1/rules/{ps_rule_id}/evaluation-runs",
        json={"dataset_id": "app_eval_smoke003_hidden_window_v1", "dataset_version": "9.9.9"},
    )
    assert r3.status_code == 422

    # Incompatible logsource rejected
    r4 = client.post(
        f"/api/v1/rules/{net_rule_id}/evaluation-runs",
        json={"dataset_id": "app_eval_smoke003_hidden_window_v1"},
    )
    assert r4.status_code == 422

    # Legacy fail-closed path preserved when dataset_id is omitted
    r5 = client.post(f"/api/v1/rules/{ps_rule_id}/evaluation-runs", json={})
    assert r5.status_code == 201
    assert r5.json()["evaluation_status"] == "GROUND_TRUTH_UNAVAILABLE"
    assert r5.json()["precision"] is None
