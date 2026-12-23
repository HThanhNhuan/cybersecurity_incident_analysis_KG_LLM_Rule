"""Tests for scientific claim boundaries, path sanitization, and read-only invariants."""

from __future__ import annotations

import json
from pathlib import Path
import uuid
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.persistence.models import (
    EvaluationRunRecord,
    GenerationRunRecord,
    ReplayRunRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
)


def test_null_metric_policy_enforcement(client: TestClient, test_db_session: Session) -> None:
    """Verify ungrounded rules strictly return null metrics and never default to 0.0."""
    rule = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-CUSTOM-SAFETY-001",
        version=1,
        title="Custom Safety Test Rule",
        level="low",
        sigma_yaml="title: Custom Safety Test Rule\nlogsource:\n  category: process_creation",
        artifact_sha256="1111111111111111111111111111111111111111111111111111111111111111",
        authoritative_case_id=None,
        status="ACTIVE",
    )
    test_db_session.add(rule)
    test_db_session.commit()

    resp = client.post(f"/api/v1/rules/{rule.id}/evaluation-runs")
    assert resp.status_code == 201
    data = resp.json()

    for metric in ["tp", "fp", "tn", "fn", "precision", "recall", "f1_score", "false_positive_rate"]:
        assert data[metric] is None, f"Metric {metric} was {data[metric]} instead of null"


def test_replay_raw_matches_classification_unknown(client: TestClient, test_db_session: Session) -> None:
    """Verify all raw alert triggers from replay are classified as UNKNOWN."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-SCHTASKS-002").first()
    assert rule is not None

    resp = client.post(f"/api/v1/rules/{rule.id}/replay-runs")
    assert resp.status_code == 201
    data = resp.json()

    assert data["match_count"] > 0
    for match in data["raw_matches"]:
        assert match["alert_classification"] == "UNKNOWN"


def test_path_sanitization_no_absolute_windows_paths(client: TestClient, test_db_session: Session) -> None:
    """Verify public API responses never expose absolute Windows filesystem paths."""
    endpoints_to_check = [
        "/api/v1/cases/authoritative",
        "/api/v1/cases/authoritative/case_01_powershell_encoded",
        "/api/v1/rules",
        "/api/v1/dashboard/summary",
    ]

    for ep in endpoints_to_check:
        resp = client.get(ep)
        assert resp.status_code == 200
        text_content = resp.text
        assert "C:\\" not in text_content, f"Absolute path leaked in {ep}: {text_content}"
        assert "C:/" not in text_content, f"Absolute path leaked in {ep}: {text_content}"
        assert "/Users/" not in text_content, f"Absolute path leaked in {ep}: {text_content}"


def test_internal_debug_trace_sanitization(client: TestClient) -> None:
    """Verify internal_debug_trace is suppressed from error and generation responses."""
    resp = client.post(
        "/api/v1/tickets/TICKET-LLM-001/generation-runs",
        json={"logical_rule_id": "LR-LEAK-TEST-001"},
    )
    # This fails closed with 409
    assert resp.status_code == 409
    data = resp.json()
    assert "internal_debug_trace" not in json.dumps(data)


def test_get_endpoints_are_read_only(client: TestClient, test_db_session: Session) -> None:
    """Verify that calling GET endpoints causes zero database mutations."""
    counts_before = {
        "tickets": test_db_session.query(SecurityTicketRecord).count(),
        "generation_runs": test_db_session.query(GenerationRunRecord).count(),
        "rules": test_db_session.query(SigmaRuleRecord).count(),
        "replays": test_db_session.query(ReplayRunRecord).count(),
        "evaluations": test_db_session.query(EvaluationRunRecord).count(),
    }

    # Exercise GET endpoints
    client.get("/api/v1/health")
    client.get("/api/v1/capabilities")
    client.get("/api/v1/tickets")
    client.get("/api/v1/tickets/TICKET-LLM-001")
    client.get("/api/v1/cases/authoritative")
    client.get("/api/v1/cases/authoritative/case_01_powershell_encoded")
    client.get("/api/v1/rules")
    client.get("/api/v1/dashboard/summary")

    counts_after = {
        "tickets": test_db_session.query(SecurityTicketRecord).count(),
        "generation_runs": test_db_session.query(GenerationRunRecord).count(),
        "rules": test_db_session.query(SigmaRuleRecord).count(),
        "replays": test_db_session.query(ReplayRunRecord).count(),
        "evaluations": test_db_session.query(EvaluationRunRecord).count(),
    }

    assert counts_before == counts_after


def test_cors_preflight_headers(client: TestClient) -> None:
    """Verify strict CORS contract for Vite dev server."""
    resp = client.options(
        "/api/v1/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert resp.headers.get("access-control-allow-credentials") == "true"


def test_testclient_execution_does_not_touch_production_database(tmp_path: Path) -> None:
    """Regression test proving TestClient execution does NOT touch or create data/app.db."""
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import Session, sessionmaker
    from backend.api.main import create_app
    from backend.persistence.database import DEFAULT_DB_PATH

    default_db_exists = DEFAULT_DB_PATH.exists()
    mtime_before = DEFAULT_DB_PATH.stat().st_mtime if default_db_exists else None

    # Instantiate isolated app via create_app
    isolated_db_path = tmp_path / "regression_isolated.db"
    isolated_engine = create_engine(
        f"sqlite:///{isolated_db_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(isolated_engine, "connect")
    def _fk(dbapi_conn, _):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()

    isolated_factory = sessionmaker(bind=isolated_engine, class_=Session, expire_on_commit=False)
    isolated_app = create_app(
        engine=isolated_engine,
        session_factory=isolated_factory,
        seed_on_startup=True,
    )

    with TestClient(isolated_app) as client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        resp_cases = client.get("/api/v1/cases/authoritative")
        assert resp_cases.status_code == 200
        resp_rules = client.get("/api/v1/rules")
        assert resp_rules.status_code == 200

    isolated_engine.dispose()

    # Verify data/app.db was NOT created or modified
    if not default_db_exists:
        assert not DEFAULT_DB_PATH.exists(), "data/app.db was unexpectedly created during TestClient lifespan!"
    else:
        mtime_after = DEFAULT_DB_PATH.stat().st_mtime
        assert mtime_after == mtime_before, "data/app.db was modified during TestClient lifespan!"


