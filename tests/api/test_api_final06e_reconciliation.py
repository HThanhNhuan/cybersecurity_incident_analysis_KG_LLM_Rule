"""Regression tests for FINAL06E cross-module data reconciliation (read-only, 0 LLM calls)."""

from __future__ import annotations

import os
from fastapi.testclient import TestClient

from backend.api.main import app


def test_dashboard_summary_reconciles_statuses_origins_and_cohorts() -> None:
    os.environ["APP_DATABASE_URL"] = "sqlite:///data/app_ollama_smoke.db"
    client = TestClient(app)
    resp = client.get("/api/v1/dashboard/summary")
    assert resp.status_code == 200
    data = resp.json()

    app_counts = data["application"]
    assert app_counts["generation_run_count"] == sum(data["run_status_breakdown"].values())
    assert app_counts["generation_run_count"] == sum(data["run_origin_breakdown"].values())
    assert app_counts["successful_generation_count"] == (
        app_counts["completed_generation_count"] + app_counts["succeeded_generation_count"]
    )
    assert app_counts["frozen_case_count"] == 3
    assert app_counts["e2_research_case_count"] == 16


def test_rules_catalog_resolves_frozen_e2_replay_origin_from_generation_run() -> None:
    os.environ["APP_DATABASE_URL"] = "sqlite:///data/app_ollama_smoke.db"
    client = TestClient(app)
    resp = client.get("/api/v1/rules")
    assert resp.status_code == 200
    by_logical = {r["logical_rule_id"]: r for r in resp.json()["items"]}

    assert by_logical["LR-E2-M3-PUB_01_OTRF_BITSADMIN_DOWNLOAD"]["execution_origin"] == "FROZEN_E2_RESEARCH_REPLAY"
    assert by_logical["LR-E2-M3-SYN_07_STARTUP_FOLDER_DROP"]["execution_origin"] == "FROZEN_E2_RESEARCH_REPLAY"
    assert by_logical["LR-TKT-FINAL04C-SMOKE-003"]["execution_origin"] == "LIVE_GENERATION"
    assert by_logical["LR-WIN-PS-001"]["execution_origin"] == "FROZEN_DEMO"


def test_generation_runs_ticket_filter_preserves_startup_folder_dual_runs() -> None:
    os.environ["APP_DATABASE_URL"] = "sqlite:///data/app_ollama_smoke.db"
    client = TestClient(app)
    resp = client.get(
        "/api/v1/generation-runs",
        params={"ticket_id": "469940de-89e4-5182-b9d0-cbbfdc2b8514"},
    )
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert len(items) == 2
    by_id = {r["id"]: r for r in items}
    assert by_id["2ba17182-411b-4fa6-864b-bc0123930691"]["mode"] == "LIVE_GENERATION"
    assert by_id["2ba17182-411b-4fa6-864b-bc0123930691"]["status"] == "ABSTAINED"
    assert by_id["d1ef1cdd-2a9f-5419-bd31-3b942cc943b4"]["mode"] == "FROZEN_E2_RESEARCH_REPLAY"
    assert by_id["d1ef1cdd-2a9f-5419-bd31-3b942cc943b4"]["status"] == "SUCCEEDED"
