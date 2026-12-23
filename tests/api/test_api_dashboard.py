"""Tests for Dashboard API endpoint: counts and frozen benchmark summary."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_get_dashboard_summary(client: TestClient) -> None:
    """GET /api/v1/dashboard/summary retrieves application counts and scientific benchmark metrics."""
    resp = client.get("/api/v1/dashboard/summary")
    assert resp.status_code == 200
    data = resp.json()

    # Application live counts
    app_counts = data["application"]
    assert app_counts["ticket_count"] >= 3
    assert app_counts["generation_run_count"] >= 3
    assert app_counts["completed_generation_count"] >= 3
    assert app_counts["failed_generation_count"] == 0
    assert app_counts["rule_count"] >= 3
    assert app_counts["active_rule_count"] >= 3
    assert app_counts["frozen_case_count"] == 3

    # Controlled research benchmark (RULE-5)
    benchmark = data["controlled_benchmark"]
    assert benchmark["research_checkpoint"] == "f38dd00"
    assert benchmark["macro_precision"] == 0.8889
    assert benchmark["macro_recall"] == 1.0
    assert benchmark["macro_f1"] == 0.9333
    assert benchmark["macro_fpr"] == 0.1111
    assert benchmark["leakage_status"] == "UNRESOLVED"
    assert benchmark["verdict"] == "PASS WITH PARTIAL EVALUATION"

    # Sigma conformance metrics (RULE-2)
    conformance = data["sigma_conformance"]
    assert conformance["pysigma_parse_rate"] == 1.0
    assert conformance["json_schema_valid_rate"] == 1.0
    assert conformance["overall_status"] == "PASS"

