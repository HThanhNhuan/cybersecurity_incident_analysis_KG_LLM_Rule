"""Tests for Provenance API endpoint: complete scientific lineage graph."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.persistence.models import SigmaRuleRecord


def test_get_rule_provenance_success(client: TestClient, test_db_session: Session) -> None:
    """GET /api/v1/rules/{rule_id}/provenance retrieves complete lineage from ticket to evaluations."""
    rule = test_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-PS-001").first()
    assert rule is not None

    resp = client.get(f"/api/v1/rules/{rule.id}/provenance")
    assert resp.status_code == 200
    data = resp.json()

    # Rule summary
    assert data["rule"]["id"] == rule.id
    assert data["rule"]["logical_rule_id"] == "LR-WIN-PS-001"
    assert data["rule"]["version"] == 1
    assert data["rule"]["artifact_sha256"] == rule.artifact_sha256

    # Lineage graph
    lineage = data["lineage"]

    # 1. Root ticket
    assert lineage["ticket"] is not None
    assert lineage["ticket"]["ticket_id"] == "TICKET-LLM-001"
    assert len(lineage["ticket"]["raw_hash"]) == 64
    assert isinstance(lineage["ticket"]["observables"], list)

    # 2. Parent generation run
    assert lineage["generation_run"] is not None
    assert lineage["generation_run"]["research_checkpoint"] == "f38dd00"
    assert lineage["generation_run"]["generation_architecture"] == "FROZEN_DEMO"
    assert lineage["generation_run"]["steps_count"] == 12

    # 3. Complete list of steps
    assert isinstance(lineage["steps"], list)
    assert len(lineage["steps"]) == 12
    step_0 = lineage["steps"][0]
    assert "stage_name" in step_0
    assert "step_order" in step_0
    assert "status" in step_0
    assert "execution_mode" in step_0
    for s in lineage["steps"]:
        path = s.get("source_artifact_path")
        if path:
            assert not path.startswith("C:"), f"Leaked Windows drive in step path: {path}"
            assert "\\" not in path, f"Unsanitized backslash in step path: {path}"

    # 4. Detection specification
    assert lineage["detection_specification"] is not None
    assert lineage["detection_specification"]["validation_status"] == "VERIFIED"
    assert len(lineage["detection_specification"]["spec_hash"]) == 64

    # 5. Evidence snapshot
    assert lineage["evidence_snapshot"] is not None
    assert "summary_json" in lineage["evidence_snapshot"]
    for path_key in ("retrieval_artifact_path", "kg_artifact_path", "fusion_artifact_path"):
        path = lineage["evidence_snapshot"].get(path_key)
        if path:
            assert not path.startswith("C:"), f"Leaked Windows drive in snapshot path: {path}"
            assert "\\" not in path, f"Unsanitized backslash in snapshot path: {path}"

    # 6. Target sigma rule record in lineage
    assert lineage["sigma_rule"] is not None
    assert lineage["sigma_rule"]["id"] == rule.id
    assert lineage["sigma_rule"]["logical_rule_id"] == "LR-WIN-PS-001"

    # 7. Complete lists of downstream execution records
    assert isinstance(lineage["validation_runs"], list)
    assert len(lineage["validation_runs"]) >= 1
    assert "conformance_status" in lineage["validation_runs"][0]

    assert isinstance(lineage["translation_runs"], list)
    assert len(lineage["translation_runs"]) >= 1
    assert "target_backend" in lineage["translation_runs"][0]

    assert isinstance(lineage["replay_runs"], list)
    assert len(lineage["replay_runs"]) >= 1
    assert "replay_status" in lineage["replay_runs"][0]

    assert isinstance(lineage["evaluation_runs"], list)
    assert len(lineage["evaluation_runs"]) >= 1
    assert "evaluation_status" in lineage["evaluation_runs"][0]

    # Summary counts
    assert lineage["steps_count"] == 12
    assert lineage["validations_count"] >= 1
    assert lineage["translations_count"] >= 1
    assert lineage["replays_count"] >= 1
    assert lineage["evaluations_count"] >= 1


def test_get_rule_provenance_not_found(client: TestClient) -> None:
    """GET /api/v1/rules/{rule_id}/provenance returns 404 for unknown rule."""
    resp = client.get("/api/v1/rules/00000000-0000-0000-0000-000000000000/provenance")
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"
