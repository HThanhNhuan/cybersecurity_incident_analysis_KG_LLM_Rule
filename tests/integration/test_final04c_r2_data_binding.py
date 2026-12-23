"""FINAL-04C-R2 E2 Investigation Data Binding, Adapter & Security Tests (0 Additional LLM Inference)."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.api.main import create_app
from backend.application.e2_methodology import (
    ArtifactResolutionError,
    adapt_application_to_e2_inputs,
    load_e2_investigation_bundle,
    resolve_run_artifact_path,
)
from backend.persistence.database import Base


def test_r2_adapter_aliases_role_grounding_and_provenance() -> None:
    """Verify OBS-01 aliases, role-grounded observables, and FLAT_ONLY/KG_ONLY/DUAL/UNKNOWN provenance."""
    @dataclass
    class _Tkt:
        ticket_id: str = "TKT-R2-001"
        title: str = "Process Test"
        raw_content: str = "Platform: windows\nLogsource: process_creation\nImage: C:\\Windows\\System32\\powershell.exe\nCommandLine: powershell.exe -WindowStyle Hidden"

    @dataclass
    class _Obs:
        type: str
        normalized_value: str
        role: str = "INDICATOR"
        tags: List[str] = field(default_factory=list)
        observable_id: str = "OBS-RAW-1"

    @dataclass
    class _Enriched:
        ticket: Any

    @dataclass
    class _Ev:
        evidence_id: str
        summary: str
        source_type: str = "cti_reference"

        def model_dump(self) -> Dict[str, Any]:
            return {"evidence_id": self.evidence_id, "summary": self.summary, "source_type": self.source_type}

    @dataclass
    class _Bundle:
        supporting_evidence: List[Any]
        fusion_metadata: Dict[str, Any]

    # Generic domain/ipv4/file_path observables without DNS/network/file role MUST NOT become QueryName/DestinationIp/TargetFilename
    enriched = _Enriched(
        ticket=type(
            "_NT",
            (),
            {
                "observables": [
                    _Obs(type="domain", normalized_value="example.com", observable_id="OBS-DOM"),
                    _Obs(type="ipv4", normalized_value="1.2.3.4", observable_id="OBS-IP"),
                    _Obs(type="file_path", normalized_value="C:\\Windows\\System32\\powershell.exe", observable_id="OBS-FP"),
                ]
            },
        )()
    )
    bundle = _Bundle(
        supporting_evidence=[
            _Ev(evidence_id="EV-FLAT", summary="flat ref"),
            _Ev(evidence_id="EV-KG", summary="kg ref"),
            _Ev(evidence_id="EV-DUAL", summary="dual ref"),
            _Ev(evidence_id="EV-MISSING", summary="unknown origin ref"),
        ],
        fusion_metadata={
            "selected_evidence_ids_by_origin": {
                "FLAT_ONLY": ["EV-FLAT"],
                "KG_ONLY": ["EV-KG"],
                "DUAL_ORIGIN": ["EV-DUAL"],
            },
            "graph_context_selected_triples": [],
        },
    )

    adapted = adapt_application_to_e2_inputs(ticket=_Tkt(), enriched_ticket=enriched, bundle=bundle)
    obs = adapted["observed_records"]
    assert len(obs) == 1  # domain, ipv4, and process_image file_path were NOT misclassified
    assert obs[0]["evidence_id"] == "OBS-01"
    assert obs[0]["source_observation_ref"] == "OBS-TKT-TKT-R2-001"
    assert adapted["field_level_trace"]["observation_alias_to_source"] == {"OBS-01": "OBS-TKT-TKT-R2-001"}

    refs = {r["evidence_id"]: r for r in adapted["reference_records"]}
    assert refs["EV-FLAT"]["retrieval_origin"] == "FLAT"
    assert refs["EV-KG"]["retrieval_origin"] == "GRAPH_DISCOVERED"
    assert refs["EV-DUAL"]["retrieval_origin"] == "DUAL"
    assert refs["EV-MISSING"]["retrieval_origin"] == "UNKNOWN"  # Never silently defaulted to FLAT


def test_r2_secure_artifact_resolver_and_existing_run_a_and_run_b(tmp_path: Path) -> None:
    """Verify path containment, SHA-256 verification, and read-only Run A & Run B artifact contracts."""
    # Path traversal & invalid run_id rejected
    with pytest.raises(ArtifactResolutionError) as exc_id:
        resolve_run_artifact_path(run_id="../escape", filename="manifest.json")
    assert exc_id.value.error_code == "INVALID_RUN_ID"

    with pytest.raises(ArtifactResolutionError) as exc_path:
        resolve_run_artifact_path(run_id="073637e9-2101-4f85-9e0c-ca8957be994c", filename="../secret.json")
    assert exc_path.value.error_code == "INVALID_ARTIFACT_PATH"

    # Existing Run A (read-only)
    inv_a = load_e2_investigation_bundle(run_id="073637e9-2101-4f85-9e0c-ca8957be994c")
    assert inv_a is not None
    assert inv_a["terminal_status"] == "ABSTAINED"
    assert inv_a["abstention_reason"] == "NO_SUPPORTED_CANDIDATE_MAPPING"
    assert inv_a["provider_telemetry"]["provider_executed"] is False
    assert inv_a["c0_verification"] is None
    assert inv_a["sigma_yaml"] is None
    assert inv_a["evidence_origin_disposition"]["origin_counts"] == {"flat": 10, "graph_only": 0, "dual": 0, "unknown": 0}
    assert inv_a["evidence_origin_disposition"]["graph_evidence_in_prompt_count"] is None

    # Existing Run B (read-only)
    inv_b = load_e2_investigation_bundle(run_id="79dea520-7115-4e02-bf46-dd8107e354ed")
    assert inv_b is not None
    assert inv_b["evidence_origin_disposition"]["origin_counts"] == {"flat": 10, "graph_only": 0, "dual": 0, "unknown": 0}
    assert inv_b["evidence_origin_disposition"]["graph_evidence_in_prompt_count"] == 0
    assert inv_b["terminal_status"] == "FAILED"
    assert inv_b["provider_telemetry"]["provider_executed"] is True
    assert inv_b["provider_telemetry"]["provider_mode"] == "OLLAMA_E2_LIVE"
    assert inv_b["provider_telemetry"]["model_identifier"] == "gpt-oss:20b"
    assert inv_b["provider_telemetry"]["dispatch_count"] == 1
    assert inv_b["provider_telemetry"]["response_count"] == 1
    assert inv_b["c0_verification"]["c0_accepted"] is True
    assert inv_b["behavioral_verification"]["verified_structural_coverage"] is False
    assert "INVALID_MODEL_OBSERVATION_ID:REQ_02" in inv_b["behavioral_verification"]["violations"]
    assert inv_b["parsed_decision"]["identified_requirements"][1]["observed_refs"] == ["OBS-TKT-TGT-FINAL04C-SMOKE-002"]
    assert inv_b["sigma_yaml"] is None
    assert inv_b["artifact_integrity"]["verified"] is True

    # SHA-256 tamper detection on isolated copy
    copy_dir = tmp_path / "run_artifacts" / "79dea520-7115-4e02-bf46-dd8107e354ed"
    shutil.copytree(Path("data/run_artifacts/79dea520-7115-4e02-bf46-dd8107e354ed"), copy_dir)
    (copy_dir / "verification.json").write_text('{"tampered": true}', encoding="utf-8")
    with pytest.raises(ArtifactResolutionError) as exc_sha:
        load_e2_investigation_bundle(run_id="79dea520-7115-4e02-bf46-dd8107e354ed", artifacts_root=tmp_path / "run_artifacts")
    assert exc_sha.value.error_code == "ARTIFACT_SHA256_MISMATCH"


def test_r2_e2_investigation_api_and_null_confidence_semantics(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify /e2-investigation, null confidence on E2 runs, NOT_EVALUATED, and reload without inference."""
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "true")
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "false")
    monkeypatch.setenv("WEBHOOKS_ENABLED", "false")

    import backend.application.e2_methodology.e2_pipeline as e2_mod
    monkeypatch.setattr(e2_mod, "DEFAULT_ARTIFACTS_ROOT", tmp_path / "run_artifacts")

    db_path = tmp_path / "r2_api.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    app = create_app(engine=engine, session_factory=SessionLocal, seed_on_startup=False)
    from backend.api import dependencies
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    from tests.integration.test_final04b_r1_runtime_readiness import _MockRetriever

    def _wf_dep(db=dependencies.Depends(dependencies.get_db)):
        return GenerationWorkflowService(session=db, retriever=_MockRetriever(), graph_service=None)

    app.dependency_overrides[dependencies.get_generation_workflow] = _wf_dep

    with TestClient(app) as client:
        r_tkt = client.post(
            "/api/v1/tickets",
            json={
                "ticket_id": "TKT-R2-API-001",
                "title": "Vague Alert",
                "severity": "LOW",
                "raw_content": "User reported slow workstation",
            },
        )
        assert r_tkt.status_code == 201
        r_gen = client.post(
            f"/api/v1/tickets/{r_tkt.json()['id']}/generation-runs",
            json={"methodology": "task03j_e2_brgdg_v1", "provider_mode": "controlled"},
        )
        assert r_gen.status_code == 201
        run_id = r_gen.json()["id"]

        r_inv = client.get(f"/api/v1/generation-runs/{run_id}/e2-investigation")
        assert r_inv.status_code == 200
        inv = r_inv.json()
        assert inv["artifact_bundle_available"] is True
        assert inv["evaluation_status"] == "NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE"
        assert inv["provider_telemetry"]["provider_executed"] is False

        r_s9 = client.get(f"/api/v1/generation-runs/{run_id}/stage9-diagnostics")
        assert r_s9.status_code == 200
        assert r_s9.json()["recorded_validated_confidence"] is None
        assert r_s9.json()["recalculated_validated_confidence"] is None
        assert r_s9.json()["confidence_formula_branch"] == "NOT_APPLICABLE_E2_VERIFIER"

        r_p3 = client.get(f"/api/v1/generation-runs/{run_id}/phase3-scientific-trace")
        assert r_p3.status_code == 200
        assert r_p3.json()["llm_draft"]["provider_mode"] == "NOT_EXECUTED"
        assert r_p3.json()["llm_draft"]["draft_availability_status"] == "PREFLIGHT_ABSTAINED"
        assert r_p3.json()["verification_handoff"]["confidence"] is None
