"""FINAL-04B Isolated Controlled Integration Tests (0 Additional LLM Inference)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.api.main import create_app
from backend.application.e2_methodology import (
    E2ProviderUnavailableError,
    run_retained_e2_pipeline,
)
from backend.persistence.database import Base


def _build_isolated_client(tmp_path: Path) -> TestClient:
    db_path = tmp_path / "final04b_test.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    app = create_app(engine=engine, session_factory=SessionLocal, seed_on_startup=False)
    return TestClient(app)


def test_final04b_positive_path_controlled_e2_and_api_continuity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "true")
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "false")
    monkeypatch.setenv("RESEARCH_RUNTIME_ENABLED", "true")
    monkeypatch.setenv("WEBHOOKS_ENABLED", "false")

    # Isolated run_artifacts root
    import backend.application.e2_methodology.e2_pipeline as e2_mod
    monkeypatch.setattr(e2_mod, "DEFAULT_ARTIFACTS_ROOT", tmp_path / "run_artifacts")

    # 1. Direct shared E2 pipeline positive path (with eligible candidate + reference)
    out = run_retained_e2_pipeline(
        run_id="run-pos-001",
        ticket_dict={
            "case_id": "TKT-POS-001",
            "title": "Certutil Base64 Decode Execution",
            "description": "Observed certutil.exe -decode staging binary on host.",
            "platform": "windows",
            "logsource_category": "process_creation",
        },
        observed_records=[
            {
                "evidence_id": "OBS-1",
                "normalized_fields": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil.exe -decode in.txt out.exe"},
                "raw_text": "certutil.exe -decode in.txt out.exe",
                "logsource_category": "process_creation",
            }
        ],
        reference_records=[
            {
                "evidence_id": "REF-1",
                "record_kind": "cti_reference",
                "canonical_text": "Adversaries abuse certutil.exe with -decode command line flag to decode base64 payloads on Windows endpoints.",
            }
        ],
        provider_mode="controlled",
        artifacts_root=tmp_path / "run_artifacts",
    )
    assert out.terminal_status == "COMPLETED", (out.failure_code, out.failure_message)
    assert out.provider_result is not None
    assert out.provider_result.provider_mode == "CONTROLLED_TEST_PROVIDER"
    assert out.c0_result and out.c0_result.get("c0_accepted") is True
    assert out.behavioral_verification and out.behavioral_verification.get("verified_structural_coverage") is True
    assert out.sigma_yaml and "certutil.exe" in out.sigma_yaml.lower()
    assert (tmp_path / "run_artifacts" / "run-pos-001" / "manifest.json").is_file()

    # 2. Insufficient-evidence abstention (0 provider calls)
    abst = run_retained_e2_pipeline(
        run_id="run-abst-001",
        ticket_dict={
            "case_id": "TKT-ABST-001",
            "title": "Vague Slow Endpoint Alert",
            "description": "User reported slow workstation with zero telemetry.",
            "platform": "windows",
            "logsource_category": "process_creation",
        },
        observed_records=[],
        reference_records=[],
        provider_mode="controlled",
        artifacts_root=tmp_path / "run_artifacts",
    )
    assert abst.terminal_status == "ABSTAINED"
    assert abst.sigma_yaml is None
    assert abst.provider_result is None

    # 3. Ollama explicitly requested when OLLAMA_LIVE_ENABLED=false -> fails cleanly without fallback
    ollama_blocked = run_retained_e2_pipeline(
        run_id="run-ollama-blocked",
        ticket_dict={
            "case_id": "TKT-POS-001",
            "title": "Certutil Base64 Decode Execution",
            "description": "Observed certutil.exe -decode staging binary on host.",
            "platform": "windows",
            "logsource_category": "process_creation",
        },
        observed_records=[
            {
                "evidence_id": "OBS-1",
                "normalized_fields": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil.exe -decode in.txt out.exe"},
                "raw_text": "certutil.exe -decode in.txt out.exe",
                "logsource_category": "process_creation",
            }
        ],
        reference_records=[
            {
                "evidence_id": "REF-1",
                "record_kind": "cti_reference",
                "canonical_text": "Adversaries abuse certutil.exe with -decode command line flag to decode base64 payloads on Windows endpoints.",
            }
        ],
        provider_mode="ollama",
        artifacts_root=tmp_path / "run_artifacts",
    )
    assert ollama_blocked.terminal_status == "FAILED"
    assert ollama_blocked.failure_code == "PROVIDER_DISABLED"

    # 4. API end-to-end: Ingest new ticket -> Generate (E2 default) -> Abstained clean 201 + Trace continuity + No auto-FINAL01 eval
    with _build_isolated_client(tmp_path) as client:
        r_tkt = client.post(
            "/api/v1/tickets",
            json={
                "ticket_id": "TKT-API-E2-001",
                "title": "Certutil Base64 Decode Execution",
                "severity": "HIGH",
                "raw_content": "Observed certutil.exe -decode staging binary on host.",
            },
        )
        assert r_tkt.status_code == 201, r_tkt.text
        tkt_uuid = r_tkt.json()["id"]

        r_gen = client.post(
            f"/api/v1/tickets/{tkt_uuid}/generation-runs",
            json={"methodology": "task03j_e2_brgdg_v1", "provider_mode": "controlled"},
        )
        assert r_gen.status_code == 201, r_gen.text
        gen_data = r_gen.json()
        assert gen_data["generation_architecture"] == "task03j_e2_brgdg_v1"
        assert gen_data["status"] in ("COMPLETED", "ABSTAINED")
        run_id = gen_data["id"]

        r_trace = client.get(f"/api/v1/generation-runs/{run_id}/research-trace")
        assert r_trace.status_code == 200
        r_p3 = client.get(f"/api/v1/generation-runs/{run_id}/phase3-scientific-trace")
        assert r_p3.status_code == 200
        if gen_data.get("rule_id"):
            r_ev = client.get(f"/api/v1/rules/{gen_data['rule_id']}/evaluation-runs")
            assert r_ev.status_code == 200
            assert r_ev.json() == []  # Never auto-attach FINAL01 historical evaluations

        r_run = client.get(f"/api/v1/generation-runs/{run_id}")
        assert r_run.status_code == 200
        run_payload = r_run.json()
        assert run_payload["generation_architecture"] == "task03j_e2_brgdg_v1"
        assert len(run_payload.get("steps", [])) >= 1


def test_final04b_rejected_selection_fails_without_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify unauthorized candidate alias fails cleanly without persisting a rule or falling back."""
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "true")
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "false")
    monkeypatch.setenv("RESEARCH_RUNTIME_ENABLED", "true")
    monkeypatch.setenv("WEBHOOKS_ENABLED", "false")

    import backend.application.e2_methodology.e2_pipeline as e2_mod
    from backend.application.e2_methodology.providers import E2ProviderResult

    class _BadAliasProvider:
        provider_mode = "CONTROLLED_TEST_PROVIDER"
        model_identifier = "bad-alias-mock"

        def select(self, **kwargs: Any) -> E2ProviderResult:
            bad_decision = {
                "abstain": False,
                "identified_requirements": [],
                "requirement_to_candidate_mappings": [],
                "selected_aliases": ["C99"],
                "predicate_groups": [["C99"]],
                "global_required_claims": ["C99"],
                "evidence_utilization_and_graph_citations": {
                    "graph_evidence_aliases": [],
                    "reference_utilization_summary": "unauthorized mock",
                    "graph_evidence_used": False,
                },
                "abstention_reason": None,
            }
            content_str = json.dumps(bad_decision)
            return E2ProviderResult(
                provider_mode=self.provider_mode,
                model_identifier=self.model_identifier,
                execution_origin="CONTROLLED_TEST_MOCK",
                transport_kind="IN_MEMORY",
                duration_ms=1,
                content_str=content_str,
                raw_request={"mock": True},
                raw_response={"decision": bad_decision},
            )

    monkeypatch.setattr(e2_mod, "resolve_e2_provider", lambda mode: _BadAliasProvider())

    out = run_retained_e2_pipeline(
        run_id="run-bad-alias",
        ticket_dict={
            "case_id": "TKT-BAD-001",
            "title": "Certutil Base64 Decode Execution",
            "description": "Observed certutil.exe -decode staging binary on host.",
            "platform": "windows",
            "logsource_category": "process_creation",
        },
        observed_records=[
            {
                "evidence_id": "OBS-1",
                "normalized_fields": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil.exe -decode in.txt out.exe"},
                "raw_text": "certutil.exe -decode in.txt out.exe",
                "logsource_category": "process_creation",
            }
        ],
        reference_records=[
            {
                "evidence_id": "REF-1",
                "record_kind": "cti_reference",
                "canonical_text": "Adversaries abuse certutil.exe with -decode command line flag to decode base64 payloads on Windows endpoints.",
            }
        ],
        provider_mode="controlled",
        artifacts_root=tmp_path / "run_artifacts",
    )
    assert out.terminal_status == "FAILED"
    assert out.failure_code == "UNAUTHORIZED_CANDIDATE_ALIAS"
    assert out.sigma_yaml is None
    assert not (tmp_path / "run_artifacts" / "run-bad-alias" / "sigma_rule.yml").exists()

    with _build_isolated_client(tmp_path) as client:
        r_tkt = client.post(
            "/api/v1/tickets",
            json={
                "ticket_id": "TKT-BAD-API-001",
                "title": "Certutil Base64 Decode Execution",
                "severity": "HIGH",
                "raw_content": "Observed certutil.exe -decode staging binary on host.",
            },
        )
        assert r_tkt.status_code == 201
        tkt_uuid = r_tkt.json()["id"]

        r_gen = client.post(
            f"/api/v1/tickets/{tkt_uuid}/generation-runs",
            json={"methodology": "task03j_e2_brgdg_v1", "provider_mode": "controlled"},
        )
        if r_gen.status_code == 201:
            gen_data = r_gen.json()
            assert gen_data["status"] in ("ABSTAINED", "FAILED")
            assert gen_data["rule_id"] is None
        else:
            assert r_gen.status_code >= 400

        r_rules = client.get("/api/v1/rules")
        assert r_rules.status_code == 200
        assert r_rules.json()["items"] == []
        assert r_rules.json()["total"] == 0

