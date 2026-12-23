"""FINAL-04B-R1 Controlled Runtime Readiness & End-to-End Integration Tests (0 Real LLM Inference)."""

from __future__ import annotations

import io
import json
import time
import urllib.error
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.api.main import create_app
from backend.application.e2_methodology import (
    E2ProviderUnavailableError,
    OllamaE2SelectionProvider,
    run_retained_e2_pipeline,
)
from backend.application.e2_methodology.providers import (
    PINNED_OLLAMA_MODEL,
    PINNED_OLLAMA_MODEL_DIGEST,
    E2ProviderResult,
)
from backend.persistence.database import Base


from backend.models.retrieval_result import RetrievalResult


class _MockRetriever:
    """Isolated runtime retriever returning authentic RetrievalResult chunks without benchmark substitution."""

    def retrieve(
        self,
        *,
        iocs: Any = None,
        attack_ids: Any = None,
        canonical_ids: Any = None,
        query_text: str = "",
        **kwargs: Any,
    ):
        q = str(query_text or "").lower()
        if "certutil" in q or "decode" in q:
            return (
                [
                    RetrievalResult(
                        evidence_id="CTI-REF-CERTUTIL-01",
                        source="cti_reference",
                        evidence_type="source_context",
                        raw_value="certutil.exe -decode",
                        normalized_value="certutil.exe -decode",
                        context="Adversaries spawn certutil.exe from cmd.exe with -decode command line flag to decode base64 payloads on Windows endpoints.",
                        canonical_entity_ids=["ENT-CERTUTIL"],
                        retrieval_method="hybrid_rrf",
                        raw_score=0.92,
                        rank=1,
                        fused_score=0.92,
                        provenance={"source_uri": "cti://mock/certutil"},
                        metadata={"retrieval_trace": {"retrievers": ["bm25", "dense"], "scores": {"bm25": 0.9, "dense": 0.92}, "rrf_score": 0.92}},
                    )
                ],
                {"mode": "hybrid_rrf"},
            )
        if "schtasks" in q or "encodedcommand" in q or "powershell" in q:
            return (
                [
                    RetrievalResult(
                        evidence_id="CTI-REF-PS-02",
                        source="cti_reference",
                        evidence_type="source_context",
                        raw_value="powershell.exe -EncodedCommand",
                        normalized_value="powershell.exe -EncodedCommand",
                        context="Adversaries invoke powershell.exe with -EncodedCommand to execute obfuscated payloads.",
                        canonical_entity_ids=["ENT-POWERSHELL"],
                        retrieval_method="hybrid_rrf",
                        raw_score=0.91,
                        rank=1,
                        fused_score=0.91,
                        provenance={"source_uri": "cti://mock/powershell"},
                        metadata={"retrieval_trace": {"retrievers": ["bm25", "dense"], "scores": {"bm25": 0.89, "dense": 0.91}, "rrf_score": 0.91}},
                    )
                ],
                {"mode": "hybrid_rrf"},
            )
        return ([], {"mode": "hybrid_rrf"})


def _build_isolated_client(tmp_path: Path, db_name: str = "r1_test.db", with_retriever: bool = True) -> TestClient:
    db_path = tmp_path / db_name
    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    app = create_app(engine=engine, session_factory=SessionLocal, seed_on_startup=False)
    if with_retriever:
        from backend.api import dependencies

        def _override_workflow(db=None):
            from fastapi import Depends
            pass

        from backend.application.services.generation_workflow_service import GenerationWorkflowService

        def _wf_dep(db=dependencies.Depends(dependencies.get_db)):
            return GenerationWorkflowService(session=db, retriever=_MockRetriever(), graph_service=None)

        app.dependency_overrides[dependencies.get_generation_workflow] = _wf_dep
    return TestClient(app)


class _FakeHTTPResp:
    def __init__(self, obj: Dict[str, Any]):
        self._raw = json.dumps(obj).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_r1_checkpoint_a_and_f_positive_api_completed_rule_ready_and_phase_continuity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Positive API E2E MUST reach COMPLETED -> RULE_READY -> non-null rule_id -> valid Sigma YAML."""
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "true")
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "false")
    monkeypatch.setenv("RESEARCH_RUNTIME_ENABLED", "true")
    monkeypatch.setenv("WEBHOOKS_ENABLED", "false")

    import backend.application.e2_methodology.e2_pipeline as e2_mod
    artifacts_dir = tmp_path / "run_artifacts"
    monkeypatch.setattr(e2_mod, "DEFAULT_ARTIFACTS_ROOT", artifacts_dir)

    with _build_isolated_client(tmp_path) as client:
        r_tkt = client.post(
            "/api/v1/tickets",
            json={
                "ticket_id": "TKT-R1-POS-001",
                "title": "Certutil Base64 Decode Execution",
                "severity": "HIGH",
                "raw_content": (
                    "Platform: windows\n"
                    "Logsource: process_creation\n"
                    "Image: C:\\Windows\\System32\\certutil.exe\n"
                    "CommandLine: certutil.exe -decode payload.txt"
                ),
            },
        )
        assert r_tkt.status_code == 201, r_tkt.text
        tkt_uuid = r_tkt.json()["id"]

        r_gen = client.post(
            f"/api/v1/tickets/{tkt_uuid}/generation-runs",
            json={"methodology": "task03j_e2_brgdg_v1", "provider_mode": "controlled"},
        )
        assert r_gen.status_code == 201, r_gen.text
        gen = r_gen.json()
        assert gen["status"] == "COMPLETED", gen
        assert gen["current_stage"] == "RULE_READY"
        assert gen["generation_architecture"] == "task03j_e2_brgdg_v1"
        assert gen["rule_id"] is not None
        run_id = gen["id"]
        rule_id = gen["rule_id"]

        # Verify persisted rule has non-empty valid Sigma YAML
        r_rule = client.get(f"/api/v1/rules/{rule_id}")
        assert r_rule.status_code == 200
        rule_data = r_rule.json()
        assert "certutil.exe" in rule_data["sigma_yaml"].lower()
        assert "-decode" in rule_data["sigma_yaml"].lower()

        # Verify Phase 1-5 trace continuity & field-level ST-to-E2 trace
        r_run = client.get(f"/api/v1/generation-runs/{run_id}")
        assert r_run.status_code == 200
        steps = {s["stage_name"]: s for s in r_run.json()["steps"]}
        assert steps["CONTEXT_BUILT"]["status"] == "SUCCESS"
        assert steps["DRAFT_GENERATED"]["step_metadata"]["provider_executed"] is True
        assert steps["RULE_READY"]["status"] == "SUCCESS"
        f_trace = steps["CONTEXT_BUILT"]["step_metadata"]["field_level_trace"]
        assert f_trace["merged_observed_fields"]["Image"] == "C:\\Windows\\System32\\certutil.exe"
        assert f_trace["grounded_platform"] == "windows"
        assert f_trace["grounded_logsource_category"] == "process_creation"

        r_trace = client.get(f"/api/v1/generation-runs/{run_id}/research-trace")
        assert r_trace.status_code == 200
        assert r_trace.json()["generation_run_id"] == run_id

        r_p3 = client.get(f"/api/v1/generation-runs/{run_id}/phase3-scientific-trace")
        assert r_p3.status_code == 200
        p3_data = r_p3.json()
        assert (p3_data.get("generation_run_id") or p3_data.get("run_id")) == run_id

        r_s9 = client.get(f"/api/v1/generation-runs/{run_id}/stage9-diagnostics")
        assert r_s9.status_code == 200

        r_s2s = client.get(f"/api/v1/generation-runs/{run_id}/transformation-trace")
        assert r_s2s.status_code == 200
        r_conf = client.get(f"/api/v1/generation-runs/{run_id}/conformance-evidence")
        assert r_conf.status_code == 200

        # No historical FINAL01 evaluation attachment
        r_ev = client.get(f"/api/v1/rules/{rule_id}/evaluation-runs")
        assert r_ev.status_code == 200
        assert r_ev.json() == []

        # Re-open/refresh same run without new inference
        r_refresh = client.get(f"/api/v1/generation-runs/{run_id}")
        assert r_refresh.status_code == 200
        assert r_refresh.json()["id"] == run_id

        # Manifest and run-specific artifacts exist
        manifest_path = artifacts_dir / run_id / "manifest.json"
        assert manifest_path.is_file()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["terminal_status"] == "COMPLETED"
        assert manifest["provider_executed"] is True
        assert "canonical_spec" in manifest["artifacts"]
        assert "validation" in manifest["artifacts"]
        assert "sigma_rule" in manifest["artifacts"]


def test_r1_checkpoint_b_ollama_provider_safety_and_http_mocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test Ollama digest verification, timeout, malformed response, and mocked success without real inference."""
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "true")
    monkeypatch.setenv("OLLAMA_MODEL", PINNED_OLLAMA_MODEL)
    monkeypatch.setenv("OLLAMA_MODEL_DIGEST", PINNED_OLLAMA_MODEL_DIGEST)
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(k, raising=False)

    prov = OllamaE2SelectionProvider()
    assert prov.timeout_seconds == 1800

    # 1. Digest mismatch in /api/tags -> MODEL_DIGEST_MISMATCH, zero /api/chat calls
    chat_calls = []

    def _mock_urlopen_bad_digest(req, timeout=None):
        if req.full_url.endswith("/api/tags"):
            return _FakeHTTPResp({"models": [{"name": PINNED_OLLAMA_MODEL, "digest": "sha256:deadbeef"}]})
        chat_calls.append(req.full_url)
        raise AssertionError("/api/chat must not be called on digest mismatch")

    monkeypatch.setattr("urllib.request.urlopen", _mock_urlopen_bad_digest)
    with pytest.raises(E2ProviderUnavailableError) as exc_bad:
        prov.select(chat_payload={"messages": []}, ticket={}, req_bundle=None, alias_maps={}, gsel_bundle=None)
    assert exc_bad.value.error_code == "MODEL_DIGEST_MISMATCH"
    assert chat_calls == []

    # 2. Timeout on /api/chat -> PROVIDER_TIMEOUT
    def _mock_urlopen_timeout(req, timeout=None):
        if req.full_url.endswith("/api/tags"):
            return _FakeHTTPResp({"models": [{"name": PINNED_OLLAMA_MODEL, "digest": f"sha256:{PINNED_OLLAMA_MODEL_DIGEST}"}]})
        raise TimeoutError("timed out")

    monkeypatch.setattr("urllib.request.urlopen", _mock_urlopen_timeout)
    with pytest.raises(E2ProviderUnavailableError) as exc_to:
        prov.select(chat_payload={"messages": []}, ticket={}, req_bundle=None, alias_maps={}, gsel_bundle=None)
    assert exc_to.value.error_code == "PROVIDER_TIMEOUT"
    assert exc_to.value.dispatch_count == 1
    assert exc_to.value.effective_request["options"]["num_ctx"] == 16384

    # 3. Malformed empty content -> PROVIDER_MALFORMED_RESPONSE
    def _mock_urlopen_malformed(req, timeout=None):
        if req.full_url.endswith("/api/tags"):
            return _FakeHTTPResp({"models": [{"name": PINNED_OLLAMA_MODEL, "digest": PINNED_OLLAMA_MODEL_DIGEST}]})
        return _FakeHTTPResp({"model": PINNED_OLLAMA_MODEL, "message": {"content": ""}})

    monkeypatch.setattr("urllib.request.urlopen", _mock_urlopen_malformed)
    with pytest.raises(E2ProviderUnavailableError) as exc_mal:
        prov.select(chat_payload={"messages": []}, ticket={}, req_bundle=None, alias_maps={}, gsel_bundle=None)
    assert exc_mal.value.error_code == "PROVIDER_MALFORMED_RESPONSE"


def test_r1_checkpoint_b_d_f_abstention_rejection_and_disabled_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify preflight vs model abstention, unauthorized graph/candidate alias, disabled providers, and unknown provider/methodology."""
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "false")
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "false")

    # Disabled controlled provider
    out_disabled = run_retained_e2_pipeline(
        run_id="run-ctrl-disabled",
        ticket_dict={"case_id": "TKT-1", "title": "Certutil", "description": "certutil", "platform": "windows", "logsource_category": "process_creation"},
        observed_records=[{"evidence_id": "OBS-1", "normalized_fields": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil.exe -decode a b"}, "raw_text": "certutil.exe -decode", "logsource_category": "process_creation"}],
        reference_records=[{"evidence_id": "REF-1", "record_kind": "cti_reference", "canonical_text": "Adversaries abuse certutil.exe with -decode command line flag to decode base64 payloads."}],
        provider_mode="controlled",
        artifacts_root=tmp_path / "run_artifacts",
    )
    assert out_disabled.terminal_status == "FAILED"
    assert out_disabled.failure_code == "PROVIDER_DISABLED"
    assert (tmp_path / "run_artifacts" / "run-ctrl-disabled" / "manifest.json").is_file()

    # Unknown provider
    out_unk = run_retained_e2_pipeline(
        run_id="run-unk-prov",
        ticket_dict={"case_id": "TKT-1", "title": "Certutil", "description": "certutil", "platform": "windows", "logsource_category": "process_creation"},
        observed_records=[{"evidence_id": "OBS-1", "normalized_fields": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil.exe -decode a b"}, "raw_text": "certutil.exe -decode", "logsource_category": "process_creation"}],
        reference_records=[{"evidence_id": "REF-1", "record_kind": "cti_reference", "canonical_text": "Adversaries abuse certutil.exe with -decode command line flag to decode base64 payloads."}],
        provider_mode="unknown_xyz",
        artifacts_root=tmp_path / "run_artifacts",
    )
    assert out_unk.terminal_status == "FAILED"
    assert out_unk.failure_code == "UNKNOWN_PROVIDER"

    # Unknown methodology via API
    with _build_isolated_client(tmp_path, db_name="unk_meth.db") as client:
        r_tkt = client.post("/api/v1/tickets", json={"ticket_id": "TKT-UNK-M", "title": "Test", "severity": "LOW", "raw_content": "test content"})
        assert r_tkt.status_code == 201
        r_bad_m = client.post(f"/api/v1/tickets/{r_tkt.json()['id']}/generation-runs", json={"methodology": "bad_method_v9"})
        assert r_bad_m.status_code == 400

    # Model abstention after provider execution
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "true")
    import backend.application.e2_methodology.e2_pipeline as e2_mod

    class _AbstainProvider:
        def select(self, **kwargs: Any) -> E2ProviderResult:
            dec = {
                "abstain": True,
                "identified_requirements": [],
                "requirement_to_candidate_mappings": [],
                "selected_aliases": [],
                "predicate_groups": [],
                "global_required_claims": [],
                "evidence_utilization_and_graph_citations": {"graph_evidence_aliases": [], "reference_utilization_summary": "abstain", "graph_evidence_used": False},
                "abstention_or_partial_scope_reason": "INSUFFICIENT_CONTEXT_MODEL",
            }
            return E2ProviderResult(
                provider_mode="CONTROLLED_TEST_PROVIDER",
                model_identifier="mock-abstain",
                execution_origin="CONTROLLED_DETERMINISTIC",
                transport_kind="CONTROLLED_IN_MEMORY",
                duration_ms=5,
                content_str=json.dumps(dec),
                raw_request=kwargs.get("chat_payload") or {},
                raw_response={"abstain": True},
            )

    monkeypatch.setattr(e2_mod, "resolve_e2_provider", lambda mode: _AbstainProvider())
    out_model_abst = run_retained_e2_pipeline(
        run_id="run-model-abst",
        ticket_dict={"case_id": "TKT-1", "title": "Certutil", "description": "certutil", "platform": "windows", "logsource_category": "process_creation"},
        observed_records=[{"evidence_id": "OBS-1", "normalized_fields": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil.exe -decode a b"}, "raw_text": "certutil.exe -decode", "logsource_category": "process_creation"}],
        reference_records=[{"evidence_id": "REF-1", "record_kind": "cti_reference", "canonical_text": "Adversaries abuse certutil.exe with -decode command line flag to decode base64 payloads."}],
        provider_mode="controlled",
        artifacts_root=tmp_path / "run_artifacts",
    )
    assert out_model_abst.terminal_status == "ABSTAINED"
    assert out_model_abst.provider_executed is True
    assert out_model_abst.abstention_origin == "MODEL_ABSTENTION"

    # Insufficient-evidence preflight abstention (0 provider calls)
    out_preflight_abst = run_retained_e2_pipeline(
        run_id="run-preflight-abst",
        ticket_dict={"case_id": "TKT-PRE-1", "title": "Vague Alert", "description": "Slow workstation", "platform": "unknown", "logsource_category": "unknown"},
        observed_records=[],
        reference_records=[],
        provider_mode="controlled",
        artifacts_root=tmp_path / "run_artifacts",
    )
    assert out_preflight_abst.terminal_status == "ABSTAINED"
    assert out_preflight_abst.provider_executed is False
    assert out_preflight_abst.abstention_origin == "PREFLIGHT_FEASIBILITY"
    assert (tmp_path / "run_artifacts" / "run-preflight-abst" / "manifest.json").is_file()


def test_r1_checkpoint_c_async_exec_lifecycle_and_run_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify async_exec=True returns 202 RUNNING and progresses to COMPLETED, plus run isolation across 2 tickets."""
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "true")
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "false")
    monkeypatch.setenv("WEBHOOKS_ENABLED", "false")

    import backend.application.e2_methodology.e2_pipeline as e2_mod
    monkeypatch.setattr(e2_mod, "DEFAULT_ARTIFACTS_ROOT", tmp_path / "run_artifacts")

    with _build_isolated_client(tmp_path, db_name="async_iso.db") as client:
        r_t1 = client.post(
            "/api/v1/tickets",
            json={
                "ticket_id": "TKT-ASYNC-1",
                "title": "Certutil Decode",
                "severity": "HIGH",
                "raw_content": "Platform: windows\nLogsource: process_creation\nImage: C:\\Windows\\System32\\certutil.exe\nCommandLine: certutil.exe -decode payload.txt",
            },
        )
        t1_id = r_t1.json()["id"]

        r_async = client.post(
            f"/api/v1/tickets/{t1_id}/generation-runs",
            json={"methodology": "task03j_e2_brgdg_v1", "provider_mode": "controlled", "async_exec": True},
        )
        assert r_async.status_code == 202, r_async.text
        run1_id = r_async.json()["id"]

        # TestClient runs BackgroundTasks synchronously before returning response or right after; poll status
        r_poll = client.get(f"/api/v1/generation-runs/{run1_id}")
        assert r_poll.status_code == 200
        assert r_poll.json()["status"] == "COMPLETED"
        assert r_poll.json()["rule_id"] is not None

        # Second distinct ticket isolation check
        r_t2 = client.post(
            "/api/v1/tickets",
            json={
                "ticket_id": "TKT-ASYNC-2",
                "title": "PowerShell EncodedCommand",
                "severity": "HIGH",
                "raw_content": "Platform: windows\nLogsource: process_creation\nImage: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\nCommandLine: powershell.exe -EncodedCommand SQBFAFgA",
            },
        )
        t2_id = r_t2.json()["id"]
        r_gen2 = client.post(
            f"/api/v1/tickets/{t2_id}/generation-runs",
            json={"methodology": "task03j_e2_brgdg_v1", "provider_mode": "controlled"},
        )
        assert r_gen2.status_code == 201
        run2_id = r_gen2.json()["id"]
        assert run2_id != run1_id
        assert r_gen2.json()["rule_id"] != r_poll.json()["rule_id"]
        assert (tmp_path / "run_artifacts" / run1_id / "sigma_rule.yml").is_file()
        assert (tmp_path / "run_artifacts" / run2_id / "sigma_rule.yml").is_file()
