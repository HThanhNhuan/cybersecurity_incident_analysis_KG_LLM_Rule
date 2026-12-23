"""AW09-WP02A.4-B2-PREFLIGHT-R1 Focused Runner & Provenance Tests (Items 1-10)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import socket
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import httpx
import openai
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.api.dependencies import get_db
from backend.api.main import app
from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.detection_spec.groq_provider import GroqProvider
from backend.detection_spec.provider_telemetry import ProviderExecutionTelemetry
from backend.persistence.database import Base
from backend.persistence.models import SecurityTicketRecord

RUNNER_PATH = (
    Path(__file__).resolve().parents[2]
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r1/run_wp02a4_b2_pilot_r1.py"
)


def _load_pilot_runner():
    spec = importlib.util.spec_from_file_location("run_wp02a4_b2_pilot_r1", RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _valid_draft_json() -> str:
    return json.dumps(
        {
            "title": "Controlled Process Rule",
            "detection_objective": "Detect powershell.exe execution.",
            "attack_techniques": [],
            "log_source": {
                "category": "process_creation",
                "product": "windows",
                "service": None,
                "dataset": None,
                "source_evidence_ids": [],
            },
            "required_fields": ["Image", "CommandLine"],
            "selection_conditions": [
                {
                    "selection_id": "sel_1",
                    "field": "Image",
                    "operator": "contains",
                    "value": "powershell.exe",
                    "evidence_ids": [],
                    "rationale": "Grounded.",
                }
            ],
            "filters": [],
            "condition": "sel_1",
            "rationale": "Runner test.",
            "evidence_ids": [],
            "model_confidence": 0.9,
            "limitations": [],
        }
    )


def test_b2_f01_f03_f04_f05_runner_n01_first_abort_on_fatal_dto_and_unique_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    runner = _load_pilot_runner()
    staging_root = tmp_path / "pilot_runs"

    # 1. Authentication failure converted into a failed DTO on P01 after N01 passes with 0 dispatches
    def _auth_fail_factory(pilot_ctx, case):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
        mock_sdk.chat.completions.create.side_effect = openai.AuthenticationError(
            "Invalid API key gsk_real_secret_000000", response=httpx.Response(401, request=req), body=None
        )
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
            pilot_context=pilot_ctx,
        )

    out_json = tmp_path / "auth_abort.json"
    summary = runner.run_pilot_cases(
        staging_root=staging_root,
        out_path=out_json,
        provider_factory=_auth_fail_factory,
        allow_live_groq_network=False,
    )
    assert out_json.exists()
    assert summary["protected_manifest_ok"] is True
    assert summary["outcomes"][0]["slot"] == "N01"
    assert summary["outcomes"][0]["budget_delta"]["total"] == 0
    assert summary["outcomes"][1]["slot"] == "P01"
    assert "FATAL_PROVIDER_CONDITION" in str(summary["aborted_reason"])
    assert all(o["status"] == "SKIPPED_AFTER_ABORT" for o in summary["outcomes"][2:])

    # 2. Unique staging & no-overwrite check
    with pytest.raises(FileExistsError):
        runner._snapshot_sqlite_db(runner.REPO_ROOT / "data/app.db", Path(summary["staging_db"]))


def test_b2_f01_unsupported_model_or_bad_request_and_unverified_provenance_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    runner = _load_pilot_runner()

    # BadRequest (unsupported structured-output mode / model) aborts subsequent cases
    def _bad_req_factory(pilot_ctx, case):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
        mock_sdk.chat.completions.create.side_effect = openai.BadRequestError(
            "Unsupported mode", response=httpx.Response(400, request=req), body=None
        )
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
            pilot_context=pilot_ctx,
        )

    summary_bad = runner.run_pilot_cases(
        staging_root=tmp_path / "runs_bad",
        out_path=tmp_path / "bad_req.json",
        provider_factory=_bad_req_factory,
        allow_live_groq_network=False,
    )
    assert "FATAL_PROVIDER_CONDITION" in str(summary_bad["aborted_reason"])
    assert all(o["status"] == "SKIPPED_AFTER_ABORT" for o in summary_bad["outcomes"][2:])

    # Mocked response returning valid JSON (external_execution_verified=False) must abort P01 as UNVERIFIED_EXTERNAL_PROVENANCE
    def _unverified_factory(pilot_ctx, case):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        mock_sdk.chat.completions.create.return_value = SimpleNamespace(
            id="chatcmpl-mock",
            model="openai/gpt-oss-20b",
            choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json()))],
        )
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
            pilot_context=pilot_ctx,
        )

    summary_unv = runner.run_pilot_cases(
        staging_root=tmp_path / "runs_unv",
        out_path=tmp_path / "unv.json",
        provider_factory=_unverified_factory,
        allow_live_groq_network=False,
    )
    assert summary_unv["aborted_reason"] == "UNVERIFIED_EXTERNAL_PROVENANCE:P01"
    assert all(o["status"] == "SKIPPED_AFTER_ABORT" for o in summary_unv["outcomes"][2:])


def test_b2_f06_active_write_protection_and_unexpected_network_rejection() -> None:
    runner = _load_pilot_runner()
    with runner.active_isolation_guards(allow_groq_https=False) as events:
        with pytest.raises(runner.PilotIsolationViolationError):
            with open(runner.REPO_ROOT / "data/app.db", "ab"):
                pass
        with pytest.raises(runner.PilotIsolationViolationError):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.connect(("93.184.216.34", 443))
            finally:
                s.close()
    assert len(events["blocked_writes"]) == 1
    assert len(events["blocked_network"]) == 1


def test_b2_f02_effective_kg_flat_mode_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    monkeypatch.setenv("LLM_EXECUTION_POLICY", "auto")
    runner = _load_pilot_runner()
    run_dir, staging_db, _ = runner._create_unique_staging_dir(tmp_path / "kg_flat")
    engine = create_engine(f"sqlite:///{staging_db.as_posix()}", connect_args={"check_same_thread": False})
    db = sessionmaker(bind=engine)()
    try:
        ResearchRuntimeFactory.reset_cache()
        runtime = ResearchRuntimeFactory.get_research_runtime(runner.REPO_ROOT)
        tk = db.query(SecurityTicketRecord).filter_by(ticket_id="TICKET-LIVE-E2E-005").first()
        assert tk is not None

        def _make_prov():
            mock_sdk = MagicMock(spec=openai.OpenAI)
            mock_sdk.max_retries = 0
            mock_sdk.chat.completions.create.return_value = SimpleNamespace(
                id="chatcmpl-kg",
                model="openai/gpt-oss-20b",
                choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json()))],
            )
            return GroqProvider(
                model="openai/gpt-oss-20b",
                api_key="gsk_test_1234567890",
                live_enabled=True,
                structured_output_mode="json_object",
                client=mock_sdk,
            )

        from backend.persistence.models import EvidenceSnapshotRecord, GenerationRunRecord

        dto_kg, _ = GenerationWorkflowService(
            session=db,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=_make_prov(),
        ).run_generation(tk.id, mode="LIVE_GENERATION", logical_rule_id="LR-KG-TEST")
        rec_kg = db.query(GenerationRunRecord).filter_by(id=dto_kg.id).first()
        snap_kg = db.query(EvidenceSnapshotRecord).filter_by(generation_run_id=dto_kg.id).first()
        assert rec_kg.generation_architecture == "KG_ASSISTED"
        assert snap_kg.summary_json["kg_mode"] == "EXECUTED"

        dto_flat, _ = GenerationWorkflowService(
            session=db,
            retriever=runtime.retriever,
            graph_service=None,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=_make_prov(),
        ).run_generation(tk.id, mode="LIVE_GENERATION", logical_rule_id="LR-FLAT-TEST")
        rec_flat = db.query(GenerationRunRecord).filter_by(id=dto_flat.id).first()
        snap_flat = db.query(EvidenceSnapshotRecord).filter_by(generation_run_id=dto_flat.id).first()
        assert rec_flat.generation_architecture == "FLAT_RETRIEVAL_NO_KG"
        assert snap_flat.summary_json["kg_mode"] == "NOT_AVAILABLE_FLAT_RETRIEVAL"
        assert snap_flat.summary_json["selected_graph_triples_count"] == 0
    finally:
        db.close()
        engine.dispose()


def test_b2_f07_explicit_groq_correlation_and_actual_api_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Explicit invocation_correlated=True required for Groq (None or False fails closed)
    base_tel = dict(
        invocation_id="inv-groq-1",
        provider_class="GroqProvider",
        provider_vendor="groq",
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        provider_trusted_external=True,
        execution_origin="ACTUAL_EXTERNAL_TRANSPORT",
        endpoint_classification="OFFICIAL_VENDOR_ENDPOINT",
        effective_transport_mode="DIRECT_VENDOR_TLS",
        scientific_eligibility="ELIGIBLE_EXTERNAL_VERIFIED",
        requested_model="openai/gpt-oss-20b",
        runtime_model="openai/gpt-oss-20b",
        execution_status="SUCCEEDED",
        external_execution_verified=True,
        request_fingerprint_sha256="abc",
        actual_external_dispatch_count=1,
        external_response_count=1,
        started_at_utc="2026-01-01T00:00:00Z",
        completed_at_utc="2026-01-01T00:00:01Z",
    )
    tel_none = ProviderExecutionTelemetry(**base_tel, invocation_correlated=None)
    assert tel_none.external_execution_verified is False

    tel_true = ProviderExecutionTelemetry(**base_tel, invocation_correlated=True)
    assert tel_true.external_execution_verified is True

    # Historical Gemini record without invocation_correlated preserves compatibility
    gem_tel = ProviderExecutionTelemetry(
        **{**base_tel, "provider_class": "GeminiProvider", "provider_vendor": "gemini", "invocation_correlated": None}
    )
    assert gem_tel.external_execution_verified is True

    # 2. Actual FastAPI GET /api/v1/generation-runs/{run_id} & /research-trace projection
    monkeypatch.setenv("LLM_EXECUTION_POLICY", "auto")
    monkeypatch.setenv("GROQ_LIVE_ENABLED", "true")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-20b")

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine)
    db: Session = SessionLocal()

    def _override_db():
        try:
            yield db
        finally:
            pass

    app.dependency_overrides[get_db] = _override_db
    try:
        ResearchRuntimeFactory.reset_cache()
        runtime = ResearchRuntimeFactory.get_research_runtime(ResearchRuntimeFactory.resolve_repo_root())
        raw_text = 'Process creation: image=powershell.exe command_line="powershell.exe -NoP -Enc SQBFAFgA"'
        tk = SecurityTicketRecord(
            id="tk-api-proj",
            ticket_id="TICKET-API-PROJ",
            title="API Projection Check",
            severity="high",
            status="INGESTED",
            raw_content=raw_text,
            raw_hash=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
            observables=[],
            quality_gate_result={},
        )
        db.add(tk)
        db.commit()

        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        mock_sdk.chat.completions.create.return_value = SimpleNamespace(
            id="chatcmpl-api",
            model="openai/gpt-oss-20b",
            choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json()))],
        )
        prov = GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
        )
        dto, _ = GenerationWorkflowService(
            session=db,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=prov,
        ).run_generation(tk.id, mode="LIVE_GENERATION", logical_rule_id="LR-API-PROJ")

        client = TestClient(app)
        resp_run = client.get(f"/api/v1/generation-runs/{dto.id}")
        assert resp_run.status_code == 200
        run_json = resp_run.json()
        assert run_json["id"] == dto.id
        assert any(
            isinstance((s.get("step_metadata") or {}).get("provider_telemetry"), dict)
            for s in (run_json.get("steps") or [])
        )
    finally:
        app.dependency_overrides.pop(get_db, None)
        db.close()
        engine.dispose()
