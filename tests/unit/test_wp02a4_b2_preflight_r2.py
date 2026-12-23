"""AW09-WP02A.4-B2-PREFLIGHT-R2 Focused Offline Safety & Scientific Contract Tests."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import socket
import sqlite3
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
from backend.detection_spec.provider_telemetry import (
    ProviderExecutionTelemetry,
    normalize_external_execution_verified,
)
from backend.persistence.database import Base
from backend.persistence.models import SecurityTicketRecord

REPO_ROOT = Path(__file__).resolve().parents[2]
R2_DIR = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2"
RUNNER_PATH = R2_DIR / "run_wp02a4_b2_pilot_r2.py"
MANIFEST_PATH = R2_DIR / "wp02a4_b2_pilot_manifest_r2.json"

AUTHORITATIVE_TICKET_ID = "TICKET-LIVE-E2E-005"
AUTHORITATIVE_TICKET_UUID = "09fa08ae-f267-47fe-a9b5-ecf5e6c1e3cc"
AUTHORITATIVE_TICKET_HASH = "990a16bb73a505606a030ca08edfaa95c6d162bc41ad8cc379aed8a454bee23c"


def _load_r2_runner():
    spec = importlib.util.spec_from_file_location("run_wp02a4_b2_pilot_r2", RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _valid_draft_json(title: str = "Controlled Process Rule") -> str:
    return json.dumps(
        {
            "title": title,
            "detection_objective": "Detect powershell.exe -nop -w hidden execution.",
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
            "rationale": "R2 offline contract test.",
            "evidence_ids": [],
            "model_confidence": 0.9,
            "limitations": [],
        }
    )


def _invalid_draft_json() -> str:
    return json.dumps(
        {
            "title": "Incomplete Draft",
            "detection_objective": "Missing selection conditions to force repair.",
            "attack_techniques": [],
            "log_source": {
                "category": "process_creation",
                "product": "windows",
                "service": None,
                "dataset": None,
                "source_evidence_ids": [],
            },
            "required_fields": [],
            "selection_conditions": [],
            "filters": [],
            "condition": "",
            "rationale": "Force repair.",
            "evidence_ids": [],
            "model_confidence": 0.4,
            "limitations": [],
        }
    )


def test_r1_f01_authoritative_ticket_resolution_and_hash_enforcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    cases_by_slot = {c["slot"]: c for c in manifest["pilot_cases"]}
    assert cases_by_slot["P01"]["source_ticket_id"] == AUTHORITATIVE_TICKET_ID
    assert cases_by_slot["P01"]["source_ticket_uuid"] == AUTHORITATIVE_TICKET_UUID
    assert cases_by_slot["P01"]["authoritative_raw_hash"] == AUTHORITATIVE_TICKET_HASH
    assert cases_by_slot["P05"]["source_ticket_id"] == AUTHORITATIVE_TICKET_ID
    assert cases_by_slot["P05"]["source_ticket_uuid"] == AUTHORITATIVE_TICKET_UUID
    assert cases_by_slot["P05"]["authoritative_raw_hash"] == AUTHORITATIVE_TICKET_HASH
    assert cases_by_slot["N01"]["source_ticket_id"] == "PILOT-B2-N01-NEG"

    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    runner = _load_r2_runner()
    preflight_out = tmp_path / "preflight_r2.json"
    rc = runner.run_preflight_only(tmp_path / "stage_pre", out_path=preflight_out)
    assert rc == 0
    pre_payload = json.loads(preflight_out.read_text(encoding="utf-8"))
    assert pre_payload["mode"] == "preflight_only"
    assert pre_payload["external_llm_calls_executed"] == 0
    assert pre_payload["protected_manifest_ok"] is True

    # Tampered manifest hash must abort before any provider dispatch
    tampered_manifest = tmp_path / "tampered_manifest.json"
    bad_manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    bad_manifest["pilot_cases"][1]["authoritative_raw_hash"] = "0" * 64
    tampered_manifest.write_text(json.dumps(bad_manifest), encoding="utf-8")

    sdk_calls = {"count": 0}

    def _counting_factory(pilot_ctx, case):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0

        def _count_create(*args, **kwargs):
            sdk_calls["count"] += 1
            return SimpleNamespace(
                id="chatcmpl-tamper",
                model="openai/gpt-oss-20b",
                choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json()))],
            )

        mock_sdk.chat.completions.create.side_effect = _count_create
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
            pilot_context=pilot_ctx,
        )

    monkeypatch.setattr(runner, "MANIFEST_PATH", tampered_manifest)
    out_tampered = tmp_path / "tampered_out.json"
    result = runner.run_pilot_cases(
        staging_root=tmp_path / "stage_tamper",
        out_path=out_tampered,
        provider_factory=_counting_factory,
        allow_live_groq_network=False,
    )
    assert result["aborted_reason"] is not None
    assert "raw_hash mismatch" in result["aborted_reason"]
    assert sdk_calls["count"] == 0


def test_r1_f02_scientific_kg_treatment_contrast_and_flat_cleanliness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    runner = _load_r2_runner()
    local_manifest = tmp_path / "manifest_auto.json"
    m_data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    m_data["locked_configuration"]["LLM_EXECUTION_POLICY"] = "auto"
    local_manifest.write_text(json.dumps(m_data), encoding="utf-8")
    monkeypatch.setattr(runner, "MANIFEST_PATH", local_manifest)

    orig_check = runner._check_invocation_fatal
    monkeypatch.setattr(
        runner,
        "_check_invocation_fatal",
        lambda inv, *, expect_verified=True: orig_check(inv, expect_verified=False),
    )

    def _ok_factory(pilot_ctx, case):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        mock_sdk.chat.completions.create.return_value = SimpleNamespace(
            id=f"chatcmpl-{case['slot']}",
            model="openai/gpt-oss-20b",
            choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json(f"Rule {case['slot']}")))],
        )
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
            pilot_context=pilot_ctx,
        )

    out_path = tmp_path / "pilot_contrast.json"
    res = runner.run_pilot_cases(
        staging_root=tmp_path / "stage_contrast",
        out_path=out_path,
        provider_factory=_ok_factory,
        allow_live_groq_network=False,
    )
    assert res["aborted_reason"] is None
    by_slot = {o["slot"]: o for o in res["outcomes"]}
    assert by_slot["N01"]["dto_error_code"] == "APPLICATION_INTEGRATION_BLOCKER"
    assert by_slot["P01"]["generation_run_id"] is not None
    assert by_slot["P05"]["generation_run_id"] is not None

    # P05 flat arm must have zero KG leakage and clean lineage
    p05_lin = by_slot["P05"]["evidence_lineage"]
    assert p05_lin["selected_graph_triples_count"] == 0
    assert p05_lin["serialized_kg_verified"] is False
    assert p05_lin["prompt_exposure_status"] == "VERIFIED"
    assert res["treatment_contrast"]["p05_flat_clean"] is True
    assert res["treatment_contrast"]["p01_ticket_hash"] == AUTHORITATIVE_TICKET_HASH
    assert res["treatment_contrast"]["p05_ticket_hash"] == AUTHORITATIVE_TICKET_HASH

    # Verify contrast reflects actual serialized KG verification rather than config alone
    p01_lin = by_slot["P01"]["evidence_lineage"]
    for key in ("discovered", "selected", "included", "serialized_kg_verified", "cited", "verified"):
        assert key in p01_lin
        assert key in p05_lin
    assert by_slot["P01"]["primary_prompt_exposure"]["status"] == "VERIFIED"
    if by_slot["P01"]["primary_prompt_exposure"]["serialized_kg_verified"] is True:
        assert res["treatment_contrast"]["p01_kg_exposure_verified"] is True
        assert res["treatment_contrast"]["verified_exposure_contrast"] == "VERIFIED_EXPOSURE_CONTRAST"
    else:
        assert res["treatment_contrast"]["p01_kg_exposure_verified"] is False
        assert res["treatment_contrast"]["verified_exposure_contrast"] == "NOT_ESTABLISHED"


def test_r1_f03_n01_zero_dispatch_guard_and_unexpected_dispatch_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from backend.detection_spec.groq_provider import GroqBudgetExceededError, SharedPilotBudgetGuard

    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    runner = _load_r2_runner()

    # 1. Case-scoped zero-dispatch guard blocks any primary/repair/retry dispatch attempt
    n01_guard = SharedPilotBudgetGuard(max_dispatches=1, max_primary=0, max_repair=0, max_retry=0)
    with pytest.raises(GroqBudgetExceededError):
        n01_guard.check_available(purpose="SPEC_DRAFT")

    # 2. If N01 triggers an unexpected dispatch or exception inside run_generation, runner aborts before P01..P05
    class _N01RogueProviderFactory:
        def __call__(self, pilot_ctx, case):
            mock_sdk = MagicMock(spec=openai.OpenAI)
            mock_sdk.max_retries = 0
            return GroqProvider(
                model="openai/gpt-oss-20b",
                api_key="gsk_test_1234567890",
                live_enabled=True,
                structured_output_mode="json_object",
                client=mock_sdk,
                pilot_context=pilot_ctx,
            )

    res_rogue = runner.run_pilot_cases(
        staging_root=tmp_path / "stage_n01_rogue",
        out_path=tmp_path / "n01_rogue.json",
        provider_factory=_N01RogueProviderFactory(),
        allow_live_groq_network=False,
    )
    by_slot = {o["slot"]: o for o in res_rogue["outcomes"]}
    assert by_slot["N01"]["dto_error_code"] == "APPLICATION_INTEGRATION_BLOCKER"
    assert by_slot["N01"]["budget_delta"]["total"] == 0
    assert res_rogue["aborted_reason"] == "UNVERIFIED_EXTERNAL_PROVENANCE"
    assert by_slot["P05"]["status"] == "SKIPPED_AFTER_ABORT"


def test_r1_f04_f05_primary_ok_repair_fatal_abort_and_compilation_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    runner = _load_r2_runner()
    local_manifest = tmp_path / "manifest_auto.json"
    m_data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    m_data["locked_configuration"]["LLM_EXECUTION_POLICY"] = "auto"
    local_manifest.write_text(json.dumps(m_data), encoding="utf-8")
    monkeypatch.setattr(runner, "MANIFEST_PATH", local_manifest)

    orig_check = runner._check_invocation_fatal
    monkeypatch.setattr(
        runner,
        "_check_invocation_fatal",
        lambda inv, *, expect_verified=True: orig_check(inv, expect_verified=False),
    )

    def _repair_auth_fail_factory(pilot_ctx, case):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
        if case["slot"] == "P02":
            mock_sdk.chat.completions.create.side_effect = [
                SimpleNamespace(
                    id="chatcmpl-primary-ok",
                    model="openai/gpt-oss-20b",
                    choices=[SimpleNamespace(message=SimpleNamespace(content=_invalid_draft_json()))],
                ),
                openai.AuthenticationError(
                    "Invalid key on repair",
                    response=httpx.Response(401, request=req),
                    body=None,
                ),
            ]
        else:
            mock_sdk.chat.completions.create.return_value = SimpleNamespace(
                id=f"chatcmpl-{case['slot']}",
                model="openai/gpt-oss-20b",
                choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json(f"Rule {case['slot']}")))],
            )
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
            pilot_context=pilot_ctx,
        )

    out_repair_abort = tmp_path / "repair_abort.json"
    res = runner.run_pilot_cases(
        staging_root=tmp_path / "stage_repair_abort",
        out_path=out_repair_abort,
        provider_factory=_repair_auth_fail_factory,
        allow_live_groq_network=False,
    )
    assert res["aborted_reason"] is not None
    assert "FATAL_PROVIDER_CONDITION" in res["aborted_reason"]
    by_slot = {o["slot"]: o for o in res["outcomes"]}
    assert by_slot["N01"]["dto_error_code"] == "APPLICATION_INTEGRATION_BLOCKER"
    assert by_slot["P02"]["primary_invocation"] is not None
    assert by_slot["P02"]["compilation_status"] in {"NOT_RECORDED", "FAILED", "SUCCEEDED"}
    assert by_slot["P03"]["status"] == "SKIPPED_AFTER_ABORT"
    assert by_slot["P05"]["status"] == "SKIPPED_AFTER_ABORT"

    # Also verify model mismatch aborts cleanly (use test-local manifest with auto policy so SPEC_DRAFTED records telemetry)
    local_manifest_mm = tmp_path / "manifest_auto_mm.json"
    m_data_mm = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    m_data_mm["locked_configuration"]["LLM_EXECUTION_POLICY"] = "auto"
    local_manifest_mm.write_text(json.dumps(m_data_mm), encoding="utf-8")
    monkeypatch.setattr(runner, "MANIFEST_PATH", local_manifest_mm)

    def _repair_mismatch_factory(pilot_ctx, case):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        if case["slot"] == "P01":
            mock_sdk.chat.completions.create.return_value = SimpleNamespace(
                id="chatcmpl-mismatch",
                model="llama-3.3-70b-versatile",
                choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json("Rule P01 mismatch")))],
            )
        else:
            mock_sdk.chat.completions.create.return_value = SimpleNamespace(
                id=f"chatcmpl-{case['slot']}",
                model="openai/gpt-oss-20b",
                choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json(f"Rule {case['slot']}")))],
            )
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
            pilot_context=pilot_ctx,
        )

    res_mm = runner.run_pilot_cases(
        staging_root=tmp_path / "stage_repair_mismatch",
        out_path=tmp_path / "repair_mismatch.json",
        provider_factory=_repair_mismatch_factory,
        allow_live_groq_network=False,
    )
    by_mm = {o["slot"]: o for o in res_mm["outcomes"]}
    assert by_mm["P01"]["primary_invocation"] is not None, by_mm["P01"]
    assert by_mm["P01"]["primary_invocation"]["model_mismatch"] is True, by_mm["P01"]["primary_invocation"]
    assert res_mm["aborted_reason"] == "RUNTIME_MODEL_MISMATCH"
    assert by_mm["P05"]["status"] == "SKIPPED_AFTER_ABORT"


def test_r1_f06_isolation_guards_block_syscalls_and_overlapping_staging(tmp_path: Path) -> None:
    runner = _load_r2_runner()
    staging_db = tmp_path / "staging.db"
    other_db = tmp_path / "other.db"
    protected_db = REPO_ROOT / "data/app.db"
    temp_target = tmp_path / "dummy.txt"
    temp_target.write_text("hello", encoding="utf-8")

    # Overlapping staging root must be rejected
    with pytest.raises(runner.PilotIsolationViolationError):
        runner.run_preflight_only(REPO_ROOT / "data", out_path=tmp_path / "bad_pre.json")

    with runner.active_isolation_guards(allow_groq_https=False, allowed_sqlite_db=staging_db):
        with pytest.raises(runner.PilotIsolationViolationError):
            os.open(str(protected_db), os.O_RDWR)

        with pytest.raises(runner.PilotIsolationViolationError):
            os.remove(str(protected_db))

        with pytest.raises(runner.PilotIsolationViolationError):
            os.unlink(str(protected_db))

        with pytest.raises(runner.PilotIsolationViolationError):
            protected_db.unlink()

        with pytest.raises(runner.PilotIsolationViolationError):
            os.rename(str(temp_target), str(protected_db))

        with pytest.raises(runner.PilotIsolationViolationError):
            os.replace(str(temp_target), str(protected_db))

        with pytest.raises(runner.PilotIsolationViolationError):
            temp_target.rename(protected_db)

        with pytest.raises(runner.PilotIsolationViolationError):
            temp_target.replace(protected_db)

        with pytest.raises(runner.PilotIsolationViolationError):
            shutil.copy(str(temp_target), str(protected_db))

        with pytest.raises(runner.PilotIsolationViolationError):
            shutil.copy2(str(temp_target), str(protected_db))

        with pytest.raises(runner.PilotIsolationViolationError):
            sqlite3.connect(str(protected_db))

        with pytest.raises(runner.PilotIsolationViolationError):
            sqlite3.connect(str(other_db))

        conn = sqlite3.connect(str(staging_db))
        conn.close()

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            with pytest.raises(runner.PilotIsolationViolationError):
                s.connect(("93.184.216.34", 443))
            with pytest.raises(runner.PilotIsolationViolationError):
                s.connect_ex(("93.184.216.34", 443))
        finally:
            s.close()

    with runner.active_isolation_guards(allow_groq_https=True, allowed_sqlite_db=staging_db):
        s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            with pytest.raises(runner.PilotIsolationViolationError):
                s2.connect_ex(("93.184.216.34", 80))
        finally:
            s2.close()


def test_r1_f07_provider_telemetry_strict_normalization_and_api_projection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    valid_groq_tel = {
        "provider_vendor": "groq",
        "provider_mode": "EXTERNAL_LIVE_PROVIDER",
        "provider_trusted_external": True,
        "execution_origin": "ACTUAL_EXTERNAL_TRANSPORT",
        "endpoint_classification": "OFFICIAL_VENDOR_ENDPOINT",
        "effective_transport_mode": "DIRECT_VENDOR_TLS",
        "execution_status": "SUCCEEDED",
        "actual_external_dispatch_count": 1,
        "external_response_count": 1,
        "invocation_correlated": True,
        "proxy_detected": False,
        "custom_mount_detected": False,
        "redirects_enabled": False,
        "tls_verify_enabled": True,
        "model_mismatch": False,
    }
    assert normalize_external_execution_verified(True, telemetry=valid_groq_tel) is True
    assert normalize_external_execution_verified(False, telemetry=valid_groq_tel) is False
    assert normalize_external_execution_verified(None, telemetry=valid_groq_tel) is None
    assert normalize_external_execution_verified(True, present=False, telemetry=valid_groq_tel) is None

    for bad_val in ("true", 1, 0, "1", []):
        assert normalize_external_execution_verified(bad_val, telemetry=valid_groq_tel) is False

    for override in (
        {"effective_transport_mode": "PROXY_TUNNEL", "proxy_detected": True},
        {"invocation_correlated": False},
        {"custom_mount_detected": True},
        {"redirects_enabled": True},
        {"tls_verify_enabled": False},
    ):
        assert normalize_external_execution_verified(True, telemetry={**valid_groq_tel, **override}) is False

    # Contradictory model invariant: unverified external execution cannot retain ELIGIBLE_EXTERNAL_VERIFIED
    base_tel = dict(
        invocation_id="inv-r2-1",
        provider_class="GroqProvider",
        provider_vendor="groq",
        provider_mode="EXTERNAL_LIVE_PROVIDER",
        provider_trusted_external=True,
        execution_origin="ACTUAL_EXTERNAL_TRANSPORT",
        endpoint_classification="OFFICIAL_VENDOR_ENDPOINT",
        effective_transport_mode="DIRECT_VENDOR_TLS",
        scientific_eligibility="ELIGIBLE_EXTERNAL_VERIFIED",
        scientific_cohort_eligible=True,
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
    tel_bad = ProviderExecutionTelemetry(**base_tel, invocation_correlated=False)
    assert tel_bad.external_execution_verified is False
    assert tel_bad.scientific_eligibility != "ELIGIBLE_EXTERNAL_VERIFIED"
    assert tel_bad.scientific_cohort_eligible is False

    # Model mismatch forces scientific_cohort_eligible=False
    tel_mm = ProviderExecutionTelemetry(
        **{**base_tel, "runtime_model": "llama-3.3-70b-versatile", "model_mismatch": True},
        invocation_correlated=True,
    )
    assert tel_mm.model_mismatch is True
    assert tel_mm.scientific_cohort_eligible is False

    # Historical Gemini record without invocation_correlated preserves compatibility
    gem_tel = ProviderExecutionTelemetry(
        **{**base_tel, "provider_class": "GeminiProvider", "provider_vendor": "gemini", "invocation_correlated": None}
    )
    assert gem_tel.external_execution_verified is True

    # 2. FastAPI GET /api/v1/generation-runs/{run_id} & /research-trace projection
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
        raw_text = "process_creation telemetry alert: Host executed powershell.exe with -nop -w hidden flags."
        tk = SecurityTicketRecord(
            id="tk-r2-api-proj",
            ticket_id="TICKET-R2-API-PROJ",
            title="R2 API Projection Check",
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
            id="chatcmpl-r2-api",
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
        ).run_generation(tk.id, mode="LIVE_GENERATION", logical_rule_id="LR-R2-API-PROJ")

        client = TestClient(app)
        resp_run = client.get(f"/api/v1/generation-runs/{dto.id}")
        assert resp_run.status_code == 200
        run_json = resp_run.json()
        assert run_json["id"] == dto.id
        assert any(
            isinstance((s.get("step_metadata") or {}).get("provider_telemetry"), dict)
            for s in (run_json.get("steps") or [])
        )

        resp_trace = client.get(f"/api/v1/generation-runs/{dto.id}/research-trace")
        assert resp_trace.status_code == 200
        trace_json = resp_trace.json()
        assert trace_json["generation_run_id"] == dto.id
    finally:
        app.dependency_overrides.pop(get_db, None)
        db.close()
        engine.dispose()


def _schema_valid_needs_revision_file_draft() -> str:
    """Schema-valid DetectionSpec that fails C4_EVIDENCE_SET_UNION_INVARIANT -> NEEDS_REVISION."""
    return json.dumps(
        {
            "title": "File Creation Rule",
            "detection_objective": "Detect payload.dll file creation by rundll32.exe.",
            "attack_techniques": [],
            "log_source": {
                "category": "file_event",
                "product": "windows",
                "service": None,
                "dataset": None,
                "source_evidence_ids": [],
            },
            "required_fields": ["TargetFilename", "Image"],
            "selection_conditions": [
                {
                    "selection_id": "sel_1",
                    "field": "TargetFilename",
                    "operator": "contains",
                    "value": "payload.dll",
                    "evidence_ids": [],
                    "rationale": "Grounded file drop.",
                }
            ],
            "filters": [],
            "condition": "sel_1",
            "rationale": "Primary draft intentionally triggers NEEDS_REVISION via missing evidence citations.",
            "evidence_ids": [],
            "model_confidence": 0.85,
            "limitations": [],
        }
    )


def test_r3_repair_invocation_grounding_failure_and_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Close R3 repair gap: schema-valid primary -> NEEDS_REVISION -> 1 repair -> fatal/mismatch abort."""
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    runner = _load_r2_runner()
    local_manifest = tmp_path / "manifest_r3_repair.json"
    m_data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    m_data["locked_configuration"]["LLM_EXECUTION_POLICY"] = "auto"
    local_manifest.write_text(json.dumps(m_data), encoding="utf-8")
    monkeypatch.setattr(runner, "MANIFEST_PATH", local_manifest)

    orig_check = runner._check_invocation_fatal
    monkeypatch.setattr(
        runner,
        "_check_invocation_fatal",
        lambda inv, *, expect_verified=True: orig_check(inv, expect_verified=False),
    )

    # 1. Primary schema-valid draft triggers NEEDS_REVISION -> repair raises AuthenticationError -> abort
    sdk_calls_auth: dict[str, int] = {}

    def _repair_auth_factory(pilot_ctx, case):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
        slot = case["slot"]
        sdk_calls_auth[slot] = 0

        def _counting_auth(*args, **kwargs):
            sdk_calls_auth[slot] += 1
            if slot == "P02":
                if sdk_calls_auth[slot] == 1:
                    return SimpleNamespace(
                        id="chatcmpl-p02-primary",
                        model="openai/gpt-oss-20b",
                        choices=[SimpleNamespace(message=SimpleNamespace(content=_schema_valid_needs_revision_file_draft()))],
                    )
                raise openai.AuthenticationError(
                    "Invalid key during repair",
                    response=httpx.Response(401, request=req),
                    body=None,
                )
            return SimpleNamespace(
                id=f"chatcmpl-{slot}",
                model="openai/gpt-oss-20b",
                choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json(f"Rule {slot}")))],
            )

        mock_sdk.chat.completions.create.side_effect = _counting_auth
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
            pilot_context=pilot_ctx,
        )

    res_auth = runner.run_pilot_cases(
        staging_root=tmp_path / "stage_r3_repair_auth",
        out_path=tmp_path / "r3_repair_auth.json",
        provider_factory=_repair_auth_factory,
        allow_live_groq_network=False,
    )
    assert res_auth["aborted_reason"] == "FATAL_PROVIDER_CONDITION:GROQ_AUTHENTICATION_FAILED"
    by_auth = {o["slot"]: o for o in res_auth["outcomes"]}
    p02_auth = by_auth["P02"]
    assert sdk_calls_auth["P01"] == 1
    assert sdk_calls_auth["P02"] == 2
    assert sdk_calls_auth.get("P03", 0) == 0
    assert sdk_calls_auth.get("P04", 0) == 0
    assert sdk_calls_auth.get("P05", 0) == 0
    assert p02_auth["original_validation_status"] == "NEEDS_REVISION"
    assert p02_auth["primary_invocation"] is not None
    assert p02_auth["repair_invocation"] is not None
    assert p02_auth["primary_invocation"]["invocation_id"] != p02_auth["repair_invocation"]["invocation_id"]
    assert p02_auth["primary_invocation"]["invocation_purpose"] == "SPEC_DRAFT"
    assert p02_auth["repair_invocation"]["invocation_purpose"] in {"REPAIR_DRAFT", "SPEC_REPAIR"}
    assert p02_auth["primary_prompt_exposure"]["status"] == "VERIFIED"
    assert by_auth["P03"]["status"] == "SKIPPED_AFTER_ABORT"
    assert by_auth["P04"]["status"] == "SKIPPED_AFTER_ABORT"
    assert by_auth["P05"]["status"] == "SKIPPED_AFTER_ABORT"

    # 2. Primary schema-valid draft -> NEEDS_REVISION -> repair returns mismatched model -> RUNTIME_MODEL_MISMATCH
    sdk_calls_mm: dict[str, int] = {}

    def _repair_mm_factory(pilot_ctx, case):
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        slot = case["slot"]
        sdk_calls_mm[slot] = 0

        def _counting_mm(*args, **kwargs):
            sdk_calls_mm[slot] += 1
            if slot == "P02":
                if sdk_calls_mm[slot] == 1:
                    return SimpleNamespace(
                        id="chatcmpl-p02-primary-mm",
                        model="openai/gpt-oss-20b",
                        choices=[SimpleNamespace(message=SimpleNamespace(content=_schema_valid_needs_revision_file_draft()))],
                    )
                return SimpleNamespace(
                    id="chatcmpl-p02-repair-mm",
                    model="llama-3.3-70b-versatile",
                    choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json("Repaired P02")))],
                )
            return SimpleNamespace(
                id=f"chatcmpl-{slot}",
                model="openai/gpt-oss-20b",
                choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json(f"Rule {slot}")))],
            )

        mock_sdk.chat.completions.create.side_effect = _counting_mm
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            structured_output_mode="json_object",
            client=mock_sdk,
            pilot_context=pilot_ctx,
        )

    res_mm = runner.run_pilot_cases(
        staging_root=tmp_path / "stage_r3_repair_mm",
        out_path=tmp_path / "r3_repair_mm.json",
        provider_factory=_repair_mm_factory,
        allow_live_groq_network=False,
    )
    assert res_mm["aborted_reason"] == "RUNTIME_MODEL_MISMATCH"
    by_mm = {o["slot"]: o for o in res_mm["outcomes"]}
    p02_mm = by_mm["P02"]
    assert sdk_calls_mm["P01"] == 1
    assert sdk_calls_mm["P02"] == 2
    assert sdk_calls_mm.get("P03", 0) == 0
    assert sdk_calls_mm.get("P04", 0) == 0
    assert sdk_calls_mm.get("P05", 0) == 0
    assert p02_mm["original_validation_status"] == "NEEDS_REVISION"
    assert p02_mm["primary_invocation"] is not None
    assert p02_mm["repair_invocation"] is not None
    assert p02_mm["primary_invocation"]["invocation_id"] != p02_mm["repair_invocation"]["invocation_id"]
    assert p02_mm["repair_invocation"]["model_mismatch"] is True
    assert p02_mm["primary_prompt_exposure"]["status"] == "VERIFIED"
    assert p02_mm["repair_prompt_exposure"] is not None
    assert p02_mm["repair_prompt_exposure"]["status"] != "NOT_RECORDED"
    assert p02_mm["repair_prompt_exposure"]["serialized_kg_verified"] is False
    assert by_mm["P03"]["status"] == "SKIPPED_AFTER_ABORT"
    assert by_mm["P04"]["status"] == "SKIPPED_AFTER_ABORT"
    assert by_mm["P05"]["status"] == "SKIPPED_AFTER_ABORT"


def test_r3_runner_exposure_projection_states_and_negative_controls() -> None:
    """Verify runner exposure projection preserves missing/false/unverified/verified states without inference."""
    runner = _load_r2_runner()
    inv = {"invocation_id": "inv-1", "generation_run_id": "run-1"}

    # 1. Missing metadata -> NOT_RECORDED
    missing = runner._extract_single_prompt_exposure(None, invocation=inv, run_id="run-1", recorded_triple_count=2)
    assert missing["status"] == "MISSING"
    assert missing["serialized_kg_verified"] == "NOT_RECORDED"
    assert missing["kg_triples_injected_count"] == 2
    assert missing["invocation_bound"] is False

    # 2. Injected-but-unverified (kg_triples_injected_count > 0 with FAILED_CONTEXT_MISMATCH) -> False
    unverified = runner._extract_single_prompt_exposure(
        {
            "verification_status": "FAILED_CONTEXT_MISMATCH",
            "error_code": "PROMPT_CONTEXT_RECONCILIATION_MISMATCH",
            "kg_triples_injected_count": 3,
            "kg_prompt_injection_status": "KG_TRIPLES_INJECTED = 3",
            "serialized_ids_by_origin": {"KG_ONLY": ["EV-1"], "DUAL_ORIGIN": [], "FLAT_ONLY": []},
        },
        invocation=inv,
        run_id="run-1",
    )
    assert unverified["status"] == "FAILED_CONTEXT_MISMATCH"
    assert unverified["kg_triples_injected_count"] == 3
    assert unverified["serialized_kg_verified"] is False

    # 3. Invocation correlation mismatch -> False & invocation_bound=False
    inv_bad = runner._extract_single_prompt_exposure(
        {
            "verification_status": "FAILED_INVOCATION_MISMATCH",
            "error_code": "INVOCATION_CORRELATION_MISMATCH",
            "kg_triples_injected_count": 2,
        },
        invocation=inv,
        run_id="run-1",
    )
    assert inv_bad["invocation_bound"] is False
    assert inv_bad["serialized_kg_verified"] is False

    # 4. Run ID mismatch on invocation -> False & invocation_bound=False
    run_bad = runner._extract_single_prompt_exposure(
        {
            "verification_status": "VERIFIED",
            "error_code": None,
            "kg_triples_injected_count": 2,
            "serialized_ids_by_origin": {"KG_ONLY": ["EV-1"], "DUAL_ORIGIN": [], "FLAT_ONLY": []},
        },
        invocation={"invocation_id": "inv-1", "generation_run_id": "run-OTHER"},
        run_id="run-1",
    )
    assert run_bad["invocation_bound"] is False
    assert run_bad["serialized_kg_verified"] is False

    # 5. Flat verified prompt (0 KG triples, no KG_ONLY/DUAL_ORIGIN) -> status=VERIFIED, serialized_kg_verified=False
    flat_ok = runner._extract_single_prompt_exposure(
        {
            "verification_status": "VERIFIED",
            "error_code": None,
            "kg_triples_injected_count": 0,
            "serialized_ids_by_origin": {"KG_ONLY": [], "DUAL_ORIGIN": [], "FLAT_ONLY": ["EV-F1"]},
        },
        invocation=inv,
        run_id="run-1",
    )
    assert flat_ok["status"] == "VERIFIED"
    assert flat_ok["serialized_kg_verified"] is False

    # 6. Verified positive KG prompt -> serialized_kg_verified=True
    kg_ok = runner._extract_single_prompt_exposure(
        {
            "verification_status": "VERIFIED",
            "error_code": None,
            "kg_triples_injected_count": 2,
            "kg_prompt_injection_status": "KG_TRIPLES_INJECTED = 2",
            "serialized_ids_by_origin": {"KG_ONLY": ["EV-K1"], "DUAL_ORIGIN": [], "FLAT_ONLY": ["EV-F1"]},
        },
        invocation=inv,
        run_id="run-1",
    )
    assert kg_ok["status"] == "VERIFIED"
    assert kg_ok["invocation_bound"] is True
    assert kg_ok["serialized_kg_verified"] is True

    # 7. Strict invocation binding negative controls: missing/empty invocation, missing invocation_id, missing run_id
    verified_kg_pver = {
        "verification_status": "VERIFIED",
        "error_code": None,
        "kg_triples_injected_count": 2,
        "kg_prompt_injection_status": "KG_TRIPLES_INJECTED = 2",
        "serialized_ids_by_origin": {"KG_ONLY": ["EV-K1"], "DUAL_ORIGIN": [], "FLAT_ONLY": []},
    }
    for bad_inv, bad_run_id in (
        (None, "run-1"),
        ({}, "run-1"),
        ({"generation_run_id": "run-1"}, "run-1"),
        ({"invocation_id": "   ", "generation_run_id": "run-1"}, "run-1"),
        ({"invocation_id": "inv-1"}, "run-1"),
        ({"invocation_id": "inv-1", "generation_run_id": "  "}, "run-1"),
        ({"invocation_id": "inv-1", "generation_run_id": "run-1"}, None),
        ({"invocation_id": "inv-1", "generation_run_id": "run-1"}, "  "),
    ):
        res_bad_bind = runner._extract_single_prompt_exposure(
            verified_kg_pver,
            invocation=bad_inv,
            run_id=bad_run_id,
        )
        assert res_bad_bind["invocation_bound"] is False
        assert res_bad_bind["serialized_kg_verified"] is False

    # 8. Strict Flat cleanliness controls: verified zero leakage vs leakage vs missing/unverified lineage
    clean_snap = {"selected_evidence_ids_by_origin": {"flat": ["EV-F1"]}, "selected_graph_triples_count": 0}
    clean_exp = {
        "status": "VERIFIED",
        "error_code": None,
        "invocation_bound": True,
        "kg_triples_injected_count": 0,
        "serialized_ids_by_origin": {"FLAT_ONLY": ["EV-F1"], "KG_ONLY": [], "DUAL_ORIGIN": []},
    }
    assert runner._evaluate_flat_cleanliness(
        snap_sum=clean_snap,
        primary_exposure=clean_exp,
        effective_generation_architecture="FLAT_RETRIEVAL_NO_KG",
        effective_kg_mode="NOT_AVAILABLE_FLAT_RETRIEVAL",
    ) == (True, "VERIFIED_ZERO_KG_LEAKAGE", None)

    # Missing lineage cases must not produce clean Flat result
    for bad_snap, bad_exp in (
        (None, clean_exp),
        ({"selected_evidence_ids_by_origin": {"flat": ["EV-F1"]}}, clean_exp),
        ({"selected_evidence_ids_by_origin": {"flat": ["EV-F1"]}, "selected_graph_triples_count": True}, clean_exp),
        (clean_snap, {"status": "MISSING", "serialized_ids_by_origin": "NOT_RECORDED", "kg_triples_injected_count": None}),
        (clean_snap, {**clean_exp, "serialized_ids_by_origin": "NOT_RECORDED"}),
        (clean_snap, {**clean_exp, "kg_triples_injected_count": None}),
    ):
        ok_m, st_m, ab_m = runner._evaluate_flat_cleanliness(
            snap_sum=bad_snap,
            primary_exposure=bad_exp,
            effective_generation_architecture="FLAT_RETRIEVAL_NO_KG",
            effective_kg_mode="NOT_AVAILABLE_FLAT_RETRIEVAL",
        )
        assert ok_m is False
        assert st_m == "MISSING_LINEAGE"
        assert ab_m == "FLAT_MODE_MISSING_LINEAGE"

    # Unverified exposure must not produce clean Flat result
    for unv_exp in (
        {**clean_exp, "status": "FAILED_CONTEXT_MISMATCH", "error_code": "PROMPT_CONTEXT_RECONCILIATION_MISMATCH"},
        {**clean_exp, "invocation_bound": False},
    ):
        ok_u, st_u, ab_u = runner._evaluate_flat_cleanliness(
            snap_sum=clean_snap,
            primary_exposure=unv_exp,
            effective_generation_architecture="FLAT_RETRIEVAL_NO_KG",
            effective_kg_mode="NOT_AVAILABLE_FLAT_RETRIEVAL",
        )
        assert ok_u is False
        assert st_u == "UNVERIFIED_EXPOSURE"
        assert ab_u == "FLAT_MODE_UNVERIFIED_EXPOSURE"

    # Detected KG leakage
    for leak_snap, leak_exp in (
        ({"selected_evidence_ids_by_origin": {"kg_only": ["EV-K1"]}, "selected_graph_triples_count": 0}, clean_exp),
        ({"selected_evidence_ids_by_origin": {"flat": ["EV-F1"]}, "selected_graph_triples_count": 1}, clean_exp),
        (clean_snap, {**clean_exp, "kg_triples_injected_count": 1}),
        (clean_snap, {**clean_exp, "serialized_ids_by_origin": {"FLAT_ONLY": [], "KG_ONLY": ["EV-K1"], "DUAL_ORIGIN": []}}),
    ):
        ok_l, st_l, ab_l = runner._evaluate_flat_cleanliness(
            snap_sum=leak_snap,
            primary_exposure=leak_exp,
            effective_generation_architecture="FLAT_RETRIEVAL_NO_KG",
            effective_kg_mode="NOT_AVAILABLE_FLAT_RETRIEVAL",
        )
        assert ok_l is False
        assert st_l == "KG_LEAKAGE_DETECTED"
        assert ab_l == "FLAT_MODE_KG_LEAKAGE_DETECTED"


def test_r3_kg_flat_contrast_with_admissible_kg_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    """Close R3 KG/Flat contrast gap using a separate synthetic ticket namespace and runner projection."""
    from backend.persistence.models import EvidenceSnapshotRecord, GenerationRunRecord, GenerationStepRecord

    synth_uuid = "syn-r3-kg-flat-contrast-001"
    synth_ticket_id = "SYNTH-R3-KG-FLAT-001"
    assert synth_uuid != AUTHORITATIVE_TICKET_UUID
    assert synth_ticket_id != AUTHORITATIVE_TICKET_ID

    monkeypatch.setenv("LLM_EXECUTION_POLICY", "auto")
    monkeypatch.setenv("GROQ_LIVE_ENABLED", "true")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-20b")

    runner = _load_r2_runner()
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    db: Session = sessionmaker(bind=engine)()
    try:
        ResearchRuntimeFactory.reset_cache()
        runtime = ResearchRuntimeFactory.get_research_runtime(REPO_ROOT)
        raw_text = (
            "process_creation telemetry alert: Host executed powershell.exe with -nop -w hidden flags "
            "to bypass local execution policy."
        )
        synth_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        tk = SecurityTicketRecord(
            id=synth_uuid,
            ticket_id=synth_ticket_id,
            title="Synthetic KG/Flat Contrast Ticket",
            severity="high",
            status="INGESTED",
            raw_content=raw_text,
            raw_hash=synth_hash,
            observables=[],
            quality_gate_result={},
        )
        db.add(tk)
        db.commit()

        def _make_prov():
            mock_sdk = MagicMock(spec=openai.OpenAI)
            mock_sdk.max_retries = 0
            mock_sdk.chat.completions.create.return_value = SimpleNamespace(
                id="chatcmpl-kg-contrast",
                model="openai/gpt-oss-20b",
                choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json("Contrast Rule")))],
            )
            return GroqProvider(
                model="openai/gpt-oss-20b",
                api_key="gsk_test_1234567890",
                live_enabled=True,
                structured_output_mode="json_object",
                client=mock_sdk,
            )

        prov_kg = _make_prov()
        prov_flat = _make_prov()
        assert prov_kg.model == prov_flat.model == "openai/gpt-oss-20b"
        assert prov_kg.structured_output_mode == prov_flat.structured_output_mode == "json_object"
        assert prov_kg.live_enabled is prov_flat.live_enabled is True

        dto_kg, _ = GenerationWorkflowService(
            session=db,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=prov_kg,
        ).run_generation(tk.id, mode="LIVE_GENERATION", logical_rule_id="LR-R3-SYNTH-KG")

        dto_flat, _ = GenerationWorkflowService(
            session=db,
            retriever=runtime.retriever,
            graph_service=None,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=prov_flat,
        ).run_generation(tk.id, mode="LIVE_GENERATION", logical_rule_id="LR-R3-SYNTH-FLAT")

        run_kg = db.query(GenerationRunRecord).filter_by(id=dto_kg.id).one()
        run_flat = db.query(GenerationRunRecord).filter_by(id=dto_flat.id).one()
        snap_kg = db.query(EvidenceSnapshotRecord).filter_by(generation_run_id=dto_kg.id).one()
        snap_flat = db.query(EvidenceSnapshotRecord).filter_by(generation_run_id=dto_flat.id).one()
        draft_kg = (
            db.query(GenerationStepRecord)
            .filter_by(generation_run_id=dto_kg.id, stage_name="DRAFT_GENERATED")
            .one()
        )
        draft_flat = (
            db.query(GenerationStepRecord)
            .filter_by(generation_run_id=dto_flat.id, stage_name="DRAFT_GENERATED")
            .one()
        )
        ver_kg = (
            db.query(GenerationStepRecord)
            .filter_by(generation_run_id=dto_kg.id, stage_name="SPEC_VERIFIED")
            .first()
        )

        # Identical synthetic ticket hash & equivalent non-treatment config
        assert run_kg.ticket_id == run_flat.ticket_id == synth_uuid
        assert tk.raw_hash == synth_hash

        # Explicit requested & effective retrieval modes
        assert run_kg.generation_architecture == "KG_ASSISTED"
        assert snap_kg.summary_json["kg_mode"] == "EXECUTED"
        assert run_flat.generation_architecture == "FLAT_RETRIEVAL_NO_KG"
        assert snap_flat.summary_json["kg_mode"] == "NOT_AVAILABLE_FLAT_RETRIEVAL"

        # No KG leakage into Flat arm
        flat_orig = snap_flat.summary_json["selected_evidence_ids_by_origin"]
        assert not flat_orig.get("kg_only")
        assert not flat_orig.get("kg_assisted")
        assert snap_flat.summary_json["selected_graph_triples_count"] == 0
        assert draft_flat.step_metadata["kg_triples_injected_count"] == 0

        # Assert actual prompt_exposure_verification values and runner projection
        kg_pver = draft_kg.step_metadata["prompt_exposure_verification"]
        flat_pver = draft_flat.step_metadata["prompt_exposure_verification"]
        assert kg_pver["verification_status"] == "VERIFIED"
        assert kg_pver["error_code"] is None
        assert kg_pver["kg_triples_injected_count"] >= 1
        assert flat_pver["verification_status"] == "VERIFIED"
        assert flat_pver["kg_triples_injected_count"] == 0

        kg_proj = runner._extract_single_prompt_exposure(
            kg_pver,
            invocation=draft_kg.step_metadata.get("provider_telemetry"),
            run_id=dto_kg.id,
            recorded_triple_count=draft_kg.step_metadata.get("kg_triples_injected_count"),
        )
        flat_proj = runner._extract_single_prompt_exposure(
            flat_pver,
            invocation=draft_flat.step_metadata.get("provider_telemetry"),
            run_id=dto_flat.id,
            recorded_triple_count=draft_flat.step_metadata.get("kg_triples_injected_count"),
        )
        assert kg_proj["serialized_kg_verified"] is True
        assert kg_proj["invocation_bound"] is True
        assert flat_proj["serialized_kg_verified"] is False
        assert flat_proj["status"] == "VERIFIED"

        # Inspect all 6 lineage stages & SPEC_VERIFIED claim-level verification without requiring rule success
        assert isinstance(snap_kg.summary_json["kg_discovered_evidence_ids"], list)
        assert isinstance(snap_kg.summary_json["selected_evidence_ids_by_origin"], dict)
        assert isinstance(draft_kg.step_metadata["context_selected_evidence_ids"], list)
        assert isinstance(draft_kg.step_metadata["cited_evidence_ids_by_origin"], dict)
        if ver_kg is not None and isinstance(ver_kg.step_metadata, dict):
            assert ver_kg.step_metadata.get("validation_status") in {"VALID", "NEEDS_REVISION", "REJECTED"}
            assert "validation_issue_count" in ver_kg.step_metadata
            assert "public_validation_reasons" in ver_kg.step_metadata
    finally:
        db.close()
        engine.dispose()
