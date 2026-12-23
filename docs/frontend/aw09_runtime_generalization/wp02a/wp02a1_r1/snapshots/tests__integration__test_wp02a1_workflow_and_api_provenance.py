"""WP02A.1 Offline Integration Tests for CHG-04 (Workflow Persistence & API Provenance)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
import socket
import uuid
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session, sessionmaker

from backend.api.main import create_app
from backend.application.integration.controlled_demo_llm_provider import ControlledDemoLLMProvider
from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.application.research_trace.trace_builder import ResearchTraceBuilder
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.detection_spec.gemini_provider import GeminiProvider
from backend.detection_spec.openai_provider import OpenAIResponsesProvider
from backend.persistence.models import (
    GenerationRunRecord,
    GenerationStepRecord,
    SecurityTicketRecord,
)


@pytest.fixture(autouse=True)
def _block_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    orig_connect = socket.socket.connect

    def _guarded_connect(self, address):
        host = str(address[0]) if isinstance(address, tuple) and address else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"Offline test attempted outbound network connect to {address!r}")
        return orig_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)


@pytest.fixture
def api_client(test_db_session: Session) -> TestClient:
    """Create FastAPI TestClient wired to the isolated integration test SQLite session."""
    app = create_app()
    bind = test_db_session.get_bind()
    app.state.engine = bind
    app.state.session_factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    return TestClient(app)


def _seed_ticket(db: Session, suffix: str) -> str:
    tid = f"TKT-WP02A1-{suffix}-{uuid.uuid4().hex[:6]}"
    raw_text = (
        "Windows Sysmon EventID 1 process_creation: powershell.exe -EncodedCommand SQBFAFgA "
        "invoking encoded payload execution (MITRE T1059.001)."
    )
    rec = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id=tid,
        title="Suspicious PowerShell Encoded Command",
        severity="HIGH",
        status="INGESTED",
        raw_content=raw_text,
        raw_hash=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        observables=[
            {"type": "process_name", "value": "powershell.exe"},
            {"type": "command_line", "value": "powershell.exe -EncodedCommand SQBFAFgA"},
        ],
        quality_gate_result={},
        created_at=datetime.now(timezone.utc),
    )
    db.add(rec)
    db.commit()
    return rec.id


def test_controlled_provider_workflow_persists_request_scoped_provenance(
    test_db_session: Session,
    api_client: TestClient,
) -> None:
    ticket_uuid = _seed_ticket(test_db_session, "CTRL")
    runtime = ResearchRuntimeFactory.get_research_runtime()
    wf = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=ControlledDemoLLMProvider(),
    )
    gen_dto, rule_dto = wf.run_generation(ticket_id=ticket_uuid, mode="LIVE_GENERATION")
    assert gen_dto.status == "COMPLETED"
    assert rule_dto is not None

    assert gen_dto.llm_provenance_status == "RECORDED"
    assert gen_dto.llm_provenance is not None
    assert gen_dto.llm_provenance["provider_class"] == "ControlledDemoLLMProvider"
    assert gen_dto.llm_provenance["provider_mode"] == "CONTROLLED_TEST_PROVIDER"
    assert gen_dto.llm_provenance["external_execution_verified"] is False
    assert gen_dto.llm_provenance["attempt_count"] == 1
    assert gen_dto.llm_provenance["generation_run_id"] == gen_dto.id

    # Verify HTTP API read-only exposure matches
    resp = api_client.get(f"/api/v1/generation-runs/{gen_dto.id}")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["llm_provenance_status"] == "RECORDED"
    assert payload["llm_provenance"]["invocation_id"] == gen_dto.llm_provenance["invocation_id"]

    # Verify ResearchTrace alignment
    trace = ResearchTraceBuilder(test_db_session).build_trace(gen_dto.id)
    assert trace.llm_draft.provider_telemetry_status == "RECORDED"
    assert trace.llm_draft.invocation_id == gen_dto.llm_provenance["invocation_id"]
    assert trace.llm_draft.external_execution_verified is False


def test_mocked_external_gemini_and_stale_failure_isolation_in_workflow(
    test_db_session: Session,
    api_client: TestClient,
) -> None:
    t1 = _seed_ticket(test_db_session, "GEM1")
    t2 = _seed_ticket(test_db_session, "GEM2")
    runtime = ResearchRuntimeFactory.get_research_runtime()

    # First run uses ControlledDemo output structure echoed via mocked Gemini HTTP 200
    # Second run on the SAME GeminiProvider fails with HTTP 429 quota exceeded
    valid_draft_for_ps = {
        "title": "Grounded Detection Rule for powershell.exe",
        "detection_objective": "Detects powershell.exe -EncodedCommand execution grounded in retrieved evidence.",
        "attack_techniques": [],
        "log_source": {"category": "process_creation", "product": "windows", "source_evidence_ids": []},
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_ps",
                "field": "CommandLine",
                "operator": "contains",
                "value": "-EncodedCommand",
                "evidence_ids": [],
                "rationale": "Matches encoded command flag.",
            }
        ],
        "filters": [],
        "condition": "sel_ps",
        "rationale": "Test external draft payload.",
        "evidence_ids": [],
        "limitations": [],
    }
    r_ok = MagicMock(status_code=200, headers={"x-goog-request-id": "gem-wf-ok-1"})
    r_ok.json.return_value = {
        "responseId": "resp-gem-wf-1",
        "modelVersion": "gemini-2.5-flash-runtime-01",
        "usageMetadata": {"promptTokenCount": 410, "candidatesTokenCount": 90, "totalTokenCount": 500},
        "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": json.dumps(valid_draft_for_ps)}]}}],
    }
    r_quota = MagicMock(
        status_code=429,
        text="RESOURCE_EXHAUSTED quota exhausted AIzaSecretLeakCheck123456",
        headers={"x-goog-request-id": "gem-wf-fail-2"},
    )
    mock_client = MagicMock()
    mock_client.post.side_effect = [r_ok, r_quota]

    shared_gemini = GeminiProvider(
        model="gemini-2.5-flash",
        api_key="AIzaSecretLeakCheck123456",
        live_enabled=True,
        client=mock_client,
    )

    wf1 = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=shared_gemini,
    )
    run1, _ = wf1.run_generation(ticket_id=t1, mode="LIVE_GENERATION")
    assert run1.llm_provenance_status == "RECORDED"
    assert run1.llm_provenance["provider_class"] == "GeminiProvider"
    assert run1.llm_provenance["provider_mode"] == "EXTERNAL_LIVE_PROVIDER"
    assert run1.llm_provenance["runtime_model"] == "gemini-2.5-flash-runtime-01"
    assert run1.llm_provenance["total_tokens"] == 500
    # R1-02 correction: mocked client transport MUST fail closed on external_execution_verified
    assert run1.llm_provenance["execution_origin"] == "MOCKED_EXTERNAL_TRANSPORT"
    assert run1.llm_provenance["external_execution_verified"] is False
    assert run1.llm_provenance["actual_external_dispatch_count"] == 0
    assert run1.llm_provenance["scientific_eligibility"] == "INELIGIBLE_MOCKED_TRANSPORT"

    # Run 2 fails with Quota error; MUST NOT inherit Run 1's runtime_model/tokens!
    wf2 = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=shared_gemini,
    )
    run2, rule2 = wf2.run_generation(ticket_id=t2, mode="LIVE_GENERATION")
    assert run2.status == "FAILED"
    assert run2.error_code == "LLM_DRAFT_FAILED"
    assert rule2 is None
    assert run2.llm_provenance_status == "RECORDED"
    prov2 = run2.llm_provenance
    assert prov2 is not None
    assert prov2["generation_run_id"] == run2.id
    assert prov2["invocation_id"] != run1.llm_provenance["invocation_id"]
    assert prov2["execution_status"] == "FAILED"
    assert prov2["runtime_model"] is None
    assert prov2["total_tokens"] is None
    assert prov2["sanitized_error_code"] == "GEMINI_QUOTA_EXCEEDED"
    assert "AIzaSecretLeakCheck" not in (prov2["sanitized_error_message"] or "")


def test_config_failure_persists_zero_attempt_telemetry_and_legacy_db_stays_honest(
    test_db_session: Session,
    api_client: TestClient,
) -> None:
    ticket_uuid = _seed_ticket(test_db_session, "CFGFAIL")
    runtime = ResearchRuntimeFactory.get_research_runtime()

    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "gemini",
            "GEMINI_LIVE_ENABLED": "true",
            "GEMINI_MODEL": "gemini-2.5-flash",
        },
        clear=True,
    ):
        wf = GenerationWorkflowService(
            session=test_db_session,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=None,
        )
        run_cfg, _ = wf.run_generation(ticket_id=ticket_uuid, mode="LIVE_GENERATION")

    assert run_cfg.status == "FAILED"
    assert run_cfg.error_code == "GEMINI_KEY_MISSING"
    assert run_cfg.llm_provenance_status == "RECORDED"
    assert run_cfg.llm_provenance["execution_status"] == "NOT_DISPATCHED_CONFIG_ERROR"
    assert run_cfg.llm_provenance["attempt_count"] == 0
    assert run_cfg.llm_provenance["generation_run_id"] == run_cfg.id

    # Legacy DB row missing WP02A.1 telemetry must NEVER be backfilled
    legacy_run_id = str(uuid.uuid4())
    legacy_run = GenerationRunRecord(
        id=legacy_run_id,
        ticket_id=ticket_uuid,
        mode="LIVE_GENERATION",
        status="COMPLETED",
        current_stage="RULE_READY",
        research_checkpoint="f38dd00",
        generation_architecture="KG_ASSISTED",
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
    )
    legacy_step = GenerationStepRecord(
        id=str(uuid.uuid4()),
        generation_run_id=legacy_run_id,
        stage_name="DRAFT_GENERATED",
        step_order=8,
        status="SUCCESS",
        execution_mode="EXECUTED",
        duration_ms=12,
        step_metadata={
            "provider_class": "ControlledDemoLLMProvider",
            "provider_mode": "CONTROLLED_TEST_PROVIDER",
            "model_identifier": "controlled-deterministic-v1",
        },
        created_at=datetime.now(timezone.utc),
    )
    test_db_session.add(legacy_run)
    test_db_session.add(legacy_step)
    test_db_session.commit()

    resp = api_client.get(f"/api/v1/generation-runs/{legacy_run_id}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["llm_provenance_status"] == "NOT_RECORDED"
    assert body["llm_provenance"] is None

    trace = ResearchTraceBuilder(test_db_session).build_trace(legacy_run_id)
    assert trace.llm_draft.provider_telemetry_status == "NOT_RECORDED"
    assert trace.llm_draft.invocation_id is None
    assert trace.llm_draft.runtime_model is None
    assert trace.llm_draft.attempt_count is None


def test_capabilities_endpoint_contract_truthful_without_external_calls(api_client: TestClient) -> None:
    """Verify /capabilities reports CONTROLLED_ONLY vs configured_unverified vs LIMITED cleanly."""
    ResearchRuntimeFactory.set_enabled(True)

    # 1. Controlled mode -> live_generation.status == CONTROLLED_ONLY, zero network calls
    with patch.dict(
        os.environ,
        {
            "CONTROLLED_LLM_ENABLED": "true",
            "LLM_EXECUTION_POLICY": "controlled_only",
        },
        clear=True,
    ):
        resp = api_client.get("/api/v1/capabilities")
        assert resp.status_code == 200
        data = resp.json()
        assert data["live_generation"]["status"] == "CONTROLLED_ONLY"
        assert data["live_generation"]["readiness_state"] == "controlled_only"
        assert data["live_generation"]["external_execution_verified"] is False
        assert data["components"]["llm_drafting"] == "AVAILABLE_CONTROLLED"

    # 2. Locally configured external Gemini -> AVAILABLE with configured_unverified + external_execution_verified=False
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "gemini",
            "GEMINI_LIVE_ENABLED": "true",
            "GEMINI_API_KEY": "AIzaOfflineDummyKeyForCapabilitiesTest",
            "GEMINI_MODEL": "gemini-2.5-flash",
        },
        clear=True,
    ):
        resp = api_client.get("/api/v1/capabilities")
        assert resp.status_code == 200
        data = resp.json()
        assert data["live_generation"]["status"] == "AVAILABLE"
        assert data["live_generation"]["readiness_state"] == "configured_unverified"
        assert data["live_generation"]["external_execution_verified"] is False
        assert data["live_generation"]["configured_provider"] == "gemini"
        assert data["live_generation"]["configured_model"] == "gemini-2.5-flash"
        assert data["components"]["llm_drafting"] == "AVAILABLE"

    # 3. Conflicting/missing external config -> LIMITED
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "gemini",
            "GEMINI_LIVE_ENABLED": "true",
            "GEMINI_MODEL": "gemini-2.5-flash",
        },
        clear=True,
    ):
        resp = api_client.get("/api/v1/capabilities")
        assert resp.status_code == 200
        data = resp.json()
        assert data["live_generation"]["status"] == "LIMITED"
        assert data["live_generation"]["readiness_state"] == "not_configured"
        assert data["live_generation"]["external_execution_verified"] is False
        assert data["components"]["llm_drafting"] == "NOT_CONFIGURED"


def test_mocked_openai_workflow_and_timeout_failure_persisted(
    test_db_session: Session,
) -> None:
    """Verify mocked OpenAI runtime_model + token persistence AND timeout failure persistence."""
    t_ok = _seed_ticket(test_db_session, "OAIOK")
    t_to = _seed_ticket(test_db_session, "OAITO")
    runtime = ResearchRuntimeFactory.get_research_runtime()

    draft_payload = {
        "title": "Grounded OpenAI Rule for powershell.exe",
        "detection_objective": "Detects powershell.exe -EncodedCommand payload.",
        "attack_techniques": [],
        "log_source": {"category": "process_creation", "product": "windows", "source_evidence_ids": []},
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_ps",
                "field": "CommandLine",
                "operator": "contains",
                "value": "-EncodedCommand",
                "evidence_ids": [],
                "rationale": "Matches encoded flag.",
            }
        ],
        "filters": [],
        "condition": "sel_ps",
        "rationale": "Mocked OpenAI output.",
        "evidence_ids": [],
        "limitations": [],
    }
    mock_client = MagicMock()
    mock_resp = MagicMock(
        id="resp_oai_wf_1",
        model="gpt-4o-mini-2024-07-18",
        status="completed",
        usage=MagicMock(input_tokens=300, output_tokens=80, total_tokens=380),
        output_parsed=draft_payload,
    )
    import openai

    timeout_err = openai.APITimeoutError(
        request=MagicMock(),
    )
    mock_client.responses.parse.side_effect = [mock_resp, timeout_err]

    provider = OpenAIResponsesProvider(
        model="gpt-4o-mini",
        api_key="sk-offline-openai-test-key",
        live_enabled=True,
        client=mock_client,
        max_retries=0,
    )

    wf1 = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=provider,
    )
    run_ok, _ = wf1.run_generation(ticket_id=t_ok, mode="LIVE_GENERATION")
    assert run_ok.llm_provenance_status == "RECORDED"
    assert run_ok.llm_provenance["provider_class"] == "OpenAIResponsesProvider"
    assert run_ok.llm_provenance["runtime_model"] == "gpt-4o-mini-2024-07-18"
    assert run_ok.llm_provenance["provider_request_id"] == "resp_oai_wf_1"
    assert run_ok.llm_provenance["total_tokens"] == 380

    wf2 = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=provider,
    )
    run_to, _ = wf2.run_generation(ticket_id=t_to, mode="LIVE_GENERATION")
    assert run_to.status == "FAILED"
    assert run_to.error_code == "LLM_DRAFT_FAILED"
    assert run_to.llm_provenance_status == "RECORDED"
    assert run_to.llm_provenance["sanitized_error_code"] == "OPENAI_TIMEOUT"
    assert run_to.llm_provenance["runtime_model"] is None
    assert run_to.llm_provenance["total_tokens"] is None
    assert run_to.llm_provenance["generation_run_id"] == run_to.id


def test_api_post_generation_run_config_failure_persists_run_and_returns_409(
    test_db_session: Session,
    api_client: TestClient,
) -> None:
    """Verify POST /tickets/{id}/generation-runs persists Stage 8 config failure telemetry instead of crashing 500."""
    ticket_uuid = _seed_ticket(test_db_session, "APICFG")
    ResearchRuntimeFactory.set_enabled(True)
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "gemini",
            "GEMINI_LIVE_ENABLED": "true",
            "GEMINI_MODEL": "gemini-2.5-flash",
        },
        clear=True,
    ):
        post_resp = api_client.post(
            f"/api/v1/tickets/{ticket_uuid}/generation-runs",
            json={},
        )
    assert post_resp.status_code == 409
    err_body = post_resp.json()
    run_id = err_body["generation_run_id"]
    assert err_body["error"]["code"] == "GEMINI_KEY_MISSING"

    get_resp = api_client.get(f"/api/v1/generation-runs/{run_id}")
    assert get_resp.status_code == 200
    run_data = get_resp.json()
    assert run_data["status"] == "FAILED"
    assert run_data["llm_provenance_status"] == "RECORDED"
    assert run_data["llm_provenance"]["attempt_count"] == 0
    assert run_data["llm_provenance"]["execution_status"] == "NOT_DISPATCHED_CONFIG_ERROR"
    assert run_data["llm_provenance"]["sanitized_error_code"] == "GEMINI_KEY_MISSING"


