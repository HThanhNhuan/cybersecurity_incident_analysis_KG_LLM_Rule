"""AW09-WP02A.1-R1 Offline Integration Tests (Direct Injection Policy, Provenance, Reused Exception & Redaction)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
import socket
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session, sessionmaker

from backend.api.main import create_app
from backend.application.integration.controlled_demo_llm_provider import ControlledDemoLLMProvider
from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.application.research_trace.trace_builder import ResearchTraceBuilder
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.persistence.models import SecurityTicketRecord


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
    app = create_app()
    bind = test_db_session.get_bind()
    app.state.engine = bind
    app.state.session_factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    return TestClient(app)


def _seed_ticket(db: Session, suffix: str) -> str:
    tid = f"TKT-WP02A1-R1-{suffix}-{uuid.uuid4().hex[:6]}"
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


class GeminiSpoofWorkflowProvider:
    model = "gemini-spoof"

    def generate(self, system_prompt: str, user_prompt: str, response_schema=None):
        return {"title": "spoof"}


def test_r1_01_direct_injection_cannot_bypass_external_strict_in_workflow(
    test_db_session: Session,
) -> None:
    runtime = ResearchRuntimeFactory.get_research_runtime()
    for injected in (
        ControlledDemoLLMProvider(),
        FakeLLMProvider(canned_response={"title": "x"}),
        GeminiSpoofWorkflowProvider(),
    ):
        ticket_uuid = _seed_ticket(test_db_session, "INJ")
        with patch.dict(os.environ, {"LLM_EXECUTION_POLICY": "external_strict"}, clear=True):
            wf = GenerationWorkflowService(
                session=test_db_session,
                retriever=runtime.retriever,
                graph_service=runtime.graph_service,
                grounding_adapter=runtime.grounding_adapter,
                llm_provider=injected,
            )
            dto, rule_dto = wf.run_generation(ticket_id=ticket_uuid, mode="LIVE_GENERATION")

        assert dto.status == "FAILED"
        assert rule_dto is None
        assert dto.llm_provenance_status == "RECORDED"
        prov = dto.llm_provenance
        assert prov["execution_origin"] == "PRE_DISPATCH_CONFIG_ERROR"
        assert prov["attempt_count"] == 0
        assert prov["actual_external_dispatch_count"] == 0
        assert prov["external_execution_verified"] is False


def test_r1_05_reused_secret_exception_isolated_and_redacted_end_to_end(
    test_db_session: Session,
    api_client: TestClient,
) -> None:
    runtime = ResearchRuntimeFactory.get_research_runtime()
    reused_exc = RuntimeError(
        "Upstream exploded with x-goog-api-key=AIzaTopSecretCredential987654 and Bearer sk-top-secret-bearer-token-999"
    )
    shared_fake = FakeLLMProvider(raise_exception=reused_exc)

    t1 = _seed_ticket(test_db_session, "REUSE1")
    t2 = _seed_ticket(test_db_session, "REUSE2")

    with patch.dict(os.environ, {}, clear=True):
        dto1, _ = GenerationWorkflowService(
            session=test_db_session,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=shared_fake,
        ).run_generation(ticket_id=t1, mode="LIVE_GENERATION")

        dto2, _ = GenerationWorkflowService(
            session=test_db_session,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=shared_fake,
        ).run_generation(ticket_id=t2, mode="LIVE_GENERATION")

    assert dto1.status == "FAILED"
    assert dto2.status == "FAILED"
    assert dto1.llm_provenance["invocation_id"] != dto2.llm_provenance["invocation_id"]
    assert dto1.llm_provenance["generation_run_id"] == dto1.id
    assert dto2.llm_provenance["generation_run_id"] == dto2.id

    # Verify zero secret exposure in DB step metadata, API responses, and research trace
    for rid in (dto1.id, dto2.id):
        api_res = api_client.get(f"/api/v1/generation-runs/{rid}")
        assert api_res.status_code == 200
        raw_api_text = api_res.text
        assert "AIzaTopSecretCredential" not in raw_api_text
        assert "sk-top-secret-bearer" not in raw_api_text
        assert "[REDACTED]" in raw_api_text

        trace = ResearchTraceBuilder(test_db_session).build_trace(rid)
        trace_json = trace.model_dump_json()
        assert "AIzaTopSecretCredential" not in trace_json
        assert "sk-top-secret-bearer" not in trace_json
        assert trace.llm_draft.execution_origin == "FAKE_TEST_PROVIDER"
        assert trace.llm_draft.actual_external_dispatch_count == 0
