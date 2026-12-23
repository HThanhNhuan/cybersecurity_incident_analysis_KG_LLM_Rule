"""AW09-WP02A.1-R2 Integration Tests (DTO/API/ResearchTrace R2-03, Historical Boundary R2-04, Loopback & R1-05)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import threading
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session, sessionmaker

from backend.api.main import create_app
from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.application.research_trace.trace_builder import ResearchTraceBuilder
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.detection_spec.gemini_provider import GeminiProvider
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
    app = create_app()
    bind = test_db_session.get_bind()
    app.state.engine = bind
    app.state.session_factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    return TestClient(app)


def _seed_ticket(db: Session, suffix: str) -> str:
    tid = f"TKT-WP02A1-R2-{suffix}-{uuid.uuid4().hex[:6]}"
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


def test_r2_01_workflow_loopback_remains_ineligible_and_non_verified(
    test_db_session: Session,
    api_client: TestClient,
) -> None:
    """Full 12-stage workflow via local 127.0.0.1 Gemini stub must record SIMULATED_LOCAL_ENDPOINT, verified=False."""
    valid_draft = {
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
        "rationale": "Loopback offline simulation.",
        "evidence_ids": [],
        "limitations": [],
    }

    class _LoopbackHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({
                "responseId": "wf-loop-1",
                "modelVersion": "simulated-gemini-wf",
                "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": json.dumps(valid_draft)}]}}],
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("x-goog-request-id", "wf-loop-req-1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _LoopbackHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        t_id = _seed_ticket(test_db_session, "LOOP")
        runtime = ResearchRuntimeFactory.get_research_runtime()
        gp_loop = GeminiProvider(
            model="gemini-2.5-flash",
            api_key="AIzaLoopbackWfOnly1234",
            live_enabled=True,
            base_url=f"http://127.0.0.1:{port}",
        )
        dto, _ = GenerationWorkflowService(
            session=test_db_session,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=gp_loop,
        ).run_generation(ticket_id=t_id, mode="LIVE_GENERATION")

        assert dto.llm_provenance_status == "RECORDED"
        prov = dto.llm_provenance
        assert prov["execution_origin"] == "SIMULATED_LOCAL_ENDPOINT"
        assert prov["endpoint_classification"] == "LOCAL_LOOPBACK_ENDPOINT"
        assert prov["transport_dispatch_count"] == 1
        assert prov["actual_external_dispatch_count"] == 0
        assert prov["external_response_count"] == 0
        assert prov["external_execution_verified"] is False
        assert prov["scientific_eligibility"] == "INELIGIBLE_LOCAL_LOOPBACK"

        api_payload = api_client.get(f"/api/v1/generation-runs/{dto.id}").json()
        assert api_payload["llm_provenance"]["external_execution_verified"] is False
        assert api_payload["llm_provenance"]["scientific_eligibility"] == "INELIGIBLE_LOCAL_LOOPBACK"

        trace = ResearchTraceBuilder(test_db_session).build_trace(dto.id)
        assert trace.llm_draft.execution_origin == "SIMULATED_LOCAL_ENDPOINT"
        assert trace.llm_draft.external_execution_verified is False
        assert trace.llm_draft.actual_external_dispatch_count == 0
    finally:
        server.shutdown()
        server.server_close()


def test_r2_03_and_r2_04_missing_null_invalid_and_historical_boundary(
    test_db_session: Session,
    api_client: TestClient,
) -> None:
    """Verify DTO, API and ResearchTrace preserve None/False, reject invalid types, and mark historical inference."""
    ticket_uuid = _seed_ticket(test_db_session, "HIST")

    cases = [
        ("missing_ext_tel", {"invocation_id": "inv-miss", "provider_class": "GeminiProvider", "provider_mode": "EXTERNAL_LIVE_PROVIDER"}, None),
        ("explicit_null_tel", {"invocation_id": "inv-null", "provider_class": "GeminiProvider", "provider_mode": "EXTERNAL_LIVE_PROVIDER", "external_execution_verified": None}, None),
        ("explicit_false_tel", {"invocation_id": "inv-false", "provider_class": "GeminiProvider", "provider_mode": "EXTERNAL_LIVE_PROVIDER", "external_execution_verified": False}, False),
        ("invalid_false_str", {"invocation_id": "inv-str-f", "provider_class": "GeminiProvider", "provider_mode": "EXTERNAL_LIVE_PROVIDER", "external_execution_verified": "false"}, False),
        ("invalid_true_str", {"invocation_id": "inv-str-t", "provider_class": "GeminiProvider", "provider_mode": "EXTERNAL_LIVE_PROVIDER", "external_execution_verified": "true", "provider_trusted_external": True, "execution_origin": "ACTUAL_EXTERNAL_TRANSPORT", "execution_status": "SUCCEEDED", "actual_external_dispatch_count": 1, "external_response_count": 1}, False),
        ("unsupported_true_mock", {"invocation_id": "inv-mock-t", "provider_class": "GeminiProvider", "provider_mode": "EXTERNAL_LIVE_PROVIDER", "provider_trusted_external": True, "execution_origin": "MOCKED_EXTERNAL_TRANSPORT", "execution_status": "SUCCEEDED", "external_execution_verified": True, "actual_external_dispatch_count": 0, "external_response_count": 0}, False),
    ]

    for label, tel_dict, expected_verified in cases:
        rid = str(uuid.uuid4())
        test_db_session.add(
            GenerationRunRecord(
                id=rid,
                ticket_id=ticket_uuid,
                mode="LIVE_GENERATION",
                status="COMPLETED",
                current_stage="RULE_READY",
                research_checkpoint="f38dd00",
                generation_architecture="KG_ASSISTED",
                started_at=datetime.now(timezone.utc),
            )
        )
        test_db_session.add(
            GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=rid,
                stage_name="DRAFT_GENERATED",
                step_order=8,
                status="SUCCESS",
                execution_mode="EXECUTED",
                step_metadata={"provider_class": "GeminiProvider", "provider_mode": "EXTERNAL_LIVE_PROVIDER", "provider_telemetry": tel_dict},
                created_at=datetime.now(timezone.utc),
            )
        )
        test_db_session.commit()

        api_body = api_client.get(f"/api/v1/generation-runs/{rid}").json()
        assert api_body["llm_provenance"]["external_execution_verified"] is expected_verified, label

        trace = ResearchTraceBuilder(test_db_session).build_trace(rid)
        assert trace.llm_draft.external_execution_verified is expected_verified, label

    # R2-04: Historical legacy row without provider_mode or provider_telemetry
    hist_rid = str(uuid.uuid4())
    test_db_session.add(
        GenerationRunRecord(
            id=hist_rid,
            ticket_id=ticket_uuid,
            mode="LIVE_GENERATION",
            status="COMPLETED",
            current_stage="RULE_READY",
            research_checkpoint="f38dd00",
            generation_architecture="KG_ASSISTED",
            started_at=datetime.now(timezone.utc),
        )
    )
    test_db_session.add(
        GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=hist_rid,
            stage_name="DRAFT_GENERATED",
            step_order=8,
            status="SUCCESS",
            execution_mode="EXECUTED",
            step_metadata={"provider_class": "OpenAIResponsesProvider", "model_identifier": "gpt-4o-mini"},
            created_at=datetime.now(timezone.utc),
        )
    )
    test_db_session.commit()

    hist_trace = ResearchTraceBuilder(test_db_session).build_trace(hist_rid)
    assert hist_trace.llm_draft.provider_mode == "EXTERNAL_LIVE_PROVIDER"
    assert hist_trace.llm_draft.provider_telemetry_status == "NOT_RECORDED"
    assert hist_trace.llm_draft.provider_identity_source == "HISTORICAL_CLASS_NAME_INFERENCE"
    assert hist_trace.llm_draft.provider_identity_verification == "HISTORICAL_INFERRED_UNVERIFIED"
    assert hist_trace.llm_draft.provider_trusted_external is False
    assert hist_trace.llm_draft.external_execution_verified is None
