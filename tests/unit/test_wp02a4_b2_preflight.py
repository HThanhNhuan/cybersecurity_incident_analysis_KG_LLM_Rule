"""AW09-WP02A.4-B2 Focused Preflight Verification Tests (Items 1-10)."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import httpx
import openai
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.detection_spec.groq_provider import (
    GroqBudgetExceededError,
    GroqConfigurationError,
    GroqProvider,
    GroqServerError,
    InstrumentedHTTPTransport,
    PilotExecutionContext,
    SharedPilotBudgetGuard,
)
from backend.detection_spec.provider_telemetry import ProviderExecutionTelemetry
from backend.persistence.database import Base
from backend.persistence.models import GenerationStepRecord, SecurityTicketRecord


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
            "rationale": "Preflight test.",
            "evidence_ids": [],
            "model_confidence": 0.9,
            "limitations": [],
        }
    )


def test_b2_p01_p03_missing_http_status_and_instrumented_transport_entry() -> None:
    # 1. Request preparation without transport entry (mocked SDK) -> http_status is None (no fabricated 200)
    mock_sdk = MagicMock(spec=openai.OpenAI)
    mock_sdk.max_retries = 0
    mock_sdk.chat.completions.create.return_value = SimpleNamespace(
        id="chatcmpl-mock-1",
        model="openai/gpt-oss-20b",
        choices=[SimpleNamespace(message=SimpleNamespace(content=_valid_draft_json()))],
    )
    p_mock = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_test_1234567890",
        live_enabled=True,
        client=mock_sdk,
    )
    res_mock = p_mock.generate_with_telemetry("sys", "usr")
    assert res_mock.telemetry.sdk_invocation_count == 1
    assert res_mock.telemetry.transport_dispatch_count == 0
    assert res_mock.telemetry.http_response_received is False
    assert res_mock.telemetry.http_status is None
    assert res_mock.telemetry.invocation_correlated is False
    assert res_mock.telemetry.external_execution_verified is False

    # 2. Actual InstrumentedHTTPTransport entry against loopback HTTPServer -> correlated & http_status=200
    hits = {"count": 0}

    class _LoopHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            hits["count"] += 1
            _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = json.dumps(
                {
                    "id": f"chatcmpl-{hits['count']}",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "openai/gpt-oss-20b",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": _valid_draft_json()},
                        }
                    ],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _LoopHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}/v1"
        p_real = GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_test_1234567890",
            live_enabled=True,
            base_url=base,
            structured_output_mode="json_object",
        )
        res_real = p_real.generate_with_telemetry("sys", "usr")
        assert res_real.telemetry.transport_dispatch_count == 1
        assert res_real.telemetry.http_response_received is True
        assert res_real.telemetry.http_status == 200
        assert res_real.telemetry.invocation_correlated is True
        assert res_real.telemetry.external_execution_verified is False  # Loopback never verified
    finally:
        srv.shutdown()
        srv.server_close()


def test_b2_p02_pilot_mode_rejects_injected_clients_and_blocks_dispatch_11() -> None:
    ctx = PilotExecutionContext(
        pilot_id="b2-preflight-test",
        budget_guard=SharedPilotBudgetGuard(max_dispatches=10, max_primary=10, max_repair=2, max_retry=2),
    )

    # Unsupported injected client rejected before SDK invocation in pilot_mode=True
    p_inj = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_test_1234567890",
        live_enabled=True,
        client=MagicMock(spec=openai.OpenAI),
        pilot_context=ctx,
        pilot_mode=True,
    )
    with pytest.raises(GroqConfigurationError) as exc_inj:
        p_inj.generate_with_telemetry("sys", "usr")
    assert exc_inj.value.error_code == "PILOT_MODE_REJECTS_INJECTED_CLIENT"

    # Unapproved endpoint rejected in pilot_mode=True
    p_ep = GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_test_1234567890",
        live_enabled=True,
        base_url="http://127.0.0.1:9999/v1",
        pilot_context=ctx,
        pilot_mode=True,
    )
    with pytest.raises(GroqConfigurationError) as exc_ep:
        p_ep.generate_with_telemetry("sys", "usr")
    assert exc_ep.value.error_code == "PILOT_ENDPOINT_NOT_APPROVED"

    # Dispatch 11 blocked immediately before underlying HTTPTransport.handle_request
    inner_calls = {"count": 0}
    inner_tx = httpx.HTTPTransport()
    orig_handle = inner_tx.handle_request

    def _counting_handle(request: httpx.Request) -> httpx.Response:
        inner_calls["count"] += 1
        return orig_handle(request)

    inner_tx.handle_request = _counting_handle  # type: ignore[method-assign]
    guard = SharedPilotBudgetGuard(max_dispatches=10, max_primary=10, max_repair=2, max_retry=2)
    for i in range(10):
        guard.reserve_dispatch(invocation_id=f"inv-{i}", purpose="SPEC_DRAFT", attempt_number=1)

    state: dict[str, Any] = {"invocation_id": "inv-11", "attempt_number": 1}
    inst = InstrumentedHTTPTransport(
        inner_tx,
        invocation_id="inv-11",
        attempt_number=1,
        purpose="SPEC_DRAFT",
        attempt_state=state,
        budget_guard=guard,
    )
    with pytest.raises(GroqBudgetExceededError):
        inst.handle_request(httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions"))
    assert inner_calls["count"] == 0  # Dispatch 11 NEVER reached underlying HTTPTransport
    inst.close()


def test_b2_p03_stage8_persistence_and_api_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_EXECUTION_POLICY", "auto")
    monkeypatch.setenv("GROQ_LIVE_ENABLED", "true")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_1234567890")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-20b")
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine)
    db: Session = SessionLocal()
    try:
        repo_root = ResearchRuntimeFactory.resolve_repo_root()
        ResearchRuntimeFactory.reset_cache()
        runtime = ResearchRuntimeFactory.get_research_runtime(repo_root)

        raw_text = 'Process creation: image=powershell.exe command_line="powershell.exe -NoP -Enc SQBFAFgA"'
        tk = SecurityTicketRecord(
            id="tk-b2-stage8",
            ticket_id="TICKET-B2-STAGE8",
            title="B2 Stage 8 Persistence Check",
            severity="high",
            status="INGESTED",
            raw_content=raw_text,
            raw_hash=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
            observables=[],
            quality_gate_result={},
        )
        db.add(tk)
        db.commit()

        # Run GenerationWorkflowService with mocked GroqProvider (valid JSON) -> verify Stage 8 persists new fields
        mock_sdk = MagicMock(spec=openai.OpenAI)
        mock_sdk.max_retries = 0
        # Return grounded evidence-compatible draft
        class _GroqStage8Wrapper(GroqProvider):
            pass

        # Use GroqProvider with mocked SDK returning a minimal valid draft; even if Stage 8 marks NEEDS_REVISION,
        # SPEC_GENERATED step_metadata MUST persist the full ProviderExecutionTelemetry fields!
        mock_sdk.chat.completions.create.return_value = SimpleNamespace(
            id="chatcmpl-stage8",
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
        svc = GenerationWorkflowService(
            session=db,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=prov,
        )
        dto, _ = svc.run_generation(tk.id, mode="LIVE_GENERATION", logical_rule_id="LR-B2-STAGE8-01")
        steps = db.query(GenerationStepRecord).filter_by(generation_run_id=dto.id).all()
        spec_step = next((s for s in steps if isinstance((s.step_metadata or {}).get("provider_telemetry"), dict)), None)
        assert spec_step is not None, f"dto={dto.status}/{dto.error_code}, steps={[(s.stage_name, list((s.step_metadata or {}).keys())) for s in steps]}"
        tel_dict = (spec_step.step_metadata or {}).get("provider_telemetry")
        assert isinstance(tel_dict, dict)
        assert tel_dict["provider_vendor"] == "groq"
        assert tel_dict["structured_output_mode"] == "json_object"
        assert tel_dict["http_status"] is None
        assert tel_dict["external_execution_verified"] is False
        assert tel_dict["scientific_cohort_eligible"] is False
        # Re-validate via ProviderExecutionTelemetry
        re_tel = ProviderExecutionTelemetry.model_validate(tel_dict)
        assert re_tel.sdk_invocation_count == 1
    finally:
        db.close()
        engine.dispose()
