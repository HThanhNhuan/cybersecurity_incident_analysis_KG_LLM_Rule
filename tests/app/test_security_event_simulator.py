"""Tests for scripts/simulate_security_event.py."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any, Dict
import httpx
import pytest

from scripts.security_event_adapter import (
    SimulatorEvent,
    adapt_event_to_ticket_request,
)
from scripts.simulate_security_event import run_simulator

FIXTURES_DIR = Path(__file__).resolve().parent.parent.parent / "scripts" / "fixtures" / "security_events"
CASE_01_PATH = FIXTURES_DIR / "case_01_powershell_encoded.json"


class MockTransport(httpx.BaseTransport):
    """Custom mock transport for controlled HTTP responses."""

    def __init__(self, handler) -> None:
        self.handler = handler
        self.requests = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)


def test_dry_run_performs_no_http_request() -> None:
    """8. Dry-run performs no HTTP request."""
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(201, json={"status": "INGESTED"})

    client = httpx.Client(transport=MockTransport(handler))
    exit_code = run_simulator(
        file_path=CASE_01_PATH,
        dry_run=True,
        client=client,
    )
    assert exit_code == 0
    assert len(requests) == 0, "Dry-run must not make any HTTP requests."


def test_http_201_ingestion_success() -> None:
    """9. HTTP 201 ingestion is reported as success."""
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/tickets"
        return httpx.Response(
            201,
            json={
                "id": "uuid-1234",
                "ticket_id": "TICKET-DEMO-TEST",
                "severity": "HIGH",
                "status": "INGESTED",
            },
        )

    client = httpx.Client(transport=MockTransport(handler))
    exit_code = run_simulator(
        file_path=CASE_01_PATH,
        ticket_id="TICKET-DEMO-TEST",
        client=client,
    )
    assert exit_code == 0


def test_http_409_duplicate_handled_deterministically() -> None:
    """10. HTTP 409 duplicate is handled deterministically."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            409,
            json={
                "error": {
                    "code": "DUPLICATE_TICKET_ID",
                    "message": "Security ticket with this ID already exists.",
                }
            },
        )

    # Without --reuse-existing: must exit 1
    client1 = httpx.Client(transport=MockTransport(handler))
    exit_code1 = run_simulator(
        file_path=CASE_01_PATH,
        ticket_id="TICKET-DEMO-DUP",
        reuse_existing=False,
        client=client1,
    )
    assert exit_code1 == 1

    # With --reuse-existing: must exit 0
    client2 = httpx.Client(transport=MockTransport(handler))
    exit_code2 = run_simulator(
        file_path=CASE_01_PATH,
        ticket_id="TICKET-DEMO-DUP",
        reuse_existing=True,
        client=client2,
    )
    assert exit_code2 == 0


def test_generation_not_invoked_without_generate() -> None:
    """11. Generation is not invoked without --generate."""
    requested_urls = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(request.url.path)
        return httpx.Response(201, json={"status": "INGESTED", "ticket_id": "TICKET-DEMO-1"})

    client = httpx.Client(transport=MockTransport(handler))
    exit_code = run_simulator(
        file_path=CASE_01_PATH,
        ticket_id="TICKET-DEMO-1",
        generate=False,
        client=client,
    )
    assert exit_code == 0
    assert len(requested_urls) == 1
    assert requested_urls[0] == "/api/v1/tickets"


def test_generation_invoked_with_generate(capsys: pytest.CaptureFixture[str]) -> None:
    """12. With --generate, generation endpoint is invoked and outputs COMPLETED / RULE_READY."""
    requested_urls = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(request.url.path)
        if request.url.path == "/api/v1/tickets":
            return httpx.Response(201, json={"status": "INGESTED", "ticket_id": "TICKET-DEMO-GEN"})
        elif "/generation-runs" in request.url.path:
            return httpx.Response(
                201,
                json={
                    "id": "gen-run-uuid-1",
                    "ticket_id": "ticket-uuid-1",
                    "mode": "LIVE_GENERATION",
                    "status": "COMPLETED",
                    "current_stage": "RULE_READY",
                    "research_checkpoint": "f38dd00",
                    "generation_architecture": "KG_ASSISTED",
                    "started_at": "2026-10-31T08:00:00Z",
                    "steps": [
                        {
                            "id": "step-uuid-12",
                            "generation_run_id": "gen-run-uuid-1",
                            "stage_name": "RULE_READY",
                            "step_order": 12,
                            "status": "SUCCESS",
                            "execution_mode": "EXECUTED",
                            "step_metadata": {
                                "rule_id": "rule-uuid-999",
                                "logical_rule_id": "LR-DEMO-1",
                            },
                            "created_at": "2026-10-31T08:00:05Z",
                        }
                    ],
                },
            )
        return httpx.Response(404)

    client = httpx.Client(transport=MockTransport(handler))
    exit_code = run_simulator(
        file_path=CASE_01_PATH,
        ticket_id="TICKET-DEMO-GEN",
        generate=True,
        client=client,
    )
    assert exit_code == 0
    assert len(requested_urls) == 2
    assert requested_urls[0] == "/api/v1/tickets"
    assert requested_urls[1] == "/api/v1/tickets/TICKET-DEMO-GEN/generation-runs"

    captured = capsys.readouterr()
    assert "Generation Run ID: gen-run-uuid-1" in captured.out
    assert "Status: COMPLETED" in captured.out
    assert "Stage: RULE_READY" in captured.out
    assert "Generation Architecture: KG_ASSISTED" in captured.out
    assert "Rule ID: rule-uuid-999" in captured.out


def test_generation_success_missing_rule_id_step_metadata(capsys: pytest.CaptureFixture[str]) -> None:
    """Missing rule_id in RULE_READY step metadata does not invent a fake rule ID."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/tickets":
            return httpx.Response(201, json={"status": "INGESTED", "ticket_id": "TICKET-DEMO-GEN2"})
        elif "/generation-runs" in request.url.path:
            return httpx.Response(
                201,
                json={
                    "id": "gen-run-uuid-2",
                    "ticket_id": "ticket-uuid-2",
                    "mode": "LIVE_GENERATION",
                    "status": "COMPLETED",
                    "current_stage": "RULE_READY",
                    "research_checkpoint": "f38dd00",
                    "generation_architecture": "KG_ASSISTED",
                    "started_at": "2026-10-31T08:00:00Z",
                    "steps": [
                        {
                            "id": "step-uuid-12",
                            "generation_run_id": "gen-run-uuid-2",
                            "stage_name": "RULE_READY",
                            "step_order": 12,
                            "status": "SUCCESS",
                            "execution_mode": "EXECUTED",
                            "step_metadata": {},
                            "created_at": "2026-10-31T08:00:05Z",
                        }
                    ],
                },
            )
        return httpx.Response(404)

    client = httpx.Client(transport=MockTransport(handler))
    exit_code = run_simulator(
        file_path=CASE_01_PATH,
        ticket_id="TICKET-DEMO-GEN2",
        generate=True,
        client=client,
    )
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Status: COMPLETED" in captured.out
    assert "Stage: RULE_READY" in captured.out
    assert "Rule ID:" not in captured.out


def test_generation_fail_closed_surfaced_honestly(capsys: pytest.CaptureFixture[str]) -> None:
    """13. Generation fail-closed response is surfaced honestly with canonical error envelope."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/tickets":
            return httpx.Response(201, json={"status": "INGESTED", "ticket_id": "TICKET-DEMO-FAIL"})
        elif "/generation-runs" in request.url.path:
            return httpx.Response(
                409,
                json={
                    "error": {
                        "code": "LLM_GENERATION_DISABLED",
                        "message": "Live LLM generation is disabled in current runtime configuration.",
                        "stage": "DETECTION_DRAFT_GENERATION",
                    },
                    "generation_run_id": "gen-run-uuid-fail-001",
                },
            )
        return httpx.Response(404)

    client = httpx.Client(transport=MockTransport(handler))
    exit_code = run_simulator(
        file_path=CASE_01_PATH,
        ticket_id="TICKET-DEMO-FAIL",
        generate=True,
        client=client,
    )
    assert exit_code == 1, "Simulator must return non-zero exit code on generation failure."

    captured = capsys.readouterr()
    assert "Error Code: LLM_GENERATION_DISABLED" in captured.err
    assert "Current Stage: DETECTION_DRAFT_GENERATION" in captured.err
    assert "Message: Live LLM generation is disabled in current runtime configuration." in captured.err
    assert "Generation Run ID: gen-run-uuid-fail-001" in captured.err


def test_generation_fail_closed_envelope_without_run_id(capsys: pytest.CaptureFixture[str]) -> None:
    """Canonical error envelope without generation_run_id does not invent one."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/tickets":
            return httpx.Response(201, json={"status": "INGESTED", "ticket_id": "TICKET-DEMO-FAIL2"})
        elif "/generation-runs" in request.url.path:
            return httpx.Response(
                422,
                json={
                    "error": {
                        "code": "DETECTION_SPEC_NOT_VERIFIED",
                        "message": "Detection specification verification failed.",
                        "stage": "VALIDATION",
                    }
                },
            )
        return httpx.Response(404)

    client = httpx.Client(transport=MockTransport(handler))
    exit_code = run_simulator(
        file_path=CASE_01_PATH,
        ticket_id="TICKET-DEMO-FAIL2",
        generate=True,
        client=client,
    )
    assert exit_code == 1
    captured = capsys.readouterr()
    assert "Error Code: DETECTION_SPEC_NOT_VERIFIED" in captured.err
    assert "Current Stage: VALIDATION" in captured.err
    assert "Generation Run ID:" not in captured.err


def test_safety_no_subprocess_execution() -> None:
    """14. No subprocess / shell execution exists in simulator implementation."""
    scripts_dir = Path(__file__).resolve().parent.parent.parent / "scripts"
    files_to_check = [
        scripts_dir / "security_event_adapter.py",
        scripts_dir / "simulate_security_event.py",
    ]

    forbidden_modules = {"subprocess", "os.system", "popen", "pty"}
    forbidden_calls = {"system", "popen", "spawn", "execv", "execve"}

    for script_file in files_to_check:
        assert script_file.exists(), f"File {script_file} does not exist."
        content = script_file.read_text(encoding="utf-8")
        parsed = ast.parse(content, filename=str(script_file))

        for node in ast.walk(parsed):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden_modules, f"Forbidden import {alias.name} in {script_file}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module not in forbidden_modules, f"Forbidden from-import {node.module} in {script_file}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, f"Forbidden call {node.func.id} in {script_file}"
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, f"Forbidden attr call {node.func.attr} in {script_file}"


def test_fastapi_ticket_ingestion_integration(client) -> None:
    """15. Optional integration test using FastAPI TestClient with isolated test database."""
    with open(CASE_01_PATH, "r", encoding="utf-8") as f:
        event = SimulatorEvent.from_dict(json.load(f))

    payload = adapt_event_to_ticket_request(event, ticket_id="TICKET-DEMO-INTEGRATION-001")

    # Ingest through live FastAPI TestClient
    resp = client.post("/api/v1/tickets", json=payload)
    assert resp.status_code == 201, f"Failed ticket ingestion: {resp.text}"

    ticket_data = resp.json()
    assert ticket_data["ticket_id"] == "TICKET-DEMO-INTEGRATION-001"
    assert ticket_data["status"] == "INGESTED"
    assert "powershell.exe" in ticket_data["raw_content"]
    assert "WORKSTATION-042" in ticket_data["raw_content"]
