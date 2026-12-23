"""Tests for Outbound Webhook delivery inspection, failure isolation, and capabilities (Phase APP-3.7)."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock
import httpx
from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session

from backend.api.dependencies import get_generation_workflow
from backend.application.dto import GenerationRunDTO, SigmaRuleDTO
from backend.application.services import GenerationWorkflowService
from backend.application.webhooks.webhook_dispatcher import WebhookDispatcher
from backend.persistence.models import (
    GenerationRunRecord,
    SigmaRuleRecord,
    WebhookDeliveryRecord,
)
from backend.persistence.repositories import WebhookDeliveryRepository


def test_list_webhook_deliveries_empty(client: TestClient) -> None:
    """GET /api/v1/webhook-deliveries returns empty list when no deliveries exist."""
    resp = client.get("/api/v1/webhook-deliveries")
    assert resp.status_code == 200
    data = resp.json()
    assert data["items"] == []
    assert data["total"] == 0
    assert data["limit"] == 50
    assert data["offset"] == 0


def test_list_webhook_deliveries_with_filters(
    client: TestClient, test_db_session: Session
) -> None:
    """GET /api/v1/webhook-deliveries correctly filters by event_type and delivery_status."""
    repo = WebhookDeliveryRepository(test_db_session)

    rec1 = WebhookDeliveryRecord(
        id="del-uuid-001",
        event_id="evt-001",
        event_type="generation.completed",
        resource_id="gen-001",
        target_url="https://siem.corp.internal/hooks",
        attempt_count=1,
        delivery_status="DELIVERED",
        last_http_status=200,
        last_error=None,
        created_at=datetime.now(timezone.utc),
    )
    rec2 = WebhookDeliveryRecord(
        id="del-uuid-002",
        event_id="evt-002",
        event_type="generation.failed",
        resource_id="gen-002",
        target_url="https://siem.corp.internal/hooks",
        attempt_count=3,
        delivery_status="FAILED",
        last_http_status=500,
        last_error="Server error 500",
        created_at=datetime.now(timezone.utc),
    )
    repo.save(rec1)
    repo.save(rec2)
    test_db_session.commit()

    # Filter by event_type
    resp = client.get("/api/v1/webhook-deliveries?event_type=generation.completed")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    assert data["items"][0]["id"] == "del-uuid-001"

    # Filter by delivery_status
    resp = client.get("/api/v1/webhook-deliveries?delivery_status=FAILED")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    assert data["items"][0]["id"] == "del-uuid-002"


def test_get_webhook_delivery_by_id(client: TestClient, test_db_session: Session) -> None:
    """GET /api/v1/webhook-deliveries/{id} returns 200 for existing and 404 for unknown."""
    repo = WebhookDeliveryRepository(test_db_session)
    rec = WebhookDeliveryRecord(
        id="del-uuid-get-test",
        event_id="evt-get-test",
        event_type="rule.ready",
        resource_id="rule-get-test",
        target_url="https://siem.corp.internal/hooks",
        attempt_count=1,
        delivery_status="DELIVERED",
        last_http_status=200,
        last_error=None,
        created_at=datetime.now(timezone.utc),
    )
    repo.save(rec)
    test_db_session.commit()

    resp = client.get("/api/v1/webhook-deliveries/del-uuid-get-test")
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == "del-uuid-get-test"
    assert data["event_type"] == "rule.ready"
    assert data["delivery_status"] == "DELIVERED"

    # 404 for unknown
    resp_404 = client.get("/api/v1/webhook-deliveries/unknown-uuid-999")
    assert resp_404.status_code == 404
    assert resp_404.json()["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_webhook_delivery_failure_does_not_fail_generation(
    client: TestClient, test_db_session: Session
) -> None:
    """Authority Decoupling: Webhook HTTP failure MUST NOT roll back or fail generation run."""
    seeded_run = (
        test_db_session.query(GenerationRunRecord)
        .filter_by(authoritative_case_id="case_01_powershell_encoded")
        .first()
    )
    assert seeded_run is not None
    seeded_rule = test_db_session.query(SigmaRuleRecord).filter_by(generation_run_id=seeded_run.id).first()

    mock_run_dto = GenerationRunDTO.from_record(seeded_run)
    mock_rule_dto = SigmaRuleDTO.from_record(seeded_rule) if seeded_rule else None

    mock_workflow = MagicMock(spec=GenerationWorkflowService)
    mock_workflow.run_generation.return_value = (mock_run_dto, mock_rule_dto)
    client.app.dependency_overrides[get_generation_workflow] = lambda: mock_workflow

    # Configure webhook to fail with 500
    def failing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Downstream SIEM Internal Error")

    transport = httpx.MockTransport(failing_handler)
    client.app.state.webhook_dispatcher = WebhookDispatcher(
        timeout_seconds=1.0,
        max_attempts=2,
        allow_localhost=True,
        transport=transport,
    )
    client.app.state.webhook_config = {
        "enabled": True,
        "target_url": "http://127.0.0.1:9090/webhook",
        "secret": "test_secret_key",
        "mode": "TEST",
        "max_attempts": 2,
    }

    try:
        resp = client.post(
            f"/api/v1/tickets/{seeded_run.ticket.ticket_id}/generation-runs",
            json={"logical_rule_id": "LR-TEST-WEBHOOK"},
        )

        # Generation run MUST succeed with 201 regardless of webhook failure
        assert resp.status_code == 201
        data = resp.json()
        # 1. Delivery failure does not modify completed generation run
        assert data["status"] == "COMPLETED"
        # 2. Delivery failure does not revoke RULE_READY
        assert data["current_stage"] == "RULE_READY"

        # 3. Delivery failure does not change ACTIVE Sigma rule state
        if seeded_rule:
            refreshed_rule = test_db_session.query(SigmaRuleRecord).filter_by(id=seeded_rule.id).first()
            assert refreshed_rule is not None
            assert refreshed_rule.status == "ACTIVE"

        # Webhook delivery records MUST reflect failure
        deliveries = client.get("/api/v1/webhook-deliveries").json()["items"]
        assert len(deliveries) >= 1
        failed_deliveries = [d for d in deliveries if d["delivery_status"] == "FAILED"]
        assert len(failed_deliveries) >= 1
        assert failed_deliveries[0]["attempt_count"] == 2
        assert failed_deliveries[0]["last_http_status"] == 500

    finally:
        client.app.dependency_overrides.pop(get_generation_workflow, None)
        client.app.state.webhook_dispatcher = None
        client.app.state.webhook_config = None


def test_webhook_delivery_success_on_generation(
    client: TestClient, test_db_session: Session
) -> None:
    """Webhook successfully delivered post-commit on generation run."""
    seeded_run = (
        test_db_session.query(GenerationRunRecord)
        .filter_by(authoritative_case_id="case_01_powershell_encoded")
        .first()
    )
    assert seeded_run is not None
    seeded_rule = test_db_session.query(SigmaRuleRecord).filter_by(generation_run_id=seeded_run.id).first()

    mock_run_dto = GenerationRunDTO.from_record(seeded_run)
    mock_rule_dto = SigmaRuleDTO.from_record(seeded_rule) if seeded_rule else None

    mock_workflow = MagicMock(spec=GenerationWorkflowService)
    mock_workflow.run_generation.return_value = (mock_run_dto, mock_rule_dto)
    client.app.dependency_overrides[get_generation_workflow] = lambda: mock_workflow

    recorded_requests = []

    def success_handler(request: httpx.Request) -> httpx.Response:
        recorded_requests.append(request)
        return httpx.Response(200, json={"status": "accepted"})

    transport = httpx.MockTransport(success_handler)
    client.app.state.webhook_dispatcher = WebhookDispatcher(
        timeout_seconds=1.0,
        max_attempts=1,
        allow_localhost=True,
        transport=transport,
    )
    client.app.state.webhook_config = {
        "enabled": True,
        "target_url": "http://127.0.0.1:9090/webhook",
        "secret": "test_secret_key",
        "mode": "TEST",
        "max_attempts": 1,
    }

    try:
        resp = client.post(
            f"/api/v1/tickets/{seeded_run.ticket.ticket_id}/generation-runs",
            json={"logical_rule_id": "LR-TEST-SUCCESS"},
        )
        assert resp.status_code == 201

        # Check recorded requests sent
        assert len(recorded_requests) >= 1
        event_types = [req.headers.get("X-Webhook-Event-Type") for req in recorded_requests]
        assert "generation.completed" in event_types
        if mock_rule_dto:
            assert "rule.ready" in event_types

        # Delivery records updated in DB
        deliveries = client.get("/api/v1/webhook-deliveries").json()["items"]
        delivered = [d for d in deliveries if d["delivery_status"] == "DELIVERED"]
        assert len(delivered) >= 1
        assert delivered[0]["attempt_count"] == 1
        assert delivered[0]["last_http_status"] == 200

    finally:
        client.app.dependency_overrides.pop(get_generation_workflow, None)
        client.app.state.webhook_dispatcher = None
        client.app.state.webhook_config = None


def test_evaluation_run_dispatches_webhook(
    client: TestClient, test_db_session: Session
) -> None:
    """Evaluation runs emit evaluation.completed webhook."""
    seeded_rule = test_db_session.query(SigmaRuleRecord).first()
    assert seeded_rule is not None

    recorded_requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded_requests.append(request)
        return httpx.Response(200, json={"status": "ok"})

    transport = httpx.MockTransport(handler)
    client.app.state.webhook_dispatcher = WebhookDispatcher(
        timeout_seconds=1.0,
        max_attempts=1,
        allow_localhost=True,
        transport=transport,
    )
    client.app.state.webhook_config = {
        "enabled": True,
        "target_url": "http://127.0.0.1:9090/webhook",
        "secret": "test_secret_key",
        "mode": "TEST",
        "max_attempts": 1,
    }

    try:
        resp = client.post(
            f"/api/v1/rules/{seeded_rule.id}/evaluation-runs",
            json={"case_id": "case_01_powershell_encoded"},
        )
        assert resp.status_code == 201

        assert len(recorded_requests) >= 1
        event_types = [req.headers.get("X-Webhook-Event-Type") for req in recorded_requests]
        assert "evaluation.completed" in event_types

        # Webhook delivery persisted
        deliveries = client.get("/api/v1/webhook-deliveries?event_type=evaluation.completed").json()["items"]
        assert len(deliveries) >= 1
        assert deliveries[0]["delivery_status"] == "DELIVERED"
    finally:
        client.app.state.webhook_dispatcher = None
        client.app.state.webhook_config = None


def test_replay_run_dispatches_webhook(
    client: TestClient, test_db_session: Session
) -> None:
    """Replay runs emit replay.completed webhook."""
    seeded_rule = test_db_session.query(SigmaRuleRecord).first()
    assert seeded_rule is not None

    recorded_requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded_requests.append(request)
        return httpx.Response(200, json={"status": "ok"})

    transport = httpx.MockTransport(handler)
    client.app.state.webhook_dispatcher = WebhookDispatcher(
        timeout_seconds=1.0,
        max_attempts=1,
        allow_localhost=True,
        transport=transport,
    )
    client.app.state.webhook_config = {
        "enabled": True,
        "target_url": "http://127.0.0.1:9090/webhook",
        "secret": "test_secret_key",
        "mode": "TEST",
        "max_attempts": 1,
    }

    try:
        resp = client.post(f"/api/v1/rules/{seeded_rule.id}/replay-runs")
        assert resp.status_code == 201

        assert len(recorded_requests) >= 1
        event_types = [req.headers.get("X-Webhook-Event-Type") for req in recorded_requests]
        assert "replay.completed" in event_types

        # Webhook delivery persisted
        deliveries = client.get("/api/v1/webhook-deliveries?event_type=replay.completed").json()["items"]
        assert len(deliveries) >= 1
        assert deliveries[0]["delivery_status"] == "DELIVERED"
    finally:
        client.app.state.webhook_dispatcher = None
        client.app.state.webhook_config = None


def test_capabilities_reports_webhook_status(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """GET /api/v1/capabilities dynamically reflects webhook readiness."""
    # 1. Disabled (default)
    monkeypatch.setenv("WEBHOOK_ENABLED", "false")
    resp = client.get("/api/v1/capabilities")
    assert resp.status_code == 200
    assert resp.json()["components"]["webhooks"] == "DISABLED"

    # 2. Enabled but not configured (missing secret/target)
    monkeypatch.setenv("WEBHOOK_ENABLED", "true")
    monkeypatch.setenv("WEBHOOK_TARGET_URL", "")
    monkeypatch.setenv("WEBHOOK_SECRET", "")
    resp = client.get("/api/v1/capabilities")
    assert resp.status_code == 200
    assert resp.json()["components"]["webhooks"] == "NOT_CONFIGURED"

    # 3. Enabled but secret missing
    monkeypatch.setenv("WEBHOOK_TARGET_URL", "https://siem.example.com/hooks")
    monkeypatch.setenv("WEBHOOK_SECRET", "")
    resp = client.get("/api/v1/capabilities")
    assert resp.json()["components"]["webhooks"] == "NOT_CONFIGURED"

    # 4. Malformed/unsupported schemes -> NOT_CONFIGURED
    monkeypatch.setenv("WEBHOOK_SECRET", "super-secret-key-123")
    monkeypatch.setenv("WEBHOOK_TARGET_URL", "ftp://siem.example.com/hooks")
    resp = client.get("/api/v1/capabilities")
    assert resp.json()["components"]["webhooks"] == "NOT_CONFIGURED"

    monkeypatch.setenv("WEBHOOK_TARGET_URL", "invalid_url_without_scheme")
    resp = client.get("/api/v1/capabilities")
    assert resp.json()["components"]["webhooks"] == "NOT_CONFIGURED"

    # 5. Localhost/private/link-local targets in NORMAL mode -> NOT_CONFIGURED
    for forbidden_url in [
        "http://localhost:8000/hooks",
        "http://127.0.0.1:8000/hooks",
        "http://10.0.0.1:8000/hooks",
        "http://192.168.1.1:8000/hooks",
        "http://169.254.1.1:8000/hooks",
        "http://[::1]:8000/hooks",
    ]:
        monkeypatch.setenv("WEBHOOK_TARGET_URL", forbidden_url)
        resp = client.get("/api/v1/capabilities")
        assert resp.json()["components"]["webhooks"] == "NOT_CONFIGURED"

    # 6. Credential-bearing target URLs -> NOT_CONFIGURED
    monkeypatch.setenv("WEBHOOK_TARGET_URL", "https://admin:password123@siem.example.com/hooks")
    resp = client.get("/api/v1/capabilities")
    assert resp.json()["components"]["webhooks"] == "NOT_CONFIGURED"

    # 7. Available (valid enabled/configured NORMAL-mode target)
    monkeypatch.setenv("WEBHOOK_ENABLED", "true")
    monkeypatch.setenv("WEBHOOK_TARGET_URL", "https://siem.example.com/hooks")
    monkeypatch.setenv("WEBHOOK_SECRET", "super-secret-key-123")
    resp = client.get("/api/v1/capabilities")
    assert resp.status_code == 200
    assert resp.json()["components"]["webhooks"] == "AVAILABLE"


def test_unsafe_credential_bearing_url_never_persisted_verbatim(
    client: TestClient, test_db_session: Session
) -> None:
    """A URL containing embedded credentials must never be persisted verbatim or exposed."""
    from backend.application.webhooks import WebhookEventFactory, WebhookService

    sensitive_pass = "super_secret_credentials_xyz"
    raw_unsafe_url = f"https://admin:{sensitive_pass}@siem.example.com/webhook"

    service = WebhookService(
        session=test_db_session,
        config={
            "enabled": True,
            "target_url": raw_unsafe_url,
            "secret": "some_secret",
            "mode": "TEST",
        },
    )

    envelope = WebhookEventFactory.create_generation_completed_event(
        generation_run_id="gen-test-cred-001",
        ticket_id="TICKET-CRED-001",
        status="COMPLETED",
        generation_architecture="KG_ASSISTED",
        mode="LIVE_GENERATION",
    )

    record = service.dispatch_event(envelope)
    assert record is not None
    assert record.target_url == "REJECTED_TARGET"
    assert record.delivery_status == "FAILED"
    assert record.attempt_count == 0
    assert sensitive_pass not in (record.last_error or "")
    assert sensitive_pass not in record.target_url

    # Inspect through REST endpoint
    resp = client.get(f"/api/v1/webhook-deliveries/{record.id}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["target_url"] == "REJECTED_TARGET"
    assert sensitive_pass not in resp.text
    assert "admin:" not in resp.text


def test_rejected_ssrf_target_performs_zero_outbound_http_requests(
    client: TestClient, test_db_session: Session
) -> None:
    """SSRF-rejected target URLs must perform zero outbound HTTP requests."""
    from backend.application.webhooks import WebhookEventFactory, WebhookService

    recorded_requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded_requests.append(request)
        return httpx.Response(200, json={"status": "ok"})

    transport = httpx.MockTransport(handler)
    dispatcher = WebhookDispatcher(
        timeout_seconds=1.0,
        max_attempts=3,
        allow_localhost=False,  # NORMAL mode
        transport=transport,
    )

    service = WebhookService(
        session=test_db_session,
        dispatcher=dispatcher,
        config={
            "enabled": True,
            "target_url": "http://10.0.0.1:8000/webhook",  # Private IP in NORMAL mode
            "secret": "some_secret",
            "mode": "NORMAL",
        },
    )

    envelope = WebhookEventFactory.create_generation_completed_event(
        generation_run_id="gen-test-ssrf-001",
        ticket_id="TICKET-SSRF-001",
        status="COMPLETED",
        generation_architecture="KG_ASSISTED",
        mode="LIVE_GENERATION",
    )

    record = service.dispatch_event(envelope)
    assert record is not None
    assert record.target_url == "REJECTED_TARGET"
    assert record.delivery_status == "FAILED"
    assert record.attempt_count == 0

    # Critical assertion: zero outbound requests occurred
    assert len(recorded_requests) == 0

