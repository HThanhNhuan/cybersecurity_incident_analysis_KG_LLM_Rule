"""Unit tests for WebhookDispatcher and SSRF validation."""

from __future__ import annotations

import httpx
import pytest

from backend.application.webhooks.webhook_dispatcher import (
    WebhookDispatcher,
    validate_webhook_url,
)
from backend.application.webhooks.webhook_models import (
    WebhookEventEnvelope,
    WebhookEventType,
)
from backend.application.webhooks.webhook_signing import verify_webhook_signature


def test_ssrf_rejects_non_http_schemes() -> None:
    """SSRF guard rejects ftp, file, gopher schemes."""
    assert validate_webhook_url("ftp://example.com/webhook")[0] is False
    assert validate_webhook_url("file:///etc/passwd")[0] is False
    assert validate_webhook_url("gopher://127.0.0.1:70")[0] is False


def test_ssrf_rejects_embedded_credentials() -> None:
    """SSRF guard rejects URLs containing userinfo credentials."""
    assert validate_webhook_url("http://user:pass@example.com/webhook")[0] is False
    assert validate_webhook_url("https://admin@example.com/webhook")[0] is False


def test_ssrf_normal_mode_blocks_localhost_and_private_ips() -> None:
    """In normal (production) mode, localhost, private, and link-local IPs are blocked."""
    assert validate_webhook_url("http://localhost:8000/webhook", allow_localhost=False)[0] is False
    assert validate_webhook_url("http://127.0.0.1:8000/webhook", allow_localhost=False)[0] is False
    assert validate_webhook_url("http://[::1]:8000/webhook", allow_localhost=False)[0] is False
    assert validate_webhook_url("http://10.0.0.1:8000/webhook", allow_localhost=False)[0] is False
    assert validate_webhook_url("http://192.168.1.1:8000/webhook", allow_localhost=False)[0] is False
    assert validate_webhook_url("http://169.254.1.1:8000/webhook", allow_localhost=False)[0] is False



def test_ssrf_test_mode_permits_localhost() -> None:
    """In test mode (allow_localhost=True), localhost and 127.0.0.1 are permitted."""
    valid, err = validate_webhook_url("http://127.0.0.1:8000/webhook", allow_localhost=True)
    assert valid is True
    assert err is None

    valid, err = validate_webhook_url("http://localhost:8000/webhook", allow_localhost=True)
    assert valid is True
    assert err is None


def test_dispatcher_successful_delivery() -> None:
    """Dispatcher successfully delivers payload and sets appropriate headers."""
    recorded_requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded_requests.append(request)
        return httpx.Response(200, json={"status": "received"})

    transport = httpx.MockTransport(handler)
    dispatcher = WebhookDispatcher(
        timeout_seconds=2.0,
        max_attempts=3,
        allow_localhost=True,
        transport=transport,
    )

    envelope = WebhookEventEnvelope(
        event_id="evt-123",
        event_type=WebhookEventType.GENERATION_COMPLETED.value,
        event_version="1.0",
        occurred_at="2026-11-04T12:00:00Z",
        resource_type="generation_run",
        resource_id="gen-run-456",
        data={"status": "COMPLETED"},
    )

    secret = "test_webhook_secret_key"
    success, attempts, status_code, err = dispatcher.dispatch(
        target_url="http://127.0.0.1:9000/hooks",
        secret=secret,
        envelope=envelope,
    )

    assert success is True
    assert attempts == 1
    assert status_code == 200
    assert err is None
    assert len(recorded_requests) == 1

    req = recorded_requests[0]
    assert req.headers["Content-Type"] == "application/json"
    assert req.headers["X-Webhook-Event-Id"] == "evt-123"
    assert req.headers["X-Webhook-Event-Type"] == WebhookEventType.GENERATION_COMPLETED.value
    assert req.headers["X-Webhook-Timestamp"] == "2026-11-04T12:00:00Z"
    assert "X-Webhook-Signature" in req.headers

    # Verify signature
    assert verify_webhook_signature(req.content, req.headers["X-Webhook-Signature"], secret) is True


def test_dispatcher_retries_on_500_until_max_attempts() -> None:
    """Dispatcher retries on 500 error up to max_attempts."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(500, text="Internal Server Error")

    transport = httpx.MockTransport(handler)
    dispatcher = WebhookDispatcher(
        timeout_seconds=1.0,
        max_attempts=3,
        allow_localhost=True,
        transport=transport,
    )

    envelope = WebhookEventEnvelope(
        event_id="evt-retry",
        event_type=WebhookEventType.RULE_READY.value,
        occurred_at="2026-11-04T12:00:00Z",
        resource_type="rule",
        resource_id="rule-789",
        data={"title": "Test Rule"},
    )

    success, attempts, status_code, err = dispatcher.dispatch(
        target_url="http://127.0.0.1:9000/hooks",
        secret="secret",
        envelope=envelope,
    )

    assert success is False
    assert attempts == 3
    assert status_code == 500
    assert len(calls) == 3
    assert "Server returned HTTP 500" in (err or "")


def test_dispatcher_does_not_retry_on_400_client_error() -> None:
    """Dispatcher terminates immediately on 400 client error without retry."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(400, text="Bad Request")

    transport = httpx.MockTransport(handler)
    dispatcher = WebhookDispatcher(
        timeout_seconds=1.0,
        max_attempts=3,
        allow_localhost=True,
        transport=transport,
    )

    envelope = WebhookEventEnvelope(
        event_id="evt-client-err",
        event_type=WebhookEventType.RULE_READY.value,
        occurred_at="2026-11-04T12:00:00Z",
        resource_type="rule",
        resource_id="rule-789",
        data={"title": "Test Rule"},
    )

    success, attempts, status_code, err = dispatcher.dispatch(
        target_url="http://127.0.0.1:9000/hooks",
        secret="secret",
        envelope=envelope,
    )

    assert success is False
    assert attempts == 1  # No retry on 400
    assert status_code == 400
    assert len(calls) == 1
    assert "Client error HTTP 400" in (err or "")

