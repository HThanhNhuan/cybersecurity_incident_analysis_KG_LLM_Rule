"""Unit tests for webhook HMAC-SHA256 signing and constant-time verification."""

from __future__ import annotations

import json
from backend.application.webhooks.webhook_signing import (
    compute_webhook_signature,
    verify_webhook_signature,
)


def test_compute_signature_deterministic() -> None:
    """HMAC-SHA256 signature is deterministic for identical payloads and secrets."""
    payload = json.dumps({"event": "test", "id": 123}, sort_keys=True).encode("utf-8")
    secret = "super_secret_key_123"

    sig1 = compute_webhook_signature(payload, secret)
    sig2 = compute_webhook_signature(payload, secret)

    assert sig1 == sig2
    assert sig1.startswith("sha256=")
    assert len(sig1) == 7 + 64


def test_verify_signature_matching() -> None:
    """Signature verification succeeds for matching payload and secret."""
    payload = b'{"status": "ok"}'
    secret = "correct_secret"

    sig = compute_webhook_signature(payload, secret)

    # Verification with 'sha256=' prefix
    assert verify_webhook_signature(payload, sig, secret) is True

    # Verification without 'sha256=' prefix
    raw_hex = sig[len("sha256=") :]
    assert verify_webhook_signature(payload, raw_hex, secret) is True


def test_verify_signature_fails_on_tampered_payload() -> None:
    """Signature verification fails when payload is tampered."""
    payload = b'{"amount": 100}'
    tampered_payload = b'{"amount": 1000}'
    secret = "my_secret"

    sig = compute_webhook_signature(payload, secret)
    assert verify_webhook_signature(tampered_payload, sig, secret) is False


def test_verify_signature_fails_on_wrong_secret() -> None:
    """Signature verification fails when secret is different."""
    payload = b'{"amount": 100}'
    secret1 = "secret_one"
    secret2 = "secret_two"

    sig = compute_webhook_signature(payload, secret1)
    assert verify_webhook_signature(payload, sig, secret2) is False


def test_verify_signature_fails_on_empty_inputs() -> None:
    """Signature verification fails cleanly on empty signature or secret."""
    payload = b'{"test": 1}'
    assert verify_webhook_signature(payload, "", "secret") is False
    assert verify_webhook_signature(payload, "sha256=abc", "") is False

