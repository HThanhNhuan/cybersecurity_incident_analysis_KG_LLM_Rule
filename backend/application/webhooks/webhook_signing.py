"""HMAC-SHA256 signature generation and constant-time verification for outbound webhooks."""

from __future__ import annotations

import hashlib
import hmac


def compute_webhook_signature(payload_bytes: bytes, secret: str) -> str:
    """Compute HMAC-SHA256 signature for webhook payload.

    Args:
        payload_bytes: Serialized JSON bytes of the payload.
        secret: Shared secret string.

    Returns:
        Hex-encoded signature formatted as 'sha256=<hex>'.
    """
    mac = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def verify_webhook_signature(payload_bytes: bytes, signature_header: str, secret: str) -> bool:
    """Verify webhook payload signature using constant-time comparison.

    Args:
        payload_bytes: Serialized JSON bytes of the payload.
        signature_header: Header value received, with or without 'sha256=' prefix.
        secret: Shared secret string.

    Returns:
        True if signature matches, False otherwise.
    """
    if not signature_header or not secret:
        return False

    computed = compute_webhook_signature(payload_bytes, secret)

    if signature_header.startswith("sha256="):
        return hmac.compare_digest(computed, signature_header)

    expected_hex = computed[len("sha256=") :]
    return hmac.compare_digest(expected_hex, signature_header)

