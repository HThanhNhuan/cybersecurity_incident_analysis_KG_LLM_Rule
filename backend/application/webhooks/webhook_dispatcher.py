"""Outbound webhook HTTP dispatcher with SSRF protection, signing, and retry semantics."""

from __future__ import annotations

import ipaddress
import logging
import socket
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

import httpx

from backend.application.webhooks.webhook_models import WebhookEventEnvelope
from backend.application.webhooks.webhook_signing import compute_webhook_signature

logger = logging.getLogger(__name__)


def validate_webhook_url(url: str, allow_localhost: bool = False) -> Tuple[bool, Optional[str]]:
    """Validate webhook destination URL against local SSRF and protocol restrictions.

    Enforces:
    - Supported schemes: http and https only.
    - Prohibits embedded credentials (userinfo).
    - Requires valid hostname.
    - In NORMAL mode (allow_localhost=False):
      * Prohibits localhost and loopback addresses.
      * Prohibits private IPv4 / IPv6 addresses.
      * Prohibits link-local, multicast, reserved, and unspecified addresses.
    - Performs local syntactic and address inspection with zero external network probes.

    Args:
        url: Destination target URL.
        allow_localhost: If True, permits localhost and loopback targets (used in test mode).

    Returns:
        Tuple of (is_valid: bool, error_message: Optional[str]).
    """
    if not url or not isinstance(url, str):
        return False, "Target URL must be a non-empty string."

    try:
        parsed = urlparse(url)
    except Exception as exc:
        return False, f"Invalid URL format: {exc}"

    if parsed.scheme not in ("http", "https"):
        return False, f"Unsupported scheme '{parsed.scheme}'. Only 'http' and 'https' are allowed."

    if parsed.username or parsed.password:
        return False, "URLs with embedded credentials (userinfo) are prohibited."

    hostname = parsed.hostname
    if not hostname:
        return False, "URL must contain a valid hostname."

    # In test mode, allow localhost and loopback targets
    if allow_localhost:
        return True, None

    # In production / NORMAL mode:
    # 1. Prohibit localhost hostnames
    host_lower = hostname.lower()
    if host_lower in ("localhost", "127.0.0.1", "::1") or host_lower.endswith(".localhost"):
        return False, "Localhost target is prohibited in production mode."

    # 2. Check if hostname is an IP address literal
    try:
        ip = ipaddress.ip_address(hostname)
        if ip.is_loopback:
            return False, f"Loopback address '{hostname}' is prohibited."
        if ip.is_private:
            return False, f"Private IP address '{hostname}' is prohibited."
        if ip.is_link_local:
            return False, f"Link-local address '{hostname}' is prohibited."
        if ip.is_multicast:
            return False, f"Multicast address '{hostname}' is prohibited."
        if ip.is_reserved:
            return False, f"Reserved IP address '{hostname}' is prohibited."
        if ip.is_unspecified:
            return False, f"Unspecified IP address '{hostname}' is prohibited."
    except ValueError:
        # Hostname is a domain name (not an IP literal)
        pass

    return True, None


class WebhookDispatcher:
    """Dispatches webhook event envelopes to configured external receivers."""

    def __init__(
        self,
        timeout_seconds: float = 5.0,
        max_attempts: int = 3,
        allow_localhost: bool = False,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.max_attempts = max(1, max_attempts)
        self.allow_localhost = allow_localhost
        self.transport = transport

    def dispatch(
        self,
        target_url: str,
        secret: str,
        envelope: WebhookEventEnvelope,
    ) -> Tuple[bool, int, Optional[int], Optional[str]]:
        """Dispatch a webhook event to the target URL with HMAC-SHA256 signature.

        Args:
            target_url: Destination URL.
            secret: Shared secret for HMAC-SHA256 signature.
            envelope: Event envelope to serialize and deliver.

        Returns:
            Tuple of (success: bool, attempts: int, last_http_status: Optional[int], last_error: Optional[str]).
        """
        # SSRF validation
        is_valid, err_msg = validate_webhook_url(target_url, allow_localhost=self.allow_localhost)
        if not is_valid:
            logger.warning("Webhook target URL '%s' rejected by SSRF guard: %s", target_url, err_msg)
            return False, 0, None, f"SSRF Guard: {err_msg}"

        payload_json = envelope.model_dump_json()
        payload_bytes = payload_json.encode("utf-8")
        signature = compute_webhook_signature(payload_bytes, secret)

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "CTI-Detection-Demonstrator-Webhook/1.0",
            "X-Webhook-Signature": signature,
            "X-Webhook-Event-Id": envelope.event_id,
            "X-Webhook-Event-Type": envelope.event_type,
            "X-Webhook-Timestamp": envelope.occurred_at,
        }

        last_status: Optional[int] = None
        last_error: Optional[str] = None
        attempts = 0

        for attempt in range(1, self.max_attempts + 1):
            attempts = attempt
            try:
                with httpx.Client(
                    timeout=self.timeout_seconds,
                    transport=self.transport,
                ) as client:
                    response = client.post(
                        target_url,
                        content=payload_bytes,
                        headers=headers,
                    )
                    last_status = response.status_code

                    if 200 <= response.status_code < 300:
                        logger.info(
                            "Webhook %s successfully delivered to %s (HTTP %d)",
                            envelope.event_id,
                            target_url,
                            response.status_code,
                        )
                        return True, attempts, last_status, None

                    # Client errors (4xx except 429) should NOT be retried
                    if 400 <= response.status_code < 500 and response.status_code != 429:
                        last_error = f"Client error HTTP {response.status_code}: {response.text[:200]}"
                        logger.warning(
                            "Webhook %s delivery rejected by receiver with %s (non-retryable)",
                            envelope.event_id,
                            last_error,
                        )
                        return False, attempts, last_status, last_error

                    last_error = f"Server returned HTTP {response.status_code}: {response.text[:200]}"

            except httpx.TimeoutException as exc:
                last_error = f"Timeout after {self.timeout_seconds}s: {exc}"
            except httpx.RequestError as exc:
                last_error = f"Network request error: {exc}"
            except Exception as exc:
                last_error = f"Unexpected dispatcher exception: {exc}"

            if attempt < self.max_attempts:
                # Brief sleep between retries
                time.sleep(0.02 * (2 ** (attempt - 1)))

        logger.error(
            "Webhook %s delivery failed after %d attempts: %s",
            envelope.event_id,
            attempts,
            last_error,
        )
        return False, attempts, last_status, last_error

