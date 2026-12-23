"""Application service orchestrating outbound webhook delivery and persistence."""

from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from backend.application.webhooks.webhook_dispatcher import (
    WebhookDispatcher,
    validate_webhook_url,
)
from backend.application.webhooks.webhook_models import (
    WebhookDeliveryStatus,
    WebhookEventEnvelope,
)
from backend.persistence.models import WebhookDeliveryRecord
from backend.persistence.repositories.webhook_repository import WebhookDeliveryRepository

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class WebhookService:
    """Orchestrates outbound webhook delivery, retry management, and audit persistence."""

    def __init__(
        self,
        session: Session,
        dispatcher: Optional[WebhookDispatcher] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.session = session
        self.repository = WebhookDeliveryRepository(session)

        cfg = config or {}
        self.enabled = cfg.get(
            "enabled",
            os.getenv("WEBHOOK_ENABLED", "false").lower() in ("true", "1", "yes"),
        )
        self.target_url = cfg.get("target_url", os.getenv("WEBHOOK_TARGET_URL", "").strip())
        self.secret = cfg.get("secret", os.getenv("WEBHOOK_SECRET", "").strip())

        timeout = float(cfg.get("timeout_seconds", os.getenv("WEBHOOK_TIMEOUT_SECONDS", "5.0")))
        max_attempts = int(cfg.get("max_attempts", os.getenv("WEBHOOK_MAX_ATTEMPTS", "3")))
        mode = str(cfg.get("mode", os.getenv("WEBHOOK_MODE", "NORMAL"))).upper()
        allow_localhost = (
            mode == "TEST"
            or os.getenv("TEST_MODE", "false").lower() in ("true", "1", "yes")
            or cfg.get("allow_localhost", False)
        )

        self.dispatcher = dispatcher or WebhookDispatcher(
            timeout_seconds=timeout,
            max_attempts=max_attempts,
            allow_localhost=allow_localhost,
        )

    def is_enabled(self) -> bool:
        """Return whether webhooks are enabled."""
        return bool(self.enabled)

    def is_configured(self) -> bool:
        """Return whether target URL and secret are present."""
        return bool(self.target_url and self.secret)

    def dispatch_event(
        self,
        envelope: WebhookEventEnvelope,
    ) -> Optional[WebhookDeliveryRecord]:
        """Dispatch a webhook event envelope and persist delivery record.

        Failure Isolation Invariant:
        This method will NEVER raise an exception to the caller. Webhook failures
        must not compromise rule generation, compilation, or evaluation.

        Args:
            envelope: WebhookEventEnvelope instance.

        Returns:
            Persisted WebhookDeliveryRecord, or None if unrecoverable database error occurs.
        """
        try:
            record_id = str(uuid.uuid4())

            # Case 1: Webhooks are disabled
            if not self.enabled:
                safe_url = "NOT_CONFIGURED"
                if self.target_url:
                    is_valid, _ = validate_webhook_url(
                        self.target_url, allow_localhost=self.dispatcher.allow_localhost
                    )
                    safe_url = self.target_url if is_valid else "REJECTED_TARGET"

                record = WebhookDeliveryRecord(
                    id=record_id,
                    event_id=envelope.event_id,
                    event_type=envelope.event_type,
                    resource_id=envelope.resource_id,
                    target_url=safe_url,
                    attempt_count=0,
                    delivery_status=WebhookDeliveryStatus.DISABLED.value,
                    last_http_status=None,
                    last_error="Webhooks are disabled in configuration.",
                    created_at=_utc_now(),
                    last_attempt_at=None,
                    delivered_at=None,
                )
                saved = self.repository.save(record)
                self.session.commit()
                return saved

            # Case 2: Webhooks enabled but configuration missing
            if not self.target_url or not self.secret:
                record = WebhookDeliveryRecord(
                    id=record_id,
                    event_id=envelope.event_id,
                    event_type=envelope.event_type,
                    resource_id=envelope.resource_id,
                    target_url="NOT_CONFIGURED",
                    attempt_count=0,
                    delivery_status=WebhookDeliveryStatus.FAILED.value,
                    last_http_status=None,
                    last_error="Webhook target_url or secret is not configured.",
                    created_at=_utc_now(),
                    last_attempt_at=None,
                    delivered_at=None,
                )
                saved = self.repository.save(record)
                self.session.commit()
                return saved

            # Case 3: Target URL fails security validation / SSRF policy
            is_valid, err_msg = validate_webhook_url(
                self.target_url, allow_localhost=self.dispatcher.allow_localhost
            )
            if not is_valid:
                logger.warning(
                    "Webhook target URL rejected before persistence/dispatch: %s", err_msg
                )
                record = WebhookDeliveryRecord(
                    id=record_id,
                    event_id=envelope.event_id,
                    event_type=envelope.event_type,
                    resource_id=envelope.resource_id,
                    target_url="REJECTED_TARGET",
                    attempt_count=0,
                    delivery_status=WebhookDeliveryStatus.FAILED.value,
                    last_http_status=None,
                    last_error=f"Target URL rejected by security policy: {err_msg}",
                    created_at=_utc_now(),
                    last_attempt_at=None,
                    delivered_at=None,
                )
                saved = self.repository.save(record)
                self.session.commit()
                return saved

            # Case 4: Target URL is safe and valid - proceed to dispatch
            record = WebhookDeliveryRecord(
                id=record_id,
                event_id=envelope.event_id,
                event_type=envelope.event_type,
                resource_id=envelope.resource_id,
                target_url=self.target_url,
                attempt_count=0,
                delivery_status=WebhookDeliveryStatus.PENDING.value,
                last_http_status=None,
                last_error=None,
                created_at=_utc_now(),
                last_attempt_at=None,
                delivered_at=None,
            )
            record = self.repository.save(record)
            self.session.commit()

            # Perform HTTP dispatch
            success, attempts, last_status, last_error = self.dispatcher.dispatch(
                target_url=self.target_url,
                secret=self.secret,
                envelope=envelope,
            )

            record.attempt_count = attempts
            record.last_attempt_at = _utc_now()
            record.last_http_status = last_status
            record.last_error = last_error

            if success:
                record.delivery_status = WebhookDeliveryStatus.DELIVERED.value
                record.delivered_at = _utc_now()
            else:
                record.delivery_status = WebhookDeliveryStatus.FAILED.value

            saved = self.repository.save(record)
            self.session.commit()
            return saved

        except Exception as exc:
            logger.exception("Critical error during webhook dispatch isolation: %s", exc)
            return None
