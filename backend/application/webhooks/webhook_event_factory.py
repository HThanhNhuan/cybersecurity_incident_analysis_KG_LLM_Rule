"""Factory functions constructing standardized outbound webhook event envelopes."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from backend.application.webhooks.webhook_models import (
    WebhookEventEnvelope,
    WebhookEventType,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class WebhookEventFactory:
    """Factory creating sanitized, versioned webhook event envelopes."""

    @staticmethod
    def create_generation_completed_event(
        generation_run_id: str,
        ticket_id: str,
        status: str,
        generation_architecture: Optional[str],
        mode: str,
        rule_id: Optional[str] = None,
        logical_rule_id: Optional[str] = None,
        rule_title: Optional[str] = None,
    ) -> WebhookEventEnvelope:
        """Create envelope for generation.completed event."""
        return WebhookEventEnvelope(
            event_id=str(uuid.uuid4()),
            event_type=WebhookEventType.GENERATION_COMPLETED.value,
            event_version="1.0",
            occurred_at=_utc_now_iso(),
            resource_type="generation_run",
            resource_id=generation_run_id,
            data={
                "generation_run_id": generation_run_id,
                "ticket_id": ticket_id,
                "status": status,
                "generation_architecture": generation_architecture or "UNSPECIFIED",
                "mode": mode,
                "rule_id": rule_id,
                "logical_rule_id": logical_rule_id,
                "rule_title": rule_title,
            },
        )

    @staticmethod
    def create_generation_failed_event(
        generation_run_id: str,
        ticket_id: str,
        status: str,
        mode: str,
        error_stage: Optional[str],
        error_message: str,
    ) -> WebhookEventEnvelope:
        """Create envelope for generation.failed event."""
        return WebhookEventEnvelope(
            event_id=str(uuid.uuid4()),
            event_type=WebhookEventType.GENERATION_FAILED.value,
            event_version="1.0",
            occurred_at=_utc_now_iso(),
            resource_type="generation_run",
            resource_id=generation_run_id,
            data={
                "generation_run_id": generation_run_id,
                "ticket_id": ticket_id,
                "status": status,
                "mode": mode,
                "error_stage": error_stage or "UNKNOWN",
                "error_message": error_message,
            },
        )

    @staticmethod
    def create_rule_ready_event(
        rule_id: str,
        logical_rule_id: str,
        title: str,
        version: int,
        status: str,
        generation_run_id: str,
    ) -> WebhookEventEnvelope:
        """Create envelope for rule.ready event."""
        return WebhookEventEnvelope(
            event_id=str(uuid.uuid4()),
            event_type=WebhookEventType.RULE_READY.value,
            event_version="1.0",
            occurred_at=_utc_now_iso(),
            resource_type="rule",
            resource_id=rule_id,
            data={
                "rule_id": rule_id,
                "logical_rule_id": logical_rule_id,
                "title": title,
                "version": version,
                "status": status,
                "generation_run_id": generation_run_id,
            },
        )

    @staticmethod
    def create_evaluation_completed_event(
        evaluation_id: str,
        rule_id: str,
        evaluation_status: str,
        ground_truth_status: str,
        precision: Optional[float] = None,
        recall: Optional[float] = None,
        f1_score: Optional[float] = None,
    ) -> WebhookEventEnvelope:
        """Create envelope for evaluation.completed event."""
        return WebhookEventEnvelope(
            event_id=str(uuid.uuid4()),
            event_type=WebhookEventType.EVALUATION_COMPLETED.value,
            event_version="1.0",
            occurred_at=_utc_now_iso(),
            resource_type="evaluation_run",
            resource_id=evaluation_id,
            data={
                "evaluation_id": evaluation_id,
                "rule_id": rule_id,
                "evaluation_status": evaluation_status,
                "ground_truth_status": ground_truth_status,
                "precision": precision,
                "recall": recall,
                "f1_score": f1_score,
            },
        )

    @staticmethod
    def create_replay_completed_event(
        replay_id: str,
        rule_id: str,
        replay_status: str,
        events_evaluated: int,
        match_count: int,
        execution_error_count: int = 0,
    ) -> WebhookEventEnvelope:
        """Create envelope for replay.completed event."""
        return WebhookEventEnvelope(
            event_id=str(uuid.uuid4()),
            event_type=WebhookEventType.REPLAY_COMPLETED.value,
            event_version="1.0",
            occurred_at=_utc_now_iso(),
            resource_type="replay_run",
            resource_id=replay_id,
            data={
                "replay_id": replay_id,
                "rule_id": rule_id,
                "replay_status": replay_status,
                "events_evaluated": events_evaluated,
                "match_count": match_count,
                "execution_error_count": execution_error_count,
            },
        )
