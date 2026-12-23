"""Pydantic models and enums for outbound webhooks."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class WebhookEventType(str, Enum):
    """Supported outbound webhook event types."""

    GENERATION_COMPLETED = "generation.completed"
    GENERATION_FAILED = "generation.failed"
    RULE_READY = "rule.ready"
    EVALUATION_COMPLETED = "evaluation.completed"
    REPLAY_COMPLETED = "replay.completed"


class WebhookDeliveryStatus(str, Enum):
    """Delivery status enum for outbound webhooks."""

    PENDING = "PENDING"
    DELIVERED = "DELIVERED"
    FAILED = "FAILED"
    DISABLED = "DISABLED"


class WebhookEventEnvelope(BaseModel):
    """Versioned canonical envelope for outbound webhook events."""

    event_id: str = Field(..., description="Unique event UUID")
    event_type: str = Field(..., description="Event type identifier")
    event_version: str = Field("1.0", description="Envelope schema version")
    occurred_at: str = Field(..., description="UTC ISO-8601 timestamp")
    resource_type: str = Field(..., description="Domain resource type (e.g. generation_run, rule)")
    resource_id: str = Field(..., description="Identifier of the primary resource")
    data: Dict[str, Any] = Field(..., description="Minimal safe payload")

