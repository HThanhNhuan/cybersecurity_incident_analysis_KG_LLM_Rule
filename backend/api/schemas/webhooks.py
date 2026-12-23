"""Pydantic schemas for webhook delivery inspection API."""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field


class WebhookDeliveryResponse(BaseModel):
    """Audit representation of an outbound webhook delivery record."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Delivery attempt UUID")
    event_id: str = Field(..., description="Event UUID")
    event_type: str = Field(..., description="Event type identifier")
    resource_id: str = Field(..., description="Resource identifier")
    target_url: str = Field(..., description="Target webhook URL")
    attempt_count: int = Field(..., description="Number of dispatch attempts")
    delivery_status: str = Field(..., description="Status: PENDING, DELIVERED, FAILED, DISABLED")
    last_http_status: Optional[int] = Field(None, description="Last HTTP status code")
    last_error: Optional[str] = Field(None, description="Last error description")
    created_at: datetime = Field(..., description="Timestamp of record creation")
    last_attempt_at: Optional[datetime] = Field(None, description="Timestamp of last attempt")
    delivered_at: Optional[datetime] = Field(None, description="Timestamp of successful delivery")


class WebhookDeliveryListResponse(BaseModel):
    """Paginated list of webhook delivery audit records."""

    items: List[WebhookDeliveryResponse] = Field(..., description="List of deliveries")
    total: int = Field(..., description="Total count matching filter")
    limit: int = Field(..., description="Requested limit")
    offset: int = Field(..., description="Requested offset")

