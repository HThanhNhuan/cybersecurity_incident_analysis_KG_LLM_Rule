"""FastAPI routes for outbound webhook delivery inspection and auditing."""

from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Depends, Query

from backend.api.dependencies import get_webhook_repo
from backend.api.errors import NotFoundException
from backend.api.schemas.webhooks import (
    WebhookDeliveryListResponse,
    WebhookDeliveryResponse,
)
from backend.persistence.repositories import WebhookDeliveryRepository

router = APIRouter(prefix="/webhook-deliveries", tags=["Webhooks"])


@router.get(
    "",
    response_model=WebhookDeliveryListResponse,
    summary="List outbound webhook deliveries",
)
def list_webhook_deliveries(
    limit: int = Query(50, ge=1, le=100, description="Page limit"),
    offset: int = Query(0, ge=0, description="Page offset"),
    event_type: Optional[str] = Query(None, description="Filter by event_type"),
    delivery_status: Optional[str] = Query(None, description="Filter by status: PENDING, DELIVERED, FAILED, DISABLED"),
    repo: WebhookDeliveryRepository = Depends(get_webhook_repo),
) -> WebhookDeliveryListResponse:
    """Retrieve paginated audit log of outbound webhook deliveries."""
    records = repo.list_all(
        limit=limit,
        offset=offset,
        event_type=event_type,
        delivery_status=delivery_status,
    )
    total = repo.count(event_type=event_type, delivery_status=delivery_status)
    items = [WebhookDeliveryResponse.model_validate(r) for r in records]
    return WebhookDeliveryListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{delivery_id}",
    response_model=WebhookDeliveryResponse,
    summary="Get single outbound webhook delivery by ID",
)
def get_webhook_delivery(
    delivery_id: str,
    repo: WebhookDeliveryRepository = Depends(get_webhook_repo),
) -> WebhookDeliveryResponse:
    """Retrieve detailed delivery status for a specific webhook attempt."""
    record = repo.get_by_id(delivery_id)
    if record is None:
        raise NotFoundException(
            message=f"Webhook delivery '{delivery_id}' was not found."
        )
    return WebhookDeliveryResponse.model_validate(record)

