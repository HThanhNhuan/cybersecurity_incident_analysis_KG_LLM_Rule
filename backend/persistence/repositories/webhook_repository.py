"""Webhook delivery repository handling persistence and audit query of outbound webhooks."""

from __future__ import annotations

from typing import List, Optional
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.persistence.models import WebhookDeliveryRecord


class WebhookDeliveryRepository:
    """Repository handling persistence for WebhookDeliveryRecord."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def save(self, record: WebhookDeliveryRecord) -> WebhookDeliveryRecord:
        """Save or persist a webhook delivery record.

        Args:
            record: WebhookDeliveryRecord instance.

        Returns:
            Persisted record.
        """
        merged = self.session.merge(record)
        self.session.flush()
        return merged

    def get_by_id(self, id: str) -> Optional[WebhookDeliveryRecord]:
        """Retrieve a webhook delivery record by its UUID.

        Args:
            id: UUID string.

        Returns:
            WebhookDeliveryRecord if found, else None.
        """
        return self.session.get(WebhookDeliveryRecord, id)

    def list_all(
        self,
        limit: int = 50,
        offset: int = 0,
        event_type: Optional[str] = None,
        delivery_status: Optional[str] = None,
    ) -> List[WebhookDeliveryRecord]:
        """List webhook delivery records with optional filtering and pagination.

        Args:
            limit: Maximum items to return.
            offset: Starting record offset.
            event_type: Optional filter by event_type.
            delivery_status: Optional filter by delivery_status.

        Returns:
            List of WebhookDeliveryRecord ordered by created_at descending.
        """
        stmt = select(WebhookDeliveryRecord)
        if event_type:
            stmt = stmt.where(WebhookDeliveryRecord.event_type == event_type)
        if delivery_status:
            stmt = stmt.where(WebhookDeliveryRecord.delivery_status == delivery_status)

        stmt = stmt.order_by(WebhookDeliveryRecord.created_at.desc()).limit(limit).offset(offset)
        return list(self.session.scalars(stmt).all())

    def count(
        self,
        event_type: Optional[str] = None,
        delivery_status: Optional[str] = None,
    ) -> int:
        """Count total webhook delivery records matching filters.

        Args:
            event_type: Optional filter by event_type.
            delivery_status: Optional filter by delivery_status.

        Returns:
            Total count.
        """
        stmt = select(func.count(WebhookDeliveryRecord.id))
        if event_type:
            stmt = stmt.where(WebhookDeliveryRecord.event_type == event_type)
        if delivery_status:
            stmt = stmt.where(WebhookDeliveryRecord.delivery_status == delivery_status)

        return int(self.session.scalar(stmt) or 0)

    def list_by_resource_id(self, resource_id: str) -> List[WebhookDeliveryRecord]:
        """List all delivery attempts for a given resource.

        Args:
            resource_id: Resource identifier (e.g., generation_run_id, rule_id).

        Returns:
            List of WebhookDeliveryRecord ordered by created_at desc.
        """
        stmt = (
            select(WebhookDeliveryRecord)
            .where(WebhookDeliveryRecord.resource_id == resource_id)
            .order_by(WebhookDeliveryRecord.created_at.desc())
        )
        return list(self.session.scalars(stmt).all())

