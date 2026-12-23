"""Security ticket repository for persistence access."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.persistence.models import SecurityTicketRecord


class SecurityTicketRepository:
    """Repository handling CRUD operations for SecurityTicketRecord."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def save(self, record: SecurityTicketRecord) -> SecurityTicketRecord:
        """Save or update a security ticket record.

        Args:
            record: The ticket record to persist.

        Returns:
            The persisted record instance.
        """
        merged = self.session.merge(record)
        self.session.flush()
        return merged

    def get_by_id(self, id: str) -> Optional[SecurityTicketRecord]:
        """Retrieve a ticket by its primary key UUID.

        Args:
            id: UUID string primary key.

        Returns:
            SecurityTicketRecord if found, else None.
        """
        return self.session.get(SecurityTicketRecord, id)

    def get_by_ticket_id(self, ticket_id: str) -> Optional[SecurityTicketRecord]:
        """Retrieve a ticket by its business identifier (e.g. TICKET-LLM-001).

        Args:
            ticket_id: Business ticket identifier.

        Returns:
            SecurityTicketRecord if found, else None.
        """
        stmt = select(SecurityTicketRecord).where(SecurityTicketRecord.ticket_id == ticket_id)
        return self.session.scalars(stmt).first()

    def list_all(self, limit: int = 100, offset: int = 0) -> List[SecurityTicketRecord]:
        """List all tickets ordered by creation date descending.

        Args:
            limit: Maximum records to return.
            offset: Query offset.

        Returns:
            List of SecurityTicketRecords.
        """
        stmt = (
            select(SecurityTicketRecord)
            .order_by(SecurityTicketRecord.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
        return list(self.session.scalars(stmt).all())

    def list_tickets(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[SecurityTicketRecord]:
        """List tickets with optional filtering by severity and status.

        Args:
            severity: Optional severity filter.
            status: Optional status filter.
            limit: Maximum records to return.
            offset: Query offset.

        Returns:
            List of SecurityTicketRecords.
        """
        stmt = select(SecurityTicketRecord)
        if severity:
            stmt = stmt.where(SecurityTicketRecord.severity == severity)
        if status:
            stmt = stmt.where(SecurityTicketRecord.status == status)
        stmt = (
            stmt.order_by(SecurityTicketRecord.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
        return list(self.session.scalars(stmt).all())

    def count(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
    ) -> int:
        """Count tickets with optional filtering.

        Args:
            severity: Optional severity filter.
            status: Optional status filter.

        Returns:
            Integer total count.
        """
        from sqlalchemy import func

        stmt = select(func.count(SecurityTicketRecord.id))
        if severity:
            stmt = stmt.where(SecurityTicketRecord.severity == severity)
        if status:
            stmt = stmt.where(SecurityTicketRecord.status == status)
        return self.session.scalar(stmt) or 0

    def update_status(self, id: str, status: str) -> Optional[SecurityTicketRecord]:
        """Update ticket status.

        Args:
            id: Ticket record ID.
            status: New status string.

        Returns:
            Updated SecurityTicketRecord if found.
        """
        record = self.get_by_id(id)
        if record:
            record.status = status
            self.session.flush()
        return record

