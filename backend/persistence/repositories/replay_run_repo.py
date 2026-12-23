"""Replay run repository handling persistence of telemetry replay runs."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.persistence.models import ReplayRunRecord


class ReplayRunRepository:
    """Repository handling persistence for ReplayRunRecord."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def save(self, record: ReplayRunRecord) -> ReplayRunRecord:
        """Save or persist a replay run.

        Args:
            record: ReplayRunRecord instance.

        Returns:
            Persisted record.
        """
        merged = self.session.merge(record)
        self.session.flush()
        return merged

    def get_by_id(self, id: str) -> Optional[ReplayRunRecord]:
        """Retrieve a replay run by its primary key UUID.

        Args:
            id: UUID string.

        Returns:
            ReplayRunRecord if found, else None.
        """
        return self.session.get(ReplayRunRecord, id)

    def list_by_rule_id(self, rule_id: str) -> List[ReplayRunRecord]:
        """List all replay runs for a specific Sigma rule.

        Args:
            rule_id: SigmaRule foreign key UUID.

        Returns:
            List of ReplayRunRecords ordered by execution timestamp descending.
        """
        stmt = (
            select(ReplayRunRecord)
            .where(ReplayRunRecord.rule_id == rule_id)
            .order_by(ReplayRunRecord.executed_at.desc())
        )
        return list(self.session.scalars(stmt).all())

    def list_all(self, limit: int = 100, offset: int = 0) -> List[ReplayRunRecord]:
        """List all replay runs.

        Args:
            limit: Maximum count.
            offset: Query offset.

        Returns:
            List of ReplayRunRecords.
        """
        stmt = (
            select(ReplayRunRecord)
            .order_by(ReplayRunRecord.executed_at.desc())
            .offset(offset)
            .limit(limit)
        )
        return list(self.session.scalars(stmt).all())

    def get_latest_by_rule_id(self, rule_id: str) -> Optional[ReplayRunRecord]:
        """Retrieve latest replay run for a rule."""
        stmt = (
            select(ReplayRunRecord)
            .where(ReplayRunRecord.rule_id == rule_id)
            .order_by(ReplayRunRecord.executed_at.desc())
        )
        return self.session.scalars(stmt).first()

    def count(self) -> int:
        """Count total replay runs."""
        from sqlalchemy import func

        stmt = select(func.count(ReplayRunRecord.id))
        return self.session.scalar(stmt) or 0

