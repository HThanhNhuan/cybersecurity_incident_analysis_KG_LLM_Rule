"""Evaluation run repository handling persistence of experimental rule evaluations."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.persistence.models import EvaluationRunRecord


class EvaluationRunRepository:
    """Repository handling persistence for EvaluationRunRecord."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def save(self, record: EvaluationRunRecord) -> EvaluationRunRecord:
        """Save or persist an evaluation run.

        Args:
            record: EvaluationRunRecord instance.

        Returns:
            Persisted record.
        """
        merged = self.session.merge(record)
        self.session.flush()
        return merged

    def get_by_id(self, id: str) -> Optional[EvaluationRunRecord]:
        """Retrieve an evaluation run by its primary key UUID.

        Args:
            id: UUID string.

        Returns:
            EvaluationRunRecord if found, else None.
        """
        return self.session.get(EvaluationRunRecord, id)

    def list_by_rule_id(self, rule_id: str) -> List[EvaluationRunRecord]:
        """List all evaluation runs for a specific Sigma rule.

        Args:
            rule_id: SigmaRule foreign key UUID.

        Returns:
            List of EvaluationRunRecords ordered by evaluation timestamp descending.
        """
        stmt = (
            select(EvaluationRunRecord)
            .where(EvaluationRunRecord.rule_id == rule_id)
            .order_by(EvaluationRunRecord.evaluated_at.desc())
        )
        return list(self.session.scalars(stmt).all())

    def list_all(self, limit: int = 100, offset: int = 0) -> List[EvaluationRunRecord]:
        """List all evaluation runs.

        Args:
            limit: Maximum count.
            offset: Query offset.

        Returns:
            List of EvaluationRunRecords.
        """
        stmt = (
            select(EvaluationRunRecord)
            .order_by(EvaluationRunRecord.evaluated_at.desc())
            .offset(offset)
            .limit(limit)
        )
        return list(self.session.scalars(stmt).all())

    def get_latest_by_rule_id(self, rule_id: str) -> Optional[EvaluationRunRecord]:
        """Retrieve latest evaluation run for a rule."""
        stmt = (
            select(EvaluationRunRecord)
            .where(EvaluationRunRecord.rule_id == rule_id)
            .order_by(EvaluationRunRecord.evaluated_at.desc())
        )
        return self.session.scalars(stmt).first()

    def count(self) -> int:
        """Count total evaluation runs."""
        from sqlalchemy import func

        stmt = select(func.count(EvaluationRunRecord.id))
        return self.session.scalar(stmt) or 0

