"""Validation run repository handling persistence of external Sigma validation results."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.persistence.models import ValidationRunRecord


class ValidationRunRepository:
    """Repository handling persistence for ValidationRunRecord."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def save(self, record: ValidationRunRecord) -> ValidationRunRecord:
        """Save or persist a validation run.

        Args:
            record: ValidationRunRecord instance.

        Returns:
            Persisted record.
        """
        merged = self.session.merge(record)
        self.session.flush()
        return merged

    def get_by_id(self, id: str) -> Optional[ValidationRunRecord]:
        """Retrieve a validation run by primary key UUID."""
        return self.session.get(ValidationRunRecord, id)

    def list_by_rule_id(self, rule_id: str) -> List[ValidationRunRecord]:
        """List validation runs for a specific rule."""
        stmt = (
            select(ValidationRunRecord)
            .where(ValidationRunRecord.rule_id == rule_id)
            .order_by(ValidationRunRecord.evaluated_at.desc())
        )
        return list(self.session.scalars(stmt).all())

