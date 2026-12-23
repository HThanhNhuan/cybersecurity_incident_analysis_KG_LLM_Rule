"""Translation run repository handling persistence of backend query translations."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.persistence.models import TranslationRunRecord


class TranslationRunRepository:
    """Repository handling persistence for TranslationRunRecord."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def save(self, record: TranslationRunRecord) -> TranslationRunRecord:
        """Save or persist a translation run.

        Args:
            record: TranslationRunRecord instance.

        Returns:
            Persisted record.
        """
        merged = self.session.merge(record)
        self.session.flush()
        return merged

    def get_by_id(self, id: str) -> Optional[TranslationRunRecord]:
        """Retrieve a translation run by primary key UUID."""
        return self.session.get(TranslationRunRecord, id)

    def list_by_rule_id(self, rule_id: str) -> List[TranslationRunRecord]:
        """List translation runs for a specific rule."""
        stmt = (
            select(TranslationRunRecord)
            .where(TranslationRunRecord.rule_id == rule_id)
            .order_by(TranslationRunRecord.translated_at.desc())
        )
        return list(self.session.scalars(stmt).all())

