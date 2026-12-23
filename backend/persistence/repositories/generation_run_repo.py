"""Generation run repository handling generation lifecycle and related artifacts."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.persistence.models import (
    DetectionSpecificationRecord,
    EvidenceSnapshotRecord,
    GenerationRunRecord,
    GenerationStepRecord,
)


class GenerationRunRepository:
    """Repository handling persistence for GenerationRunRecord and associated child records."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def save(self, record: GenerationRunRecord) -> GenerationRunRecord:
        """Save or update a generation run.

        Args:
            record: GenerationRunRecord to persist.

        Returns:
            The persisted record.
        """
        merged = self.session.merge(record)
        self.session.flush()
        return merged

    def get_by_id(self, id: str) -> Optional[GenerationRunRecord]:
        """Retrieve a generation run by its primary key UUID.

        Args:
            id: Primary key UUID.

        Returns:
            GenerationRunRecord if found, else None.
        """
        return self.session.get(GenerationRunRecord, id)

    def list_by_ticket_id(self, ticket_id: str) -> List[GenerationRunRecord]:
        """List generation runs associated with a ticket UUID.

        Args:
            ticket_id: Foreign key ticket UUID.

        Returns:
            List of GenerationRunRecords.
        """
        stmt = (
            select(GenerationRunRecord)
            .where(GenerationRunRecord.ticket_id == ticket_id)
            .order_by(GenerationRunRecord.started_at.desc())
        )
        return list(self.session.scalars(stmt).all())

    def list_all(
        self,
        limit: int = 100,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> List[GenerationRunRecord]:
        """List all generation runs.

        Args:
            limit: Maximum count.
            offset: Query offset.
            status: Optional status string filter.

        Returns:
            List of GenerationRunRecords.
        """
        stmt = select(GenerationRunRecord)
        if status:
            stmt = stmt.where(GenerationRunRecord.status == status)
        stmt = (
            stmt.order_by(GenerationRunRecord.started_at.desc())
            .offset(offset)
            .limit(limit)
        )
        return list(self.session.scalars(stmt).all())

    def add_step(self, step: GenerationStepRecord) -> GenerationStepRecord:
        """Record a generation step audit trail item.

        Args:
            step: GenerationStepRecord to add.

        Returns:
            The persisted step.
        """
        merged = self.session.merge(step)
        self.session.flush()
        return merged

    def get_steps(self, run_id: str) -> List[GenerationStepRecord]:
        """Retrieve all recorded steps for a run ordered by step_order.

        Args:
            run_id: Generation run ID.

        Returns:
            List of GenerationStepRecords.
        """
        stmt = (
            select(GenerationStepRecord)
            .where(GenerationStepRecord.generation_run_id == run_id)
            .order_by(GenerationStepRecord.step_order.asc())
        )
        return list(self.session.scalars(stmt).all())

    def save_evidence_snapshot(self, snapshot: EvidenceSnapshotRecord) -> EvidenceSnapshotRecord:
        """Persist an evidence snapshot for a run.

        Args:
            snapshot: EvidenceSnapshotRecord to persist.

        Returns:
            Persisted snapshot.
        """
        merged = self.session.merge(snapshot)
        self.session.flush()
        return merged

    def get_evidence_snapshot(self, run_id: str) -> Optional[EvidenceSnapshotRecord]:
        """Retrieve the evidence snapshot for a generation run.

        Args:
            run_id: Generation run ID.

        Returns:
            EvidenceSnapshotRecord if found, else None.
        """
        stmt = select(EvidenceSnapshotRecord).where(
            EvidenceSnapshotRecord.generation_run_id == run_id
        )
        return self.session.scalars(stmt).first()

    def save_detection_spec(
        self, spec: DetectionSpecificationRecord
    ) -> DetectionSpecificationRecord:
        """Persist a detection specification record.

        Args:
            spec: DetectionSpecificationRecord to persist.

        Returns:
            Persisted specification record.
        """
        merged = self.session.merge(spec)
        self.session.flush()
        return merged

    def get_detection_spec(self, run_id: str) -> Optional[DetectionSpecificationRecord]:
        """Retrieve the detection specification for a generation run.

        Args:
            run_id: Generation run ID.

        Returns:
            DetectionSpecificationRecord if found, else None.
        """
        stmt = select(DetectionSpecificationRecord).where(
            DetectionSpecificationRecord.generation_run_id == run_id
        )
        return self.session.scalars(stmt).first()

    def transition_stage(
        self, run_id: str, new_stage: str, status: Optional[str] = None
    ) -> Optional[GenerationRunRecord]:
        """Update current stage and optionally status of a run.

        Args:
            run_id: Run ID.
            new_stage: New stage string.
            status: Optional new status string.

        Returns:
            Updated GenerationRunRecord if found.
        """
        run = self.get_by_id(run_id)
        if run:
            run.current_stage = new_stage
            if status:
                run.status = status
            self.session.flush()
        return run

    def count(self, status: Optional[str] = None) -> int:
        """Count generation runs, optionally filtered by status.

        Args:
            status: Optional status string filter.

        Returns:
            Integer total count.
        """
        from sqlalchemy import func

        stmt = select(func.count(GenerationRunRecord.id))
        if status:
            stmt = stmt.where(GenerationRunRecord.status == status)
        return self.session.scalar(stmt) or 0

    def count_by_status(self, status: str) -> int:
        """Count runs matching a specific status."""
        return self.count(status=status)

    def count_frozen_cases(self) -> int:
        """Count distinct completed authoritative frozen cases."""
        from sqlalchemy import func

        stmt = select(func.count(func.distinct(GenerationRunRecord.authoritative_case_id))).where(
            GenerationRunRecord.authoritative_case_id.isnot(None),
            GenerationRunRecord.status == "COMPLETED",
        )
        return self.session.scalar(stmt) or 0

    def get_by_authoritative_case_id(self, case_id: str) -> Optional[GenerationRunRecord]:
        """Retrieve latest generation run for an authoritative case ID."""
        stmt = (
            select(GenerationRunRecord)
            .where(GenerationRunRecord.authoritative_case_id == case_id)
            .order_by(GenerationRunRecord.started_at.desc())
        )
        return self.session.scalars(stmt).first()

