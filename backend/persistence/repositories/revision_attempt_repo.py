"""Insert-only repository for DraftRevisionAttemptRecord (APP-4.4C-SUP)."""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.persistence.models import DraftRevisionAttemptRecord

logger = logging.getLogger(__name__)


class RevisionAttemptRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add_session_attempts(self, attempts: List[Dict[str, Any]]) -> bool:
        """Persist all attempts of one revision session atomically (savepoint). Returns False on failure."""
        try:
            with self.session.begin_nested():
                for a in attempts:
                    payload = {k: a.get(k) for k in (
                        "feedback", "transformations", "unrepairable", "revised_draft", "revalidation",
                        "preservation", "token_usage", "cost_usd", "prompt_note")}
                    self.session.add(DraftRevisionAttemptRecord(
                        id=a["attempt_id"], revision_session_id=a["revision_session_id"],
                        generation_run_id=a.get("generation_run_id"), ticket_ref=a.get("ticket_ref"),
                        policy=a["policy"], original_draft_id=a.get("original_draft_id"),
                        original_draft_sha256=a.get("original_draft_sha256"),
                        parent_attempt_id=a.get("parent_attempt_id"), attempt_index=a["attempt_index"],
                        engine_class=a["engine_class"], execution_mode=a["execution_mode"],
                        provenance_category=a["provenance_category"], prompt_sha256=a.get("prompt_sha256"),
                        feedback_sha256=a.get("feedback_sha256"),
                        original_validation_status=a["original_validation_status"],
                        applied_error_codes=a.get("applied_error_codes", []), payload=payload,
                        revised_draft_sha256=a.get("revised_draft_sha256"), status=a["status"],
                        failure_reason=a.get("failure_reason"), duration_ms=a.get("duration_ms"),
                    ))
                self.session.flush()
            return True
        except Exception as exc:  # savepoint already rolled back
            logger.warning("Revision attempt persistence failed and was rolled back: %s", exc)
            return False

    def list_for_run(self, run_id: str) -> List[DraftRevisionAttemptRecord]:
        stmt = (select(DraftRevisionAttemptRecord)
                .where(DraftRevisionAttemptRecord.generation_run_id == run_id)
                .order_by(DraftRevisionAttemptRecord.attempt_index))
        return list(self.session.scalars(stmt).all())
