"""Replay workflow application service.

Orchestrates RULE-4 telemetry replay against detection rules.
Guarantees:
- Raw alert matches remain strictly UNKNOWN (never promoted to TP/FP without benchmark labels).
- Execution errors > 0 result in TOOL_ERROR.
- NO_MATCH with zero errors is a successful replay outcome.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from backend.application.dto.replay_dto import ReplayRunDTO
from backend.application.services.evaluation_workflow_service import (
    EXACT_LOGICAL_RULE_TO_CASE,
)
from backend.persistence.models import ReplayRunRecord, SigmaRuleRecord
from backend.persistence.repositories import ReplayRunRepository, SigmaRuleRepository
from backend.rule_execution.app44d_mde_mapping import MDEFileEventNormalizer
from backend.rule_execution.execution_models import (
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    FeasibilityStatus,
    PredicateOperator,
)
from backend.rule_execution.field_normalization import (
    FieldNormalizer,
    get_mde_process_normalization_config,
)
from backend.rule_execution.predicate_evaluator import (
    extract_selection_identifiers,
    parse_condition,
)
from backend.rule_execution.replay_engine import ReplayEngine
from backend.rule_execution.replay_runner import ReplayRunner
from backend.rule_execution.telemetry_loader import stream_telemetry


CATEGORY_TO_TELEMETRY_FILENAME: Dict[str, Optional[str]] = {
    "process_creation": "deviceprocessevents.jsonl",
    "file_event": "devicefileevents.jsonl",
    "network_connection": "devicenetworkevents.jsonl",
    "registry_event": None,
    "dns_query": None,
    "process_access": None,
}


class ReplayWorkflowService:
    """Application service orchestrating telemetry replay runs (RULE-4)."""

    def __init__(self, session: Session, repo_root: Optional[Path] = None) -> None:
        self.session = session
        self.repo_root = repo_root or Path(__file__).resolve().parent.parent.parent.parent
        self.rule_repo = SigmaRuleRepository(session)
        self.replay_repo = ReplayRunRepository(session)
        self.runner = ReplayRunner(repo_root=self.repo_root)
        self.normalizer = FieldNormalizer(get_mde_process_normalization_config())
        self.engine = ReplayEngine(normalizer=self.normalizer)
        self.last_replay_outcome: Optional[Dict[str, Any]] = None

    def _record_tool_error(
        self,
        *,
        rule_rec: SigmaRuleRecord,
        telemetry_source: str,
        now_utc: datetime,
        outcome_category: str,
        error_count: int = 1,
        detail: str = "",
        category: str = "",
    ) -> ReplayRunDTO:
        """Persist a fail-closed TOOL_ERROR replay record with explicit failure taxonomy."""
        run_rec = ReplayRunRecord(
            id=str(uuid.uuid4()),
            rule_id=rule_rec.id,
            replay_status="TOOL_ERROR",
            telemetry_source=telemetry_source,
            events_evaluated=0,
            match_count=0,
            execution_error_count=max(1, error_count),
            raw_matches=[],
            executed_at=now_utc,
        )
        self.replay_repo.save(run_rec)
        self.session.commit()
        self.last_replay_outcome = {
            "replay_run_id": run_rec.id,
            "rule_id": rule_rec.id,
            "replay_status": "TOOL_ERROR",
            "outcome_category": outcome_category,
            "telemetry_source": telemetry_source,
            "category": category,
            "detail": detail,
        }
        return ReplayRunDTO.from_record(run_rec)

    @staticmethod
    def _select_normalizer(category: str, filename: str) -> Any:
        """Select the explicit category/dataset normalizer without implicit fallback."""
        cat_norm = category.strip().lower()
        file_norm = filename.strip().lower()
        if cat_norm == "file_event" or file_norm == "devicefileevents.jsonl":
            return MDEFileEventNormalizer()
        if cat_norm == "process_creation" or file_norm == "deviceprocessevents.jsonl":
            return FieldNormalizer(get_mde_process_normalization_config())
        return FieldNormalizer(None)

    def run_replay(
        self,
        rule_id: str,
        telemetry_file: Optional[str] = None,
    ) -> ReplayRunDTO:
        """Execute replay for a given SigmaRule against telemetry.

        Args:
            rule_id: Primary key UUID of the SigmaRuleRecord.
            telemetry_file: Optional explicit telemetry filename.

        Returns:
            ReplayRunDTO containing replay outcome and raw alerts.
        """
        rule_rec = self.rule_repo.get_by_id(rule_id)
        if not rule_rec:
            raise ValueError(f"Sigma rule not found: {rule_id}")

        now_utc = datetime.now(timezone.utc)
        self.last_replay_outcome = None

        # Build ExecutableRule fail-closed (never coerce unknown operators)
        try:
            executable_rule = self._resolve_executable_rule(rule_rec)
        except Exception as exc:
            return self._record_tool_error(
                rule_rec=rule_rec,
                telemetry_source="EXECUTION_FAILURE",
                now_utc=now_utc,
                outcome_category="EXECUTION_FAILURE",
                detail=str(exc),
            )

        cat = str(executable_rule.logsource.get("category") or "").strip().lower()

        # Resolve telemetry file without silently falling back to deviceprocessevents
        filename = telemetry_file
        if not filename:
            if cat not in CATEGORY_TO_TELEMETRY_FILENAME:
                return self._record_tool_error(
                    rule_rec=rule_rec,
                    telemetry_source=f"UNSUPPORTED_CATEGORY:{cat or 'unknown'}",
                    now_utc=now_utc,
                    outcome_category="UNSUPPORTED_DATASET",
                    category=cat,
                    detail=f"Category '{cat or 'unknown'}' has no registered replay telemetry mapping.",
                )
            mapped_filename = CATEGORY_TO_TELEMETRY_FILENAME[cat]
            if mapped_filename is None:
                return self._record_tool_error(
                    rule_rec=rule_rec,
                    telemetry_source=f"UNSUPPORTED_CATEGORY:{cat}",
                    now_utc=now_utc,
                    outcome_category="UNSUPPORTED_DATASET",
                    category=cat,
                    detail=f"Category '{cat}' has no available offline replay telemetry dataset.",
                )
            filename = mapped_filename

        resolved_path = self.runner.resolve_telemetry_file(filename)

        if not resolved_path or not resolved_path.is_file():
            # Mapped dataset missing on disk -> record TOOL_ERROR
            return self._record_tool_error(
                rule_rec=rule_rec,
                telemetry_source=filename,
                now_utc=now_utc,
                outcome_category="MISSING_DATASET",
                category=cat,
                detail=f"Telemetry dataset '{filename}' was not found on disk.",
            )

        # Stream events (bounded by standard max_replay_records)
        events = stream_telemetry(resolved_path, max_records=self.runner.max_replay_records)

        normalizer = self._select_normalizer(cat, filename)
        engine = self.engine if (cat == "process_creation" and filename == "deviceprocessevents.jsonl") else ReplayEngine(normalizer=normalizer)

        # Execute replay fail-closed
        try:
            summary, raw_alerts = engine.execute_rule(
                executable_rule,
                events,
                feasibility_status=FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING,
                telemetry_source_name=filename,
            )
        except Exception as exc:
            return self._record_tool_error(
                rule_rec=rule_rec,
                telemetry_source=filename,
                now_utc=now_utc,
                outcome_category="EXECUTION_FAILURE",
                category=cat,
                detail=str(exc),
            )

        # Status determination:
        # Distinguish execution failures and total normalization failures from valid NO_MATCH / PASS
        effective_error_count = summary.execution_error_count
        if summary.execution_error_count > 0:
            replay_status = "TOOL_ERROR"
            outcome_category = "EXECUTION_FAILURE"
        elif (
            summary.records_seen > 0
            and summary.records_executable == 0
            and summary.records_skipped == summary.records_seen
        ):
            replay_status = "TOOL_ERROR"
            outcome_category = "NORMALIZATION_FAILURE"
            effective_error_count = summary.records_seen
        elif summary.matched_event_count > 0:
            replay_status = "PASS"
            outcome_category = "PASS"
        else:
            replay_status = "NO_MATCH"
            outcome_category = "NO_MATCH"

        # Serialize raw matches: all matches must retain UNKNOWN label
        raw_matches_data: List[Dict[str, Any]] = []
        for alert in raw_alerts:
            m_dict = alert.model_dump()
            m_dict["alert_classification"] = "UNKNOWN"
            raw_matches_data.append(m_dict)

        run_rec = ReplayRunRecord(
            id=str(uuid.uuid4()),
            rule_id=rule_rec.id,
            replay_status=replay_status,
            telemetry_source=filename,
            events_evaluated=summary.records_executable,
            match_count=summary.matched_event_count,
            execution_error_count=effective_error_count,
            raw_matches=raw_matches_data,
            executed_at=now_utc,
        )
        self.replay_repo.save(run_rec)
        self.session.commit()
        self.last_replay_outcome = {
            "replay_run_id": run_rec.id,
            "rule_id": rule_rec.id,
            "replay_status": replay_status,
            "outcome_category": outcome_category,
            "telemetry_source": filename,
            "category": cat,
            "records_seen": summary.records_seen,
            "records_executable": summary.records_executable,
            "records_skipped": summary.records_skipped,
        }

        return ReplayRunDTO.from_record(run_rec)

    def _resolve_executable_rule(self, rule_rec: SigmaRuleRecord) -> ExecutableRule:
        """Resolve ExecutableRule from authoritative frozen case or persisted detection spec."""
        expected_case = EXACT_LOGICAL_RULE_TO_CASE.get(rule_rec.logical_rule_id)
        if expected_case and getattr(rule_rec, "authoritative_case_id", None) == expected_case:
            case_spec_path = (
                self.repo_root
                / "outputs"
                / "rule_generation"
                / "examples"
                / expected_case
                / "detection_specification.json"
            )
            if case_spec_path.is_file():
                return self.runner.extract_executable_rule(expected_case)

        # Otherwise parse from persisted DetectionSpecificationRecord
        if rule_rec.detection_specification:
            spec_rec = rule_rec.detection_specification
            predicates: List[ExecutablePredicate] = []
            for sel in spec_rec.selection_conditions:
                op_str = str(sel.get("operator") or "").strip().lower()
                try:
                    op = PredicateOperator(op_str)
                except ValueError as exc:
                    raise ValueError(
                        f"Unsupported predicate operator '{op_str}' in selection '{sel.get('selection_id')}'"
                    ) from exc

                predicates.append(
                    ExecutablePredicate(
                        selection_id=sel["selection_id"],
                        field=sel["field"],
                        operator=op,
                        expected_value=sel["value"],
                        case_sensitive=False,
                        evidence_ids=sel.get("evidence_ids", []),
                        rationale=sel.get("rationale"),
                    )
                )

            raw_cond = spec_rec.condition.strip()
            ast_node = parse_condition(raw_cond)
            req_ids = sorted(list(extract_selection_identifiers(ast_node)))
            cond = ExecutableCondition(
                condition_raw=raw_cond,
                ast_node=ast_node,
                required_selection_ids=req_ids,
            )

            return ExecutableRule(
                rule_id=rule_rec.id,
                case_id=rule_rec.logical_rule_id,
                title=rule_rec.title,
                logsource=spec_rec.log_source,
                predicates=predicates,
                condition=cond,
                provenance_refs={"source": "persisted_detection_specification"},
            )

        # Fallback to minimal rule from YAML
        raise ValueError(f"Unable to extract executable rule for: {rule_rec.id}")
