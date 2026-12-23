"""Evaluation workflow application service.

Orchestrates RULE-5 experimental rule evaluation against independent ground truth.
Guarantees:
- Fail-closed security policy: custom rules without independent benchmark labels
  receive GROUND_TRUTH_UNAVAILABLE with all metrics set to None (null), never zero.
- Preserves leakage audit state and confusion matrix integrity.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from backend.application.dto.evaluation_dto import EvaluationRunDTO
from backend.application.services.application_evaluation_dataset import (
    load_approved_dataset,
    parse_sigma_yaml_to_executable_rule,
    validate_rule_dataset_compatibility,
)
from backend.persistence.models import EvaluationRunRecord, SigmaRuleRecord
from backend.persistence.repositories import EvaluationRunRepository, SigmaRuleRepository
from backend.rule_evaluation.evaluation_models import LeakageStatus
from backend.rule_evaluation.evaluator import RuleEvaluator
from backend.rule_evaluation.ground_truth_builder import GroundTruthBuilder
from backend.rule_execution.app44d_replay_adapter import evaluate_event_tristate
from backend.rule_execution.replay_runner import ReplayRunner

EXACT_LOGICAL_RULE_TO_CASE = {
    "LR-WIN-PS-001": "case_01_powershell_encoded",
    "LR-WIN-SCHTASKS-002": "case_02_scheduled_task",
    "LR-NET-C2-003": "case_03_c2_network_connection",
}


class EvaluationWorkflowService:
    """Application service for the experimental detection evaluation lifecycle (RULE-5)."""

    def __init__(self, session: Session, repo_root: Optional[Path] = None) -> None:
        self.session = session
        self.repo_root = repo_root or Path(__file__).resolve().parent.parent.parent.parent
        self.rule_repo = SigmaRuleRepository(session)
        self.eval_repo = EvaluationRunRepository(session)
        self.runner = ReplayRunner(repo_root=self.repo_root)
        self.gt_builder = GroundTruthBuilder(repo_root=self.repo_root)
        self.evaluator = RuleEvaluator()

    def run_evaluation(
        self,
        rule_id: str,
        case_id: Optional[str] = None,
        dataset_id: Optional[str] = None,
        dataset_version: Optional[str] = None,
    ) -> EvaluationRunDTO:
        """Execute experimental evaluation for a given SigmaRule.

        Args:
            rule_id: Primary key UUID of the SigmaRuleRecord.
            case_id: Optional explicit case identifier.
            dataset_id: Optional approved application evaluation dataset ID.
            dataset_version: Optional expected dataset version string.

        Returns:
            EvaluationRunDTO with precision/recall/F1 metrics or GROUND_TRUTH_UNAVAILABLE.
        """
        rule_rec = self.rule_repo.get_by_id(rule_id)
        if not rule_rec:
            raise ValueError(f"Sigma rule not found: {rule_id}")

        if dataset_id is not None:
            return self._run_approved_dataset_evaluation(
                rule_rec=rule_rec,
                dataset_id=dataset_id,
                dataset_version=dataset_version,
            )

        resolved_case = self._resolve_authoritative_case_id(rule_rec, case_id)
        now_utc = datetime.now(timezone.utc)

        # Fail-closed gate: if no independent benchmark ground-truth exists
        if not resolved_case:
            eval_rec = EvaluationRunRecord(
                id=str(uuid.uuid4()),
                rule_id=rule_rec.id,
                evaluation_status="GROUND_TRUTH_UNAVAILABLE",
                ground_truth_status="GROUND_TRUTH_UNAVAILABLE",
                benchmark_type="NONE",
                leakage_status="UNRESOLVED",
                tp=None,
                fp=None,
                tn=None,
                fn=None,
                precision=None,
                recall=None,
                f1_score=None,
                false_positive_rate=None,
                evidence_card_json=None,
                evaluated_at=now_utc,
            )
            self.eval_repo.save(eval_rec)
            self.session.commit()
            return EvaluationRunDTO.from_record(eval_rec)

        # Independent benchmark IS available
        executable_rule = self.runner.extract_executable_rule(resolved_case)
        benchmark_events, _ = self.gt_builder.build_controlled_benchmark()

        # Audit leakage status from frozen evaluation if available
        leak_status = LeakageStatus.UNRESOLVED
        eval_json_path = (
            self.repo_root
            / "outputs"
            / "rule_evaluation"
            / "cases"
            / resolved_case
            / "evaluation.json"
        )
        if eval_json_path.is_file():
            try:
                eval_data = json.loads(eval_json_path.read_text(encoding="utf-8"))
                raw_leak = eval_data.get("leakage_status")
                if raw_leak in ("CLEAN", "UNRESOLVED", "LEAKAGE_CONFIRMED"):
                    leak_status = LeakageStatus(raw_leak)
            except Exception:
                pass

        eval_result = self.evaluator.evaluate_rule(
            executable_rule, benchmark_events, leakage_status=leak_status
        )

        card_path = (
            self.repo_root
            / "outputs"
            / "rule_evaluation"
            / "evidence_cards"
            / f"{resolved_case}.json"
        )
        card_data = (
            json.loads(card_path.read_text(encoding="utf-8")) if card_path.is_file() else None
        )

        eval_rec = EvaluationRunRecord(
            id=str(uuid.uuid4()),
            rule_id=rule_rec.id,
            evaluation_status=eval_result.evaluation_status.value,
            ground_truth_status="AVAILABLE",
            benchmark_type="CONTROLLED_PROCEDURE_DERIVED",
            leakage_status=eval_result.leakage_status.value,
            tp=eval_result.confusion_matrix.tp,
            fp=eval_result.confusion_matrix.fp,
            tn=eval_result.confusion_matrix.tn,
            fn=eval_result.confusion_matrix.fn,
            precision=eval_result.metrics.precision,
            recall=eval_result.metrics.recall,
            f1_score=eval_result.metrics.f1_score,
            false_positive_rate=eval_result.metrics.false_positive_rate,
            evidence_card_json=card_data,
            evaluated_at=now_utc,
        )
        self.eval_repo.save(eval_rec)
        self.session.commit()

        return EvaluationRunDTO.from_record(eval_rec)

    def _resolve_authoritative_case_id(
        self, rule_rec: SigmaRuleRecord, explicit_case_id: Optional[str]
    ) -> Optional[str]:
        """Verify whether the rule strongly and factually identifies as an authoritative benchmark case.

        Security Invariants:
        - Title substring matching is strictly forbidden (e.g. 'powershell' in title cannot match Case 01).
        - Explicit case_id cannot bypass eligibility verification.
        - Must match exact logical_rule_id AND have authoritative_case_id stamped from frozen seed lineage.
        """
        # Determine target case candidate
        target_case = explicit_case_id or getattr(rule_rec, "authoritative_case_id", None)
        if not target_case:
            target_case = EXACT_LOGICAL_RULE_TO_CASE.get(rule_rec.logical_rule_id)

        if not target_case or target_case not in EXACT_LOGICAL_RULE_TO_CASE.values():
            return None

        # 1. Exact logical rule ID mapping verification
        expected_case = EXACT_LOGICAL_RULE_TO_CASE.get(rule_rec.logical_rule_id)
        if expected_case != target_case:
            return None

        # 2. Authoritative identity verification:
        # Custom rules (authoritative_case_id=None) MUST NOT receive frozen benchmark metrics.
        if getattr(rule_rec, "authoritative_case_id", None) != target_case:
            return None

        return target_case

    def _run_approved_dataset_evaluation(
        self,
        rule_rec: SigmaRuleRecord,
        dataset_id: str,
        dataset_version: Optional[str] = None,
    ) -> EvaluationRunDTO:
        """Execute evaluation against an explicitly approved, hash-verified dataset."""
        dataset = load_approved_dataset(
            repo_root=self.repo_root,
            dataset_id=dataset_id,
            expected_version=dataset_version,
        )
        executable_rule = parse_sigma_yaml_to_executable_rule(rule_rec)
        rule_required_fields, _ = validate_rule_dataset_compatibility(executable_rule, dataset)

        eval_result = self.evaluator.evaluate_rule(
            executable_rule,
            dataset.events,
            leakage_status=dataset.leakage_status,
        )

        pred_by_event = {p.event_id: p for p in eval_result.predictions}
        event_results: List[Dict[str, Any]] = []
        for ev in dataset.events:
            ev_id = ev.benchmark_event_id
            gt_info = dataset.label_details[ev_id]
            tristate = evaluate_event_tristate(executable_rule, ev.normalized_fields)
            pred = pred_by_event.get(ev_id)
            event_results.append(
                {
                    "event_id": ev_id,
                    "ground_truth_label": gt_info["raw_label"],
                    "category": gt_info["category"],
                    "predicted_positive": pred.predicted_positive if pred else None,
                    "matched_predicates": pred.matched_predicates if pred else list(tristate.matched_selections),
                    "classification": pred.classification if pred else None,
                    "determinate_eligible": pred is not None and pred.classification is not None,
                    "missing_fields": list(tristate.missing_fields),
                    "engine_status": tristate.status,
                    "engine_reason": tristate.reason,
                    "execution_error": tristate.reason if tristate.status == "ERROR" else None,
                }
            )

        evaluation_id = str(uuid.uuid4())
        now_utc = datetime.now(timezone.utc)
        total_events = len(dataset.events)
        determinate_count = eval_result.metrics.evaluated_event_count
        non_determinate_count = total_events - determinate_count

        artifact_rel = f"outputs/application_evaluations/{evaluation_id}/evaluation_result.json"
        artifact_path = self.repo_root / artifact_rel
        artifact_path.parent.mkdir(parents=True, exist_ok=True)

        evidence_card: Dict[str, Any] = {
            "evaluation_id": evaluation_id,
            "dataset_id": dataset.dataset_id,
            "dataset_version": dataset.version,
            "dataset_name": f"{dataset.dataset_id}@{dataset.version}",
            "evaluation_objective": dataset.evaluation_objective,
            "evaluation_unit": dataset.evaluation_unit,
            "logsource": dataset.logsource,
            "required_fields": rule_required_fields,
            "rule_identity": {
                "application_rule_id": rule_rec.id,
                "logical_rule_id": rule_rec.logical_rule_id,
                "version": rule_rec.version,
                "artifact_sha256": rule_rec.artifact_sha256,
                "generation_run_id": rule_rec.generation_run_id,
                "sigma_uuid": executable_rule.rule_id,
            },
            "artifacts": {
                "telemetry_artifact": dataset.telemetry_artifact,
                "telemetry_sha256": dataset.telemetry_sha256,
                "ground_truth_artifact": dataset.ground_truth_artifact,
                "ground_truth_sha256": dataset.ground_truth_sha256,
                "manifest_sha256": dataset.manifest_sha256,
                "evaluation_result_artifact": artifact_rel,
            },
            "events_evaluated": determinate_count,
            "total_fixture_events": total_events,
            "determinate_event_count": determinate_count,
            "non_determinate_event_count": non_determinate_count,
            "skipped_event_count": eval_result.metrics.skipped_event_count,
            "errored_event_count": eval_result.metrics.errored_event_count,
            "unknown_label_count": eval_result.metrics.unknown_label_count,
            "coverage_ratio": round(determinate_count / total_events, 6) if total_events > 0 else 0.0,
            "confusion_matrix": eval_result.confusion_matrix.model_dump(),
            "metrics": {
                "precision": eval_result.metrics.precision,
                "recall": eval_result.metrics.recall,
                "f1_score": eval_result.metrics.f1_score,
                "false_positive_rate": eval_result.metrics.false_positive_rate,
            },
            "event_results": event_results,
            "scope_disclaimer": dataset.scope_disclaimer,
            "evaluated_at": now_utc.isoformat(),
        }
        artifact_path.write_text(json.dumps(evidence_card, indent=2), encoding="utf-8")

        eval_rec = EvaluationRunRecord(
            id=evaluation_id,
            rule_id=rule_rec.id,
            evaluation_status=eval_result.evaluation_status.value,
            ground_truth_status="AVAILABLE",
            benchmark_type=dataset.benchmark_type,
            leakage_status=eval_result.leakage_status.value,
            tp=eval_result.confusion_matrix.tp,
            fp=eval_result.confusion_matrix.fp,
            tn=eval_result.confusion_matrix.tn,
            fn=eval_result.confusion_matrix.fn,
            precision=eval_result.metrics.precision,
            recall=eval_result.metrics.recall,
            f1_score=eval_result.metrics.f1_score,
            false_positive_rate=eval_result.metrics.false_positive_rate,
            evidence_card_json=evidence_card,
            evaluated_at=now_utc,
        )
        self.eval_repo.save(eval_rec)
        self.session.commit()
        return EvaluationRunDTO.from_record(eval_rec)

