"""Rule provenance query service to build end-to-end lineage graphs."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.persistence.models import (
    DetectionSpecificationRecord,
    EvaluationRunRecord,
    EvidenceSnapshotRecord,
    GenerationRunRecord,
    GenerationStepRecord,
    ReplayRunRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
    TranslationRunRecord,
    ValidationRunRecord,
)
from backend.persistence.repositories import (
    EvaluationRunRepository,
    GenerationRunRepository,
    ReplayRunRepository,
    SecurityTicketRepository,
    SigmaRuleRepository,
    TranslationRunRepository,
    ValidationRunRepository,
)


def _rel_posix(path_str: Optional[str]) -> Optional[str]:
    """Sanitize path string to relative POSIX format without absolute Windows or Unix roots."""
    if not path_str:
        return None
    norm = str(path_str).replace("\\", "/")
    if ":" in norm:
        norm = norm.split(":", 1)[1].lstrip("/")
    for prefix in ["CT502H/thesis-cti/", "thesis-cti/", "/thesis-cti/"]:
        if norm.startswith(prefix):
            norm = norm[len(prefix):]
    return norm.lstrip("/")


class RuleProvenanceQueryService:
    """Read query service that walks the relational graph to produce complete rule lineage."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.rule_repo = SigmaRuleRepository(session)
        self.gen_repo = GenerationRunRepository(session)
        self.ticket_repo = SecurityTicketRepository(session)
        self.val_repo = ValidationRunRepository(session)
        self.trans_repo = TranslationRunRepository(session)
        self.replay_repo = ReplayRunRepository(session)
        self.eval_repo = EvaluationRunRepository(session)

    def get_provenance(self, rule_id: str) -> Optional[Dict[str, Any]]:
        """Construct the full lineage graph for a Sigma rule."""
        rule = self.rule_repo.get_by_id(rule_id)
        if not rule:
            return None

        # Rule summary representation
        rule_dict: Dict[str, Any] = {
            "id": rule.id,
            "logical_rule_id": rule.logical_rule_id,
            "version": rule.version,
            "title": rule.title,
            "level": rule.level,
            "status": rule.status,
            "artifact_path": _rel_posix(rule.artifact_path),
            "artifact_sha256": rule.artifact_sha256,
            "authoritative_case_id": rule.authoritative_case_id,
            "created_at": rule.created_at,
        }

        # Parent generation run
        gen_run = self.gen_repo.get_by_id(rule.generation_run_id) if rule.generation_run_id else None

        ticket_dict = None
        gen_run_dict = None
        steps_list: List[Dict[str, Any]] = []
        spec_dict = None
        snapshot_dict = None

        if gen_run:
            # Root ticket
            ticket = self.ticket_repo.get_by_id(gen_run.ticket_id)
            if ticket:
                ticket_dict = {
                    "id": ticket.id,
                    "ticket_id": ticket.ticket_id,
                    "title": ticket.title,
                    "severity": ticket.severity,
                    "status": ticket.status,
                    "raw_hash": ticket.raw_hash,
                    "observables": ticket.observables or [],
                    "quality_gate_result": ticket.quality_gate_result,
                    "created_at": ticket.created_at,
                }

            # Steps
            raw_steps = self.gen_repo.get_steps(gen_run.id)
            for step in raw_steps:
                steps_list.append({
                    "id": step.id,
                    "generation_run_id": step.generation_run_id,
                    "stage_name": step.stage_name,
                    "step_order": step.step_order,
                    "status": step.status,
                    "execution_mode": step.execution_mode,
                    "duration_ms": step.duration_ms,
                    "source_artifact_path": _rel_posix(step.source_artifact_path),
                    "source_artifact_sha256": step.source_artifact_sha256,
                    "step_metadata": step.step_metadata or {},
                    "created_at": step.created_at,
                })

            gen_run_dict = {
                "id": gen_run.id,
                "ticket_id": gen_run.ticket_id,
                "mode": gen_run.mode,
                "status": gen_run.status,
                "current_stage": gen_run.current_stage,
                "research_checkpoint": gen_run.research_checkpoint,
                "authoritative_case_id": gen_run.authoritative_case_id,
                "generation_architecture": gen_run.generation_architecture or "FROZEN_DEMO",
                "started_at": gen_run.started_at,
                "completed_at": gen_run.completed_at,
                "steps_count": len(steps_list),
            }

            spec = self.gen_repo.get_detection_spec(gen_run.id)
            if spec:
                spec_dict = {
                    "id": spec.id,
                    "generation_run_id": spec.generation_run_id,
                    "title": spec.title,
                    "validation_status": spec.validation_status,
                    "validated_confidence": spec.validated_confidence,
                    "attack_techniques": spec.attack_techniques or [],
                    "log_source": spec.log_source or {},
                    "selection_conditions": spec.selection_conditions or [],
                    "filters": spec.filters or [],
                    "condition": spec.condition,
                    "spec_hash": spec.spec_hash,
                    "generated_at": spec.generated_at,
                }

            snapshot = self.gen_repo.get_evidence_snapshot(gen_run.id)
            if snapshot:
                snapshot_dict = {
                    "id": snapshot.id,
                    "generation_run_id": snapshot.generation_run_id,
                    "bundle_id": snapshot.bundle_id,
                    "retrieval_artifact_path": _rel_posix(snapshot.retrieval_artifact_path),
                    "retrieval_sha256": snapshot.retrieval_sha256,
                    "kg_artifact_path": _rel_posix(snapshot.kg_artifact_path),
                    "kg_sha256": snapshot.kg_sha256,
                    "fusion_artifact_path": _rel_posix(snapshot.fusion_artifact_path),
                    "fusion_sha256": snapshot.fusion_sha256,
                    "summary_json": snapshot.summary_json or {},
                    "created_at": snapshot.created_at,
                }

        # Downstream execution records
        validations = self.val_repo.list_by_rule_id(rule.id)
        translations = self.trans_repo.list_by_rule_id(rule.id)
        replays = self.replay_repo.list_by_rule_id(rule.id)
        evaluations = self.eval_repo.list_by_rule_id(rule.id)

        validations_list = [
            {
                "id": v.id,
                "rule_id": v.rule_id,
                "conformance_status": v.conformance_status,
                "pysigma_valid": v.pysigma_valid,
                "schema_valid": v.schema_valid,
                "issues": v.issues or [],
                "evaluated_at": v.evaluated_at,
            }
            for v in validations
        ]

        translations_list = [
            {
                "id": t.id,
                "rule_id": t.rule_id,
                "target_backend": t.target_backend,
                "pipeline": t.pipeline,
                "conversion_status": t.conversion_status,
                "query_text": t.query_text,
                "field_compatibility": t.field_compatibility,
                "pipeline_field_compatibility": t.pipeline_field_compatibility,
                "error_message": t.error_message,
                "translated_at": t.translated_at,
            }
            for t in translations
        ]

        replays_list = [
            {
                "id": r.id,
                "rule_id": r.rule_id,
                "replay_status": r.replay_status,
                "telemetry_source": r.telemetry_source,
                "events_evaluated": r.events_evaluated,
                "match_count": r.match_count,
                "execution_error_count": r.execution_error_count,
                "raw_matches": [
                    {**m, "alert_classification": "UNKNOWN"} if isinstance(m, dict) else m
                    for m in (r.raw_matches or [])
                ],
                "executed_at": r.executed_at,
            }
            for r in replays
        ]

        evaluations_list = [
            {
                "id": e.id,
                "rule_id": e.rule_id,
                "evaluation_status": e.evaluation_status,
                "ground_truth_status": e.ground_truth_status,
                "benchmark_type": e.benchmark_type,
                "leakage_status": e.leakage_status,
                "tp": e.tp,
                "fp": e.fp,
                "tn": e.tn,
                "fn": e.fn,
                "precision": e.precision,
                "recall": e.recall,
                "f1_score": e.f1_score,
                "false_positive_rate": e.false_positive_rate,
                "evidence_card_json": e.evidence_card_json,
                "evaluated_at": e.evaluated_at,
            }
            for e in evaluations
        ]

        lineage: Dict[str, Any] = {
            "ticket": ticket_dict,
            "generation_run": gen_run_dict,
            "steps": steps_list,
            "detection_specification": spec_dict,
            "evidence_snapshot": snapshot_dict,
            "sigma_rule": rule_dict,
            "validation_runs": validations_list,
            "translation_runs": translations_list,
            "replay_runs": replays_list,
            "evaluation_runs": evaluations_list,
            "steps_count": len(steps_list),
            "validations_count": len(validations_list),
            "translations_count": len(translations_list),
            "replays_count": len(replays_list),
            "evaluations_count": len(evaluations_list),
        }

        return {
            "rule": rule_dict,
            "lineage": lineage,
        }
