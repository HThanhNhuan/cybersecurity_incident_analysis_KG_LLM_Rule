"""Dedicated Execution Harness for Prospective Pilot Experiments (EXP-PROSP-01 & EXP-PROSP-02).

Enforces Non-Negotiable Invariants:
1. Strict Physical Isolation: Fails closed if target DB is authoritative data/app.db.
2. Live Execution Guard: Default is offline dry-run; live LLM execution requires explicit confirmation flag.
3. Hard Call Budget Enforcement: Halts immediately upon reaching budget limit (3 for EXP-PROSP-01, 30 for EXP-PROSP-02).
4. Zero Automatic Retries & Zero Repairs: Bounded fail-closed execution.
5. Phase 5 Ground-Truth Gate: Never fabricates metrics or encodes missing metrics as 0.0.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import shutil
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Ensure repository root is on sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository, GenerationRunRepository
from experiments.prospective_pilot.schema import (
    ConfusionMatrixCounts,
    ExperimentManifest,
    KGExposureEvidence,
    PerformanceMetrics,
    StageExecutionOutcome,
    TokenUsage,
    TrialArtifactSchema,
)

logger = logging.getLogger("prospective_pilot_runner")

# ==============================================================================
# EXCEPTIONS
# ==============================================================================

class ProspectivePilotHarnessError(Exception):
    """Base exception for prospective pilot harness errors."""
    pass


class AuthoritativeDatabaseViolationError(ProspectivePilotHarnessError):
    """Raised when an attempt is made to execute against the authoritative production DB."""
    pass


class LiveExecutionUnauthorizedError(ProspectivePilotHarnessError):
    """Raised when live execution is requested without explicit reviewer authorization flag."""
    pass


class CallBudgetExhaustedError(ProspectivePilotHarnessError):
    """Raised when the maximum allocated LLM call budget is reached."""
    pass


# ==============================================================================
# EXPERIMENT CONFIGURATIONS
# ==============================================================================

EXP_PROSP_01_CASES = [
    {"case_id": "EXP-PROSP-01-CASE-01", "ticket_id": "TICKET-LLM-001", "name": "PowerShell Encoded Command"},
    {"case_id": "EXP-PROSP-01-CASE-02", "ticket_id": "TICKET-ST2-002", "name": "Scheduled Task Creation"},
    {"case_id": "EXP-PROSP-01-CASE-03", "ticket_id": "TICKET-DS-003", "name": "C2 Rundll32 Network Connection"},
]

EXP_PROSP_02_CASES = [
    {"case_id": "EXP-PROSP-02-CASE-01", "ticket_id": "TICKET-LLM-001", "name": "PowerShell Encoded Command"},
    {"case_id": "EXP-PROSP-02-CASE-02", "ticket_id": "TICKET-ST2-002", "name": "Scheduled Task Creation"},
    {"case_id": "EXP-PROSP-02-CASE-03", "ticket_id": "TICKET-DS-003", "name": "C2 Rundll32 Network Connection"},
    {"case_id": "EXP-PROSP-02-CASE-04", "ticket_id": "TICKET-LIVE-E2E-002", "name": "E2E Credential Dumping Incident"},
    {"case_id": "EXP-PROSP-02-CASE-05", "ticket_id": "TICKET-RC1-GEN-001", "name": "RC1 Suspicious Process Execution"},
]

DIAGNOSTIC_BENCHMARK_MAP: Dict[str, str] = {
    "TICKET-LLM-001": "case_01_powershell_encoded",
    "TICKET-ST2-002": "case_02_scheduled_task",
    "TICKET-DS-003": "case_03_c2_network_connection",
}


# ==============================================================================
# HARNESS RUNNER
# ==============================================================================

class ProspectivePilotRunner:
    """Manages the lifecycle and execution of prospective experiments."""

    def __init__(
        self,
        experiment_id: str = "EXP-PROSP-01",
        dry_run: bool = True,
        live_execution: bool = False,
        authorization_confirmed: bool = False,
        call_budget: Optional[int] = None,
        staging_db_path: Optional[Path] = None,
        output_dir: Optional[Path] = None,
        repo_root: Optional[Path] = None,
    ) -> None:
        self.repo_root = repo_root or REPO_ROOT
        self.experiment_id = experiment_id.strip().upper()
        self.dry_run = dry_run
        self.live_execution = live_execution
        self.authorization_confirmed = authorization_confirmed

        # Set call budgets
        if call_budget is not None:
            self.call_budget = call_budget
        else:
            self.call_budget = 3 if self.experiment_id == "EXP-PROSP-01" else 30

        self.calls_consumed = 0

        # Output directory
        self.output_dir = output_dir or (self.repo_root / "outputs" / "experiments" / "prospective_pilot" / self.experiment_id)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Database Isolation Enforcement
        canonical_db = (self.repo_root / "data" / "app.db").resolve()
        staging_dir = self.repo_root / "data" / "staging"
        staging_dir.mkdir(parents=True, exist_ok=True)

        if staging_db_path is None:
            self.staging_db_path = (staging_dir / f"prospective_staging_{self.experiment_id.lower()}.db").resolve()
        else:
            self.staging_db_path = Path(staging_db_path).resolve()

        # Strict fail-closed DB check
        if self.staging_db_path == canonical_db:
            raise AuthoritativeDatabaseViolationError(
                f"FATAL ISOLATION VIOLATION: Staging DB path equals authoritative database path: {canonical_db}. "
                "Prospective experiments MUST execute against an isolated staging snapshot!"
            )

        # Guard check for live execution
        if self.live_execution and not self.authorization_confirmed:
            raise LiveExecutionUnauthorizedError(
                "FATAL AUTHORIZATION VIOLATION: Live execution requested without explicit reviewer authorization flag! "
                "You must provide --confirm-live-execution-authorization to proceed with external LLM requests."
            )

        # Initialize or copy staging snapshot
        if not self.staging_db_path.exists():
            shutil.copy2(canonical_db, self.staging_db_path)
            logger.info("Created staging database snapshot at %s", self.staging_db_path)

        # Connect SQLAlchemy session
        self.engine = create_engine(f"sqlite:///{self.staging_db_path}")
        self.SessionLocal = sessionmaker(bind=self.engine)
        self.session: Session = self.SessionLocal()

        # Initialize runtime container
        self.runtime = ResearchRuntimeFactory.get_research_runtime()

    def close(self) -> None:
        """Close DB session and dispose engine."""
        if hasattr(self, "session") and self.session:
            self.session.close()
        if hasattr(self, "engine") and self.engine:
            self.engine.dispose()

    def build_schedule(self) -> List[Dict[str, Any]]:
        """Build counterbalanced execution schedule."""
        schedule: List[Dict[str, Any]] = []
        if self.experiment_id == "EXP-PROSP-01":
            for idx, c in enumerate(EXP_PROSP_01_CASES):
                schedule.append({
                    "trial_id": f"EXP-PROSP-01-T{idx+1:02d}",
                    "case_id": c["case_id"],
                    "ticket_id": c["ticket_id"],
                    "arm": "KG_ASSISTED",
                    "repetition_index": 1,
                    "execution_order": idx + 1,
                })
        elif self.experiment_id == "EXP-PROSP-02":
            order = 1
            # 5 cases, 3 repetitions, 2 arms (counterbalanced)
            for rep in range(1, 4):
                for c_idx, c in enumerate(EXP_PROSP_02_CASES):
                    # Counterbalance arm order per case and repetition
                    arms = ["KG_ASSISTED", "FLAT_RETRIEVAL_NO_KG"] if (rep + c_idx) % 2 == 1 else ["FLAT_RETRIEVAL_NO_KG", "KG_ASSISTED"]
                    for arm in arms:
                        arm_code = "A0" if arm == "KG_ASSISTED" else "A1"
                        schedule.append({
                            "trial_id": f"EXP-PROSP-02-T{order:02d}-{c['case_id']}-{arm_code}-R{rep}",
                            "case_id": c["case_id"],
                            "ticket_id": c["ticket_id"],
                            "arm": arm,
                            "repetition_index": rep,
                            "execution_order": order,
                        })
                        order += 1
        return schedule

    def run_trial(self, trial_spec: Dict[str, Any]) -> TrialArtifactSchema:
        """Execute or dry-run a single trial according to trial specification."""
        if self.live_execution and self.calls_consumed >= self.call_budget:
            raise CallBudgetExhaustedError(
                f"Maximum call budget exhausted ({self.calls_consumed}/{self.call_budget}). Halting execution."
            )

        ticket_id = trial_spec["ticket_id"]
        arm = trial_spec["arm"]
        ticket = self.session.query(SecurityTicketRecord).filter_by(ticket_id=ticket_id).first()
        if not ticket:
            ticket = self.session.query(SecurityTicketRecord).filter_by(id=ticket_id).first()
        if not ticket:
            raise ValueError(f"Ticket {ticket_id} not found in staging database!")

        # 1. Offline Context Assembly & KG Exposure Diagnostic (Stage 1-7)
        # Configure graph_service based on arm
        graph_service = self.runtime.graph_service if arm == "KG_ASSISTED" else None
        workflow = GenerationWorkflowService(
            session=self.session,
            retriever=self.runtime.retriever,
            graph_service=graph_service,
            grounding_adapter=self.runtime.grounding_adapter,
            repo_root=self.repo_root,
        )

        ctx_res = workflow.build_generation_context(ticket=ticket)
        ctx = ctx_res["context"]
        fp = ctx_res["context_fingerprint"]

        # Extract KG exposure metrics
        kg_cand_count = ctx_res.get("kg_candidate_count", 0)
        kg_path_count = ctx_res.get("kg_path_count", 0)
        kg_contributed = ctx_res.get("kg_contributed_to_fusion", False)
        bundle = ctx_res.get("bundle")

        kg_exp_ids: List[str] = []
        if arm == "KG_ASSISTED" and bundle and hasattr(bundle, "supporting_evidence"):
            kg_exp_ids = [
                getattr(e, "evidence_id", "")
                for e in bundle.supporting_evidence
                if getattr(e, "candidate_origin", "") == "KNOWLEDGE_GRAPH"
            ]

        inc_eids = [getattr(e, "evidence_id", "") for e in ctx.evidence_items]
        kg_exposure = KGExposureEvidence(
            arm=arm,
            kg_mode="EXECUTED" if arm == "KG_ASSISTED" else "NOT_AVAILABLE_FLAT_RETRIEVAL",
            kg_contributed_to_fusion=kg_contributed,
            kg_candidate_count=kg_cand_count,
            kg_path_count=kg_path_count,
            kg_edge_count=0,
            discovered_evidence_ids=kg_exp_ids,
            fusion_selected_evidence_ids=[getattr(e, "evidence_id", "") for e in (bundle.supporting_evidence if bundle else [])],
            context_included_evidence_ids=inc_eids,
            injected_kg_triples_count=0,
            prompt_injected_evidence_ids=[],
            cited_evidence_ids=None,
        )

        # 2. Check execution mode: DRY_RUN vs LIVE_EXECUTION
        if self.dry_run or not self.live_execution:
            # DRY RUN OUTCOME
            stages: Dict[str, StageExecutionOutcome] = {
                "TICKET_INGESTED": StageExecutionOutcome(step_order=2, stage_name="TICKET_INGESTED", status="SUCCESS", execution_mode="OFFLINE_INSPECTED"),
                "ENRICHMENT_COMPLETED": StageExecutionOutcome(step_order=3, stage_name="ENRICHMENT_COMPLETED", status="SUCCESS", execution_mode="OFFLINE_INSPECTED"),
                "RETRIEVAL_COMPLETED": StageExecutionOutcome(step_order=4, stage_name="RETRIEVAL_COMPLETED", status="SUCCESS", execution_mode="OFFLINE_INSPECTED"),
                "KG_COMPLETED": StageExecutionOutcome(step_order=5, stage_name="KG_COMPLETED", status="SUCCESS" if arm == "KG_ASSISTED" else "SKIPPED", execution_mode="OFFLINE_INSPECTED"),
                "FUSION_COMPLETED": StageExecutionOutcome(step_order=6, stage_name="FUSION_COMPLETED", status="SUCCESS", execution_mode="OFFLINE_INSPECTED"),
                "CONTEXT_BUILT": StageExecutionOutcome(step_order=7, stage_name="CONTEXT_BUILT", status="SUCCESS", execution_mode="OFFLINE_INSPECTED"),
                "DRAFT_GENERATED": StageExecutionOutcome(step_order=8, stage_name="DRAFT_GENERATED", status="DRY_RUN_SKIPPED", execution_mode="OFFLINE_DRY_RUN"),
            }

            trial_artifact = TrialArtifactSchema(
                experiment_id=self.experiment_id,
                trial_id=trial_spec["trial_id"],
                case_id=trial_spec["case_id"],
                arm=arm,
                repetition_index=trial_spec["repetition_index"],
                execution_order=trial_spec["execution_order"],
                model_identifier=None,
                provider_config={"dry_run": True, "max_retries": 0, "max_repairs": 0},
                prompt_fingerprint=fp,
                context_fingerprint=fp,
                kg_exposure=kg_exposure,
                request_count=0,
                api_outcome="DRY_RUN",
                latency_ms=None,
                tokens=None,
                stages=stages,
                validator_decision=None,
                recorded_confidence=None,
                confidence_factors=None,
                constraint_violations=[],
                compilation_status=None,
                conformance_evidence=None,
                rule_lifecycle_state="DRY_RUN_STAGED",
                artifact_digest=None,
                evaluation_status="DETECTION_EFFECTIVENESS_NOT_EVALUATED",
                ground_truth_source=DIAGNOSTIC_BENCHMARK_MAP.get(ticket.ticket_id),
                ground_truth_revision=None,
                confusion_matrix=None,
                metrics=None,
                error_code=None,
                error_message=None,
            )
            return trial_artifact

        # 3. LIVE EXECUTION (When authorized)
        if self.calls_consumed >= self.call_budget:
            raise CallBudgetExhaustedError(
                f"Maximum call budget exhausted ({self.calls_consumed}/{self.call_budget}). Halting execution."
            )

        self.calls_consumed += 1
        # Run live generation on staging DB
        run_dto, rule_dto = workflow.run_generation(
            ticket_id=ticket.ticket_id,
            mode="LIVE_GENERATION",
        )

        # Inspect generated run and steps
        gen_repo = GenerationRunRepository(self.session)
        run_record = gen_repo.get_by_id(run_dto.id)
        steps = gen_repo.get_steps(run_dto.id)

        stages_dict: Dict[str, StageExecutionOutcome] = {}
        for s in steps:
            stages_dict[s.stage_name] = StageExecutionOutcome(
                step_order=s.step_order,
                stage_name=s.stage_name,
                status=s.status,
                execution_mode=s.execution_mode or "EXECUTED",
                duration_ms=s.duration_ms,
                step_metadata=s.step_metadata or {},
            )

        # Extract draft step metadata if available
        draft_step = stages_dict.get("DRAFT_GENERATED")
        draft_meta = draft_step.step_metadata if draft_step else {}
        token_info = None
        if "tokens" in draft_meta:
            t = draft_meta["tokens"]
            token_info = TokenUsage(
                input_tokens=t.get("input_tokens"),
                output_tokens=t.get("output_tokens"),
                total_tokens=t.get("total_tokens"),
            )

        api_outcome = "SUCCESS" if run_record and run_record.status == "COMPLETED" else "FAILED"
        if draft_step and draft_step.status == "FAILED":
            api_outcome = "FAILED"

        # Ground-Truth Gate check
        gt_source = DIAGNOSTIC_BENCHMARK_MAP.get(ticket.ticket_id)
        eval_status = "DETECTION_EFFECTIVENESS_NOT_EVALUATED"
        matrix = None
        perf_metrics = None

        trial_artifact = TrialArtifactSchema(
            experiment_id=self.experiment_id,
            trial_id=trial_spec["trial_id"],
            case_id=trial_spec["case_id"],
            arm=arm,
            repetition_index=trial_spec["repetition_index"],
            execution_order=trial_spec["execution_order"],
            model_identifier=os.getenv("GEMINI_MODEL") or os.getenv("OPENAI_MODEL"),
            provider_config={
                "provider": os.getenv("LLM_PROVIDER"),
                "timeout_seconds": float(os.getenv("GEMINI_TIMEOUT_SECONDS", "120.0")),
                "max_retries": 0,
                "max_repairs": 0,
            },
            prompt_fingerprint=fp,
            context_fingerprint=fp,
            kg_exposure=kg_exposure,
            request_count=1,
            api_outcome=api_outcome,
            latency_ms=draft_step.duration_ms if draft_step else None,
            tokens=token_info,
            stages=stages_dict,
            validator_decision="ACCEPTED" if run_record and run_record.current_stage == "COMPLETED" else "REJECTED",
            recorded_confidence=None,
            confidence_factors=None,
            constraint_violations=[],
            compilation_status="COMPILED" if rule_dto else "FAILED",
            conformance_evidence=None,
            rule_lifecycle_state="PROMOTED" if rule_dto else "FAILED",
            artifact_digest=hashlib.sha256(rule_dto.rule_yaml.encode("utf-8")).hexdigest() if rule_dto and rule_dto.rule_yaml else None,
            evaluation_status=eval_status,
            ground_truth_source=gt_source,
            ground_truth_revision=None,
            confusion_matrix=matrix,
            metrics=perf_metrics,
            error_code=run_record.error_code if run_record else None,
            error_message=run_record.safe_error_msg if run_record else None,
        )
        return trial_artifact

    def execute_all(self) -> ExperimentManifest:
        """Execute complete schedule and save artifacts."""
        schedule = self.build_schedule()
        trials: List[TrialArtifactSchema] = []
        started_at = datetime.now(timezone.utc).isoformat()
        status = "COMPLETED"
        stopping_reason = None

        logger.info("Executing experiment %s with %d trials (dry_run=%s)", self.experiment_id, len(schedule), self.dry_run)

        try:
            for trial_spec in schedule:
                trial_artifact = self.run_trial(trial_spec)
                trials.append(trial_artifact)

                # Save individual trial artifact
                trial_path = self.output_dir / f"trial_{trial_artifact.trial_id}.json"
                with open(trial_path, "w", encoding="utf-8") as f:
                    f.write(trial_artifact.model_dump_json(indent=2))
        except CallBudgetExhaustedError as exc:
            status = "HARD_STOPPED"
            stopping_reason = str(exc)
            logger.warning("Hard-stop triggered: %s", exc)
        except Exception as exc:
            status = "FAILED"
            stopping_reason = str(exc)
            logger.error("Execution error: %s", exc)

        manifest = ExperimentManifest(
            experiment_id=self.experiment_id,
            description=f"Prospective pilot experiment execution ({self.experiment_id})",
            execution_mode="DRY_RUN" if self.dry_run else "LIVE_EXECUTION",
            call_budget=self.call_budget,
            total_calls_consumed=self.calls_consumed,
            started_at_iso=started_at,
            completed_at_iso=datetime.now(timezone.utc).isoformat(),
            status=status,
            stopping_reason=stopping_reason,
            isolation_snapshot_db=str(self.staging_db_path),
            staging_db_sha256=hashlib.sha256(self.staging_db_path.read_bytes()).hexdigest() if self.staging_db_path.exists() else None,
            authoritative_db_preserved=True,
            trials=trials,
        )

        manifest_path = self.output_dir / "manifest.json"
        with open(manifest_path, "w", encoding="utf-8") as f:
            f.write(manifest.model_dump_json(indent=2))

        logger.info("Saved manifest to %s with %d trials", manifest_path, len(trials))
        return manifest


# ==============================================================================
# CLI ENTRYPOINT
# ==============================================================================

def main() -> None:
    parser = argparse.ArgumentParser(description="Prospective Pilot Experiment Runner")
    parser.add_argument("--experiment", choices=["EXP-PROSP-01", "EXP-PROSP-02"], default="EXP-PROSP-01", help="Experiment identifier")
    parser.add_argument("--dry-run", action="store_true", default=True, help="Execute in offline dry-run mode (default)")
    parser.add_argument("--live-execution", action="store_true", default=False, help="Enable live external LLM provider calls")
    parser.add_argument("--confirm-live-execution-authorization", action="store_true", default=False, help="Explicit confirmation of live reviewer authorization")
    parser.add_argument("--call-budget", type=int, default=None, help="Maximum allowable LLM calls")
    parser.add_argument("--staging-db", type=str, default=None, help="Explicit staging DB path")
    parser.add_argument("--output-dir", type=str, default=None, help="Explicit output directory")

    args = parser.parse_args()

    # If --live-execution is passed, adjust dry_run
    dry_run = not args.live_execution

    runner = ProspectivePilotRunner(
        experiment_id=args.experiment,
        dry_run=dry_run,
        live_execution=args.live_execution,
        authorization_confirmed=args.confirm_live_execution_authorization,
        call_budget=args.call_budget,
        staging_db_path=Path(args.staging_db) if args.staging_db else None,
        output_dir=Path(args.output_dir) if args.output_dir else None,
    )
    try:
        manifest = runner.execute_all()
        print(f"Executed {manifest.experiment_id}: status={manifest.status}, trials={len(manifest.trials)}, calls={manifest.total_calls_consumed}")
    finally:
        runner.close()


if __name__ == "__main__":
    main()
