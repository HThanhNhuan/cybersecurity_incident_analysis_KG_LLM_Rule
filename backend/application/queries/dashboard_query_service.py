"""Dashboard query service aggregating live persistence counts and frozen research benchmarks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.application.seed.frozen_e2_replay_loader import FrozenE2ReplayLoader
from backend.persistence.models import (
    GenerationRunRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
    ValidationRunRecord,
)
from backend.persistence.repositories import (
    GenerationRunRepository,
    SecurityTicketRepository,
    SigmaRuleRepository,
)


class DashboardQueryService:
    """Read query service for top-level system counts and scientific benchmark metrics."""

    def __init__(self, session: Session, repo_root: Optional[Path] = None) -> None:
        self.session = session
        self.repo_root = repo_root or Path(__file__).resolve().parent.parent.parent.parent
        self.ticket_repo = SecurityTicketRepository(session)
        self.gen_repo = GenerationRunRepository(session)
        self.rule_repo = SigmaRuleRepository(session)

    def _load_frozen_controlled_benchmark(self) -> Dict[str, Any]:
        summary_path = self.repo_root / "outputs" / "rule_evaluation" / "summary.json"
        if not summary_path.is_file():
            return {
                "scope": "UNAVAILABLE",
                "research_checkpoint": None,
                "macro_precision": None,
                "macro_recall": None,
                "macro_f1": None,
                "macro_fpr": None,
                "leakage_status": "UNRESOLVED",
                "verdict": "UNAVAILABLE",
                "note": "Frozen rule_evaluation summary artifact is not available on disk.",
            }
        data = json.loads(summary_path.read_text(encoding="utf-8"))
        macro = data.get("macro_metrics") or {}
        leak = data.get("leakage_audit_summary") or {}
        cases_cnt = data.get("evaluated_cases_count")
        pairs_cnt = data.get("evaluated_event_rule_pair_count")
        return {
            "scope": f"{cases_cnt} frozen representative cases / {pairs_cnt} event-rule pairs",
            "research_checkpoint": "f38dd00",
            "macro_precision": macro.get("precision"),
            "macro_recall": macro.get("recall"),
            "macro_f1": macro.get("f1_score"),
            "macro_fpr": macro.get("false_positive_rate"),
            "leakage_status": leak.get("overall_status") or "UNRESOLVED",
            "verdict": data.get("verdict") or "UNAVAILABLE",
            "note": "Metrics read from frozen rule_evaluation/summary.json artifact. External validity not claimed.",
        }

    def _load_frozen_sigma_conformance(self) -> Dict[str, Any]:
        val_path = self.repo_root / "outputs" / "rule_validation" / "summary.json"
        if not val_path.is_file():
            return {
                "scope": "UNAVAILABLE",
                "pysigma_parse_rate": None,
                "json_schema_valid_rate": None,
                "overall_status": "UNAVAILABLE",
            }
        data = json.loads(val_path.read_text(encoding="utf-8"))
        metrics = data.get("metrics") or {}
        cases = data.get("cases") or {}
        total_cases = len(cases)
        return {
            "scope": f"{total_cases} / {total_cases} frozen representative rules" if total_cases else "UNAVAILABLE",
            "pysigma_parse_rate": metrics.get("external_parse_pass_rate", metrics.get("pysigma_parse_rate")),
            "json_schema_valid_rate": metrics.get("schema_validation_pass_rate", metrics.get("json_schema_valid_rate")),
            "overall_status": data.get("standalone_sigma_cli", {}).get("status") or metrics.get("sigma_cli_execution_status") or "PASS",
        }

    def get_summary(self) -> Dict[str, Any]:
        """Aggregate demonstrator persistence counts with frozen research metrics."""
        completed_cnt = self.gen_repo.count_by_status("COMPLETED")
        succeeded_cnt = self.gen_repo.count_by_status("SUCCEEDED")
        try:
            e2_case_cnt = len(FrozenE2ReplayLoader(self.session).list_m3_cases())
        except Exception:
            e2_case_cnt = 0

        status_rows = self.session.execute(
            select(GenerationRunRecord.status, func.count(GenerationRunRecord.id)).group_by(
                GenerationRunRecord.status
            )
        ).all()
        run_status_breakdown = {str(st or "UNKNOWN").upper(): int(cnt) for st, cnt in status_rows}

        origin_rows = self.session.execute(
            select(GenerationRunRecord.mode, func.count(GenerationRunRecord.id)).group_by(
                GenerationRunRecord.mode
            )
        ).all()
        run_origin_breakdown = {str(md or "UNKNOWN").upper(): int(cnt) for md, cnt in origin_rows}

        application_counts = {
            "ticket_count": self.ticket_repo.count(),
            "generation_run_count": self.gen_repo.count(),
            "completed_generation_count": completed_cnt,
            "succeeded_generation_count": succeeded_cnt,
            "successful_generation_count": completed_cnt + succeeded_cnt,
            "failed_generation_count": self.gen_repo.count_by_status("FAILED"),
            "abstained_generation_count": self.gen_repo.count_by_status("ABSTAINED"),
            "running_generation_count": self.gen_repo.count_by_status("RUNNING"),
            "rule_count": self.rule_repo.count(),
            "active_rule_count": self.rule_repo.count_by_status("ACTIVE"),
            "frozen_case_count": self.gen_repo.count_frozen_cases(),
            "e2_research_case_count": e2_case_cnt,
        }

        sev_rows = self.session.execute(
            select(SecurityTicketRecord.severity, func.count(SecurityTicketRecord.id)).group_by(
                SecurityTicketRecord.severity
            )
        ).all()
        sev_map = {str(sev or "").upper(): int(cnt) for sev, cnt in sev_rows}
        ticket_severity_counts = {
            "critical": sev_map.get("CRITICAL", 0),
            "high": sev_map.get("HIGH", 0),
            "medium": sev_map.get("MEDIUM", 0),
            "low": sev_map.get("LOW", 0),
        }

        rule_status_counts = {
            "active": self.rule_repo.count_by_status("ACTIVE"),
            "draft": self.rule_repo.count_by_status("DRAFT"),
            "invalid": self.rule_repo.count_by_status("INVALID"),
            "validated": int(
                self.session.scalar(
                    select(func.count(func.distinct(ValidationRunRecord.rule_id)))
                )
                or 0
            ),
        }

        total_rules = application_counts["rule_count"]
        verified_rules = int(
            self.session.scalar(
                select(func.count(func.distinct(ValidationRunRecord.rule_id))).where(
                    ValidationRunRecord.conformance_status == "CONFORMANCE_VERIFIED",
                    ValidationRunRecord.pysigma_valid.is_(True),
                    ValidationRunRecord.schema_valid.is_(True),
                )
            )
            or 0
        )
        operational_conformance = {
            "numerator": verified_rules,
            "denominator": total_rules,
            "rate": round(verified_rules / total_rules, 6) if total_rules > 0 else None,
        }

        return {
            "application": application_counts,
            "controlled_benchmark": self._load_frozen_controlled_benchmark(),
            "sigma_conformance": self._load_frozen_sigma_conformance(),
            "ticket_severity_counts": ticket_severity_counts,
            "rule_status_counts": rule_status_counts,
            "operational_conformance": operational_conformance,
            "run_status_breakdown": run_status_breakdown,
            "run_origin_breakdown": run_origin_breakdown,
        }

