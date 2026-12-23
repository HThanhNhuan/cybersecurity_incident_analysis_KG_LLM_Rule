"""Authoritative case read query service."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.application.seed.authoritative_seed_loader import (
    AUTHORITATIVE_CASES,
    RESEARCH_CHECKPOINT,
)
from backend.persistence.repositories import (
    EvaluationRunRepository,
    GenerationRunRepository,
    ReplayRunRepository,
    SigmaRuleRepository,
)

AUTHORITATIVE_CASE_STATUS: Dict[str, Dict[str, str]] = {
    "case_01_powershell_encoded": {
        "replay_status": "NO_MATCH",
        "evaluation_status": "EVALUATED",
    },
    "case_02_scheduled_task": {
        "replay_status": "PASS",
        "evaluation_status": "EVALUATED",
    },
    "case_03_c2_network_connection": {
        "replay_status": "TOOL_ERROR",
        "evaluation_status": "PARTIALLY_EVALUATED",
    },
}

CASE_LIMITATIONS: Dict[str, List[str]] = {
    "case_01_powershell_encoded": [
        "Controlled procedure-derived benchmark with 6 evaluated events.",
        "Leakage status unresolved due to unpersisted historical extraction context.",
    ],
    "case_02_scheduled_task": [
        "Controlled procedure-derived benchmark with 5 evaluated events (TP=2, FP=1, TN=2, FN=0, Precision=0.6667, Recall=1.0, F1=0.8, FPR=0.3333).",
        "Empirical process replay triggers 17 raw matches classified as UNKNOWN without ground-truth labels.",
        "Leakage status unresolved due to unpersisted historical extraction context.",
    ],
    "case_03_c2_network_connection": [
        "Empirical replay telemetry is unavailable in local fixture environment (producing TOOL_ERROR with 1 execution error).",
        "Controlled procedure-derived benchmark evaluation remains valid with ground truth AVAILABLE (TP=2, FP=0, TN=2, FN=0, Precision=1.0, Recall=1.0, F1=1.0, FPR=0.0).",
        "Leakage status unresolved due to unpersisted historical extraction context.",
    ],
}


class AuthoritativeCaseQueryService:
    """Read query service for authoritative frozen research benchmark cases.

    Semantic Distinction:
    - Exposes the canonical frozen case-level scientific interpretation (AUTHORITATIVE_CASE_STATUS).
    - Dynamically queries persisted repositories to reflect current projection state
      (generation_run_id, rule_id, generation_architecture).
    - Does NOT allow raw/unresolved artifact-level status from individual EvaluationRunRecords
      to override the validated thesis case-level status.
    """

    def __init__(self, session: Session) -> None:
        self.session = session
        self.gen_repo = GenerationRunRepository(session)
        self.rule_repo = SigmaRuleRepository(session)
        self.replay_repo = ReplayRunRepository(session)
        self.eval_repo = EvaluationRunRepository(session)

    def list_cases(self) -> List[Dict[str, Any]]:
        """List summary descriptions of all 3 authoritative cases with canonical status."""
        cases = []
        for case_cfg in AUTHORITATIVE_CASES:
            case_id = case_cfg["case_id"]
            gen_run = self.gen_repo.get_by_authoritative_case_id(case_id)
            rule = self.rule_repo.get_by_authoritative_case_id(case_id)

            canonical_status = AUTHORITATIVE_CASE_STATUS.get(case_id, {})

            summary: Dict[str, Any] = {
                "case_id": case_id,
                "ticket_id": case_cfg["ticket_id"],
                "title": case_cfg["title"],
                "severity": case_cfg["severity"],
                "logical_rule_id": case_cfg["logical_rule_id"],
                "research_checkpoint": RESEARCH_CHECKPOINT,
                "generation_run_id": gen_run.id if gen_run else None,
                "rule_id": rule.id if rule else None,
                "generation_architecture": gen_run.generation_architecture if gen_run else "FROZEN_DEMO",
                "replay_status": canonical_status.get("replay_status"),
                "evaluation_status": canonical_status.get("evaluation_status"),
                "cti_sources": case_cfg.get("cti_sources"),
            }
            cases.append(summary)
        return cases

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed metadata and current projection state for a single authoritative case."""
        case_cfg = next((c for c in AUTHORITATIVE_CASES if c["case_id"] == case_id), None)
        if not case_cfg:
            return None

        gen_run = self.gen_repo.get_by_authoritative_case_id(case_id)
        rule = self.rule_repo.get_by_authoritative_case_id(case_id)
        canonical_status = AUTHORITATIVE_CASE_STATUS.get(case_id, {})
        limitations = CASE_LIMITATIONS.get(case_id, [])

        return {
            "case_id": case_id,
            "ticket_id": case_cfg["ticket_id"],
            "logical_rule_id": case_cfg["logical_rule_id"],
            "title": case_cfg["title"],
            "severity": case_cfg["severity"],
            "threat_behavior": case_cfg["threat_behavior"],
            "cti_sources": list(case_cfg.get("cti_sources", [])),
            "research_checkpoint": RESEARCH_CHECKPOINT,
            "generation_architecture": gen_run.generation_architecture if gen_run else "FROZEN_DEMO",
            "generation_run_id": gen_run.id if gen_run else None,
            "rule_id": rule.id if rule else None,
            "replay_status": canonical_status.get("replay_status"),
            "evaluation_status": canonical_status.get("evaluation_status"),
            "known_scientific_limitations": limitations,
        }
