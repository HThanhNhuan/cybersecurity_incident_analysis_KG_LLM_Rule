"""Grounding Quality Evaluator for Detection Specifications (Phase APP-5.6).

Quantitative evaluation of grounding quality for Structured Unverified LLM
Detection Specification Drafts before acceptance into Verified Detection Specifications.

Metrics computed:
1. Draft Counts (total_drafts, verified_count, needs_revision_count, rejected_count)
2. Verification Pass Rate & Validation Failure Rate
3. Evidence Citation Failure Rate
4. Field Grounding Failure Rate
5. Log Source Grounding Failure Rate
6. ATT&CK Grounding Failure Rate
7. Condition & Operator Failure Rate
8. Indicator Actionability Failure Rate
9. Unsupported Claim Rate (Explicit validator claim checks vs. unmeasurable claims)

Strict Scientific Boundaries:
- Distinguishes CONTROLLED_TEST_PROVIDER from EXTERNAL_LIVE_PROVIDER.
- Never conflates synthetic/regression test data with live LLM empirical claims.
- Explicitly flags unmeasurable semantic claims with NOT MEASURABLE WITH CURRENT VALIDATOR OUTPUT.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from sqlalchemy.orm import Session

from backend.persistence.models import GenerationRunRecord, GenerationStepRecord


class GroundingErrorCategory(str, Enum):
    """Taxonomy of grounding errors mapped deterministically from validator outputs."""

    EVIDENCE_CITATION = "EVIDENCE_CITATION"
    FIELD_GROUNDING = "FIELD_GROUNDING"
    LOG_SOURCE_GROUNDING = "LOG_SOURCE_GROUNDING"
    ATTACK_GROUNDING = "ATTACK_GROUNDING"
    CONDITION_REFERENCE = "CONDITION_REFERENCE"
    OPERATOR_VALIDITY = "OPERATOR_VALIDITY"
    INDICATOR_ACTIONABILITY = "INDICATOR_ACTIONABILITY"
    UNSUPPORTED_CLAIM = "UNSUPPORTED_CLAIM"
    ANTI_LEAKAGE = "ANTI_LEAKAGE"
    OTHER = "OTHER"


# Deterministic classification rules matching DetectionSpecValidator output strings
_CLASSIFICATION_RULES: List[Tuple[re.Pattern, GroundingErrorCategory]] = [
    # Anti-leakage & Identity
    (re.compile(r"forbidden evaluation metadata", re.I), GroundingErrorCategory.ANTI_LEAKAGE),
    (re.compile(r"ticket identity mismatch", re.I), GroundingErrorCategory.ANTI_LEAKAGE),

    # Evidence Citation
    (re.compile(r"unknown evidence id", re.I), GroundingErrorCategory.EVIDENCE_CITATION),
    (re.compile(r"not present in evidence bundle", re.I), GroundingErrorCategory.EVIDENCE_CITATION),
    (re.compile(r"top-level evidence_ids inconsistency", re.I), GroundingErrorCategory.EVIDENCE_CITATION),
    (re.compile(r"lacks supporting evidence citations", re.I), GroundingErrorCategory.EVIDENCE_CITATION),
    (re.compile(r"no supporting evidence citations", re.I), GroundingErrorCategory.EVIDENCE_CITATION),
    (re.compile(r"evidence bundle identity mismatch", re.I), GroundingErrorCategory.EVIDENCE_CITATION),

    # Field Grounding
    (re.compile(r"not grounded in authoritative context required_fields", re.I), GroundingErrorCategory.FIELD_GROUNDING),
    (re.compile(r"references unknown telemetry field", re.I), GroundingErrorCategory.FIELD_GROUNDING),
    (re.compile(r"no authoritative required_fields defined in detection_context", re.I), GroundingErrorCategory.FIELD_GROUNDING),

    # Log Source Grounding
    (re.compile(r"hallucinated log source", re.I), GroundingErrorCategory.LOG_SOURCE_GROUNDING),
    (re.compile(r"unsupported log source", re.I), GroundingErrorCategory.LOG_SOURCE_GROUNDING),
    (re.compile(r"log source missing identifying telemetry fields", re.I), GroundingErrorCategory.LOG_SOURCE_GROUNDING),
    (re.compile(r"absence of authoritative log-source context", re.I), GroundingErrorCategory.LOG_SOURCE_GROUNDING),

    # ATT&CK Grounding
    (re.compile(r"malformed att&ck technique id", re.I), GroundingErrorCategory.ATTACK_GROUNDING),
    (re.compile(r"violates pattern \^t\\d\{4\}", re.I), GroundingErrorCategory.ATTACK_GROUNDING),
    (re.compile(r"unsupported att&ck technique id", re.I), GroundingErrorCategory.ATTACK_GROUNDING),
    (re.compile(r"deprecated legacy technique id", re.I), GroundingErrorCategory.ATTACK_GROUNDING),
    (re.compile(r"authoritative att&ck name mismatch", re.I), GroundingErrorCategory.ATTACK_GROUNDING),
    (re.compile(r"subtechnique flag mismatch", re.I), GroundingErrorCategory.ATTACK_GROUNDING),
    (re.compile(r"parent technique mismatch", re.I), GroundingErrorCategory.ATTACK_GROUNDING),
    (re.compile(r"marked revoked in mitre att&ck", re.I), GroundingErrorCategory.ATTACK_GROUNDING),
    (re.compile(r"marked deprecated in mitre att&ck", re.I), GroundingErrorCategory.ATTACK_GROUNDING),

    # Condition Reference
    (re.compile(r"condition expression references unknown identifier", re.I), GroundingErrorCategory.CONDITION_REFERENCE),
    (re.compile(r"condition expression references unmatched wildcard pattern", re.I), GroundingErrorCategory.CONDITION_REFERENCE),
    (re.compile(r"condition expression is empty or 'none'", re.I), GroundingErrorCategory.CONDITION_REFERENCE),
    (re.compile(r"duplicate condition identifier", re.I), GroundingErrorCategory.CONDITION_REFERENCE),
    (re.compile(r"invalid condition identifier", re.I), GroundingErrorCategory.CONDITION_REFERENCE),
    (re.compile(r"specification contains zero selection conditions", re.I), GroundingErrorCategory.CONDITION_REFERENCE),

    # Operator Validity
    (re.compile(r"with operator ['\"].*?['\"]", re.I), GroundingErrorCategory.OPERATOR_VALIDITY),
    (re.compile(r"contains wildcard syntax", re.I), GroundingErrorCategory.OPERATOR_VALIDITY),
    (re.compile(r"contains redundant wildcard characters", re.I), GroundingErrorCategory.OPERATOR_VALIDITY),
    (re.compile(r"invalid regex pattern", re.I), GroundingErrorCategory.OPERATOR_VALIDITY),
    (re.compile(r"requires a boolean presence indicator", re.I), GroundingErrorCategory.OPERATOR_VALIDITY),
    (re.compile(r"requires a scalar value", re.I), GroundingErrorCategory.OPERATOR_VALIDITY),
    (re.compile(r"requires a string value", re.I), GroundingErrorCategory.OPERATOR_VALIDITY),
    (re.compile(r"requires a non-empty list", re.I), GroundingErrorCategory.OPERATOR_VALIDITY),
    (re.compile(r"must contain only scalar items", re.I), GroundingErrorCategory.OPERATOR_VALIDITY),

    # Indicator Actionability
    (re.compile(r"source context misuse", re.I), GroundingErrorCategory.INDICATOR_ACTIONABILITY),
    (re.compile(r"source context ambiguity", re.I), GroundingErrorCategory.INDICATOR_ACTIONABILITY),

    # Claim Mismatch & Claim Support Gap
    (re.compile(r"claim mismatch", re.I), GroundingErrorCategory.UNSUPPORTED_CLAIM),
    (re.compile(r"claim support mismatch", re.I), GroundingErrorCategory.UNSUPPORTED_CLAIM),
    (re.compile(r"claim support gap", re.I), GroundingErrorCategory.UNSUPPORTED_CLAIM),
]


def classify_validation_message(message: str) -> GroundingErrorCategory:
    """Classify a single validator error message into a GroundingErrorCategory.

    Args:
        message: Raw validator output string.

    Returns:
        The matching GroundingErrorCategory enum member.
    """
    clean_msg = message.strip()
    for pattern, category in _CLASSIFICATION_RULES:
        if pattern.search(clean_msg):
            return category
    return GroundingErrorCategory.OTHER


def classify_validation_messages(messages: List[str]) -> Set[GroundingErrorCategory]:
    """Map a collection of validation messages to distinct error categories.

    Args:
        messages: List of validator error messages for a draft.

    Returns:
        Set of distinct GroundingErrorCategory items detected.
    """
    return {classify_validation_message(m) for m in messages if m and m.strip()}


@dataclass
class DraftGroundingRecord:
    """Audit item representing one analyzed detection draft."""

    generation_run_id: str
    ticket_id: str
    provider_mode: str
    model_identifier: Optional[str]
    validation_status: str
    validated_confidence: Optional[float]
    error_categories: List[str]
    error_count: int
    validation_messages: List[str]
    created_at: Optional[str] = None
    raw_validation_status: Optional[str] = None

    def to_row(self) -> Dict[str, Any]:
        """Convert record to a flat dictionary for CSV serialization."""
        return {
            "generation_run_id": self.generation_run_id,
            "ticket_id": self.ticket_id,
            "provider_mode": self.provider_mode,
            "model_identifier": self.model_identifier or "N/A",
            "validation_status": self.validation_status,
            "raw_validation_status": self.raw_validation_status or self.validation_status,
            "validated_confidence": f"{self.validated_confidence:.3f}" if self.validated_confidence is not None else "N/A",
            "error_categories": ";".join(self.error_categories) if self.error_categories else "NONE",
            "error_count": self.error_count,
        }


@dataclass
class GroundingQualityReport:
    """Consolidated grounding quality evaluation report for a provider cohort."""

    scope: Dict[str, Any]
    validation_outcomes: Dict[str, Any]
    error_rates: Dict[str, Any]
    error_counts: Dict[str, int]
    unmeasurable_metrics_notice: Dict[str, str]
    records: List[DraftGroundingRecord] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize report to full JSON-compatible dictionary."""
        return {
            "scope": self.scope,
            "validation_outcomes": self.validation_outcomes,
            "error_rates": self.error_rates,
            "error_counts": self.error_counts,
            "unmeasurable_metrics_notice": self.unmeasurable_metrics_notice,
            "records_count": len(self.records),
        }

    def to_csv(self) -> str:
        """Serialize per-draft audit records to CSV string."""
        if not self.records:
            return "generation_run_id,ticket_id,provider_mode,model_identifier,validation_status,raw_validation_status,validated_confidence,error_categories,error_count\n"

        output = io.StringIO()
        fieldnames = [
            "generation_run_id",
            "ticket_id",
            "provider_mode",
            "model_identifier",
            "validation_status",
            "raw_validation_status",
            "validated_confidence",
            "error_categories",
            "error_count",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for r in self.records:
            writer.writerow(r.to_row())
        return output.getvalue()

    def to_markdown(self) -> str:
        """Format report as a publication-ready Markdown table for thesis inclusion."""
        s = self.scope
        vo = self.validation_outcomes
        er = self.error_rates
        ec = self.error_counts

        is_controlled = s.get("provider_mode") == "CONTROLLED_TEST_PROVIDER"
        is_live = s.get("provider_mode") == "EXTERNAL_LIVE_PROVIDER"
        banner = ""
        if is_controlled:
            banner = (
                "> [!WARNING]\n"
                "> **CONTROLLED TEST DATA – NOT VALID FOR LIVE LLM PERFORMANCE CLAIMS**\n"
                "> This evaluation was computed on deterministic/controlled test provider runs.\n"
                "> It measures pipeline verification coverage and regression stability, not external LLM intelligence.\n\n"
            )
        elif is_live:
            banner = (
                "> [!NOTE]\n"
                "> **EXTERNAL LIVE PROVIDER DATA – ELIGIBLE FOR LIVE LLM EMPIRICAL ANALYSIS**\n"
                "> This evaluation was computed on live model responses interacting with the verification pipeline.\n\n"
            )

        md = []
        md.append(f"# Grounding Quality Evaluation Report ({s.get('provider_mode')})\n")
        if banner:
            md.append(banner)

        md.append("## 1. Experimental Scope & Denominator\n")
        md.append("| Scope Parameter | Value |")
        md.append("|---|---:|")
        md.append(f"| Provider Mode | `{s.get('provider_mode')}` |")
        md.append(f"| Model Identifier | `{s.get('model_identifier') or 'N/A'}` |")
        md.append(f"| Eligible for Live LLM Analysis | `{s.get('eligible_for_live_llm_analysis')}` |")
        md.append(f"| Unique Tickets in Cohort | {s.get('unique_tickets_in_cohort', s.get('total_tickets'))} |")
        md.append(f"| Total Generation Runs | {s.get('total_generation_runs')} |")
        md.append(f"| Excluded Runs (Prior to Stage 8) | {s.get('excluded_runs_count')} |")
        md.append(f"| **Total Drafts Evaluated (Denominator)** | **{s.get('total_drafts')}** |\n")

        md.append("## 2. Validation Outcomes\n")
        md.append("| Metric | Count | Rate (%) |")
        md.append("|---|---:|---:|")
        v_pct = f"{vo.get('verification_pass_rate', 0.0) * 100:.1f}%"
        f_pct = f"{vo.get('validation_failure_rate', 0.0) * 100:.1f}%"
        md.append(f"| **Verified (Pass Gate)** | {vo.get('verified_count')} | **{v_pct}** |")
        md.append(f"| Needs Revision | {vo.get('needs_revision_count')} | {vo.get('needs_revision_rate', 0.0) * 100:.1f}% |")
        md.append(f"| Rejected | {vo.get('rejected_count')} | {vo.get('rejected_rate', 0.0) * 100:.1f}% |")
        md.append(f"| Unknown / Unclassified | {vo.get('unknown_count', 0)} | {vo.get('unknown_rate', 0.0) * 100:.1f}% |")
        md.append(f"| **Total Validation Failures** | {vo.get('needs_revision_count', 0) + vo.get('rejected_count', 0)} | **{f_pct}** |\n")

        md.append("## 3. Grounding Error Rates & Taxonomy Breakdown\n")
        md.append("| Error Category | Drafts Affected | Draft Failure Rate (%) | Description |")
        md.append("|---|---:|---:|---|")

        categories_meta = [
            ("EVIDENCE_CITATION", "evidence_citation_failure_rate", "Evidence ID missing, unknown, or top-level inconsistency"),
            ("FIELD_GROUNDING", "field_grounding_failure_rate", "Required field or telemetry field not in authoritative context"),
            ("LOG_SOURCE_GROUNDING", "log_source_grounding_failure_rate", "Log source product, service, or category ungrounded"),
            ("ATTACK_GROUNDING", "attack_grounding_failure_rate", "ATT&CK ID invalid, deprecated, or ungrounded in ticket"),
            ("CONDITION_OPERATOR", "condition_operator_failure_rate", "Invalid condition identifier, logic syntax, or operator semantics"),
            ("INDICATOR_ACTIONABILITY", "indicator_actionability_failure_rate", "Reporting source_context (URL/domain) misused as IOC selector"),
            ("UNSUPPORTED_CLAIM", "claim_support_failure_rate", "Explicit claim mismatch or indicator claim support gap"),
            ("ANTI_LEAKAGE", "anti_leakage_failure_rate", "Forbidden evaluation metadata or identity mismatch detected"),
        ]

        for cat_name, rate_key, desc in categories_meta:
            count = ec.get(cat_name, 0)
            rate_val = er.get(rate_key, 0.0)
            if isinstance(rate_val, (int, float)):
                rate_str = f"{rate_val * 100:.1f}%"
            else:
                rate_str = str(rate_val)
            md.append(f"| `{cat_name}` | {count} | {rate_str} | {desc} |")

        md.append("\n## 4. Unmeasurable Metrics Notice\n")
        for k, v in self.unmeasurable_metrics_notice.items():
            md.append(f"- **{k}**: `{v}`")

        return "\n".join(md)


class GroundingQualityEvaluator:
    """Evaluates grounding quality metrics across historical generation runs."""

    def __init__(self, session: Session) -> None:
        """Initialize evaluator with an active SQLAlchemy database session.

        Args:
            session: SQLAlchemy session to read generation records from.
        """
        self.session = session

    def evaluate(
        self,
        provider_mode_filter: Optional[str] = None,
    ) -> Dict[str, GroundingQualityReport]:
        """Perform evaluation across all runs, grouped strictly by provider mode.

        Args:
            provider_mode_filter: Optional filter to evaluate only a specific mode
                                 (e.g., 'CONTROLLED_TEST_PROVIDER' or 'EXTERNAL_LIVE_PROVIDER').

        Returns:
            Dictionary mapping provider_mode string to its GroundingQualityReport.
        """
        runs = self.session.query(GenerationRunRecord).all()

        # Group runs by provider mode to guarantee zero cross-contamination
        cohorts: Dict[str, List[GenerationRunRecord]] = {}
        for r in runs:
            # Determine provider_mode from draft step or fallback
            draft_step = next((s for s in (r.steps or []) if s.stage_name == "DRAFT_GENERATED"), None)
            meta = draft_step.step_metadata if draft_step and draft_step.step_metadata else {}
            if meta.get("provider_mode"):
                mode = meta["provider_mode"]
            elif r.mode == "FROZEN_DEMO":
                mode = "CONTROLLED_TEST_PROVIDER"
            else:
                mode = "UNKNOWN"

            if provider_mode_filter and mode != provider_mode_filter:
                continue

            cohorts.setdefault(mode, []).append(r)

        reports: Dict[str, GroundingQualityReport] = {}
        for mode, cohort_runs in cohorts.items():
            reports[mode] = self._evaluate_cohort(mode, cohort_runs)

        return reports

    def _evaluate_cohort(self, mode: str, runs: List[GenerationRunRecord]) -> GroundingQualityReport:
        """Compute metrics for a single provider mode cohort."""
        total_runs = len(runs)
        ticket_ids: Set[str] = {r.ticket_id for r in runs if r.ticket_id}

        draft_records: List[DraftGroundingRecord] = []
        excluded_runs = 0
        model_identifiers: Set[str] = set()

        for r in runs:
            draft_step = next((s for s in (r.steps or []) if s.stage_name == "DRAFT_GENERATED"), None)
            if not draft_step:
                excluded_runs += 1
                continue

            meta = draft_step.step_metadata or {}
            has_draft = bool(meta.get("draft")) or (draft_step.status == "SUCCESS" and meta.get("draft_generated"))
            if not has_draft:
                excluded_runs += 1
                continue

            model_id = meta.get("model_identifier")
            if model_id:
                model_identifiers.add(model_id)

            # Determine validation outcome
            val_step = next((s for s in (r.steps or []) if s.stage_name == "SPEC_VERIFIED"), None)
            val_meta = val_step.step_metadata if val_step and val_step.step_metadata else {}

            raw_val_status_val = (
                meta.get("validation_status")
                or val_meta.get("validation_status")
                or ("VERIFIED" if r.detection_specification else ("FAILED" if r.status == "FAILED" else "UNKNOWN"))
            )
            raw_val_status = str(raw_val_status_val).upper() if raw_val_status_val else "UNKNOWN"
            if raw_val_status in ("VERIFIED", "NEEDS_REVISION", "REJECTED"):
                val_status_norm = raw_val_status
            else:
                val_status_norm = "UNKNOWN"

            val_messages = (
                meta.get("validation_messages")
                or val_meta.get("validation_messages")
                or val_meta.get("public_validation_reasons")
                or []
            )
            if isinstance(val_messages, str):
                val_messages = [val_messages]

            val_conf = meta.get("validated_confidence")
            if val_conf is None:
                val_conf = val_meta.get("validated_confidence")
            if val_conf is not None:
                try:
                    val_conf = float(val_conf)
                except (ValueError, TypeError):
                    val_conf = None

            # Categorize error messages
            error_cats = classify_validation_messages(val_messages)
            error_cat_names = sorted([c.value for c in error_cats])

            created_iso = r.started_at.isoformat() if r.started_at else None

            record = DraftGroundingRecord(
                generation_run_id=r.id,
                ticket_id=r.ticket.ticket_id if r.ticket else r.ticket_id,
                provider_mode=mode,
                model_identifier=model_id,
                validation_status=val_status_norm,
                raw_validation_status=raw_val_status,
                validated_confidence=val_conf,
                error_categories=error_cat_names,
                error_count=len(val_messages),
                validation_messages=val_messages,
                created_at=created_iso,
            )
            draft_records.append(record)

        total_drafts = len(draft_records)

        # Outcomes: 3 standard statuses + UNKNOWN
        verified_count = sum(1 for d in draft_records if d.validation_status == "VERIFIED")
        needs_revision_count = sum(1 for d in draft_records if d.validation_status == "NEEDS_REVISION")
        rejected_count = sum(1 for d in draft_records if d.validation_status == "REJECTED")
        unknown_count = sum(1 for d in draft_records if d.validation_status == "UNKNOWN")

        # Invariant check: total_drafts = verified + needs_revision + rejected + unknown
        assert total_drafts == verified_count + needs_revision_count + rejected_count + unknown_count

        verification_pass_rate = (verified_count / total_drafts) if total_drafts > 0 else 0.0
        validation_failure_rate = ((needs_revision_count + rejected_count) / total_drafts) if total_drafts > 0 else 0.0
        needs_revision_rate = (needs_revision_count / total_drafts) if total_drafts > 0 else 0.0
        rejected_rate = (rejected_count / total_drafts) if total_drafts > 0 else 0.0
        unknown_rate = (unknown_count / total_drafts) if total_drafts > 0 else 0.0

        # Error Category counts (number of drafts exhibiting each category)
        category_draft_counts: Dict[str, int] = {c.value: 0 for c in GroundingErrorCategory}
        for d in draft_records:
            for cat in set(d.error_categories):
                category_draft_counts[cat] = category_draft_counts.get(cat, 0) + 1

        # Error rates (draft failure rate per error type)
        def _rate(cat_name: str) -> float:
            return (category_draft_counts.get(cat_name, 0) / total_drafts) if total_drafts > 0 else 0.0

        # Combined Condition & Operator Failure Rate
        condition_or_operator_count = sum(
            1
            for d in draft_records
            if GroundingErrorCategory.CONDITION_REFERENCE.value in d.error_categories
            or GroundingErrorCategory.OPERATOR_VALIDITY.value in d.error_categories
        )
        condition_operator_rate = (condition_or_operator_count / total_drafts) if total_drafts > 0 else 0.0
        category_draft_counts["CONDITION_OPERATOR"] = condition_or_operator_count

        error_rates = {
            "evidence_citation_failure_rate": _rate(GroundingErrorCategory.EVIDENCE_CITATION.value),
            "field_grounding_failure_rate": _rate(GroundingErrorCategory.FIELD_GROUNDING.value),
            "log_source_grounding_failure_rate": _rate(GroundingErrorCategory.LOG_SOURCE_GROUNDING.value),
            "attack_grounding_failure_rate": _rate(GroundingErrorCategory.ATTACK_GROUNDING.value),
            "condition_operator_failure_rate": condition_operator_rate,
            "condition_reference_failure_rate": _rate(GroundingErrorCategory.CONDITION_REFERENCE.value),
            "operator_validity_failure_rate": _rate(GroundingErrorCategory.OPERATOR_VALIDITY.value),
            "indicator_actionability_failure_rate": _rate(GroundingErrorCategory.INDICATOR_ACTIONABILITY.value),
            "anti_leakage_failure_rate": _rate(GroundingErrorCategory.ANTI_LEAKAGE.value),
            "claim_support_failure_rate": _rate(GroundingErrorCategory.UNSUPPORTED_CLAIM.value),
            "unsupported_claim_rate": "NOT MEASURABLE WITH CURRENT VALIDATOR OUTPUT",
        }

        is_live = mode == "EXTERNAL_LIVE_PROVIDER"
        scope = {
            "provider_mode": mode,
            "model_identifier": ", ".join(sorted(model_identifiers)) if model_identifiers else "N/A",
            "eligible_for_live_llm_analysis": is_live,
            "scientific_notice": (
                "EXTERNAL LIVE PROVIDER DATA – ELIGIBLE FOR LIVE LLM EMPIRICAL ANALYSIS"
                if is_live
                else "CONTROLLED TEST DATA – NOT VALID FOR LIVE LLM PERFORMANCE CLAIMS"
            ),
            "unique_tickets_in_cohort": len(ticket_ids),
            "total_tickets": len(ticket_ids),
            "total_generation_runs": total_runs,
            "excluded_runs_count": excluded_runs,
            "total_drafts": total_drafts,
        }

        validation_outcomes = {
            "total_drafts": total_drafts,
            "verified_count": verified_count,
            "needs_revision_count": needs_revision_count,
            "rejected_count": rejected_count,
            "unknown_count": unknown_count,
            "verification_pass_rate": round(verification_pass_rate, 4),
            "validation_failure_rate": round(validation_failure_rate, 4),
            "needs_revision_rate": round(needs_revision_rate, 4),
            "rejected_rate": round(rejected_rate, 4),
            "unknown_rate": round(unknown_rate, 4),
        }

        unmeasurable_notice = {
            "arbitrary_semantic_claim_grounding": "NOT MEASURABLE WITH CURRENT VALIDATOR OUTPUT (validator implements 4 explicit claim rules: ATT&CK technique mismatch, indicator value mismatch, indicator observation metadata gap, and process telemetry mismatch; general ungrounded natural language claims outside these rules cannot be distinguished from validator strings alone).",
            "anti_hallucination_guarantee": "NOT MEASURABLE (validator enforces deterministic boundary gates but does not evaluate absolute semantic completeness).",
        }

        return GroundingQualityReport(
            scope=scope,
            validation_outcomes=validation_outcomes,
            error_rates=error_rates,
            error_counts=category_draft_counts,
            unmeasurable_metrics_notice=unmeasurable_notice,
            records=draft_records,
        )
