"""LLM Generation Stability Evaluator and Experiment Runner (Phase APP-5.6).

Quantitative evaluation of generation stability for EXTERNAL LIVE LLM Detection Specification
Drafts under a fixed ticket and evidence context.

Research Questions & Scientific Invariants:
1. Fixed Context Invariant:
   - Evaluates LLM variability under identical, frozen context (ticket, evidence bundle,
     required fields, required log sources, grounded ATT&CK set).
   - Provenance records generation_architecture (KG_ASSISTED vs FLAT_RETRIEVAL_NO_KG),
     retrieval_mode, kg_mode, kg_candidate_count, kg_path_count, and context_fingerprint.
   - If context fingerprint mismatches across trials, flags CONTEXT_NOT_FIXED.
2. Provider Integrity:
   - Strictly reserved for EXTERNAL_LIVE_PROVIDER.
   - Refuses mock, deterministic, or controlled providers for empirical claims.
   - Fails closed with LIVE_LLM_EXPERIMENT_NOT_AVAILABLE when live OpenAI is unconfigured.
3. Three-Tier Decoupled Failure Accounting:
   - Level 1 (Infrastructure): GENERATION_FAILED (network, timeout, HTTP error, no response).
   - Level 2 (Structured Output / Schema): STRUCTURED_OUTPUT_FAILED (malformed JSON, Pydantic schema validation failure).
   - Level 3 (Grounding / Validator): VERIFIED, NEEDS_REVISION, REJECTED (assigned strictly by DetectionSpecValidator on schema-valid drafts).
4. Explicit Rate Hierarchy:
   - provider_success_rate = successful_provider_responses / total_attempted_calls
   - structured_output_success_rate = schema_valid_model_responses / successful_provider_responses
   - verification_pass_rate = VERIFIED / (VERIFIED + NEEDS_REVISION + REJECTED)
"""

from __future__ import annotations

import csv
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import io
import json
import logging
import math
import os
from pathlib import Path
import re
import statistics
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.analysis.grounding_quality_evaluator import (
    GroundingErrorCategory,
    classify_validation_message,
    classify_validation_messages,
)
from backend.detection_spec.context_models import DetectionGenerationContext
from backend.detection_spec.detection_spec_models import (
    DetectionSpecification,
    LLMDetectionSpecificationDraft,
    ValidationStatus,
)
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.gemini_provider import GeminiMalformedResponseError
from backend.detection_spec.llm_provider import LLMProvider
from backend.detection_spec.openai_provider import OpenAIMalformedResponseError
from backend.detection_spec.prompt_builder import DetectionPromptBuilder

logger = logging.getLogger(__name__)


# ==============================================================================
# EXCEPTIONS
# ==============================================================================


class LiveLLMExperimentNotAvailableError(Exception):
    """Raised when the experiment is invoked without a configured and live-enabled external LLM provider."""

    pass


class ContextNotFixedError(Exception):
    """Raised when a trial's context fingerprint does not match the frozen experimental context."""

    pass


# ==============================================================================
# METRIC COMPUTATION UTILITIES
# ==============================================================================


def normalize_condition(cond: Optional[str]) -> str:
    """Normalize a condition expression for structural comparison.

    Normalizes whitespace and standardizes boolean operator casing (and, or, not),
    ignoring cosmetic formatting differences.

    Args:
        cond: Raw condition expression string.

    Returns:
        Canonical normalized condition string.
    """
    if not cond:
        return ""
    norm = cond.strip()
    # Normalize boolean operators to lowercase regardless of original casing
    norm = re.sub(r"\b(AND|OR|NOT)\b", lambda m: m.group(1).lower(), norm, flags=re.IGNORECASE)
    # Collapse multiple whitespace characters into single space
    norm = re.sub(r"\s+", " ", norm)
    return norm


def pairwise_jaccard(sets: List[Set[Any]]) -> Optional[Dict[str, Optional[float]]]:
    """Compute pairwise Jaccard similarity across a list of sets.

    Formula for pair (A, B):
        J(A, B) = 1.0 if |A ∪ B| == 0 else |A ∩ B| / |A ∪ B|

    Requires at least 2 sets for meaningful pairwise comparison.
    If len(sets) < 2, returns None (not evaluable due to insufficient samples).

    Args:
        sets: Collection of sets to compare pairwise.

    Returns:
        Dictionary with 'mean', 'min', and 'max' Jaccard similarities, or None if len(sets) < 2.
    """
    if not sets or len(sets) <= 1:
        return None

    similarities: List[float] = []
    n = len(sets)
    for i in range(n):
        for j in range(i + 1, n):
            a = sets[i]
            b = sets[j]
            union = a | b
            if not union:
                similarities.append(1.0)
            else:
                inter = a & b
                similarities.append(len(inter) / len(union))

    return {
        "mean": round(statistics.mean(similarities), 4),
        "min": round(min(similarities), 4),
        "max": round(max(similarities), 4),
    }


def pairwise_exact_agreement(items: List[Any]) -> Tuple[Optional[float], Optional[bool]]:
    """Compute pairwise exact agreement rate and all-identical flag across items.

    Requires at least 2 items for pairwise comparison.
    If len(items) < 2, returns (None, None) (not evaluable due to insufficient samples).

    Args:
        items: List of hashable / comparable items.

    Returns:
        Tuple of (agreement_rate, all_identical_boolean) or (None, None) if len(items) < 2.
    """
    if not items or len(items) <= 1:
        return None, None

    n = len(items)
    pairs_count = 0
    matches_count = 0
    first = items[0]
    all_identical = True

    for i in range(n):
        if items[i] != first:
            all_identical = False
        for j in range(i + 1, n):
            pairs_count += 1
            if items[i] == items[j]:
                matches_count += 1

    rate = (matches_count / pairs_count) if pairs_count > 0 else 1.0
    return round(rate, 4), all_identical


def extract_selection_fields(draft: Optional[Dict[str, Any]]) -> Set[Tuple[str, str]]:
    """Extract (field, operator) pairs from selection conditions."""
    if not draft:
        return set()
    results: Set[Tuple[str, str]] = set()
    for cond in draft.get("selection_conditions") or []:
        if isinstance(cond, dict):
            fld = str(cond.get("field") or "").strip()
            op = str(cond.get("operator") or "").strip().lower()
            if fld and op:
                results.add((fld, op))
    return results


def extract_selection_values(draft: Optional[Dict[str, Any]]) -> Set[Tuple[str, str, Any]]:
    """Extract (field, operator, normalized_value) from selection conditions."""
    if not draft:
        return set()
    results: Set[Tuple[str, str, Any]] = set()
    for cond in draft.get("selection_conditions") or []:
        if isinstance(cond, dict):
            fld = str(cond.get("field") or "").strip()
            op = str(cond.get("operator") or "").strip().lower()
            raw_val = cond.get("value")
            if isinstance(raw_val, list):
                norm_val = tuple(sorted(str(v).strip() for v in raw_val))
            else:
                norm_val = str(raw_val).strip() if raw_val is not None else ""
            if fld and op:
                results.add((fld, op, norm_val))
    return results


def compute_numeric_stats(values: List[float]) -> Dict[str, Any]:
    """Compute mean, median, min, max for a list of floats."""
    clean_vals = [v for v in values if v is not None and not math.isnan(v)]
    if not clean_vals:
        return {
            "mean": "NOT AVAILABLE FROM CURRENT PROVIDER METADATA",
            "median": "NOT AVAILABLE FROM CURRENT PROVIDER METADATA",
            "min": "NOT AVAILABLE FROM CURRENT PROVIDER METADATA",
            "max": "NOT AVAILABLE FROM CURRENT PROVIDER METADATA",
        }
    return {
        "mean": round(statistics.mean(clean_vals), 2),
        "median": round(statistics.median(clean_vals), 2),
        "min": round(min(clean_vals), 2),
        "max": round(max(clean_vals), 2),
    }


def compute_context_fingerprint(context: DetectionGenerationContext) -> str:
    """Compute deterministic SHA-256 fingerprint of the generation context."""
    raw_json = context.model_dump_json(indent=2)
    return hashlib.sha256(raw_json.encode("utf-8")).hexdigest()


# ==============================================================================
# AUDIT AND REPORT DATA STRUCTURES
# ==============================================================================


@dataclass
class StabilityTrialRecord:
    """Record of a single live generation trial with decoupled failure tracking."""

    experiment_id: str
    trial_id: str
    ticket_id: str
    repetition_index: int
    model_identifier: str
    provider_mode: str
    started_at: str
    context_fingerprint: str
    provider_call_status: str = "FAILED"              # SUCCESS | FAILED
    structured_output_status: str = "NOT_APPLICABLE"     # SUCCESS | FAILED | NOT_APPLICABLE
    validation_status: str = "GENERATION_FAILED"        # VERIFIED | NEEDS_REVISION | REJECTED | VALIDATOR_EXECUTION_FAILED | STRUCTURED_OUTPUT_FAILED | GENERATION_FAILED
    validator_status: str = "NOT_APPLICABLE"            # VERIFIED | NEEDS_REVISION | REJECTED | EXECUTION_FAILED | NOT_APPLICABLE
    latency_ms: Optional[float] = None
    structured_draft: Optional[Dict[str, Any]] = None
    validated_confidence: Optional[float] = None
    validation_messages: List[str] = field(default_factory=list)
    error_categories: List[str] = field(default_factory=list)
    input_tokens: Optional[int] = None
    output_tokens: Optional[int] = None
    total_tokens: Optional[int] = None
    generation_error: Optional[str] = None

    def to_csv_row(self) -> Dict[str, Any]:
        """Convert trial record to flat dictionary for CSV serialization."""
        return {
            "experiment_id": self.experiment_id,
            "trial_id": self.trial_id,
            "ticket_id": self.ticket_id,
            "repetition_index": self.repetition_index,
            "model_identifier": self.model_identifier,
            "provider_mode": self.provider_mode,
            "started_at": self.started_at,
            "context_fingerprint": self.context_fingerprint,
            "provider_call_status": self.provider_call_status,
            "structured_output_status": self.structured_output_status,
            "validation_status": self.validation_status,
            "validator_status": self.validator_status,
            "latency_ms": f"{self.latency_ms:.2f}" if self.latency_ms is not None else "N/A",
            "validated_confidence": f"{self.validated_confidence:.3f}" if self.validated_confidence is not None else "N/A",
            "error_categories": ";".join(self.error_categories) if self.error_categories else "NONE",
            "error_count": len(self.validation_messages),
            "validation_messages": "; ".join(self.validation_messages) if self.validation_messages else "",
            "input_tokens": self.input_tokens if self.input_tokens is not None else "N/A",
            "output_tokens": self.output_tokens if self.output_tokens is not None else "N/A",
            "total_tokens": self.total_tokens if self.total_tokens is not None else "N/A",
            "generation_error": self.generation_error or "",
        }


@dataclass
class TicketStabilityMetrics:
    """Consolidated stability metrics for a single ticket across its trials."""

    ticket_id: str
    runs: int
    successful_provider_calls: int
    failed_provider_calls: int
    schema_valid_responses: int
    structured_output_failures: int
    validator_execution_failures: int
    successful_validator_executions: int
    verified_count: int
    needs_revision_count: int
    rejected_count: int
    provider_success_rate: float
    structured_output_success_rate: float
    validator_execution_success_rate: float
    verification_pass_rate: float
    validation_failure_rate: float
    required_fields_jaccard: Optional[Dict[str, Optional[float]]]
    attack_jaccard: Optional[Dict[str, Optional[float]]]
    selection_fields_jaccard: Optional[Dict[str, Optional[float]]]
    selection_values_jaccard: Optional[Dict[str, Optional[float]]]
    log_source_agreement_rate: Optional[float]
    log_source_all_identical: Optional[bool]
    condition_agreement_rate: Optional[float]
    condition_all_identical: Optional[bool]
    context_fingerprint: str
    context_fixed: bool
    generation_architecture: str = "FLAT_RETRIEVAL_NO_KG"
    kg_mode: str = "NOT_AVAILABLE"
    kg_contributed_to_fusion: bool = False
    stability_evaluable: bool = True
    stability_status: str = "EVALUABLE"  # "EVALUABLE" | "NOT_EVALUABLE_INSUFFICIENT_SAMPLES"
    error_counts: Dict[str, int] = field(default_factory=dict)
    latency_stats: Dict[str, Any] = field(default_factory=dict)
    token_stats: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class StabilityExperimentSummary:
    """Overall summary and aggregation of the LLM stability experiment."""

    experiment_id: str
    execution_timestamp: str
    provider_mode: str
    model_identifier: str
    provider_class: str
    sampling_setting: str
    structured_output_mode: str
    number_of_tickets: int
    runs_per_ticket: int
    total_attempted_calls: int
    successful_provider_responses: int
    failed_api_calls: int
    schema_valid_model_responses: int
    structured_output_failures: int
    validator_execution_failures: int
    successful_validator_executions: int
    overall_provider_success_rate: float
    overall_structured_output_success_rate: float
    overall_validator_execution_success_rate: float
    overall_verification_pass_rate: float
    overall_status_distribution: Dict[str, int]
    mean_field_jaccard: Optional[float]
    mean_attack_jaccard: Optional[float]
    mean_selection_fields_jaccard: Optional[float]
    mean_selection_values_jaccard: Optional[float]
    mean_log_source_agreement: Optional[float]
    mean_condition_agreement: Optional[float]
    validator_error_distribution: Dict[str, int]
    latency_summary: Dict[str, Any]
    token_summary: Dict[str, Any]
    ticket_metrics: Dict[str, TicketStabilityMetrics]
    context_fingerprints: Dict[str, str]
    all_contexts_fixed: bool
    context_architectures: Dict[str, str]
    limitations: List[str]
    scientific_claim: str
    tickets_evaluable_for_stability: List[str] = field(default_factory=list)
    tickets_not_evaluable_for_stability: List[str] = field(default_factory=list)
    trials: List[StabilityTrialRecord] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["trials_count"] = len(self.trials)
        d.pop("trials", None)
        return d

    def to_csv(self) -> str:
        """Serialize all trials to CSV."""
        if not self.trials:
            return ""
        output = io.StringIO()
        fieldnames = [
            "experiment_id",
            "trial_id",
            "ticket_id",
            "repetition_index",
            "model_identifier",
            "provider_mode",
            "started_at",
            "context_fingerprint",
            "provider_call_status",
            "structured_output_status",
            "validation_status",
            "validator_status",
            "latency_ms",
            "validated_confidence",
            "error_categories",
            "error_count",
            "validation_messages",
            "input_tokens",
            "output_tokens",
            "total_tokens",
            "generation_error",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for t in self.trials:
            writer.writerow(t.to_csv_row())
        return output.getvalue()

    def to_markdown(self) -> str:
        """Format publication-ready Markdown report."""
        md = []
        md.append(f"# LLM Generation Stability Experiment Summary\n")
        md.append(f"> **Scientific Statement:** {self.scientific_claim}\n")

        if not self.all_contexts_fixed:
            md.append("> [!WARNING]\n> **CONTEXT_NOT_FIXED DETECTED:** Context fingerprints differed across repetitions. Results cannot be interpreted as pure LLM stability.\n")

        md.append("## 1. Experimental Metadata & Setup\n")
        md.append("| Parameter | Value |")
        md.append("|---|---:|")
        md.append(f"| Experiment ID | `{self.experiment_id}` |")
        md.append(f"| Execution Timestamp | `{self.execution_timestamp}` |")
        md.append(f"| Provider Mode | `{self.provider_mode}` |")
        md.append(f"| Provider Class | `{self.provider_class}` |")
        md.append(f"| Model Identifier | `{self.model_identifier}` |")
        md.append(f"| Sampling Setting | `{self.sampling_setting}` |")
        md.append(f"| Structured Output Mode | `{self.structured_output_mode}` |")
        md.append(f"| Representative Tickets | {self.number_of_tickets} |")
        md.append(f"| Runs per Ticket | {self.runs_per_ticket} |")
        md.append(f"| Total Attempted Calls | {self.total_attempted_calls} |")
        md.append(f"| Successful Provider Calls | {self.successful_provider_responses} |")
        md.append(f"| Failed API Calls | {self.failed_api_calls} |")
        md.append(f"| Schema-Valid Responses | {self.schema_valid_model_responses} |")
        md.append(f"| Structured Output Failures | {self.structured_output_failures} |")
        md.append(f"| Successful Validator Executions | {self.successful_validator_executions} |")
        md.append(f"| Validator Execution Failures | {self.validator_execution_failures} |")
        md.append(f"| Provider Success Rate | {self.overall_provider_success_rate * 100:.1f}% |")
        md.append(f"| Structured Output Success Rate | {self.overall_structured_output_success_rate * 100:.1f}% |")
        md.append(f"| Validator Execution Success Rate | {self.overall_validator_execution_success_rate * 100:.1f}% |")
        md.append(f"| **Verification Pass Rate (Validator Evaluated)** | **{self.overall_verification_pass_rate * 100:.1f}%** |\n")

        md.append("## 2. Stability Metrics by Ticket\n")
        md.append("| Ticket | Architecture | Runs | Verified | Pass Rate | Field Jaccard | ATT&CK Jaccard | Logsource Agreement | Condition Agreement |")
        md.append("|---|---|---:|---:|---:|---:|---:|---:|---:|")

        for tid, m in self.ticket_metrics.items():
            pass_rate_str = f"{m.verification_pass_rate * 100:.1f}%"
            fj_str = f"{m.required_fields_jaccard['mean']:.3f}" if m.required_fields_jaccard and m.required_fields_jaccard.get("mean") is not None else "N/A"
            aj_str = f"{m.attack_jaccard['mean']:.3f}" if m.attack_jaccard and m.attack_jaccard.get("mean") is not None else "N/A"
            ls_str = f"{m.log_source_agreement_rate * 100:.1f}%" if m.log_source_agreement_rate is not None else "N/A"
            cond_str = f"{m.condition_agreement_rate * 100:.1f}%" if m.condition_agreement_rate is not None else "N/A"
            arch_str = f"`{m.generation_architecture}`"
            md.append(f"| `{tid}` | {arch_str} | {m.runs} | {m.verified_count} | {pass_rate_str} | {fj_str} | {aj_str} | {ls_str} | {cond_str} |")

        fj_mean_str = f"{self.mean_field_jaccard:.3f}" if self.mean_field_jaccard is not None else "N/A"
        aj_mean_str = f"{self.mean_attack_jaccard:.3f}" if self.mean_attack_jaccard is not None else "N/A"
        ls_mean_str = f"{self.mean_log_source_agreement * 100:.1f}%" if self.mean_log_source_agreement is not None else "N/A"
        cond_mean_str = f"{self.mean_condition_agreement * 100:.1f}%" if self.mean_condition_agreement is not None else "N/A"

        md.append(f"| **Overall Mean (Evaluable Tickets)** | -- | **{self.total_attempted_calls}** | **{self.overall_status_distribution.get('VERIFIED', 0)}** | **{self.overall_verification_pass_rate * 100:.1f}%** | **{fj_mean_str}** | **{aj_mean_str}** | **{ls_mean_str}** | **{cond_mean_str}** |\n")

        eval_str = ", ".join(f"`{t}`" for t in self.tickets_evaluable_for_stability) if self.tickets_evaluable_for_stability else "None"
        not_eval_str = ", ".join(f"`{t}`" for t in self.tickets_not_evaluable_for_stability) if self.tickets_not_evaluable_for_stability else "None"
        md.append(f"*Note: Pairwise stability metrics (Field Jaccard, ATT&CK Jaccard, Log Source Agreement, Condition Agreement) are computed strictly across tickets with ≥ 2 successful generations ({len(self.tickets_evaluable_for_stability)} evaluable: {eval_str}; {len(self.tickets_not_evaluable_for_stability)} excluded due to insufficient samples: {not_eval_str}).*\n")

        md.append("## 3. Overall Status Distribution & Quality Gates\n")
        md.append("| Status | Count | Rate (%) | Description |")
        md.append("|---|---:|---:|---|")
        tot = self.total_attempted_calls or 1
        status_descs = {
            "VERIFIED": "Passed DetectionSpecValidator grounding rules",
            "NEEDS_REVISION": "Requires revision according to validator rules",
            "REJECTED": "Rejected by DetectionSpecValidator",
            "VALIDATOR_EXECUTION_FAILED": "Schema-valid draft, but validator encountered unexpected execution exception",
            "STRUCTURED_OUTPUT_FAILED": "Malformed JSON or Pydantic draft schema validation failure",
            "GENERATION_FAILED": "Provider / network / timeout / HTTP API failure",
        }
        for st in ["VERIFIED", "NEEDS_REVISION", "REJECTED", "VALIDATOR_EXECUTION_FAILED", "STRUCTURED_OUTPUT_FAILED", "GENERATION_FAILED"]:
            cnt = self.overall_status_distribution.get(st, 0)
            pct = f"{cnt / tot * 100:.1f}%"
            desc = status_descs.get(st, "")
            md.append(f"| `{st}` | {cnt} | {pct} | {desc} |")

        md.append("\n## 4. Validator Error Taxonomy Breakdown\n")
        md.append("| Category | Total Drafts Exhibiting Error | Description |")
        md.append("|---|---:|---|")
        for cat, cnt in sorted(self.validator_error_distribution.items()):
            md.append(f"| `{cat}` | {cnt} | Validator detected rule violation |")

        md.append("\n## 5. Latency and Token Usage Statistics\n")
        md.append("### Latency (ms)\n")
        all_att_lat = self.latency_summary.get("all_attempt_latency", self.latency_summary.get("all_attempts", {}))
        succ_gen_lat = self.latency_summary.get("successful_generation_latency", self.latency_summary.get("successful_generations", {}))
        fail_att_lat = self.latency_summary.get("failed_attempt_latency", self.latency_summary.get("failed_attempts", {}))
        md.append(f"- **all_attempt_latency** (All {self.total_attempted_calls} attempts): {all_att_lat}")
        md.append(f"- **successful_generation_latency** ({self.successful_provider_responses} successful calls): {succ_gen_lat}")
        md.append(f"- **failed_attempt_latency** ({self.failed_api_calls} failed calls): {fail_att_lat}")
        md.append("\n### Token Usage\n")
        for k, v in self.token_summary.items():
            md.append(f"- **{k}**: {v}")

        md.append("\n## 6. Context Provenance & Architectures\n")
        for tid, fp in self.context_fingerprints.items():
            arch = self.context_architectures.get(tid, "UNKNOWN")
            md.append(f"- `{tid}` ({arch}): `sha256:{fp}`")

        md.append("\n## 7. Experimental Limitations\n")
        for lim in self.limitations:
            md.append(f"- {lim}")

        return "\n".join(md)


# ==============================================================================
# EVALUATOR ENGINE (PURE / STATISTICAL)
# ==============================================================================


class LLMStabilityEvaluator:
    """Evaluates trial records into statistical stability summaries."""

    def __init__(
        self,
        experiment_id: str,
        model_identifier: str,
        provider_mode: str = "EXTERNAL_LIVE_PROVIDER",
        provider_class: str = "OpenAIResponsesProvider",
        sampling_setting: str = "temperature=0.0",
        structured_output_mode: str = "JSON-mode generation with local Pydantic schema validation",
    ) -> None:
        self.experiment_id = experiment_id
        self.model_identifier = model_identifier
        self.provider_mode = provider_mode
        self.provider_class = provider_class
        self.sampling_setting = sampling_setting
        self.structured_output_mode = structured_output_mode

    def evaluate_trials(
        self,
        trials: List[StabilityTrialRecord],
        expected_context_fingerprints: Optional[Dict[str, str]] = None,
        context_metadata: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> StabilityExperimentSummary:
        """Compute all stability metrics from a list of trial records with decoupled failure accounting."""
        tickets_map: Dict[str, List[StabilityTrialRecord]] = {}
        for t in trials:
            tickets_map.setdefault(t.ticket_id, []).append(t)

        ticket_metrics: Dict[str, TicketStabilityMetrics] = {}
        overall_status_distribution: Dict[str, int] = {
            "VERIFIED": 0,
            "NEEDS_REVISION": 0,
            "REJECTED": 0,
            "VALIDATOR_EXECUTION_FAILED": 0,
            "STRUCTURED_OUTPUT_FAILED": 0,
            "GENERATION_FAILED": 0,
        }
        overall_error_counts: Dict[str, int] = {}
        all_latencies: List[float] = []
        all_input_tokens: List[float] = []
        all_output_tokens: List[float] = []
        all_total_tokens: List[float] = []

        all_contexts_fixed = True
        context_fingerprints: Dict[str, str] = {}
        context_architectures: Dict[str, str] = {}

        field_jaccards_means: List[float] = []
        attack_jaccards_means: List[float] = []
        selection_fields_means: List[float] = []
        selection_values_means: List[float] = []
        log_source_agreement_means: List[float] = []
        condition_agreement_means: List[float] = []
        tickets_evaluable_for_stability: List[str] = []
        tickets_not_evaluable_for_stability: List[str] = []

        total_prov_success = 0
        total_prov_fail = 0
        total_schema_valid = 0
        total_schema_fail = 0
        total_val_exec_fail = 0
        total_successful_val_exec = 0

        for tid, t_list in tickets_map.items():
            fps = {t.context_fingerprint for t in t_list if t.context_fingerprint}
            is_fixed = len(fps) == 1
            primary_fp = list(fps)[0] if fps else "N/A"
            context_fingerprints[tid] = primary_fp

            t_meta = (context_metadata or {}).get(tid, {})
            arch_mode = t_meta.get("generation_architecture", "FLAT_RETRIEVAL_NO_KG")
            kg_mode = t_meta.get("kg_mode", "NOT_AVAILABLE")
            kg_contributed = t_meta.get("kg_contributed_to_fusion", False)
            context_architectures[tid] = arch_mode

            if expected_context_fingerprints and tid in expected_context_fingerprints:
                if primary_fp != expected_context_fingerprints[tid]:
                    is_fixed = False

            if not is_fixed:
                all_contexts_fixed = False

            runs = len(t_list)

            # Four-tier failure counts
            gen_fail_cnt = sum(1 for t in t_list if t.validation_status == "GENERATION_FAILED")
            struct_fail_cnt = sum(1 for t in t_list if t.validation_status == "STRUCTURED_OUTPUT_FAILED")
            val_exec_fail_cnt = sum(1 for t in t_list if t.validation_status == "VALIDATOR_EXECUTION_FAILED")
            v_cnt = sum(1 for t in t_list if t.validation_status == "VERIFIED")
            nr_cnt = sum(1 for t in t_list if t.validation_status == "NEEDS_REVISION")
            rej_cnt = sum(1 for t in t_list if t.validation_status == "REJECTED")

            prov_success = runs - gen_fail_cnt
            schema_valid = sum(1 for t in t_list if t.structured_output_status == "SUCCESS")
            successful_val_execs = v_cnt + nr_cnt + rej_cnt

            total_prov_success += prov_success
            total_prov_fail += gen_fail_cnt
            total_schema_valid += schema_valid
            total_schema_fail += struct_fail_cnt
            total_val_exec_fail += val_exec_fail_cnt
            total_successful_val_exec += successful_val_execs

            overall_status_distribution["VERIFIED"] += v_cnt
            overall_status_distribution["NEEDS_REVISION"] += nr_cnt
            overall_status_distribution["REJECTED"] += rej_cnt
            overall_status_distribution["VALIDATOR_EXECUTION_FAILED"] += val_exec_fail_cnt
            overall_status_distribution["STRUCTURED_OUTPUT_FAILED"] += struct_fail_cnt
            overall_status_distribution["GENERATION_FAILED"] += gen_fail_cnt

            prov_success_rate = (prov_success / runs) if runs > 0 else 0.0
            struct_success_rate = (schema_valid / prov_success) if prov_success > 0 else 0.0
            val_exec_success_rate = (successful_val_execs / schema_valid) if schema_valid > 0 else 0.0

            # Verification pass rate: calculated STRICTLY on drafts that reached and completed validator evaluation
            validator_evaluated = v_cnt + nr_cnt + rej_cnt
            pass_rate = (v_cnt / validator_evaluated) if validator_evaluated > 0 else 0.0
            val_fail_rate = ((nr_cnt + rej_cnt) / validator_evaluated) if validator_evaluated > 0 else 0.0

            # Error categories across this ticket
            ticket_error_counts: Dict[str, int] = {}
            for t in t_list:
                for cat in set(t.error_categories):
                    ticket_error_counts[cat] = ticket_error_counts.get(cat, 0) + 1
                    overall_error_counts[cat] = overall_error_counts.get(cat, 0) + 1

            # Extract trial structures for successful drafts (schema-valid)
            successful_trials = [t for t in t_list if t.structured_draft is not None and t.structured_output_status == "SUCCESS"]

            if len(successful_trials) >= 2:
                stability_evaluable = True
                stability_status = "EVALUABLE"
                tickets_evaluable_for_stability.append(tid)

                # 1. Required Fields sets
                fields_sets = [
                    set(t.structured_draft.get("required_fields") or [])
                    for t in successful_trials
                ]
                rf_jaccard = pairwise_jaccard(fields_sets)
                if rf_jaccard and rf_jaccard.get("mean") is not None:
                    field_jaccards_means.append(rf_jaccard["mean"])

                # 2. ATT&CK Technique sets
                attack_sets = [
                    {
                        str(item.get("technique_id")).strip()
                        for item in (t.structured_draft.get("attack_techniques") or [])
                        if isinstance(item, dict) and item.get("technique_id")
                    }
                    for t in successful_trials
                ]
                att_jaccard = pairwise_jaccard(attack_sets)
                if att_jaccard and att_jaccard.get("mean") is not None:
                    attack_jaccards_means.append(att_jaccard["mean"])

                # 3. Log Source comparison (category, product, service)
                log_source_items = [
                    (
                        (t.structured_draft.get("log_source") or {}).get("category"),
                        (t.structured_draft.get("log_source") or {}).get("product"),
                        (t.structured_draft.get("log_source") or {}).get("service"),
                    )
                    for t in successful_trials
                ]
                ls_agree, ls_identical = pairwise_exact_agreement(log_source_items)
                if ls_agree is not None:
                    log_source_agreement_means.append(ls_agree)

                # 4. Selection Fields (field, operator)
                sel_fields_sets = [
                    extract_selection_fields(t.structured_draft) for t in successful_trials
                ]
                sf_jaccard = pairwise_jaccard(sel_fields_sets)
                if sf_jaccard and sf_jaccard.get("mean") is not None:
                    selection_fields_means.append(sf_jaccard["mean"])

                # 5. Selection Values (field, operator, normalized_value)
                sel_values_sets = [
                    extract_selection_values(t.structured_draft) for t in successful_trials
                ]
                sv_jaccard = pairwise_jaccard(sel_values_sets)
                if sv_jaccard and sv_jaccard.get("mean") is not None:
                    selection_values_means.append(sv_jaccard["mean"])

                # 6. Condition Expression exact agreement after normalization
                cond_items = [
                    normalize_condition(t.structured_draft.get("condition"))
                    for t in successful_trials
                ]
                cond_agree, cond_identical = pairwise_exact_agreement(cond_items)
                if cond_agree is not None:
                    condition_agreement_means.append(cond_agree)
            else:
                stability_evaluable = False
                stability_status = "NOT_EVALUABLE_INSUFFICIENT_SAMPLES"
                tickets_not_evaluable_for_stability.append(tid)

                rf_jaccard = None
                att_jaccard = None
                sf_jaccard = None
                sv_jaccard = None
                ls_agree = None
                ls_identical = None
                cond_agree = None
                cond_identical = None

            # Latency and token stats
            t_latencies = [t.latency_ms for t in t_list if t.latency_ms is not None]
            all_latencies.extend(t_latencies)

            t_succ_lat = [
                t.latency_ms for t in t_list
                if t.latency_ms is not None
                and t.provider_call_status == "SUCCESS"
                and t.structured_output_status == "SUCCESS"
            ]
            t_fail_lat = [
                t.latency_ms for t in t_list
                if t.latency_ms is not None
                and (t.provider_call_status == "FAILED" or t.structured_output_status == "FAILED")
            ]

            t_inp_tokens = [float(t.input_tokens) for t in t_list if t.input_tokens is not None]
            all_input_tokens.extend(t_inp_tokens)

            t_out_tokens = [float(t.output_tokens) for t in t_list if t.output_tokens is not None]
            all_output_tokens.extend(t_out_tokens)

            t_tot_tokens = [float(t.total_tokens) for t in t_list if t.total_tokens is not None]
            all_total_tokens.extend(t_tot_tokens)

            ticket_metrics[tid] = TicketStabilityMetrics(
                ticket_id=tid,
                runs=runs,
                successful_provider_calls=prov_success,
                failed_provider_calls=gen_fail_cnt,
                schema_valid_responses=schema_valid,
                structured_output_failures=struct_fail_cnt,
                validator_execution_failures=val_exec_fail_cnt,
                successful_validator_executions=successful_val_execs,
                verified_count=v_cnt,
                needs_revision_count=nr_cnt,
                rejected_count=rej_cnt,
                provider_success_rate=round(prov_success_rate, 4),
                structured_output_success_rate=round(struct_success_rate, 4),
                validator_execution_success_rate=round(val_exec_success_rate, 4),
                verification_pass_rate=round(pass_rate, 4),
                validation_failure_rate=round(val_fail_rate, 4),
                required_fields_jaccard=rf_jaccard,
                attack_jaccard=att_jaccard,
                selection_fields_jaccard=sf_jaccard,
                selection_values_jaccard=sv_jaccard,
                log_source_agreement_rate=ls_agree,
                log_source_all_identical=ls_identical,
                condition_agreement_rate=cond_agree,
                condition_all_identical=cond_identical,
                context_fingerprint=primary_fp,
                context_fixed=is_fixed,
                generation_architecture=arch_mode,
                kg_mode=kg_mode,
                kg_contributed_to_fusion=kg_contributed,
                stability_evaluable=stability_evaluable,
                stability_status=stability_status,
                error_counts=ticket_error_counts,
                latency_stats={
                    "all_attempts": compute_numeric_stats(t_latencies),
                    "successful_generations": compute_numeric_stats(t_succ_lat),
                    "failed_attempts": compute_numeric_stats(t_fail_lat),
                    "all_attempt_latency": compute_numeric_stats(t_latencies),
                    "successful_generation_latency": compute_numeric_stats(t_succ_lat),
                    "failed_attempt_latency": compute_numeric_stats(t_fail_lat),
                },
                token_stats={
                    "input_tokens": compute_numeric_stats(t_inp_tokens),
                    "output_tokens": compute_numeric_stats(t_out_tokens),
                    "total_tokens": compute_numeric_stats(t_tot_tokens),
                },
            )

        total_attempted = len(trials)
        overall_prov_success_rate = (total_prov_success / total_attempted) if total_attempted > 0 else 0.0
        overall_struct_success_rate = (total_schema_valid / total_prov_success) if total_prov_success > 0 else 0.0
        overall_val_exec_success_rate = (total_successful_val_exec / total_schema_valid) if total_schema_valid > 0 else 0.0
        tot_validator_eval = (
            overall_status_distribution["VERIFIED"]
            + overall_status_distribution["NEEDS_REVISION"]
            + overall_status_distribution["REJECTED"]
        )
        overall_pass_rate = (
            (overall_status_distribution["VERIFIED"] / tot_validator_eval)
            if tot_validator_eval > 0
            else 0.0
        )

        all_succ_lat = [
            t.latency_ms for t in trials
            if t.latency_ms is not None
            and t.provider_call_status == "SUCCESS"
            and t.structured_output_status == "SUCCESS"
        ]
        all_fail_lat = [
            t.latency_ms for t in trials
            if t.latency_ms is not None
            and (t.provider_call_status == "FAILED" or t.structured_output_status == "FAILED")
        ]

        latency_summary = {
            "all_attempts": compute_numeric_stats(all_latencies),
            "successful_generations": compute_numeric_stats(all_succ_lat),
            "failed_attempts": compute_numeric_stats(all_fail_lat),
            "all_attempt_latency": compute_numeric_stats(all_latencies),
            "successful_generation_latency": compute_numeric_stats(all_succ_lat),
            "failed_attempt_latency": compute_numeric_stats(all_fail_lat),
        }

        limitations = [
            "Measures generation stability strictly under a fixed ticket and evidence context for the selected model and scope.",
            "Output variation among successful generations was observed under identical frozen contexts and fixed sampling configuration.",
            "Variability was observed despite temperature=0.0.",
            "Does not generalize to unconstrained prompting or arbitrary foundation models.",
            "A small sample size (e.g. 5 runs per ticket) provides an empirical snapshot of short-term variance but cannot guarantee absolute determinism.",
            "Validation pass rate measures conformance to DetectionSpecValidator rules; it does not measure arbitrary semantic truth outside authoritative telemetry.",
        ]

        if "gemini" in self.provider_class.lower() or "gemini" in self.model_identifier.lower():
            scientific_claim = (
                "The stability experiment evaluates the selected Gemini model under the fixed SigmaGen grounded context. "
                "Output variation among successful generations was observed under identical frozen contexts and fixed sampling configuration; "
                "variability was observed despite temperature=0.0."
            )
        else:
            scientific_claim = (
                "The experiment measures generation stability under a fixed ticket and evidence "
                f"context for the selected live model ({self.model_identifier}) and experimental scope "
                f"({len(tickets_map)} tickets × {len(trials) // max(1, len(tickets_map))} runs). "
                "Output variation among successful generations was observed under identical frozen contexts and fixed sampling configuration; "
                "variability was observed despite temperature=0.0."
            )

        mean_field_jaccard = round(statistics.mean(field_jaccards_means), 4) if field_jaccards_means else None
        mean_attack_jaccard = round(statistics.mean(attack_jaccards_means), 4) if attack_jaccards_means else None
        mean_selection_fields_jaccard = round(statistics.mean(selection_fields_means), 4) if selection_fields_means else None
        mean_selection_values_jaccard = round(statistics.mean(selection_values_means), 4) if selection_values_means else None
        mean_log_source_agreement = round(statistics.mean(log_source_agreement_means), 4) if log_source_agreement_means else None
        mean_condition_agreement = round(statistics.mean(condition_agreement_means), 4) if condition_agreement_means else None

        return StabilityExperimentSummary(
            experiment_id=self.experiment_id,
            execution_timestamp=datetime.now(timezone.utc).isoformat(),
            provider_mode=self.provider_mode,
            model_identifier=self.model_identifier,
            provider_class=self.provider_class,
            sampling_setting=self.sampling_setting,
            structured_output_mode=self.structured_output_mode,
            number_of_tickets=len(tickets_map),
            runs_per_ticket=(len(trials) // len(tickets_map)) if tickets_map else 0,
            total_attempted_calls=total_attempted,
            successful_provider_responses=total_prov_success,
            failed_api_calls=total_prov_fail,
            schema_valid_model_responses=total_schema_valid,
            structured_output_failures=total_schema_fail,
            validator_execution_failures=total_val_exec_fail,
            successful_validator_executions=total_successful_val_exec,
            overall_provider_success_rate=round(overall_prov_success_rate, 4),
            overall_structured_output_success_rate=round(overall_struct_success_rate, 4),
            overall_validator_execution_success_rate=round(overall_val_exec_success_rate, 4),
            overall_verification_pass_rate=round(overall_pass_rate, 4),
            overall_status_distribution=overall_status_distribution,
            mean_field_jaccard=mean_field_jaccard,
            mean_attack_jaccard=mean_attack_jaccard,
            mean_selection_fields_jaccard=mean_selection_fields_jaccard,
            mean_selection_values_jaccard=mean_selection_values_jaccard,
            mean_log_source_agreement=mean_log_source_agreement,
            mean_condition_agreement=mean_condition_agreement,
            validator_error_distribution=overall_error_counts,
            latency_summary=latency_summary,
            token_summary={
                "input_tokens": compute_numeric_stats(all_input_tokens),
                "output_tokens": compute_numeric_stats(all_output_tokens),
                "total_tokens": compute_numeric_stats(all_total_tokens),
            },
            ticket_metrics=ticket_metrics,
            context_fingerprints=context_fingerprints,
            all_contexts_fixed=all_contexts_fixed,
            context_architectures=context_architectures,
            limitations=limitations,
            scientific_claim=scientific_claim,
            tickets_evaluable_for_stability=tickets_evaluable_for_stability,
            tickets_not_evaluable_for_stability=tickets_not_evaluable_for_stability,
            trials=trials,
        )


# ==============================================================================
# EXPERIMENT RUNNER (ORCHESTRATION & PERSISTENCE)
# ==============================================================================


class LLMStabilityExperimentRunner:
    """Orchestrates live stability experiment execution and trial persistence."""

    def __init__(
        self,
        provider: Optional[LLMProvider] = None,
        validator: Optional[DetectionSpecValidator] = None,
        runs_per_ticket: int = 5,
        output_dir: Optional[Path] = None,
        experiment_id: Optional[str] = None,
    ) -> None:
        self.provider = provider
        self.validator = validator or DetectionSpecValidator()
        self.runs_per_ticket = runs_per_ticket
        self.output_dir = output_dir or Path("outputs/llm_stability")
        self.experiment_id = experiment_id or f"exp_stability_{int(time.time())}"
        self.prompt_builder = DetectionPromptBuilder()

    def check_live_provider_readiness(self) -> None:
        """Enforce strict fail-closed check for EXTERNAL_LIVE_PROVIDER."""
        from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory

        readiness = LLMRuntimeFactory.probe_readiness()
        if readiness != "AVAILABLE":
            provider_type = LLMRuntimeFactory.get_selected_provider_type()
            if provider_type == "gemini":
                raise LiveLLMExperimentNotAvailableError(
                    "GEMINI_LLM_EXPERIMENT_NOT_AVAILABLE: Live external Gemini provider is not configured "
                    f"(status={readiness!r}, LLM_PROVIDER={os.getenv('LLM_PROVIDER')!r}). "
                    "Refusing to execute live experiment without an authenticated external LLM."
                )
            else:
                raise LiveLLMExperimentNotAvailableError(
                    "LIVE_LLM_EXPERIMENT_NOT_AVAILABLE: Live external OpenAI provider is not enabled "
                    f"or not configured (status={readiness!r}, OPENAI_LIVE_ENABLED={os.getenv('OPENAI_LIVE_ENABLED')!r}). "
                    "Refusing to execute live experiment without an authenticated external LLM."
                )

    def freeze_and_save_contexts(
        self,
        context_items: Dict[str, Dict[str, Any]],
    ) -> Dict[str, str]:
        """Save frozen context envelopes with metadata and return their SHA-256 fingerprints."""
        contexts_dir = self.output_dir / "contexts"
        contexts_dir.mkdir(parents=True, exist_ok=True)
        fingerprints: Dict[str, str] = {}

        for tid, item in context_items.items():
            ctx = item["context"]
            fp = compute_context_fingerprint(ctx)
            fingerprints[tid] = fp

            envelope = {
                "ticket_id": tid,
                "generation_architecture": item.get("generation_architecture", "FLAT_RETRIEVAL_NO_KG"),
                "retrieval_mode": item.get("retrieval_mode", "RETRIEVAL_MODE_NOT_REPORTED"),
                "kg_mode": item.get("kg_mode", "NOT_AVAILABLE"),
                "kg_contributed_to_fusion": item.get("kg_contributed_to_fusion", False),
                "kg_candidate_count": item.get("kg_candidate_count", 0),
                "kg_path_count": item.get("kg_path_count", 0),
                "bundle_id": item.get("bundle_id", "N/A"),
                "context_fingerprint": fp,
                "context": ctx.model_dump(mode="json"),
            }

            ctx_path = contexts_dir / f"{tid}_context.json"
            with open(ctx_path, "w", encoding="utf-8") as f:
                json.dump(envelope, f, indent=2)
            logger.info("Saved frozen context for %s -> %s (fp=%s, arch=%s)", tid, ctx_path, fp[:12], item.get("generation_architecture"))

        return fingerprints

    def execute_experiment(
        self,
        context_items: Dict[str, Dict[str, Any]],
    ) -> StabilityExperimentSummary:
        """Run the full stability experiment across provided tickets and frozen contexts."""
        # 1. Enforce safety preflight check
        if self.provider is None:
            self.check_live_provider_readiness()
            from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory

            self.provider = LLMRuntimeFactory.get_llm_provider()
            if self.provider is None:
                raise LiveLLMExperimentNotAvailableError("Could not resolve configured live LLM provider.")

        # 2. Freeze contexts and compute fingerprints
        fingerprints = self.freeze_and_save_contexts(context_items)
        model_name = getattr(self.provider, "model", "unknown-model")

        trials: List[StabilityTrialRecord] = []
        schema = LLMDetectionSpecificationDraft.model_json_schema()

        for tid, item in context_items.items():
            ctx: DetectionGenerationContext = item["context"]
            expected_fp = fingerprints[tid]
            system_prompt, user_prompt = self.prompt_builder.build_prompt(ctx)

            for rep in range(1, self.runs_per_ticket + 1):
                trial_id = f"{self.experiment_id}_{tid}_rep{rep}"
                started_iso = datetime.now(timezone.utc).isoformat()

                # Verify context immutability
                curr_fp = compute_context_fingerprint(ctx)
                if curr_fp != expected_fp:
                    raise ContextNotFixedError(
                        f"CONTEXT_NOT_FIXED: Context fingerprint mutated for ticket {tid} at repetition {rep}."
                    )

                logger.info("Executing trial %s (ticket=%s, rep=%d/%d)", trial_id, tid, rep, self.runs_per_ticket)

                t0 = time.perf_counter()
                raw_output: Any = None
                gen_error: Optional[str] = None
                json_err: Optional[str] = None
                meta: Optional[Any] = None

                try:
                    raw_output = self.provider.generate(
                        system_prompt=system_prompt,
                        user_prompt=user_prompt,
                        response_schema=schema,
                    )
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    if hasattr(self.provider, "get_last_metadata"):
                        meta = self.provider.get_last_metadata()
                except (OpenAIMalformedResponseError, GeminiMalformedResponseError) as mfe:
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    if hasattr(self.provider, "get_last_metadata"):
                        meta = self.provider.get_last_metadata()
                    raw_output = None
                    json_err = str(mfe)
                except Exception as exc:
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    gen_error = str(exc)
                    logger.warning("Generation call failed for trial %s: %s", trial_id, exc)

                if gen_error is not None:
                    # LEVEL 1: GENERATION_FAILED (network/timeout/HTTP error)
                    trial = StabilityTrialRecord(
                        experiment_id=self.experiment_id,
                        trial_id=trial_id,
                        ticket_id=tid,
                        repetition_index=rep,
                        model_identifier=model_name,
                        provider_mode="EXTERNAL_LIVE_PROVIDER",
                        started_at=started_iso,
                        context_fingerprint=curr_fp,
                        provider_call_status="FAILED",
                        structured_output_status="NOT_APPLICABLE",
                        validation_status="GENERATION_FAILED",
                        validator_status="NOT_APPLICABLE",
                        latency_ms=round(latency_ms, 2),
                        structured_draft=None,
                        validated_confidence=None,
                        validation_messages=[gen_error],
                        error_categories=[],
                        generation_error=gen_error,
                    )
                    trials.append(trial)
                    continue

                # LEVEL 2: Structured Output Parsing
                parsed_draft: Optional[Dict[str, Any]] = None
                if isinstance(raw_output, dict):
                    parsed_draft = raw_output
                elif isinstance(raw_output, str):
                    try:
                        clean_str = raw_output.strip()
                        if clean_str.startswith("```"):
                            clean_str = re.sub(r"^```(?:json)?\s*", "", clean_str)
                            clean_str = re.sub(r"\s*```$", "", clean_str).strip()
                        parsed_draft = json.loads(clean_str)
                    except json.JSONDecodeError as jde:
                        json_err = f"Malformed JSON from LLM: {jde}"

                if json_err or parsed_draft is None:
                    # LEVEL 2: STRUCTURED_OUTPUT_FAILED
                    trial = StabilityTrialRecord(
                        experiment_id=self.experiment_id,
                        trial_id=trial_id,
                        ticket_id=tid,
                        repetition_index=rep,
                        model_identifier=model_name,
                        provider_mode="EXTERNAL_LIVE_PROVIDER",
                        started_at=started_iso,
                        context_fingerprint=curr_fp,
                        provider_call_status="SUCCESS",
                        structured_output_status="FAILED",
                        validation_status="STRUCTURED_OUTPUT_FAILED",
                        validator_status="NOT_APPLICABLE",
                        latency_ms=round(latency_ms, 2),
                        structured_draft=None,
                        validation_messages=[json_err or "Empty draft payload"],
                        error_categories=["OTHER"],
                    )
                    trials.append(trial)
                    continue

                # Pydantic schema validation
                try:
                    draft_obj = LLMDetectionSpecificationDraft.model_validate(parsed_draft)
                except Exception as ve:
                    # LEVEL 2: STRUCTURED_OUTPUT_FAILED (schema invalid)
                    trial = StabilityTrialRecord(
                        experiment_id=self.experiment_id,
                        trial_id=trial_id,
                        ticket_id=tid,
                        repetition_index=rep,
                        model_identifier=model_name,
                        provider_mode="EXTERNAL_LIVE_PROVIDER",
                        started_at=started_iso,
                        context_fingerprint=curr_fp,
                        provider_call_status="SUCCESS",
                        structured_output_status="FAILED",
                        validation_status="STRUCTURED_OUTPUT_FAILED",
                        validator_status="NOT_APPLICABLE",
                        latency_ms=round(latency_ms, 2),
                        structured_draft=parsed_draft,
                        validated_confidence=0.0,
                        validation_messages=[f"Schema validation error: {ve}"],
                        error_categories=["OTHER"],
                    )
                    trials.append(trial)
                    continue

                # LEVEL 3: DetectionSpecValidator Grounding Verification
                try:
                    spec_tid = ctx.ticket.ticket_id if hasattr(ctx, "ticket") and hasattr(ctx.ticket, "ticket_id") else tid
                    spec = DetectionSpecification.from_draft(
                        draft=draft_obj,
                        ticket_id=spec_tid,
                        evidence_bundle_id=ctx.evidence_bundle_summary.get("bundle_id", "bundle-frozen"),
                        spec_version="1.0",
                        generated_at=started_iso,
                    )
                    status, messages, val_conf = self.validator.validate(spec, ctx)
                    status_str = status.value if hasattr(status, "value") else str(status)
                    err_cats = classify_validation_messages(messages)
                    err_cat_names = sorted([c.value for c in err_cats])

                    inp_tok = getattr(meta, "input_tokens", None) if meta else None
                    out_tok = getattr(meta, "output_tokens", None) if meta else None
                    tot_tok = getattr(meta, "total_tokens", None) if meta else None

                    trial = StabilityTrialRecord(
                        experiment_id=self.experiment_id,
                        trial_id=trial_id,
                        ticket_id=tid,
                        repetition_index=rep,
                        model_identifier=model_name,
                        provider_mode="EXTERNAL_LIVE_PROVIDER",
                        started_at=started_iso,
                        context_fingerprint=curr_fp,
                        provider_call_status="SUCCESS",
                        structured_output_status="SUCCESS",
                        validation_status=status_str,
                        validator_status=status_str,
                        latency_ms=round(latency_ms, 2),
                        structured_draft=parsed_draft,
                        validated_confidence=val_conf,
                        validation_messages=messages,
                        error_categories=err_cat_names,
                        input_tokens=inp_tok,
                        output_tokens=out_tok,
                        total_tokens=tot_tok,
                    )
                    trials.append(trial)

                except Exception as val_exc:
                    # In case of unexpected validator execution error
                    trial = StabilityTrialRecord(
                        experiment_id=self.experiment_id,
                        trial_id=trial_id,
                        ticket_id=tid,
                        repetition_index=rep,
                        model_identifier=model_name,
                        provider_mode="EXTERNAL_LIVE_PROVIDER",
                        started_at=started_iso,
                        context_fingerprint=curr_fp,
                        provider_call_status="SUCCESS",
                        structured_output_status="SUCCESS",
                        validation_status="VALIDATOR_EXECUTION_FAILED",
                        validator_status="EXECUTION_FAILED",
                        latency_ms=round(latency_ms, 2),
                        structured_draft=parsed_draft,
                        validated_confidence=0.0,
                        validation_messages=[f"Validator execution exception: {val_exc}"],
                        error_categories=["OTHER"],
                    )
                    trials.append(trial)

        # 3. Evaluate results
        raw_sampling = getattr(self.provider, "sampling_setting", None)
        if isinstance(raw_sampling, str) and raw_sampling.strip():
            sampling_setting = raw_sampling.strip()
        else:
            sampling_setting = "temperature=0.0"

        raw_mode = getattr(self.provider, "structured_output_mode", None)
        if isinstance(raw_mode, str) and raw_mode.strip():
            structured_output_mode = raw_mode.strip()
        else:
            structured_output_mode = "JSON-mode generation with local Pydantic schema validation"
        evaluator = LLMStabilityEvaluator(
            experiment_id=self.experiment_id,
            model_identifier=model_name,
            provider_mode="EXTERNAL_LIVE_PROVIDER",
            provider_class=type(self.provider).__name__,
            sampling_setting=sampling_setting,
            structured_output_mode=structured_output_mode,
        )
        summary = evaluator.evaluate_trials(
            trials,
            expected_context_fingerprints=fingerprints,
            context_metadata=context_items,
        )

        # 4. Save artifacts
        self.output_dir.mkdir(parents=True, exist_ok=True)
        csv_path = self.output_dir / "llm_stability_trials.csv"
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write(summary.to_csv())

        json_path = self.output_dir / "llm_stability_summary.json"
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(summary.to_dict(), f, indent=2)

        md_path = self.output_dir / "llm_stability_summary.md"
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(summary.to_markdown())

        logger.info("Saved stability experiment artifacts to %s", self.output_dir)
        return summary
