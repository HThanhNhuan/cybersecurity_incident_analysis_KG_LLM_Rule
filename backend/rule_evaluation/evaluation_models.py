"""Typed Domain Models for Experimental Detection Rule Evaluation (Phase RULE-5)."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class GroundTruthLabel(str, Enum):
    """Ground-truth classification of an evaluation event."""
    ATTACK = "ATTACK"
    BENIGN = "BENIGN"
    UNKNOWN = "UNKNOWN"


class SplitType(str, Enum):
    """Data split assignment under DATA_SPLIT_POLICY.md."""
    KNOWLEDGE = "KNOWLEDGE"
    DEVELOPMENT = "DEVELOPMENT"
    EVALUATION = "EVALUATION"
    EXCLUDED_REFERENCE_ANSWER = "EXCLUDED_REFERENCE_ANSWER"


class LeakageStatus(str, Enum):
    """Data leakage audit status for an evaluation case."""
    CLEAN = "CLEAN"
    POTENTIAL_LEAKAGE = "POTENTIAL_LEAKAGE"
    LEAKAGE_CONFIRMED = "LEAKAGE_CONFIRMED"
    UNRESOLVED = "UNRESOLVED"


class RuleEvaluationStatus(str, Enum):
    """Execution and evaluation status for a single detection rule."""
    EVALUATED = "EVALUATED"
    PARTIALLY_EVALUATED = "PARTIALLY_EVALUATED"
    GROUND_TRUTH_UNAVAILABLE = "GROUND_TRUTH_UNAVAILABLE"
    LEAKAGE_EXCLUDED = "LEAKAGE_EXCLUDED"
    TELEMETRY_UNAVAILABLE = "TELEMETRY_UNAVAILABLE"
    EXECUTION_UNAVAILABLE = "EXECUTION_UNAVAILABLE"
    FAILED = "FAILED"


class EvaluationVerdict(str, Enum):
    """Primary dynamically derived verdict for Phase RULE-5."""
    PASS = "PASS"
    PASS_WITH_PARTIAL_EVALUATION = "PASS WITH PARTIAL EVALUATION"
    PASS_WITH_GROUND_TRUTH_LIMITATION = "PASS WITH GROUND-TRUTH LIMITATION"
    PASS_WITH_TELEMETRY_LIMITATION = "PASS WITH TELEMETRY LIMITATION"
    PASS_WITH_LEAKAGE_EXCLUSIONS = "PASS WITH LEAKAGE EXCLUSIONS"
    UPSTREAM_COMPATIBILITY_REVIEW_REQUIRED = "UPSTREAM COMPATIBILITY REVIEW REQUIRED"
    FAIL = "FAIL"


class BenchmarkEvent(BaseModel):
    """A single labeled telemetry event within the controlled evaluation benchmark."""
    model_config = ConfigDict(extra="forbid")

    benchmark_event_id: str = Field(..., description="Unique deterministic identifier for benchmark event.")
    source_event_id: Optional[str] = Field(default=None, description="Original empirical or synthetic event ID.")
    source_dataset: str = Field(..., description="Dataset name (e.g. mde_deviceprocessevents, controlled_testbed).")
    scenario_id: Optional[str] = Field(default=None, description="Scenario or attack simulation ID if available.")
    timestamp: Optional[str] = Field(default=None, description="ISO timestamp of event occurrence.")
    normalized_fields: Dict[str, Any] = Field(default_factory=dict, description="Mapped detection fields.")
    ground_truth_label: GroundTruthLabel = Field(..., description="ATTACK, BENIGN, or UNKNOWN.")
    ground_truth_source: str = Field(..., description="Authority or procedure establishing the ground truth label.")
    ground_truth_method: str = Field(..., description="Method used to establish ground truth (e.g. ATT&CK procedure).")
    label_confidence: Optional[float] = Field(default=None, description="Empirical confidence if justified.")
    attack_technique_id: Optional[str] = Field(default=None, description="Independent ATT&CK technique ID.")
    split: SplitType = Field(default=SplitType.EVALUATION, description="Data split classification.")
    target_case_ids: List[str] = Field(default_factory=list, description="Target case IDs for which this event is applicable as positive or negative control.")
    provenance: Dict[str, Any] = Field(default_factory=dict, description="Detailed provenance references.")


class EvaluationPrediction(BaseModel):
    """Event-level prediction record pairing rule detection with ground truth."""
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., description="Benchmark event identifier.")
    predicted_positive: bool = Field(..., description="True if rule condition evaluated to True.")
    ground_truth_label: GroundTruthLabel = Field(..., description="Independent ground truth label.")
    matched_predicates: List[str] = Field(default_factory=list, description="List of matched selection IDs.")
    classification: Optional[str] = Field(
        default=None,
        description="Formal classification: TP, FP, TN, FN, or None if UNKNOWN/excluded."
    )


class ConfusionMatrix(BaseModel):
    """Contingency table counts for binary classification."""
    model_config = ConfigDict(extra="forbid")

    tp: int = Field(default=0, description="True Positives (ATTACK + predicted positive).")
    fp: int = Field(default=0, description="False Positives (BENIGN + predicted positive).")
    tn: int = Field(default=0, description="True Negatives (BENIGN + predicted negative).")
    fn: int = Field(default=0, description="False Negatives (ATTACK + predicted negative).")


class DetectionMetrics(BaseModel):
    """Formal performance metrics with safe zero-denominator handling."""
    model_config = ConfigDict(extra="forbid")

    precision: Optional[float] = Field(default=None, description="TP / (TP + FP). None if undefined.")
    recall: Optional[float] = Field(default=None, description="TP / (TP + FN). None if undefined.")
    f1_score: Optional[float] = Field(default=None, description="Harmonic mean of precision and recall. None if undefined.")
    false_positive_rate: Optional[float] = Field(default=None, description="FP / (FP + TN). None if undefined.")
    specificity: Optional[float] = Field(default=None, description="TN / (TN + FP). None if undefined.")
    accuracy: Optional[float] = Field(default=None, description="(TP + TN) / (TP + FP + TN + FN).")
    support_attack: int = Field(default=0, description="Total verified attack samples.")
    support_benign: int = Field(default=0, description="Total verified benign samples.")
    evaluated_event_count: int = Field(default=0, description="Total events formally evaluated.")
    skipped_event_count: int = Field(default=0, description="Events skipped due to missing required fields.")
    errored_event_count: int = Field(default=0, description="Events encountering evaluation errors.")
    unknown_label_count: int = Field(default=0, description="Events with UNKNOWN labels (excluded from TP/FP).")


class BaselineResult(BaseModel):
    """Evaluation outcome for a comparative baseline."""
    model_config = ConfigDict(extra="forbid")

    baseline_id: str = Field(..., description="Baseline identifier (e.g. BASELINE_A_MINIMAL_IOC).")
    baseline_name: str = Field(..., description="Human-readable baseline name.")
    description: str = Field(..., description="Description of baseline logic and assumptions.")
    status: str = Field(..., description="EVALUATED or REFERENCE_RULE_NOT_AVAILABLE.")
    metrics: Optional[DetectionMetrics] = Field(default=None, description="Detection performance metrics.")
    confusion_matrix: Optional[ConfusionMatrix] = Field(default=None, description="Confusion matrix.")
    comparison_notes: str = Field(..., description="Comparative analysis versus the proposed pipeline.")


class AblationResult(BaseModel):
    """Evaluation outcome for an upstream pipeline ablation."""
    model_config = ConfigDict(extra="forbid")

    ablation_id: str = Field(..., description="Ablation identifier (e.g. A1_NO_KG).")
    ablation_name: str = Field(..., description="Human-readable ablation name.")
    status: str = Field(..., description="EVALUATED or ABLATION_ARTIFACT_UNAVAILABLE.")
    delta_precision: Optional[float] = Field(default=None, description="Precision change versus full pipeline (A0).")
    delta_recall: Optional[float] = Field(default=None, description="Recall change versus full pipeline (A0).")
    delta_f1: Optional[float] = Field(default=None, description="F1 change versus full pipeline (A0).")
    notes: str = Field(..., description="Findings and upstream component contribution analysis.")


class SourceContributionRecord(BaseModel):
    """Detailed attribution of a detection predicate to upstream evidence sources."""
    model_config = ConfigDict(extra="forbid")

    selection_id: str = Field(..., description="Sigma selection block identifier.")
    field: str = Field(..., description="Evaluated field name.")
    operator: str = Field(..., description="Predicate operator.")
    value: Any = Field(..., description="Expected predicate value.")
    source_evidence_ids: List[str] = Field(default_factory=list, description="Upstream evidence IDs.")
    source_dataset: str = Field(..., description="Contributing source: CTI_REPORT, MITRE_ATTACK, DIGITALSIDE_IOC.")
    contribution_category: str = Field(..., description="BEHAVIORAL_PREDICATE, TECHNIQUE_METADATA, CONCRETE_IOC.")
    ablation_evidence_status: str = Field(default="INFERRED_ARCHITECTURAL", description="OBSERVED, INFERRED_ARCHITECTURAL, or NOT_EVALUATED.")
    survives_ablation: Optional[bool] = Field(default=None, description="Whether predicate remains if source is ablated. None if not empirically tested.")
    performance_impact: str = Field(..., description="Observed or hypothesized impact on TP/FP/FN/TN.")


class CaseEvaluationResult(BaseModel):
    """Comprehensive evaluation record for a single representative case."""
    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(..., description="Representative case identifier.")
    rule_id: str = Field(..., description="Sigma rule UUID.")
    evaluation_status: RuleEvaluationStatus = Field(..., description="Structured evaluation status.")
    leakage_status: LeakageStatus = Field(..., description="Data leakage audit status.")
    confusion_matrix: ConfusionMatrix = Field(..., description="Event-level confusion matrix.")
    metrics: DetectionMetrics = Field(..., description="Computed detection performance metrics.")
    predictions: List[EvaluationPrediction] = Field(default_factory=list, description="Detailed predictions list.")
    baselines: List[BaselineResult] = Field(default_factory=list, description="Baseline comparison results.")
    ablations: List[AblationResult] = Field(default_factory=list, description="Ablation study results.")
    source_contributions: List[SourceContributionRecord] = Field(default_factory=list, description="Attribution records.")
    reference_answer_comparison: Dict[str, Any] = Field(default_factory=dict, description="Structured reference comparison.")
    limitations: List[str] = Field(default_factory=list, description="Case-specific limitations.")


class EvidenceCard(BaseModel):
    """End-to-end evidence card tracing a case from threat CTI to empirical metrics."""
    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(..., description="Case identifier.")
    rule_id: str = Field(..., description="Rule UUID.")
    threat_behavior: str = Field(..., description="Threat behavior description.")
    origin_ticket: Dict[str, Any] = Field(..., description="Originating Security Ticket metadata.")
    cti_sources: List[str] = Field(..., description="Upstream CTI intelligence sources.")
    detection_specification_ref: str = Field(..., description="Path to DetectionSpecification artifact.")
    sigma_rule_ref: str = Field(..., description="Path to Sigma rule artifact.")
    rule2_conformance_status: str = Field(..., description="RULE-2 conformance outcome.")
    rule3_spl_query: str = Field(..., description="RULE-3 generated SPL translation.")
    rule3_schema_compatibility: str = Field(..., description="RULE-3 schema compatibility status.")
    rule4_replay_result: str = Field(..., description="RULE-4 telemetry replay status.")
    benchmark_support: Dict[str, int] = Field(..., description="Benchmark sample support (attack, benign, total).")
    confusion_matrix: ConfusionMatrix = Field(..., description="Evaluation confusion matrix.")
    metrics: DetectionMetrics = Field(..., description="Evaluation metrics.")
    baseline_summary: Dict[str, Any] = Field(..., description="Summary of baseline comparisons.")
    ablation_summary: Dict[str, Any] = Field(..., description="Summary of ablation results.")
    limitations: List[str] = Field(..., description="Known scientific and experimental limitations.")
    final_status: RuleEvaluationStatus = Field(..., description="Final case evaluation status.")


class EvaluationSuiteSummary(BaseModel):
    """Aggregate evaluation summary for Phase RULE-5."""
    model_config = ConfigDict(extra="forbid")

    suite_version: str = Field(default="1.0.0", description="RULE-5 suite version.")
    evaluated_cases_count: int = Field(..., description="Count of cases formally evaluated.")
    total_targeted_cases: int = Field(..., description="Total pipeline cases targeted.")
    benchmark_total_events: int = Field(..., description="Total events in the controlled benchmark.")
    benchmark_unique_event_count: int = Field(..., description="Count of unique benchmark events.")
    evaluated_event_rule_pair_count: int = Field(..., description="Count of evaluated (event, rule) pairs across all cases.")
    benchmark_attack_events: int = Field(..., description="Total attack events in the benchmark.")
    benchmark_benign_events: int = Field(..., description="Total benign events in the benchmark.")
    macro_metrics: DetectionMetrics = Field(..., description="Macro-averaged detection metrics across evaluated rules.")
    micro_metrics: DetectionMetrics = Field(..., description="Micro-aggregated detection metrics across all events.")
    verdict: EvaluationVerdict = Field(..., description="Dynamically derived Phase RULE-5 verdict.")
    verdict_limitations: List[str] = Field(default_factory=list, description="Explicit research limitations identified.")
    leakage_audit_summary: Dict[str, Any] = Field(..., description="Summary of data leakage audit.")
    case_results: Dict[str, CaseEvaluationResult] = Field(..., description="Case results keyed by case_id.")
    executed_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO execution timestamp."
    )

