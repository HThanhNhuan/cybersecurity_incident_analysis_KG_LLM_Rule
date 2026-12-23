"""Experimental Detection Rule Evaluation Subsystem (Phase RULE-5)."""

from backend.rule_evaluation.evaluation_models import (
    AblationResult,
    BaselineResult,
    BenchmarkEvent,
    ConfusionMatrix,
    DetectionMetrics,
    EvaluationPrediction,
    EvaluationSuiteSummary,
    EvaluationVerdict,
    EvidenceCard,
    GroundTruthLabel,
    LeakageStatus,
    RuleEvaluationStatus,
    SplitType,
)
from backend.rule_evaluation.metrics import (
    compute_confusion_matrix,
    compute_detection_metrics,
    compute_macro_metrics,
    compute_micro_metrics,
)

__all__ = [
    "AblationResult",
    "BaselineResult",
    "BenchmarkEvent",
    "ConfusionMatrix",
    "DetectionMetrics",
    "EvaluationPrediction",
    "EvaluationSuiteSummary",
    "EvaluationVerdict",
    "EvidenceCard",
    "GroundTruthLabel",
    "LeakageStatus",
    "RuleEvaluationStatus",
    "SplitType",
    "compute_confusion_matrix",
    "compute_detection_metrics",
    "compute_macro_metrics",
    "compute_micro_metrics",
]

