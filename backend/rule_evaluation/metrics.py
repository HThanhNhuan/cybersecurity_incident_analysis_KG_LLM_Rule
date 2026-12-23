"""Deterministic Detection Performance Metrics Implementation (Phase RULE-5).

Implements contingency table metrics with safe zero-denominator handling and macro/micro aggregation.
"""

from typing import Iterable, List, Optional
from backend.rule_evaluation.evaluation_models import (
    ConfusionMatrix,
    DetectionMetrics,
    EvaluationPrediction,
    GroundTruthLabel,
)


def compute_confusion_matrix(
    predictions: Iterable[EvaluationPrediction],
) -> ConfusionMatrix:
    """Compute contingency counts (TP, FP, TN, FN) from event-level predictions.

    POLICY:
    - ATTACK + predicted positive -> TP
    - ATTACK + predicted negative -> FN
    - BENIGN + predicted positive -> FP
    - BENIGN + predicted negative -> TN
    - UNKNOWN events are strictly excluded from confusion matrix counts.
    """
    tp = 0
    fp = 0
    tn = 0
    fn = 0

    for pred in predictions:
        if pred.ground_truth_label == GroundTruthLabel.ATTACK:
            if pred.predicted_positive:
                tp += 1
                pred.classification = "TP"
            else:
                fn += 1
                pred.classification = "FN"
        elif pred.ground_truth_label == GroundTruthLabel.BENIGN:
            if pred.predicted_positive:
                fp += 1
                pred.classification = "FP"
            else:
                tn += 1
                pred.classification = "TN"
        else:
            # UNKNOWN ground truth is excluded from formal classification counts
            pred.classification = None

    return ConfusionMatrix(tp=tp, fp=fp, tn=tn, fn=fn)


def compute_detection_metrics(
    matrix: ConfusionMatrix,
    skipped_count: int = 0,
    errored_count: int = 0,
    unknown_count: int = 0,
) -> DetectionMetrics:
    """Compute formal detection metrics with safe zero-denominator handling.

    If a denominator is zero, the metric evaluates to None (null in JSON).
    It does NOT silently return 0.0.
    """
    tp = matrix.tp
    fp = matrix.fp
    tn = matrix.tn
    fn = matrix.fn

    evaluated_count = tp + fp + tn + fn
    support_attack = tp + fn
    support_benign = tn + fp

    # Precision = TP / (TP + FP)
    precision: Optional[float] = None
    if (tp + fp) > 0:
        precision = round(tp / (tp + fp), 6)

    # Recall / TPR = TP / (TP + FN)
    recall: Optional[float] = None
    if (tp + fn) > 0:
        recall = round(tp / (tp + fn), 6)

    # F1 Score = 2 * P * R / (P + R)
    f1_score: Optional[float] = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1_score = round(2 * (precision * recall) / (precision + recall), 6)

    # False Positive Rate = FP / (FP + TN)
    false_positive_rate: Optional[float] = None
    if (fp + tn) > 0:
        false_positive_rate = round(fp / (fp + tn), 6)

    # Specificity = TN / (TN + FP)
    specificity: Optional[float] = None
    if (tn + fp) > 0:
        specificity = round(tn / (tn + fp), 6)

    # Accuracy = (TP + TN) / (TP + FP + TN + FN)
    accuracy: Optional[float] = None
    if evaluated_count > 0:
        accuracy = round((tp + tn) / evaluated_count, 6)

    return DetectionMetrics(
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        false_positive_rate=false_positive_rate,
        specificity=specificity,
        accuracy=accuracy,
        support_attack=support_attack,
        support_benign=support_benign,
        evaluated_event_count=evaluated_count,
        skipped_event_count=skipped_count,
        errored_event_count=errored_count,
        unknown_label_count=unknown_count,
    )


def compute_macro_metrics(metrics_list: List[DetectionMetrics]) -> DetectionMetrics:
    """Compute unweighted macro-average across multiple detection rules."""
    if not metrics_list:
        return DetectionMetrics()

    def _mean_of_defined(values: List[Optional[float]]) -> Optional[float]:
        valid = [v for v in values if v is not None]
        return round(sum(valid) / len(valid), 6) if valid else None

    macro_precision = _mean_of_defined([m.precision for m in metrics_list])
    macro_recall = _mean_of_defined([m.recall for m in metrics_list])
    macro_f1 = _mean_of_defined([m.f1_score for m in metrics_list])
    macro_fpr = _mean_of_defined([m.false_positive_rate for m in metrics_list])
    macro_specificity = _mean_of_defined([m.specificity for m in metrics_list])
    macro_accuracy = _mean_of_defined([m.accuracy for m in metrics_list])

    return DetectionMetrics(
        precision=macro_precision,
        recall=macro_recall,
        f1_score=macro_f1,
        false_positive_rate=macro_fpr,
        specificity=macro_specificity,
        accuracy=macro_accuracy,
        support_attack=sum(m.support_attack for m in metrics_list),
        support_benign=sum(m.support_benign for m in metrics_list),
        evaluated_event_count=sum(m.evaluated_event_count for m in metrics_list),
        skipped_event_count=sum(m.skipped_event_count for m in metrics_list),
        errored_event_count=sum(m.errored_event_count for m in metrics_list),
        unknown_label_count=sum(m.unknown_label_count for m in metrics_list),
    )


def compute_micro_metrics(matrices_list: List[ConfusionMatrix]) -> DetectionMetrics:
    """Compute pooled micro-aggregated metrics across all events and rules."""
    total_tp = sum(m.tp for m in matrices_list)
    total_fp = sum(m.fp for m in matrices_list)
    total_tn = sum(m.tn for m in matrices_list)
    total_fn = sum(m.fn for m in matrices_list)

    pooled_matrix = ConfusionMatrix(tp=total_tp, fp=total_fp, tn=total_tn, fn=total_fn)
    return compute_detection_metrics(pooled_matrix)

