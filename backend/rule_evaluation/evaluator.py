"""Core Rule Evaluator against Labeled Benchmark Events (Phase RULE-5).

Executes detection rule logic against labeled benchmark events, producing event-level
predictions, contingency tables, and formal performance metrics.
"""

from typing import Dict, List, Optional, Tuple
from backend.rule_evaluation.evaluation_models import (
    BenchmarkEvent,
    CaseEvaluationResult,
    ConfusionMatrix,
    DetectionMetrics,
    EvaluationPrediction,
    GroundTruthLabel,
    LeakageStatus,
    RuleEvaluationStatus,
)
from backend.rule_evaluation.metrics import (
    compute_confusion_matrix,
    compute_detection_metrics,
)
from backend.rule_execution.execution_models import ExecutableRule
from backend.rule_execution.predicate_evaluator import (
    evaluate_condition_ast,
    evaluate_predicate,
)


class RuleEvaluator:
    """Evaluates an ExecutableRule against a controlled benchmark of labeled events."""

    def evaluate_rule(
        self,
        rule: ExecutableRule,
        benchmark_events: List[BenchmarkEvent],
        leakage_status: LeakageStatus = LeakageStatus.CLEAN,
    ) -> CaseEvaluationResult:
        """Evaluate an ExecutableRule against benchmark events.

        Args:
            rule: Frozen executable detection rule representation.
            benchmark_events: Controlled list of labeled benchmark events.
            leakage_status: Result of data leakage audit for this case.

        Returns:
            CaseEvaluationResult containing confusion matrix, metrics, and event classifications.
        """
        required_fields = list({p.field for p in rule.predicates})
        ast_node = rule.condition.ast_node

        predictions: List[EvaluationPrediction] = []
        skipped_count = 0
        errored_count = 0
        unknown_count = 0

        # Select benchmark events relevant to this rule
        # Explicit target_case_ids takes precedence over category-based filtering
        has_targeted = any(bool(e.target_case_ids) for e in benchmark_events)
        if has_targeted:
            target_events = [
                e for e in benchmark_events
                if (rule.case_id in e.target_case_ids or not e.target_case_ids)
            ]
        else:
            category = rule.logsource.get("category")
            if category == "process_creation":
                target_events = [e for e in benchmark_events if "CommandLine" in e.normalized_fields or "Image" in e.normalized_fields]
            elif category == "network_connection":
                target_events = [e for e in benchmark_events if "DestinationIp" in e.normalized_fields or "DestinationPort" in e.normalized_fields]
            else:
                target_events = benchmark_events

        for ev in target_events:
            if ev.ground_truth_label == GroundTruthLabel.UNKNOWN:
                unknown_count += 1

            # Check required fields
            has_all_required = all(
                fld in ev.normalized_fields and ev.normalized_fields[fld] is not None
                for fld in required_fields
            )
            if not has_all_required:
                skipped_count += 1
                continue

            try:
                # Evaluate individual predicates
                predicate_results: Dict[str, bool] = {}
                for pred in rule.predicates:
                    predicate_results[pred.selection_id] = evaluate_predicate(
                        pred, ev.normalized_fields
                    )

                # Evaluate boolean condition tree
                cond_result = evaluate_condition_ast(ast_node, predicate_results)

                matched_selections = [
                    pred.selection_id for pred in rule.predicates
                    if predicate_results.get(pred.selection_id, False)
                ]

                prediction = EvaluationPrediction(
                    event_id=ev.benchmark_event_id,
                    predicted_positive=cond_result,
                    ground_truth_label=ev.ground_truth_label,
                    matched_predicates=matched_selections,
                    classification=None,  # Populated by compute_confusion_matrix
                )
                predictions.append(prediction)

            except Exception:
                errored_count += 1

        # Fail-closed check: if leakage is confirmed or potential, exclude immediately
        if leakage_status in (LeakageStatus.LEAKAGE_CONFIRMED, LeakageStatus.POTENTIAL_LEAKAGE):
            return CaseEvaluationResult(
                case_id=rule.case_id,
                rule_id=rule.rule_id,
                evaluation_status=RuleEvaluationStatus.LEAKAGE_EXCLUDED,
                leakage_status=leakage_status,
                confusion_matrix=ConfusionMatrix(),
                metrics=DetectionMetrics(),
                predictions=[],
                baselines=[],
                ablations=[],
                source_contributions=[],
                reference_answer_comparison={},
                limitations=["LEAKAGE_EXCLUDED: Case excluded from benchmark evaluation due to confirmed/potential data contamination."],
            )

        # Compute confusion matrix and formal metrics
        matrix = compute_confusion_matrix(predictions)
        metrics = compute_detection_metrics(
            matrix=matrix,
            skipped_count=skipped_count,
            errored_count=errored_count,
            unknown_count=unknown_count,
        )

        case_limitations: List[str] = []
        if metrics.evaluated_event_count == 0:
            status = RuleEvaluationStatus.GROUND_TRUTH_UNAVAILABLE
        elif leakage_status == LeakageStatus.UNRESOLVED:
            # Diagnostic execution permitted, but scientific evidence status is PARTIALLY_EVALUATED
            status = RuleEvaluationStatus.PARTIALLY_EVALUATED
            case_limitations.append(
                "HISTORICAL_LEAKAGE_STATUS_UNRESOLVED: Evaluated for diagnostic benchmarking; semantic exposure cannot be fully ruled out due to incomplete historical generation context."
            )
        else:
            status = RuleEvaluationStatus.EVALUATED

        return CaseEvaluationResult(
            case_id=rule.case_id,
            rule_id=rule.rule_id,
            evaluation_status=status,
            leakage_status=leakage_status,
            confusion_matrix=matrix,
            metrics=metrics,
            predictions=predictions,
            baselines=[],
            ablations=[],
            source_contributions=[],
            reference_answer_comparison={},
            limitations=case_limitations,
        )

