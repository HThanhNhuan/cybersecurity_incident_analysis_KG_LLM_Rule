from collections import Counter
from typing import Any, Iterable

from backend.rule_evaluation.evaluation_models import (
    EvaluationPrediction,
    GroundTruthLabel,
)
from backend.rule_evaluation.metrics import (
    compute_confusion_matrix,
    compute_detection_metrics,
)


DETERMINATE = {"MATCH", "NO_MATCH"}
NON_EVALUATED = {"INDETERMINATE", "SKIPPED", "ERROR"}
ALLOWED_STATUSES = DETERMINATE | NON_EVALUATED

ATTACK = str(GroundTruthLabel.ATTACK.value).upper()
BENIGN = str(GroundTruthLabel.BENIGN.value).upper()
UNKNOWN = str(GroundTruthLabel.UNKNOWN.value).upper()


def aggregate_replay_traces(
    traces: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Aggregate APP-4.4D event-level results.

    Only determinate predictions with ATTACK/BENIGN
    ground truth enter the binary confusion matrix.

    Does not modify legacy RULE-5 metrics.
    """

    rows = list(traces)
    predictions = []
    seen_ids = set()
    status_counts = Counter()
    label_counts = Counter()

    for row in rows:
        event_id = row.get("event_id")
        status = row.get("status")
        label = str(
            row.get("ground_truth_label", UNKNOWN)
        ).upper()

        if not event_id:
            raise ValueError("MISSING_EVENT_ID")

        if event_id in seen_ids:
            raise ValueError(
                f"DUPLICATE_EVENT_ID: {event_id}"
            )

        seen_ids.add(event_id)

        if status not in ALLOWED_STATUSES:
            raise ValueError(
                f"INVALID_REPLAY_STATUS: {event_id}: {status}"
            )

        if label not in {ATTACK, BENIGN, UNKNOWN}:
            raise ValueError(
                f"INVALID_GROUND_TRUTH: {event_id}: {label}"
            )

        status_counts[status] += 1
        label_counts[label] += 1

        if status not in DETERMINATE:
            continue

        if label == UNKNOWN:
            continue

        predictions.append(
            EvaluationPrediction(
                event_id=event_id,
                predicted_positive=(status == "MATCH"),
                ground_truth_label=GroundTruthLabel(label),
                matched_predicates=row.get(
                    "matched_selections", []
                ),
            )
        )

    matrix = compute_confusion_matrix(predictions)

    skipped = status_counts["SKIPPED"]
    indeterminate = status_counts["INDETERMINATE"]
    errors = status_counts["ERROR"]

    metrics = compute_detection_metrics(
        matrix,
        skipped_count=skipped + indeterminate,
        errored_count=errors,
        unknown_count=label_counts[UNKNOWN],
    )

    evaluated = (
        matrix.tp + matrix.fp + matrix.tn + matrix.fn
    )
    total = len(rows)

    return {
        "total_events": total,
        "evaluated_events": evaluated,
        "evaluation_coverage": (
            evaluated / total if total else None
        ),
        "status_counts": {
            key: status_counts[key]
            for key in sorted(ALLOWED_STATUSES)
        },
        "ground_truth_counts": {
            ATTACK: label_counts[ATTACK],
            BENIGN: label_counts[BENIGN],
            UNKNOWN: label_counts[UNKNOWN],
        },
        "confusion_matrix": matrix.model_dump(),
        "metrics": metrics.model_dump(),
        "accounting": {
            "skipped_events": skipped,
            "indeterminate_events": indeterminate,
            "errored_events": errors,
            "unknown_label_events": label_counts[UNKNOWN],
            "determinate_unknown_events": sum(
                1 for row in rows
                if row["status"] in DETERMINATE
                and str(
                    row.get("ground_truth_label", UNKNOWN)
                ).upper() == UNKNOWN
            ),
        },
        "evaluation_scope": (
            "SPECIFICATION_LEVEL_CONTROLLED_REPLAY"
        ),
    }
