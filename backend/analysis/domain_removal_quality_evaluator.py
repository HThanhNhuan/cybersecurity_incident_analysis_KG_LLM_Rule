"""Domain Removal Quality Evaluator.

Computes precision and error metrics from the completed 30-sample stratified
manual adjudication of domains excluded in Entity/Evidence Quality v1.2.1.

Invariants:
- Only evaluates after all 30 samples have recorded manual decisions.
- Strictly refuses evaluation if any sample remains unreviewed.
- Computes sample precision metrics without extrapolating corpus-wide recall.
- Writes metrics to outputs/v1_2_comparison/domain_removal_adjudication_metrics.json.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

DISCLAIMER_TEXT = (
    "This is manual spot-check precision on a deterministic stratified sample "
    "of domains excluded by Entity/Evidence Quality v1.2.1. It is not a "
    "corpus-wide recall estimate."
)


def evaluate_domain_removal_adjudication(
    workspace_root: Optional[str] = None,
    annotated_path: Optional[str] = None,
    output_metrics_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate adjudication metrics for the domain removal spot-check sample.

    Raises:
        FileNotFoundError: If the annotated review file does not exist.
        ValueError: If review is incomplete (fewer than all 30 samples reviewed).
    """
    if workspace_root is None:
        workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    if annotated_path is None:
        annotated_path = os.path.join(
            workspace_root, "outputs", "v1_2_comparison", "domain_removal_review_annotated.json"
        )

    if output_metrics_path is None:
        output_metrics_path = os.path.join(
            workspace_root, "outputs", "v1_2_comparison", "domain_removal_adjudication_metrics.json"
        )

    if not os.path.exists(annotated_path):
        raise FileNotFoundError(f"Annotated review file not found: {annotated_path}")

    with open(annotated_path, "r", encoding="utf-8") as f:
        doc = json.load(f)

    samples: List[Dict[str, Any]] = doc.get("samples", [])
    total_samples = len(samples)

    if total_samples == 0:
        raise ValueError("Evaluation refused: sample file contains no samples.")

    # Check completeness
    reviewed_samples: List[Dict[str, Any]] = []
    unreviewed_ids: List[str] = []

    for s in samples:
        mr = s.get("manual_review")
        if mr is not None and mr.get("removal_correct") is not None and mr.get("actually_valid_domain") is not None:
            reviewed_samples.append(s)
        else:
            unreviewed_ids.append(s.get("sample_id", "unknown"))

    reviewed_count = len(reviewed_samples)
    if reviewed_count < total_samples:
        raise ValueError(
            f"Evaluation refused: review incomplete ({reviewed_count}/{total_samples} samples reviewed). "
            f"All {total_samples} samples must be reviewed before evaluation. "
            f"Unreviewed samples ({len(unreviewed_ids)}): {unreviewed_ids[:5]}..."
        )

    # Calculate overall metrics
    removal_correct_true = sum(1 for s in reviewed_samples if s["manual_review"]["removal_correct"] is True)
    removal_correct_false = sum(1 for s in reviewed_samples if s["manual_review"]["removal_correct"] is False)
    overall_removal_precision = removal_correct_true / reviewed_count if reviewed_count > 0 else 0.0

    actually_valid_domain_count = sum(1 for s in reviewed_samples if s["manual_review"]["actually_valid_domain"] is True)
    actually_valid_domain_rate = actually_valid_domain_count / reviewed_count if reviewed_count > 0 else 0.0

    # Calculate metrics by removal_reason
    by_reason: Dict[str, List[Dict[str, Any]]] = {}
    for s in reviewed_samples:
        r = s.get("removal_reason", "other")
        by_reason.setdefault(r, []).append(s)

    precision_by_removal_reason: Dict[str, float] = {}
    error_count_by_removal_reason: Dict[str, int] = {}
    detailed_by_reason: Dict[str, Dict[str, Any]] = {}

    for reason, r_samples in sorted(by_reason.items()):
        r_total = len(r_samples)
        r_correct = sum(1 for s in r_samples if s["manual_review"]["removal_correct"] is True)
        r_errors = sum(1 for s in r_samples if s["manual_review"]["removal_correct"] is False)
        r_valid_domain = sum(1 for s in r_samples if s["manual_review"]["actually_valid_domain"] is True)
        r_precision = r_correct / r_total if r_total > 0 else 0.0

        precision_by_removal_reason[reason] = round(r_precision, 4)
        error_count_by_removal_reason[reason] = r_errors

        detailed_by_reason[reason] = {
            "total_samples": r_total,
            "removal_correct_count": r_correct,
            "error_count": r_errors,
            "removal_precision": round(r_precision, 4),
            "actually_valid_domain_count": r_valid_domain,
            "actually_valid_domain_rate": round(r_valid_domain / r_total, 4) if r_total > 0 else 0.0,
        }

    metrics_result = {
        "metadata": {
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
            "annotated_file": os.path.relpath(annotated_path, workspace_root).replace("\\", "/"),
            "total_samples": total_samples,
            "reviewed_count": reviewed_count,
        },
        "total_samples": total_samples,
        "reviewed_count": reviewed_count,
        "overall_removal_precision": round(overall_removal_precision, 4),
        "removal_correct_true": removal_correct_true,
        "removal_correct_false": removal_correct_false,
        "actually_valid_domain_count": actually_valid_domain_count,
        "actually_valid_domain_rate": round(actually_valid_domain_rate, 4),
        "precision_by_removal_reason": precision_by_removal_reason,
        "error_count_by_removal_reason": error_count_by_removal_reason,
        "by_removal_reason": detailed_by_reason,
        "disclaimer": DISCLAIMER_TEXT,
    }

    os.makedirs(os.path.dirname(output_metrics_path), exist_ok=True)
    temp_metrics = f"{output_metrics_path}.tmp"
    with open(temp_metrics, "w", encoding="utf-8") as f:
        json.dump(metrics_result, f, indent=2)
    os.replace(temp_metrics, output_metrics_path)

    print(f"[+] Domain removal adjudication metrics written to: {output_metrics_path}")
    return metrics_result


def main() -> None:
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    try:
        res = evaluate_domain_removal_adjudication(workspace_root)
        print(json.dumps(res, indent=2))
    except Exception as e:
        print(f"Error evaluating domain removal adjudication: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
