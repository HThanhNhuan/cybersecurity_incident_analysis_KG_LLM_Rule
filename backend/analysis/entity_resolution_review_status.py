"""Review Completion Check for Entity Resolution Manual Adjudication.

Reports current progress across the 50 stratified entity resolution samples.
Refuses to generate or show quality metrics until all required samples have been reviewed.
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from typing import Any, Dict, List, Tuple


def get_review_status(
    sample_file_path: str,
    annotated_file_path: str,
) -> Dict[str, Any]:
    """Inspect and return current adjudication progress."""
    if not os.path.exists(sample_file_path):
        raise FileNotFoundError(f"Original sample file not found: {sample_file_path}")

    with open(sample_file_path, "r", encoding="utf-8") as f:
        sample_doc = json.load(f)

    all_samples = sample_doc.get("samples", [])
    total_count = len(all_samples)

    reviewed_map: Dict[str, Dict[str, Any]] = {}
    if os.path.exists(annotated_file_path):
        with open(annotated_file_path, "r", encoding="utf-8") as f:
            annotated_doc = json.load(f)
        for s in annotated_doc.get("samples", []):
            if s.get("manual_review") is not None:
                reviewed_map[s["sample_id"]] = s["manual_review"]

    reviewed_count = len(reviewed_map)
    remaining_count = total_count - reviewed_count

    by_strength_total: Counter = Counter()
    by_strength_reviewed: Counter = Counter()
    remaining_ids: List[str] = []

    for s in all_samples:
        sid = s["sample_id"]
        st = s.get("resolution_strength", "UNKNOWN")
        by_strength_total[st] += 1
        if sid in reviewed_map:
            by_strength_reviewed[st] += 1
        else:
            remaining_ids.append(sid)

    return {
        "total": total_count,
        "reviewed": reviewed_count,
        "remaining": remaining_count,
        "is_complete": remaining_count == 0,
        "by_strength": {
            st: {
                "reviewed": by_strength_reviewed[st],
                "total": by_strength_total[st],
                "remaining": by_strength_total[st] - by_strength_reviewed[st],
            }
            for st in ["DETERMINISTIC", "STRONG", "CANDIDATE", "NONE"]
            if st in by_strength_total
        },
        "remaining_sample_ids": remaining_ids,
    }


def print_status_report() -> None:
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    outputs_dir = os.path.join(workspace_root, "outputs")
    sample_file = os.path.join(outputs_dir, "entity_resolution_review_sample.json")
    annotated_file = os.path.join(outputs_dir, "entity_resolution_review_annotated.json")

    status = get_review_status(sample_file, annotated_file)

    print("=" * 80)
    print("ENTITY RESOLUTION MANUAL ADJUDICATION STATUS")
    print("=" * 80)
    print(f"Total Samples Required:  {status['total']}")
    print(f"Reviewed Count:          {status['reviewed']} ({status['reviewed'] / status['total'] * 100:.1f}%)")
    print(f"Remaining Count:         {status['remaining']}")

    print("\nReviewed Breakdown by Resolution Strength:")
    print("-" * 50)
    for st, counts in status["by_strength"].items():
        pct = (counts["reviewed"] / counts["total"] * 100) if counts["total"] > 0 else 0.0
        print(f"  * {st:<15}: {counts['reviewed']:2d} / {counts['total']:2d} reviewed ({pct:5.1f}%) | {counts['remaining']:2d} remaining")

    print("\nAdjudication State:")
    print("-" * 50)
    if not status["is_complete"]:
        print(f"[STATUS] INCOMPLETE: {status['remaining']} sample(s) still require human adjudication.")
        print("[RULE] No quality metrics can be calculated until all 50 samples have been reviewed.")
        print(f"\nRemaining Sample IDs ({len(status['remaining_sample_ids'])}):")
        print("  " + ", ".join(status["remaining_sample_ids"]))
        print("\nTo begin or resume manual review, run:")
        print("  python backend/analysis/entity_resolution_manual_review.py")
    else:
        print("[STATUS] COMPLETE: All 50 samples have been reviewed by human adjudicator.")
        print("[READY] You may now run:")
        print("  python backend/analysis/entity_resolution_quality_evaluator.py")
    print("=" * 80)


if __name__ == "__main__":
    print_status_report()

