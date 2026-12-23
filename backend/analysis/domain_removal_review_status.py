"""Domain Removal Manual Review Status Utility.

Displays current adjudication progress across the 30-sample stratified review set:
- Reviewed vs. Remaining count
- Stratified breakdown by removal_reason:
  * filename_or_file_artifact
  * unsupported_indicator_type
  * iso_timestamp
  * kubernetes_api_group
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, Optional

REMOVAL_REASONS = [
    "filename_or_file_artifact",
    "unsupported_indicator_type",
    "iso_timestamp",
    "kubernetes_api_group",
]


def get_review_status(workspace_root: Optional[str] = None) -> Dict[str, Any]:
    """Compute review progress and breakdown by removal reason."""
    if workspace_root is None:
        workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    sample_file = os.path.join(workspace_root, "outputs", "v1_2_comparison", "domain_removal_review_sample.json")
    annotated_file = os.path.join(workspace_root, "outputs", "v1_2_comparison", "domain_removal_review_annotated.json")

    if not os.path.exists(sample_file):
        raise FileNotFoundError(f"Review sample file not found: {sample_file}")

    with open(sample_file, "r", encoding="utf-8") as f:
        sample_doc = json.load(f)

    samples = sample_doc.get("samples", [])
    total_samples = len(samples)

    reviewed_map: Dict[str, Dict[str, Any]] = {}
    if os.path.exists(annotated_file):
        with open(annotated_file, "r", encoding="utf-8") as f:
            annotated_doc = json.load(f)
        for s in annotated_doc.get("samples", []):
            mr = s.get("manual_review")
            if mr and mr.get("removal_correct") is not None:
                reviewed_map[s["sample_id"]] = mr

    reviewed_count = len(reviewed_map)
    remaining_count = total_samples - reviewed_count

    by_reason: Dict[str, Dict[str, int]] = {}
    for r in REMOVAL_REASONS:
        by_reason[r] = {"total": 0, "reviewed": 0, "remaining": 0}

    for s in samples:
        reason = s.get("removal_reason", "other")
        if reason not in by_reason:
            by_reason[reason] = {"total": 0, "reviewed": 0, "remaining": 0}
        by_reason[reason]["total"] += 1
        if s["sample_id"] in reviewed_map:
            by_reason[reason]["reviewed"] += 1

    for reason, data in by_reason.items():
        data["remaining"] = data["total"] - data["reviewed"]

    return {
        "total_samples": total_samples,
        "reviewed_count": reviewed_count,
        "remaining_count": remaining_count,
        "is_complete": reviewed_count == total_samples and total_samples > 0,
        "by_removal_reason": by_reason,
    }


def format_status_block(status: Dict[str, Any]) -> str:
    """Format review status into human-readable text."""
    lines = [
        "=" * 60,
        "DOMAIN REMOVAL MANUAL ADJUDICATION STATUS",
        "=" * 60,
        f"Reviewed:  {status['reviewed_count']} / {status['total_samples']}",
        f"Remaining: {status['remaining_count']}",
        "",
        "Breakdown by removal_reason:",
    ]
    for reason, data in status["by_removal_reason"].items():
        lines.append(f"- {reason:28}: {data['reviewed']} / {data['total']} reviewed ({data['remaining']} remaining)")
    lines.append("=" * 60)
    return "\n".join(lines)


def main() -> None:
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    status = get_review_status(workspace_root)
    print(format_status_block(status))


if __name__ == "__main__":
    main()
