"""Retrieval Holdout Manual Review Status Utility.

Tracks human adjudication progress on the independent 10-query holdout set:
outputs/retrieval_v1_1/pilot_retrieval_holdout_set.json
outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json

Provides progress tracking:
- total queries (10)
- reviewed count
- remaining count
- is_complete flag
- per-query and per-query-type breakdown
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, Optional


def get_holdout_review_status(workspace_root: Optional[str] = None) -> Dict[str, Any]:
    """Compute holdout adjudication progress and per-query status."""
    if workspace_root is None:
        workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    holdout_file = os.path.join(
        workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_set.json"
    )
    annotated_file = os.path.join(
        workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_annotated.json"
    )

    if not os.path.exists(holdout_file):
        raise FileNotFoundError(f"Holdout set file not found: {holdout_file}")

    with open(holdout_file, "r", encoding="utf-8") as f:
        holdout_doc = json.load(f)

    queries = holdout_doc.get("queries", [])
    total_queries = len(queries)

    reviewed_map: Dict[str, Dict[str, Any]] = {}
    if os.path.exists(annotated_file):
        with open(annotated_file, "r", encoding="utf-8") as f:
            annotated_doc = json.load(f)
        for q in annotated_doc.get("queries", []):
            mr = q.get("manual_review")
            if mr and mr.get("query_valid") is not None and mr.get("target_evidence_ids") is not None:
                reviewed_map[q["query_id"]] = mr

    reviewed_count = len(reviewed_map)
    remaining_count = total_queries - reviewed_count

    by_query: Dict[str, Dict[str, Any]] = {}
    by_query_type: Dict[str, Dict[str, int]] = {}

    for q in queries:
        qid = q["query_id"]
        qtype = q.get("query_type", "unknown")

        if qtype not in by_query_type:
            by_query_type[qtype] = {"total": 0, "reviewed": 0, "remaining": 0}
        by_query_type[qtype]["total"] += 1

        is_reviewed = qid in reviewed_map
        target_count = len(reviewed_map[qid].get("target_evidence_ids", [])) if is_reviewed else 0
        q_valid = reviewed_map[qid].get("query_valid") if is_reviewed else None

        if is_reviewed:
            by_query_type[qtype]["reviewed"] += 1

        by_query[qid] = {
            "query_id": qid,
            "ticket_id": q.get("ticket_id"),
            "query_type": qtype,
            "ticket_title": q.get("ticket_title", ""),
            "reviewed": is_reviewed,
            "target_evidence_count": target_count,
            "query_valid": q_valid,
        }

    for qt, data in by_query_type.items():
        data["remaining"] = data["total"] - data["reviewed"]

    return {
        "total_queries": total_queries,
        "reviewed_count": reviewed_count,
        "remaining_count": remaining_count,
        "is_complete": reviewed_count == total_queries and total_queries > 0,
        "by_query": by_query,
        "by_query_type": by_query_type,
    }


def format_holdout_status_block(status: Dict[str, Any]) -> str:
    """Format holdout review status into a human-readable summary block."""
    lines = [
        "=" * 68,
        "RETRIEVAL HOLDOUT MANUAL ADJUDICATION STATUS",
        "=" * 68,
        f"Total Queries:     {status['total_queries']}",
        f"Reviewed Count:    {status['reviewed_count']} / {status['total_queries']}",
        f"Remaining Count:   {status['remaining_count']}",
        f"Status Complete:   {'YES (Ready for Evaluation)' if status['is_complete'] else 'NO (Adjudication In Progress)'}",
        "",
        "Query Breakdown:",
    ]
    for qid, qinfo in status["by_query"].items():
        state = "[REVIEWED]" if qinfo["reviewed"] else "[PENDING ]"
        targets = f"targets: {qinfo['target_evidence_count']}" if qinfo["reviewed"] else "targets: null"
        lines.append(f"  {state} {qid} ({qinfo['query_type']:20}) - {targets} | {qinfo['ticket_title']}")

    lines.append("=" * 68)
    return "\n".join(lines)


def main() -> None:
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    status = get_holdout_review_status(workspace_root)
    print(format_holdout_status_block(status))


if __name__ == "__main__":
    main()
