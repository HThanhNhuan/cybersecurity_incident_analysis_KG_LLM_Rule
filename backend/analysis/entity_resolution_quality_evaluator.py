"""Official Quality Metrics Evaluator for Entity Resolution Manual Adjudication.

Calculates adjudication metrics once all 50 stratified review decisions are complete:
- Deterministic merge precision
- Strong semantic merge precision
- Combined auto-merge precision
- Candidate usefulness rate and should_merge rate
- Semantic relationship distribution
- Unresolved correctness rate and missed match rate
- Provenance preservation rate (excluding not_applicable)

Strict scientific terminology enforced:
- "manual review precision on the stratified entity-resolution evaluation set"
- "candidate usefulness on the stratified candidate review set"
- Explicitly states that corpus-wide recall remains unavailable.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def compute_sha256(filepath: str) -> str:
    with open(filepath, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def evaluate_adjudication_metrics(annotated_doc: Dict[str, Any], sample_file_path: Optional[str] = None) -> Dict[str, Any]:
    """Calculate quality metrics on fully reviewed adjudication dataset.

    Raises ValueError if annotation is incomplete or file integrity is compromised.
    """
    samples = annotated_doc.get("samples", [])
    total_samples = len(samples)

    if total_samples != 50:
        raise ValueError(f"Expected 50 review samples, found {total_samples}.")

    # 1. Completion Check: Refuse incomplete annotations
    unreviewed = [s["sample_id"] for s in samples if s.get("manual_review") is None]
    if unreviewed:
        raise ValueError(
            f"Annotation is incomplete ({len(unreviewed)} / {total_samples} samples unreviewed). "
            f"Evaluator refuses to compute metrics until all samples are reviewed. "
            f"Unreviewed samples: {', '.join(unreviewed[:5])}{'...' if len(unreviewed) > 5 else ''}"
        )

    # 2. SHA-256 Integrity Verification
    if sample_file_path and os.path.exists(sample_file_path):
        actual_sha = compute_sha256(sample_file_path)
        recorded_sha = annotated_doc.get("metadata", {}).get("original_sample_sha256")
        if recorded_sha and actual_sha != recorded_sha:
            raise ValueError(
                f"Original sample SHA-256 mismatch! "
                f"Recorded: {recorded_sha}, Actual: {actual_sha}. Sample file was tampered with!"
            )

    # 3. Categorize by resolution strength
    det_samples = [s for s in samples if s.get("resolution_strength") == "DETERMINISTIC"]
    strong_samples = [s for s in samples if s.get("resolution_strength") == "STRONG"]
    cand_samples = [s for s in samples if s.get("resolution_strength") == "CANDIDATE"]
    unres_samples = [s for s in samples if s.get("resolution_strength") == "NONE"]

    # A. DETERMINISTIC MERGE PRECISION
    det_correct = sum(1 for s in det_samples if s["manual_review"].get("merge_should_happen") is True)
    det_total = len(det_samples)
    det_precision = det_correct / det_total if det_total > 0 else 0.0

    # B. STRONG MERGE PRECISION
    strong_correct = sum(1 for s in strong_samples if s["manual_review"].get("merge_should_happen") is True)
    strong_total = len(strong_samples)
    strong_precision = strong_correct / strong_total if strong_total > 0 else 0.0

    # C. COMBINED AUTO-MERGE PRECISION
    auto_correct = det_correct + strong_correct
    auto_total = det_total + strong_total
    auto_merge_precision = auto_correct / auto_total if auto_total > 0 else 0.0

    # Provenance preservation (strictly excluding not_applicable from denominator)
    auto_samples = det_samples + strong_samples
    prov_applicable = [
        s for s in auto_samples
        if s["manual_review"].get("provenance_preserved") not in ("not_applicable", None)
    ]
    prov_preserved = sum(1 for s in prov_applicable if s["manual_review"].get("provenance_preserved") is True)
    prov_preservation_rate = prov_preserved / len(prov_applicable) if prov_applicable else 1.0

    # Error category distribution in auto-merges
    error_cats = Counter(
        s["manual_review"].get("error_category")
        for s in auto_samples
        if s["manual_review"].get("error_category") is not None
    )

    # D. CANDIDATE USEFULNESS & SHOULD_MERGE
    cand_total = len(cand_samples)
    cand_useful = sum(1 for s in cand_samples if s["manual_review"].get("candidate_useful") is True)
    cand_should_merge = sum(1 for s in cand_samples if s["manual_review"].get("should_merge") is True)
    cand_basis_valid = sum(1 for s in cand_samples if s["manual_review"].get("candidate_basis_valid") is True)

    cand_usefulness_rate = cand_useful / cand_total if cand_total > 0 else 0.0
    cand_should_merge_rate = cand_should_merge / cand_total if cand_total > 0 else 0.0
    cand_basis_valid_rate = cand_basis_valid / cand_total if cand_total > 0 else 0.0

    semantic_relations = dict(Counter(
        s["manual_review"].get("semantic_relation", "unspecified")
        for s in cand_samples
    ))

    # E. UNRESOLVED ENTITY QUALITY
    unres_total = len(unres_samples)
    unres_correct = sum(1 for s in unres_samples if s["manual_review"].get("correctly_unresolved") is True)
    unres_known_match = sum(1 for s in unres_samples if s["manual_review"].get("known_match_exists") is True)

    correct_unresolved_rate = unres_correct / unres_total if unres_total > 0 else 0.0
    missed_match_rate = unres_known_match / unres_total if unres_total > 0 else 0.0

    miss_reasons = dict(Counter(
        s["manual_review"].get("miss_reason", "unspecified")
        for s in unres_samples
    ))

    return {
        "metadata": {
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
            "milestone": "ENTITY_RESOLUTION_MANUAL_ADJUDICATION",
            "sample_size": total_samples,
            "evaluation_scope": "manual review precision on the stratified entity-resolution evaluation set",
            "candidate_scope": "candidate usefulness on the stratified candidate review set",
            "recall_limitation_disclaimer": (
                "Entity-resolution recall over the entire corpus remains unavailable "
                "unless a complete ground-truth entity linkage set is constructed."
            ),
        },
        "deterministic_merges": {
            "reviewed_count": det_total,
            "correct_merge_count": det_correct,
            "merge_precision": round(det_precision, 4),
        },
        "strong_merges": {
            "reviewed_count": strong_total,
            "correct_merge_count": strong_correct,
            "merge_precision": round(strong_precision, 4),
        },
        "combined_auto_merges": {
            "reviewed_count": auto_total,
            "correct_merge_count": auto_correct,
            "auto_merge_precision": round(auto_merge_precision, 4),
            "provenance_preservation": {
                "applicable_count": len(prov_applicable),
                "preserved_count": prov_preserved,
                "preservation_rate": round(prov_preservation_rate, 4),
            },
            "error_category_distribution": dict(error_cats),
        },
        "candidate_relations": {
            "reviewed_count": cand_total,
            "candidate_useful_count": cand_useful,
            "candidate_usefulness_rate": round(cand_usefulness_rate, 4),
            "should_merge_count": cand_should_merge,
            "candidate_should_merge_rate": round(cand_should_merge_rate, 4),
            "candidate_basis_valid_rate": round(cand_basis_valid_rate, 4),
            "semantic_relation_distribution": semantic_relations,
        },
        "unresolved_entities": {
            "reviewed_count": unres_total,
            "correctly_unresolved_count": unres_correct,
            "correct_unresolved_rate": round(correct_unresolved_rate, 4),
            "known_match_exists_count": unres_known_match,
            "missed_match_rate": round(missed_match_rate, 4),
            "miss_reason_distribution": miss_reasons,
        },
    }


def run_evaluation() -> None:
    """Execute evaluator from CLI."""
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    outputs_dir = os.path.join(workspace_root, "outputs")
    sample_file = os.path.join(outputs_dir, "entity_resolution_review_sample.json")
    annotated_file = os.path.join(outputs_dir, "entity_resolution_review_annotated.json")

    print("=" * 80)
    print("ENTITY RESOLUTION ADJUDICATION QUALITY EVALUATOR")
    print("=" * 80)

    if not os.path.exists(annotated_file):
        print(f"[ERROR] Annotated file does not exist: {annotated_file}")
        print("Please complete manual adjudication first using:")
        print("  python backend/analysis/entity_resolution_manual_review.py")
        sys.exit(1)

    with open(annotated_file, "r", encoding="utf-8") as f:
        annotated_doc = json.load(f)

    try:
        results = evaluate_adjudication_metrics(annotated_doc, sample_file)
    except ValueError as e:
        print(f"[REFUSED] {e}")
        sys.exit(1)

    # If successfully evaluated (all 50 completed)
    print("\nAdjudication Results Successfully Evaluated:")
    print(json.dumps(results, indent=2))

    eval_out_path = os.path.join(outputs_dir, "entity_resolution_adjudication_metrics.json")
    with open(eval_out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"\n[+] Written results to {eval_out_path}")


if __name__ == "__main__":
    run_evaluation()

