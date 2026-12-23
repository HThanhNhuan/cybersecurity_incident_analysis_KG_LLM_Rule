"""AW09-WP03-A-GT — Human Adjudication Pack & Isolation Verification Tests."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GT_DIR = ROOT / "evaluation_only/wp03_a_gt_human_adjudication"
R1_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/a_r1_dataset_integrity_and_campaign_freeze"


def test_gt_drafts_complete_and_pending_human_review():
    drafts_p = GT_DIR / "WP03_GT_CASE_LEVEL_ANNOTATION_DRAFTS.json"
    assert drafts_p.exists()
    data = json.loads(drafts_p.read_text(encoding="utf-8"))
    assert data["all_status"] == "DRAFT_PENDING_HUMAN_REVIEW"
    assert data["total_cases"] == 16
    for c in data["cases"]:
        assert c["ground_truth_verification_status"] == "DRAFT_PENDING_HUMAN_REVIEW"
        assert c["human_decision"] is None
        assert len(c["authentic_source"]["raw_content"]) > 50
        assert c["predicate_and_condition_reference"]["replay_ground_truth_status"] == "NOT_EVALUATED"


def test_gt_independence_and_request_leakage_reconciliation():
    prov = json.loads((GT_DIR / "WP03_GT_SOURCE_PROVENANCE_MANIFEST.json").read_text(encoding="utf-8"))
    no_exp = [c for c in prov["cases"] if c["proposed_partition"] == "NO_PRIOR_EXPOSURE_FOUND_IN_AUDITED_SCOPE"]
    retro = [c for c in prov["cases"] if c["proposed_partition"] == "RETROSPECTIVE_REEVALUATION_ELIGIBLE"]
    assert len(no_exp) == 5
    assert len(retro) == 11
    assert all(c["prior_generation_runs_in_db"] == 0 and len(c["prior_repo_file_hits"]) == 0 for c in no_exp)

    reconcil = json.loads((GT_DIR / "WP03_GT_REQUEST_AND_LEAKAGE_RECONCILIATION.json").read_text(encoding="utf-8"))
    assert reconcil["total_requests_audited"] == 32
    assert reconcil["all_bodies_verified_in_prompt"] is True
    assert reconcil["all_zero_leakage"] is True
    assert reconcil["all_dispatched_false"] is True
    assert (R1_DIR / "AW09_WP03_A_R1_DATASET_INTEGRITY_AND_CAMPAIGN_FREEZE_REVIEW.zip").exists()
