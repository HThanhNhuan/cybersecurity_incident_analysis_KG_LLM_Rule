"""AW09-WP02A.4-B2 — Offline Deterministic Revision & Downstream Verification Tests."""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNNER_PATH = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_v3_offline_revision/run_v3_offline_revision.py"
)


def _load_runner():
    spec = importlib.util.spec_from_file_location("run_v3_offline_revision", RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def test_01_historical_source_integrity_and_protected_manifest() -> None:
    runner = _load_runner()
    hist = runner._verify_ten_historical_files()
    assert hist["ok"] is True
    assert hist["matched"] == 10
    assert hist["total"] == 10
    pm = runner._load_r2_helpers()._verify_protected_manifest()
    assert pm["ok"] is True
    assert f"{pm['matched']}/{pm['total']}" == "911/911"


def test_02_to_10_offline_revision_pipeline_reconstruction_validation_and_downstream(tmp_path: Path) -> None:
    runner = _load_runner()
    res = runner.run_offline_revision_pipeline(staging_db_dir=tmp_path / "rev_stage", write_deliverables=False)

    # 2. Exact original draft reconstruction
    assert res["original_draft_sha256"] == "68a1182ba1db50f7b795a2477217e4c8b5ea29aafc000603fff4993a128dc62c"
    assert res["source_lineage"]["generation_run_id"] == "29280990-997a-4756-85dd-c22045df030b"

    # 3. Original semantic rejection reproduction
    base = res["baseline_revalidation"]
    assert base["matches_historical_status"] is True
    assert base["matches_historical_messages"] is True
    assert base["revalidated_status"] == "NEEDS_REVISION"
    assert base["constraints_c1_to_c10"]["C7"]["constraint_id"] == "C7_ATTACK_STIX_AUTHORITY"
    assert base["constraints_c1_to_c10"]["C7"]["status"] == "FAIL"
    assert base["constraints_c1_to_c10"]["C7"]["failure_type"] == "UNSUPPORTED_ID"

    # 4 & 5. R1 revision execution & original draft immutability
    rev = res["revision_summary"]
    assert rev["policy"] == "R1_SINGLE_REVISION"
    assert rev["attempt_count"] == 1
    assert rev["final_verified"] is True
    assert res["revised_draft_sha256"] != res["original_draft_sha256"]
    assert res["structural_diff"]["changed_field_count"] == 1
    assert res["structural_diff"]["changes"][0]["field"] == "attack_techniques"
    assert res["structural_diff"]["changes"][0]["after"] == []

    # 6. Grounded detection predicate preservation
    assert all(res["preserved_invariants"].values())

    # 7. Full semantic re-validation
    post = res["post_revision_validation"]
    assert post["validation_status"] == "VERIFIED"
    assert post["validated_confidence"] == 1.0
    assert post["validation_messages"] == []
    assert all(c["status"] == "PASS" for c in post["constraints_c1_to_c10"].values())

    # 8 & 9. Compilation gating & actual downstream result (fails honestly on UNKNOWN_CONDITION_IDENTIFIER)
    ds = res["downstream"]
    assert ds["semantic_validation_status"] == "VERIFIED"
    assert ds["compilation_status"] == "FAILED"
    assert any("UNKNOWN_CONDITION_IDENTIFIER" in issue for issue in ds["compilation_issues"])
    assert ds["rule_conformance_status"] == "SKIPPED_NOT_VERIFIED"
    assert ds["splunk_translation_status"] == "SKIPPED_NOT_VERIFIED"
    assert res["stop_gate"] == "AW09_WP02A4_B2_V3_OFFLINE_REVISION_NOT_VERIFIED"

    # 10. Zero external calls, no scientific cohort promotion, and integrity intact
    assert res["evidence_scope"] == "INTEGRATION_DIAGNOSTIC_ONLY"
    assert res["execution_mode"] == "OFFLINE_DETERMINISTIC_REVISION_OF_EXTERNAL_DRAFT"
    assert res["source_external_execution_verified"] is True
    assert res["additional_external_llm_calls"] == 0
    assert res["additional_llm_repair_attempts"] == 0
    assert res["scientific_cohort_eligible"] is False
    assert res["protected_manifest_ok"] is True
    assert res["historical_evidence_ok"] is True
