# AW-08 C01 Final Targeted Closure — Execution Log

Executed from repository root `C:\CT502H\thesis-cti` on `2026-12-02` (UTC `2026-12-02T03:38Z`–`03:39Z`), exit code `0`.

## 1. Evidence Extraction (`extract_evidence.py`, includes live TS/Python Gate parity)

Command:
```powershell
.venv\Scripts\python.exe docs/frontend/aw08_research_dashboard_design/acceptance_hardening/extract_evidence.py
```

Raw output:
```json
{
  "status": "EXTRACTION_COMPLETE",
  "db_invariant": {
    "path": "data/app.db",
    "expected_sha256": "a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5",
    "observed_sha256": "a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5",
    "observed_size_bytes": 1445888,
    "verification_status": "VERIFIED_MATCH"
  },
  "ground_truth_gate_parity": {
    "parity_status": "PARITY_VERIFIED_WITH_CANONICAL_TS",
    "fixtures_tested": 12,
    "fixtures_passed": 12,
    "checked_at": "2026-12-02T03:38:47.160103+00:00"
  },
  "cohort_reconciliation_app44b": {
    "paired_cases_reported": 10,
    "paired_runs_reported": 20,
    "matched_pair_run_ids_in_snapshot": 20,
    "completed_pair_runs_in_snapshot": 14,
    "failed_pair_runs_in_snapshot": 6,
    "preexisting_baseline_runs_in_snapshot": 54,
    "total_snapshot_runs": 74,
    "architecture_filtered_snapshot_runs": 71,
    "cohort_resolution_status": "RECONCILED_EXACT_COHORT (20 paired runs from kg_paired_ablation_results.json + 54 pre-existing data/app.db baseline runs = 74 total / 71 KG-or-Flat rows)"
  },
  "artifact_manifest_summary": {
    "total_artifacts": 57,
    "status_counts": {
      "VERIFIED_MATCH": 20,
      "FINGERPRINT_COMPUTED": 37
    },
    "expected_manifest_path": "AW08_C01_EXPECTED_ARTIFACT_MANIFEST.json",
    "observed_manifest_path": "AW08_C01_OBSERVED_ARTIFACT_MANIFEST.json"
  },
  "extraction_summary": {
    "total_experiments": 22,
    "total_observations": 269,
    "claim_verification_counts": {
      "RECALCULATION_CONFIRMED": 117,
      "RECORDED_ONLY": 91,
      "NOT_RECORDED": 12,
      "DERIVED_FROM_SOURCE_COUNTS": 48,
      "RECALCULATION_DISCREPANT": 1
    },
    "claim_extraction_counts": {
      "EXTRACTED": 257,
      "NOT_RECORDED": 12
    },
    "unresolved_observation_ids": [
      "CTI-ANNOTATOR-COUNT",
      "ER-ANALYST-COUNT",
      "RET-EMBEDDING-MODEL",
      "KG4A-GRAPH-VERSION-IN-REPORT",
      "GRD-INJECTION-PROCEDURE",
      "STAB-REQUESTED-VS-RUNTIME-MODEL",
      "STAB-CLOUD-PROVIDER-LOGSOURCE-MENTIONS",
      "SMOKE-TOKEN-BUDGET",
      "SMOKE-PROMPT-FINGERPRINTS",
      "SMOKE-RULE-OUTPUT-COMPARISON",
      "APP44B-CLAIMED-RUNS",
      "APP44B-CONTROLLED-MODEL-ID-IN-REPORT",
      "PROSP-UNSEEN-OR-HELDOUT-CLAIM"
    ]
  }
}
```

## 2. Independent Registry Validation (`validate_registry.py`, F01–F05 enforced)

Command:
```powershell
.venv\Scripts\python.exe docs/frontend/aw08_research_dashboard_design/acceptance_hardening/validate_registry.py
```

Raw output:
```json
{
  "contract_valid": true,
  "error_count": 0,
  "errors": [],
  "scientific_discrepancies_preserved": [
    "APP44B-CLAIMED-RUNS"
  ],
  "scientific_not_recorded_preserved": [
    "CTI-ANNOTATOR-COUNT",
    "ER-ANALYST-COUNT",
    "RET-EMBEDDING-MODEL",
    "KG4A-GRAPH-VERSION-IN-REPORT",
    "GRD-INJECTION-PROCEDURE",
    "STAB-REQUESTED-VS-RUNTIME-MODEL",
    "STAB-CLOUD-PROVIDER-LOGSOURCE-MENTIONS",
    "SMOKE-TOKEN-BUDGET",
    "SMOKE-PROMPT-FINGERPRINTS",
    "SMOKE-RULE-OUTPUT-COMPARISON",
    "APP44B-CONTROLLED-MODEL-ID-IN-REPORT",
    "PROSP-UNSEEN-OR-HELDOUT-CLAIM"
  ],
  "warning_count": 13,
  "warnings": [
    "SCIENTIFIC_DISCREPANCY_PRESERVED[APP44B-CLAIMED-RUNS]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[CTI-ANNOTATOR-COUNT]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[ER-ANALYST-COUNT]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[RET-EMBEDDING-MODEL]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[KG4A-GRAPH-VERSION-IN-REPORT]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[GRD-INJECTION-PROCEDURE]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[STAB-REQUESTED-VS-RUNTIME-MODEL]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[STAB-CLOUD-PROVIDER-LOGSOURCE-MENTIONS]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[SMOKE-TOKEN-BUDGET]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[SMOKE-PROMPT-FINGERPRINTS]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[SMOKE-RULE-OUTPUT-COMPARISON]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[APP44B-CONTROLLED-MODEL-ID-IN-REPORT]",
    "SCIENTIFIC_NOT_RECORDED_PRESERVED[PROSP-UNSEEN-OR-HELDOUT-CLAIM]"
  ],
  "experiments_checked": 22,
  "observations_checked": 269
}
```

## 3. Adversarial & Contract Test Suite (`pytest`, B01–B08 + F01–F05)

Command:
```powershell
.venv\Scripts\python.exe -m pytest docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py -v
```

Raw output:
```text
============================= test session starts =============================
platform win32 -- Python 3.11.9, pytest-9.1.1, pluggy-1.6.0 -- C:\CT502H\thesis-cti\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: C:\CT502H\thesis-cti
configfile: pytest.ini
plugins: anyio-4.15.1
collecting ... collected 22 items

docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_live_repository_pipeline_valid PASSED [  4%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b01_rejects_coordinated_tampering_consistent_internally PASSED [  9%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b01_rejects_locator_and_aggregation_rewrites PASSED [ 13%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b02_zero_fabrication_on_missing_and_invalid_recalc PASSED [ 18%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b02_absent_cannot_mask_zero_and_missing_source_rejected PASSED [ 22%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b03_app44b_cohort_reconciliation_verified_and_tamper_rejected PASSED [ 27%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b04_rejects_preregistered_and_unverified_runtime_model PASSED [ 31%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b04_evidence_reconstruction_separated_from_experimental_repro PASSED [ 36%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b05_live_typescript_canonical_gate_parity_all_fixtures PASSED [ 40%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b05_rejects_tampered_gate_parity_status PASSED [ 45%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b06_rejects_ownership_tampering_and_preserves_ticket_discrepancies PASSED [ 50%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b06_namespace_conflict_detector PASSED [ 54%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b07_detects_missing_duplicate_and_stale_fingerprint_computed_entries PASSED [ 59%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b07_path_traversal_and_db_sha_invariant PASSED [ 63%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b08_source_decimal_precision_tolerance PASSED [ 68%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_b08_enforces_hard_metric_bounds_and_na_exclusion PASSED [ 72%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_f01_rejects_coordinated_metadata_tampering_unchanged_values PASSED [ 77%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_f01_rejects_signed_delta_and_range_tampering PASSED [ 81%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_f02_rejects_cohort_membership_and_status_swaps_preserving_counts PASSED [ 86%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_f03_rejects_experiment_metadata_promotion_and_unsupported_model PASSED [ 90%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_f04_rejects_coordinated_db_evaluation_replay_and_gate_tampering PASSED [ 95%]
docs/frontend/aw08_research_dashboard_design/acceptance_hardening/test_acceptance_hardening.py::test_f05_requires_manifests_and_blocks_computed_fingerprint_promotion PASSED [100%]

============================= 22 passed in 16.09s =============================
```
