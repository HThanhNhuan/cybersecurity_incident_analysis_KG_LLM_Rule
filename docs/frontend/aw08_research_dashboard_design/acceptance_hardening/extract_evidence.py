"""
AW-08 C01 ACCEPTANCE HARDENING -- Executable Read-Only Evidence Extractor.

Hardened against reviewers' blockers B01-B08:
  * Zero missing-data fabrication (no `else 0` or default `1` on unavailable counts)
  * Source-precision decimal extraction (Decimal lexeme scale, never float repr)
  * Authoritative Case 01-03 rule version bindings (no `ORDER BY version ASC LIMIT 1`)
  * Full APP-4.4B cohort reconciliation (54 baseline + 20 paired = 74 / 71 rows)
  * Source-backed provider/model provenance (requested vs summary vs runtime vs controlled)
  * Canonical TypeScript vs Python Ground-Truth Gate parity execution
  * Read-only SQLite URI access (`?mode=ro&immutable=1` + `PRAGMA query_only=ON`)
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path
from typing import Any

from evidence_lib import (
    REPO_ROOT,
    LocatorError,
    UnsafePathError,
    _sqlite_ro,
    derive_display,
    evaluate_gate,
    evaluate_gate_full,
    is_count,
    is_finite_number,
    locator_string,
    recalc_ratio,
    resolve_locator,
    resolve_locator_with_precision,
    resolve_safe,
    run_canonical_ts_gate_batch,
    utc_now,
    values_agree,
    verify_artifact,
)
from extraction_specs import APP_DB, A44B_DB, A44B_JSON, CASES, R5_EV, SPECS, artifact_paths

PATCH_DIR = Path(__file__).resolve().parent
DEFAULT_EXPECTED_MANIFEST = PATCH_DIR / "AW08_C01_EXPECTED_ARTIFACT_MANIFEST.json"

# Authoritative Case 01-03 rule version bindings established by AW-07 production
# contract tests (`tests/unit/test_aw07_production_contract.py`) & `outputs/rule_evaluation/summary.json`.
# Never determined by SQL `ORDER BY version ASC LIMIT 1`.
AUTHORITATIVE_CASE_RULE_BINDINGS: dict[str, dict[str, Any]] = {
    "case_01_powershell_encoded": {
        "db_rule_id": "6cb694b7-535c-5461-a920-b51bdeebd822",
        "logical_rule_id": "LR-WIN-PS-001",
        "version": 1,
        "yaml_uuid": "7483f79b-58bf-55aa-9326-b278000d43d9",
        "ticket_id": "TICKET-LLM-001",
        "manifest_ticket_id": "TICKET-LLM-001",
        "technique_id": "T1059.001",
        "expected_eval_ids": [
            "21873974-08e1-411d-83db-909fbdc22606",
            "3e73d020-95e1-41db-82ef-e93c253fa409",
            "a40498ee-deb8-59f0-b159-da8f1495ee9e",
        ],
        "expected_replay_ids": [
            "e1d9ce7a-4c2d-4c70-a93f-f1be64ca167b",
            "eaf6c135-e68e-5683-a463-cf29b5adc91c",
        ],
        "expected_benchmark_event_count": 6,
    },
    "case_02_scheduled_task": {
        "db_rule_id": "86978a21-bc70-5f69-9558-fb74db23993e",
        "logical_rule_id": "LR-WIN-SCHTASKS-002",
        "version": 1,
        "yaml_uuid": "e6eabe28-81a5-5597-b51c-cc81142b3172",
        "ticket_id": "TICKET-ST2-002",
        "manifest_ticket_id": "TICKET-LLM-002",
        "technique_id": "T1053.005",
        "expected_eval_ids": ["9324a863-dfa3-5bbb-97fd-7974d27d6daa"],
        "expected_replay_ids": [
            "09c0ec4c-b493-4ee3-84d4-f48920dc6ad3",
            "90879de0-0fe5-5834-b2e8-439c500644d8",
        ],
        "expected_benchmark_event_count": 5,
    },
    "case_03_c2_network_connection": {
        "db_rule_id": "640bd46d-e4c3-539e-8534-b9b511db43e2",
        "logical_rule_id": "LR-NET-C2-003",
        "version": 1,
        "yaml_uuid": "f8e70299-37c4-51c7-b2bd-706858d449f4",
        "ticket_id": "TICKET-DS-003",
        "manifest_ticket_id": "TICKET-LLM-003",
        "technique_id": "T1071.001",
        "expected_eval_ids": ["d9c81e92-28f6-5b1a-b459-0a9969b0325b"],
        "expected_replay_ids": [
            "3e1f545d-7fad-515a-88d9-47617d02ceba",
            "9289a53b-0204-4583-937f-378074160e3f",
        ],
        "expected_benchmark_event_count": 4,
    },
}


# Audited scientific metadata policies (static policy & structural categories only;
# runtime/model/provider assertions must match extracted observations).
EXPERIMENT_METADATA: dict[str, dict[str, Any]] = {
    "EXP-CTI-01": {
        "historical_id": "EXP-01",
        "title": "CTI Extraction Recall & Observable Extraction Benchmark",
        "experiment_type": "CONTROLLED_BENCHMARK",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "AVAILABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "RETROSPECTIVE_ARTIFACT_SUMMARY (no external preregistration record)",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "CTIExhaustiveEvaluator",
        "model_obs_id": None,
    },
    "EXP-ER-01": {
        "historical_id": "EXP-02",
        "title": "Entity Resolution Precision & Provenance Adjudication",
        "experiment_type": "CONTROLLED_BENCHMARK",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "PARTIAL",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "RETROSPECTIVE_ARTIFACT_SUMMARY (corpus ER recall stated unavailable by source)",
        "provider_status": "UNKNOWN",
        "controlled_id": None,
        "model_obs_id": None,
    },
    "EXP-RET-01": {
        "historical_id": "EXP-03",
        "title": "Hybrid Retrieval Fusion Comparison (Ablations A-F)",
        "experiment_type": "CONTROLLED_BENCHMARK",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "AVAILABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "RETROSPECTIVE_ARTIFACT_SUMMARY (10-query diagnostic holdout)",
        "provider_status": "UNKNOWN",
        "controlled_id": "RetrievalHoldoutEvaluator",
        "model_obs_id": "RET-EMBEDDING-MODEL",
    },
    "EXP-KG-CONSTRUCT": {
        "historical_id": "KG-3.3/KG-1.0",
        "title": "Knowledge Graph Construction & Post-Isolation Topology Audit",
        "experiment_type": "CONTROLLED_BENCHMARK",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "ARCHITECTURAL_TOPOLOGY_AUDIT",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "RuntimeKnowledgeGraph",
        "model_obs_id": None,
    },
    "EXP-KG-4A": {
        "historical_id": "KG-4A",
        "title": "Adaptive Tier-1 Graph Expansion & Joint Candidate Reranking",
        "experiment_type": "CONTROLLED_BENCHMARK",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "AVAILABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "SOURCE_DOCUMENTED_IN_KG4A_REPORT",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "JointCandidateReranker",
        "model_obs_id": None,
    },
    "EXP-KG-4B": {
        "historical_id": "KG-4B",
        "title": "KG Staged Comparative Evaluation & Tier-2 Strong Paths Expansion",
        "experiment_type": "CONTROLLED_BENCHMARK",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "AVAILABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "SOURCE_DOCUMENTED_IN_KG4B_REPORT",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "StrongPathExpansionEvaluator",
        "model_obs_id": None,
    },
    "EXP-EF-01": {
        "historical_id": "EF-1.1",
        "title": "Multi-Source Evidence Fusion Score Audit",
        "experiment_type": "CONTROLLED_BENCHMARK",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "SCORING_WEIGHT_AUDIT",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "EvidenceFusionService",
        "model_obs_id": None,
    },
    "EXP-LLM-1": {
        "historical_id": "LLM-1/EXP-05",
        "title": "Controlled Grounding Quality Verification Report",
        "experiment_type": "SYNTHETIC_CONTROL",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "VALIDATOR_CONTROL_GATE_VERIFICATION (not valid for live LLM claims)",
        "provider_status": "CONTROLLED_PROVIDER_RECORDED",
        "controlled_id": "CONTROLLED_TEST_PROVIDER",
        "model_obs_id": "GRD-MODEL-IDENTIFIER",
    },
    "EXP-LLM-12A": {
        "historical_id": "LLM-1.2A",
        "title": "OpenAI Responses API Integration & Pre-Live Dry-Run Smoke",
        "experiment_type": "LIVE_PROVIDER_PILOT",
        "execution_lifecycle": "INCOMPLETE_EXECUTION",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "NOT_APPLICABLE",
        "reproducibility_status": "NOT_REPRODUCIBLE_EXTERNAL_PROVIDER",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "EXTERNAL_PROVIDER_NON_DETERMINISTIC",
        "hypothesis_provenance": "INTEGRATION_CONTRACT_REPORT (0 live yields; 1 param validation error)",
        "provider_status": "UNKNOWN",
        "controlled_id": "OpenAIResponsesProvider",
        "model_obs_id": None,
    },
    "EXP-LLM-12B": {
        "historical_id": "LLM-1.2B",
        "title": "Live Grounding Contract Hardening Pilot",
        "experiment_type": "LIVE_PROVIDER_PILOT",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "NOT_REPRODUCIBLE_EXTERNAL_PROVIDER",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "EXTERNAL_PROVIDER_NON_DETERMINISTIC",
        "hypothesis_provenance": "REPAIR_AND_GROUNDING_HARDENING_PILOT",
        "provider_status": "SUMMARY_ONLY_RUNTIME_UNVERIFIED",
        "controlled_id": "OpenAIResponsesProvider",
        "model_obs_id": "LLM12B-RECORDED-MODEL",
    },
    "EXP-STAB-01": {
        "historical_id": "EXP-06",
        "title": "Live Gemini Generation Stability Pilot (3 Tickets x 5 Runs)",
        "experiment_type": "LIVE_PROVIDER_PILOT",
        "execution_lifecycle": "INCOMPLETE_EXECUTION",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "NOT_REPRODUCIBLE_EXTERNAL_PROVIDER",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "EXTERNAL_PROVIDER_NON_DETERMINISTIC",
        "hypothesis_provenance": "STABILITY_MEASUREMENT_UNDER_FIXED_CONTEXT",
        "provider_status": "SUMMARY_ONLY_RUNTIME_UNVERIFIED",
        "controlled_id": "GeminiProvider",
        "model_obs_id": "STAB-MODEL-IDENTIFIER",
    },
    "EXP-RULE-5": {
        "historical_id": "RULE-5/EXP-07",
        "title": "RULE-5 Controlled Detection Benchmark & Canonical Case Ownership",
        "experiment_type": "CONTROLLED_BENCHMARK",
        "execution_lifecycle": "PARTIALLY_EVALUATED",
        "ground_truth_availability": "PARTIAL",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "DIAGNOSTIC_PARTIAL_EVALUATION (leakage_status=UNRESOLVED; empirical MDE unlabeled)",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "pySigma / PredicateEvaluator",
        "model_obs_id": None,
    },
    "EXP-ROB-01": {
        "historical_id": "EXP-08",
        "title": "Behavioral Telemetry Robustness Evaluation (Case 01 PowerShell)",
        "experiment_type": "CONTROLLED_BENCHMARK",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "AVAILABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "SYNTACTIC_CLI_VARIANT_ROBUSTNESS_PROBE",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "BehavioralRobustnessEvaluator",
        "model_obs_id": None,
    },
    "EXP-ABL-SMOKE": {
        "historical_id": "EXP-09",
        "title": "Hardened Offline No-KG Smoke Ablation Harness Verification",
        "experiment_type": "SYNTHETIC_CONTROL",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "NOT_APPLICABLE",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "HARNESS_SMOKE_TEST (0 triples serialized in A0 & A1 -> zero treatment contrast)",
        "provider_status": "CONTROLLED_PROVIDER_RECORDED",
        "controlled_id": "ControlledOfflineMockProvider",
        "model_obs_id": None,
    },
    "EXP-APP44B": {
        "historical_id": "APP-4.4B",
        "title": "Paired Knowledge Graph Ablation Baseline (10 Pairs, Controlled Provider)",
        "experiment_type": "SYNTHETIC_CONTROL",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "PARTIAL",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "PARTIAL_RECONSTRUCTION",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "PAIRED_ABLATION_UNDER_CONTROLLED_PROVIDER (predicate-insensitive to non-first evidence)",
        "provider_status": "CONTROLLED_PROVIDER_RECORDED",
        "controlled_id_obs": "APP44B-RECORDED-PROVIDER-CLASS",
        "model_obs_id": "APP44B-RECORDED-MODEL-IDENTIFIER",
    },
    "EXP-APP44C-SUP": {
        "historical_id": "APP-4.4C-SUP",
        "title": "Supplemental Revision Policy & Grounding Suites (V1-V3)",
        "experiment_type": "SYNTHETIC_CONTROL",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "SYNTHETIC_DETERMINISTIC_REPAIR_CORPUS (R0/R1/R2 policy comparison)",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "DeterministicRepairEngine",
        "model_obs_id": None,
    },
    "EXP-APP44D": {
        "historical_id": "APP-4.4D",
        "title": "APP-4.4D Frozen Verification Test Suite (Static Test Definitions & XFAIL)",
        "experiment_type": "AUTOMATED_REGRESSION_SUITE",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "NOT_APPLICABLE",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "FROZEN_REGRESSION_SUITE (documented Boolean-NOT Missing coercion XFAIL)",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "pytest_static_suite",
        "model_obs_id": None,
    },
    "EXP-AW06-WP3": {
        "historical_id": "APP-4.4D/AW06-WP3",
        "title": "AW-06 WP3 Controlled Scientific Verification (EXP-01 through EXP-06)",
        "experiment_type": "SYNTHETIC_CONTROL",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "CONTROLLED_VERIFICATION_SUITE_RESULTS",
        "provider_status": "CONTROLLED_PROVIDER_RECORDED",
        "controlled_id": "ControlledTestLLMProvider",
        "model_obs_id": None,
    },
    "EXP-APP44E-GATE": {
        "historical_id": "APP-4.4E",
        "title": "Canonical AW-07 Ground-Truth Gate Enforcement Predicate",
        "experiment_type": "IMPLEMENTATION_CAPABILITY",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "NOT_APPLICABLE",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "CANONICAL_PRODUCTION_GATE_SPECIFICATION",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "frontend/src/utils/evaluationGate.ts",
        "model_obs_id": None,
    },
    "EXP-AW07-VERIF": {
        "historical_id": "AW-07-VERIF",
        "title": "AW-07 Production Implementation Historical Verification Record",
        "experiment_type": "AUTOMATED_REGRESSION_SUITE",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "NOT_APPLICABLE",
        "reproducibility_status": "EXPERIMENTAL_REPRODUCTION_NOT_RUN",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "APPLICATION_REGRESSION_RECORD (not scientific validation of AW-08)",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "pytest_vitest_cdp_historical_record",
        "model_obs_id": None,
    },
    "EXP-DB-INVARIANT": {
        "historical_id": "AW-07-DB",
        "title": "Authoritative SQLite Database Record Count & Hash Invariants",
        "experiment_type": "IMPLEMENTATION_CAPABILITY",
        "execution_lifecycle": "HISTORICAL_RECORDED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "NOT_APPLICABLE",
        "reproducibility_status": "EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE",
        "evidence_reconstruction_status": "VERIFIED_FROM_HISTORICAL_ARTIFACTS",
        "experimental_reproduction_status": "NOT_EXECUTED_IN_AW08",
        "hypothesis_provenance": "MANDATED_IMMUTABLE_BASELINE_INVARIANT",
        "provider_status": "LOCAL_DETERMINISTIC_ENGINE",
        "controlled_id": "SQLite Read-Only URI",
        "model_obs_id": None,
    },
    "EXP-PROSP-PREFLIGHT": {
        "historical_id": "EXP-PREFLIGHT",
        "title": "Prospective Live Integration & Paired KG Ablation Protocol (Deferred)",
        "experiment_type": "PROSPECTIVE_PROTOCOL",
        "execution_lifecycle": "DEFERRED",
        "ground_truth_availability": "NOT_APPLICABLE",
        "metric_eligibility": "NOT_APPLICABLE",
        "reproducibility_status": "PROTOCOL_ONLY_NOT_RUN",
        "evidence_reconstruction_status": "PROTOCOL_ONLY",
        "experimental_reproduction_status": "NOT_RUN_DEFERRED",
        "hypothesis_provenance": "SOURCE_DOCUMENTED_PROSPECTIVE_PROTOCOL (EXP-PROSP-01 & EXP-PROSP-02, F1-F8 deferred)",
        "provider_status": "UNKNOWN",
        "controlled_id": None,
        "model_obs_id": None,
    },
}


# Shared synthetic fixtures for B05 Gate Parity (covers all 8 required dimensions)
GATE_PARITY_FIXTURES: list[dict[str, Any]] = [
    {"name": "null_eval", "evaluation": None, "independent_total": None},
    {"name": "missing_gt", "evaluation": {"ground_truth_status": "GROUND_TRUTH_UNAVAILABLE", "evaluation_status": "GROUND_TRUTH_UNAVAILABLE"}, "independent_total": None},
    {"name": "partial_eval", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "PARTIALLY_EVALUATED", "benchmark_type": "CONTROLLED", "leakage_status": "UNRESOLVED", "tp": 3, "fp": 0, "tn": 3, "fn": 0}, "independent_total": 6},
    {"name": "missing_counts", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "EVALUATED", "benchmark_type": "CONTROLLED", "leakage_status": "CLEAN", "tp": 3, "fp": None, "tn": 3, "fn": 0}, "independent_total": None},
    {"name": "negative_count", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "EVALUATED", "benchmark_type": "CONTROLLED", "leakage_status": "CLEAN", "tp": 3, "fp": -1, "tn": 3, "fn": 0}, "independent_total": None},
    {"name": "conflicting_total", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "EVALUATED", "benchmark_type": "CONTROLLED", "leakage_status": "CLEAN", "tp": 3, "fp": 0, "tn": 3, "fn": 0}, "independent_total": 5},
    {"name": "malformed_total", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "EVALUATED", "benchmark_type": "CONTROLLED", "leakage_status": "CLEAN", "tp": 3, "fp": 0, "tn": 3, "fn": 0}, "independent_total": "six"},
    {"name": "missing_benchmark", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "EVALUATED", "benchmark_type": "", "leakage_status": "CLEAN", "tp": 3, "fp": 0, "tn": 3, "fn": 0}, "independent_total": 6},
    {"name": "missing_leakage", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "EVALUATED", "benchmark_type": "CONTROLLED", "leakage_status": None, "tp": 3, "fp": 0, "tn": 3, "fn": 0}, "independent_total": 6},
    {"name": "zero_prec_denom", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "EVALUATED", "benchmark_type": "CONTROLLED", "leakage_status": "CLEAN", "tp": 0, "fp": 0, "tn": 5, "fn": 1}, "independent_total": 6},
    {"name": "zero_fpr_denom", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "EVALUATED", "benchmark_type": "CONTROLLED", "leakage_status": "CLEAN", "tp": 4, "fp": 0, "tn": 0, "fn": 1}, "independent_total": 5},
    {"name": "valid_eligible_with_discrepancy", "evaluation": {"ground_truth_status": "AVAILABLE", "evaluation_status": "EVALUATED", "benchmark_type": "CONTROLLED", "leakage_status": "CLEAN", "tp": 3, "fp": 1, "tn": 4, "fn": 0, "precision": 0.50}, "independent_total": 8},
]


def load_expected_manifest(path: Path) -> dict[str, dict]:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8")).get("expected_artifacts", {})


def verify_all_artifacts(paths: list[str], expected_map: dict[str, dict], root: Path) -> dict[str, dict]:
    results = {}
    for p in paths:
        results[p] = verify_artifact(p, expected_map.get(p), root=root)
    if APP_DB not in results:
        results[APP_DB] = verify_artifact(APP_DB, expected_map.get(APP_DB), root=root)
    return results


def _compute_recalculation(
    spec: dict,
    recorded_val: Any,
    source_decimals: int | None,
    root: Path,
    artifact_results: dict[str, dict],
) -> tuple[Any, str, str | None, int | None, int | None, dict[str, Any]]:
    """Return (recalculated_val, status, formula_desc, num, den, extra_fields)."""
    rc = spec.get("recalc")
    extra: dict[str, Any] = {}

    if rc is None:
        if spec.get("probe") and (recorded_val == [] or recorded_val == {}):
            return None, "NOT_RECORDED", "probe yielded no matching fields/text in source", None, None, extra
        if spec.get("expected_value") is not None:
            exp_v = spec["expected_value"]
            if recorded_val == exp_v:
                return exp_v, "RECALCULATION_CONFIRMED", f"matches expected_value ({exp_v})", None, None, extra
            return exp_v, "RECALCULATION_DISCREPANT", f"differs from expected_value ({exp_v})", None, None, extra
        return None, "RECORDED_ONLY", None, None, None, extra

    op = rc["op"]
    if op == "ratio":
        # Resolve each input locator safely; missing/invalid secondary sources NEVER fabricate 0!
        resolved_inputs: dict[str, Any] = {}
        for k, loc in rc["inputs"].items():
            try:
                resolved_inputs[k] = resolve_locator(loc, root)
            except (LocatorError, UnsafePathError) as exc:
                err_st = "SOURCE_UNAVAILABLE" if "SOURCE_UNAVAILABLE" in str(exc) else "LOCATOR_INVALID"
                return None, err_st, f"secondary input {k!r} unavailable ({exc})", None, None, extra

        val, err, err_detail = recalc_ratio(resolved_inputs, rc["num"], rc["den"])
        all_num_ok = all(is_count(resolved_inputs.get(a)) for a, _ in rc["num"])
        all_den_ok = all(is_count(resolved_inputs.get(a)) for a, _ in rc["den"])
        num_val = sum(resolved_inputs[a] * c for a, c in rc["num"]) if all_num_ok else None
        den_val = sum(resolved_inputs[a] * c for a, c in rc["den"]) if all_den_ok else None

        num_expr = " + ".join(f"{c}*{a}" if c != 1 else a for a, c in rc["num"])
        den_expr = " + ".join(f"{c}*{a}" if c != 1 else a for a, c in rc["den"])
        fstr = f"({num_expr}) / ({den_expr}) with {resolved_inputs}"
        if err == "ZERO_DENOMINATOR":
            return None, "ZERO_DENOMINATOR", fstr, num_val, 0, extra
        if err is not None:
            return None, err, f"{fstr} [{err_detail}]", num_val, den_val, extra
        if spec.get("derived_only"):
            return val, "DERIVED_FROM_SOURCE_COUNTS", fstr, num_val, den_val, extra
        if is_finite_number(recorded_val) and values_agree(recorded_val, val, source_decimals=source_decimals):
            return val, "RECALCULATION_CONFIRMED", fstr, num_val, den_val, extra
        return val, "RECALCULATION_DISCREPANT", fstr, num_val, den_val, extra

    if op == "sum_of_locators":
        vals = [resolve_locator(l, root) for l in rc["locators"]]
        if not all(is_count(v) for v in vals):
            return None, "INVALID_VALUE", f"non-count in sum_of_locators: {vals!r}", None, None, extra
        s = sum(vals)
        fstr = "sum(" + ", ".join(str(v) for v in vals) + f") = {s}"
        st = "RECALCULATION_CONFIRMED" if recorded_val == s else "RECALCULATION_DISCREPANT"
        return s, st, fstr, None, None, extra

    if op == "len_of":
        obj = resolve_locator(rc["loc"], root)
        ln = len(obj)
        fstr = f"len({locator_string(rc['loc'])}) = {ln}"
        st = "RECALCULATION_CONFIRMED" if recorded_val == ln else "RECALCULATION_DISCREPANT"
        return ln, st, fstr, None, None, extra

    if op == "mean_of_dict_field":
        d = resolve_locator(rc["dict"], root)
        allowed_na = set(rc.get("allowed_na_tokens", []))
        expected_u = resolve_locator(rc["expected_unit_count_loc"], root) if rc.get("expected_unit_count_loc") else None
        vals = []
        skipped_na = 0
        for entry in d.values():
            cur = entry
            for part in rc["field"].split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
            if is_finite_number(cur):
                vals.append(cur)
            elif cur in allowed_na:
                skipped_na += 1
            elif cur is None:
                return None, "INCOMPLETE", "missing aggregation unit value (silent skipping disallowed)", None, None, extra
            else:
                return None, "INVALID_VALUE", f"non-finite value {cur!r} in dict aggregation", None, None, extra
        extra["contributing_unit_count"] = len(vals) if vals else None
        extra["contributing_unit_name"] = rc.get("unit", "units")
        if expected_u is not None and len(vals) != expected_u:
            return None, "INCOMPLETE", f"applicable units {len(vals)} != source recorded {expected_u}", None, None, extra
        if not vals:
            return None, "ZERO_DENOMINATOR", "no finite unit values", None, None, extra
        m = sum(vals) / len(vals)
        fstr = f"mean over {len(vals)} {extra['contributing_unit_name']} (explicitly excluded NA tokens={skipped_na}) = {m:.6f}"
        st = "RECALCULATION_CONFIRMED" if is_finite_number(recorded_val) and values_agree(recorded_val, m, source_decimals=source_decimals) else "RECALCULATION_DISCREPANT"
        return m, st, fstr, None, None, extra

    if op == "mean_of_list_field":
        lst = resolve_locator(rc["list"], root)
        vals = []
        for entry in lst:
            cur = entry
            for part in rc["field"].split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
            if is_finite_number(cur):
                vals.append(cur)
            elif cur is None:
                return None, "INCOMPLETE", "missing list element value (silent skipping disallowed)", None, None, extra
            else:
                return None, "INVALID_VALUE", f"non-finite value {cur!r} in list aggregation", None, None, extra
        extra["contributing_unit_count"] = len(vals) if vals else None
        extra["contributing_unit_name"] = rc.get("unit", "units")
        if not vals:
            return None, "ZERO_DENOMINATOR", "empty unit list", None, None, extra
        m = sum(vals) / len(vals)
        fstr = f"mean over {len(vals)} {extra['contributing_unit_name']} = {m:.6f}"
        st = "RECALCULATION_CONFIRMED" if is_finite_number(recorded_val) and values_agree(recorded_val, m, source_decimals=source_decimals) else "RECALCULATION_DISCREPANT"
        return m, st, fstr, None, None, extra

    if op == "mean_of_locators":
        vals = [resolve_locator(l, root) for l in rc["locators"]]
        if any(v is None for v in vals):
            return None, "INCOMPLETE", "null element in mean_of_locators", None, None, extra
        if not all(is_finite_number(v) for v in vals):
            return None, "INVALID_VALUE", f"non-finite in mean_of_locators: {vals!r}", None, None, extra
        extra["contributing_unit_count"] = len(vals)
        extra["contributing_unit_name"] = rc.get("unit", "units")
        m = sum(vals) / len(vals)
        fstr = f"mean({vals}) = {m:.6f}"
        st = "RECALCULATION_CONFIRMED" if is_finite_number(recorded_val) and values_agree(recorded_val, m, source_decimals=source_decimals) else "RECALCULATION_DISCREPANT"
        return m, st, fstr, None, None, extra

    if op == "diff":
        a = resolve_locator(rc["a"], root)
        b = resolve_locator(rc["b"], root)
        n_list = resolve_locator(rc["n"], root)
        if not (is_finite_number(a) and is_finite_number(b)):
            return None, "INVALID_VALUE", f"non-finite diff operands: {a!r}, {b!r}", None, None, extra
        extra["contributing_unit_count"] = len(n_list)
        extra["contributing_unit_name"] = rc.get("unit", "units")
        diff_val = a - b
        fstr = f"{a} - {b} = {diff_val:.6f}"
        st = "RECALCULATION_CONFIRMED" if is_finite_number(recorded_val) and values_agree(recorded_val, diff_val, source_decimals=source_decimals) else "RECALCULATION_DISCREPANT"
        return diff_val, st, fstr, None, None, extra

    if op == "diff_int":
        a = resolve_locator(rc["a"], root)
        b = resolve_locator(rc["b"], root)
        if not (is_count(a) and is_count(b)):
            return None, "INVALID_VALUE", f"non-count diff_int operands: {a!r}, {b!r}", None, None, extra
        diff_val = a - b
        fstr = f"{a} - {b} = {diff_val}"
        st = "RECALCULATION_CONFIRMED" if recorded_val == diff_val else "RECALCULATION_DISCREPANT"
        return diff_val, st, fstr, None, None, extra

    if op == "independent":
        val = resolve_locator(rc["loc"], root)
        if isinstance(val, int) and not is_count(val):
            return None, "INVALID_VALUE", f"invalid independent count {val!r}", None, None, extra
        fstr = f"independent({locator_string(rc['loc'])}) = {val}"
        st = "RECALCULATION_CONFIRMED" if recorded_val == val else "RECALCULATION_DISCREPANT"
        return val, st, fstr, None, None, extra

    if op == "independent_distinct":
        vals = resolve_locator(rc["loc"], root)
        fstr = f"distinct({locator_string(rc['loc'])}) = {vals}"
        st = "RECALCULATION_CONFIRMED" if vals == [str(recorded_val)] else "RECALCULATION_DISCREPANT"
        return vals, st, fstr, None, None, extra

    if op == "file_sha256":
        art = artifact_results.get(rc["path"]) or verify_artifact(rc["path"], None, root=root)
        obs = art.get("observed_sha256")
        fstr = f"physical_sha256({rc['path']}) = {obs}"
        st = "RECALCULATION_CONFIRMED" if isinstance(recorded_val, str) and obs and recorded_val.lower() == obs.lower() else "RECALCULATION_DISCREPANT"
        return obs, st, fstr, None, None, extra

    return None, "RECORDED_ONLY", None, None, None, extra


def extract_spec(spec: dict, root: Path, artifact_results: dict[str, dict], gt_gate_by_case: dict[str, dict]) -> dict:
    src = spec["src"]
    path = src["path"]
    art_info = artifact_results.get(path) or verify_artifact(path, None, root=root)
    art_sha = art_info.get("observed_sha256")
    art_status = art_info.get("verification_status", "UNAVAILABLE")

    q_meta = EXPERIMENT_METADATA[spec["qid"]]
    gate_case = spec.get("gate_case")
    if gate_case in gt_gate_by_case:
        elig = "DIAGNOSTIC_ONLY" if not gt_gate_by_case[gate_case]["eligible"] else "OFFICIAL_ELIGIBLE"
    else:
        elig = q_meta["metric_eligibility"]

    notes: list[str] = []
    if gate_case == "ALL":
        notes.append("RULE-5 per-case evaluation_status is PARTIALLY_EVALUATED -> canonical AW-07 Ground-Truth Gate withholds official classification metrics; diagnostic values only.")
    elif gate_case in gt_gate_by_case and not gt_gate_by_case[gate_case]["eligible"]:
        notes.append(f"Canonical AW-07 Gate reason={gt_gate_by_case[gate_case]['reason']} -> diagnostic only.")

    base = {
        "observation_id": spec["id"],
        "qualified_id": spec["qid"],
        "historical_id": spec["hid"],
        "description": spec["desc"],
        "source_artifact_path": path,
        "source_locator": locator_string(src),
        "source_artifact_sha256_observed": art_sha,
        "source_decimals": None,
        "sample_unit": spec["unit"],
        "evaluation_scope": spec["scope"],
        "aggregation_method": spec["agg"],
        "validation_notes": notes,
        "interpretation_boundary": spec.get("boundary") or q_meta["hypothesis_provenance"],
        "value_origin": spec.get("vo", "HISTORICAL_REPORTED"),
        "metric_eligibility": elig,
        "ground_truth_availability": spec.get("gt", q_meta["ground_truth_availability"]),
        "artifact_integrity_status": art_status,
    }
    if spec.get("expected_value") is not None:
        base["expected_value"] = spec["expected_value"]
        base["expected_source"] = spec.get("expected_source")

    try:
        raw_val, src_decimals = resolve_locator_with_precision(src, root=root)
    except (LocatorError, UnsafePathError) as exc:
        err_str = str(exc)
        is_missing = "SOURCE_UNAVAILABLE" in err_str
        ext_st = "SOURCE_UNAVAILABLE" if is_missing else "LOCATOR_INVALID"
        notes.append(err_str)
        obs = {
            **base,
            "metric_kind": "ABSENT",
            "recorded_value": None,
            "recalculated_value": None,
            "recalculation": None,
            "claim_extraction_status": ext_st,
            "claim_verification_status": ext_st,
        }
        obs["formatted_display"] = derive_display(obs)
        return obs

    base["source_decimals"] = src_decimals
    if spec.get("convert") == "int" and isinstance(raw_val, str):
        raw_val = int(raw_val)

    # Probe returning empty list/dict -> ABSENT / NOT_RECORDED
    if spec.get("probe") and (raw_val == [] or raw_val == {}):
        notes.append("Regex/key probe returned zero matches in physical artifact; marked NOT_RECORDED.")
        obs = {
            **base,
            "metric_kind": "ABSENT",
            "recorded_value": None,
            "recalculated_value": None,
            "recalculation": "probe empty",
            "claim_extraction_status": "NOT_RECORDED",
            "claim_verification_status": "NOT_RECORDED",
        }
        obs["formatted_display"] = derive_display(obs)
        return obs

    # Handle primary scalar == None (e.g. historical recorded_value unavailable while secondary ratio exists)
    is_derived_only = bool(spec.get("derived_only") or (spec.get("vo") == "RECALCULATED" and spec.get("recalc") is None and spec.get("expected_value") is None))
    recorded_val = None if is_derived_only else raw_val

    try:
        if spec.get("vo") == "RECALCULATED" and spec.get("recalc") is None and spec.get("expected_value") is None:
            recalc_val = raw_val
            verif_st = "DERIVED_FROM_SOURCE_COUNTS"
            fstr = f"direct source derivation via {locator_string(src)}"
            num_v, den_v, extra = None, None, {}
        else:
            recalc_val, verif_st, fstr, num_v, den_v, extra = _compute_recalculation(
                spec, recorded_val, src_decimals, root, artifact_results
            )
    except (LocatorError, UnsafePathError) as exc:
        notes.append(f"Recalculation locator failed: {exc}")
        recalc_val, verif_st, fstr, num_v, den_v, extra = None, "LOCATOR_INVALID", str(exc), None, None, {}

    if verif_st == "RECALCULATION_DISCREPANT":
        notes.append(f"Discrepancy between source recorded_value={recorded_val!r} and recalculated/independent={recalc_val!r}.")

    kind = spec["kind"]
    # Zero missing-data fabrication: NEVER assign `else 0` or default `1`!
    obs = {
        **base,
        "metric_kind": kind,
        "recorded_value": recorded_val,
        "recalculated_value": recalc_val,
        "recalculation": fstr,
        "claim_extraction_status": "EXTRACTED",
        "claim_verification_status": verif_st,
    }
    if kind == "PROPORTION":
        obs["numerator"] = num_v      # preserves None when unavailable!
        obs["denominator"] = den_v    # preserves None when unavailable, or 0 ONLY when recalculated denominator is genuinely 0!
        if "range_min" in spec:
            obs["range_min"] = spec["range_min"]
        if "range_max" in spec:
            obs["range_max"] = spec["range_max"]
    elif kind == "MEAN_AGGREGATE":
        obs["contributing_unit_count"] = extra.get("contributing_unit_count")  # None if unavailable!
        obs["contributing_unit_name"] = extra.get("contributing_unit_name", spec["unit"])
        obs["range_min"] = spec.get("range_min", 0.0)
        obs["range_max"] = spec.get("range_max", 1.0)
        if spec.get("is_signed_delta"):
            obs["is_signed_delta"] = True

    obs["formatted_display"] = derive_display(obs)
    return obs


def extract_canonical_case_ownership(root: Path, artifact_results: dict[str, dict]) -> list[dict]:
    """Query data/app.db read-only using explicit authoritative rule bindings (no ORDER BY LIMIT 1)."""
    db_path = resolve_safe(APP_DB, root)
    con = _sqlite_ro(db_path)

    # Load benchmark events file once for exact dataset ownership verification
    ev_path = resolve_safe(R5_EV, root)
    ev_records = [json.loads(l) for l in ev_path.read_text(encoding="utf-8").splitlines() if l.strip()] if ev_path.is_file() else []

    out = []
    try:
        cur = con.cursor()
        for case_id, auth in AUTHORITATIVE_CASE_RULE_BINDINGS.items():
            total_case_rows = cur.execute(
                "SELECT count(*) FROM sigma_rules WHERE authoritative_case_id = ?", (case_id,)
            ).fetchone()[0]
            rows = cur.execute("""
                SELECT sr.id, sr.logical_rule_id, sr.version, sr.generation_run_id,
                       sr.detection_specification_id, sr.artifact_path, sr.artifact_sha256,
                       sr.sigma_yaml, sr.manifest, st.ticket_id
                FROM sigma_rules sr
                LEFT JOIN generation_runs gr ON gr.id = sr.generation_run_id
                LEFT JOIN security_tickets st ON st.id = gr.ticket_id
                WHERE sr.authoritative_case_id = ? AND sr.version = ? AND sr.id = ?
            """, (case_id, auth["version"], auth["db_rule_id"])).fetchall()
            if len(rows) != 1:
                raise RuntimeError(f"Expected unique authoritative row for {case_id} ({auth['db_rule_id']}), found {len(rows)}")
            db_id, logical_id, ver, gr_id, ds_id, art_path, art_sha, yaml_txt, manifest_txt, ticket_id = rows[0]
            manifest = json.loads(manifest_txt) if manifest_txt else {}
            m_db = re.search(r"^id:\s*([0-9a-fA-F-]{36})", yaml_txt or "", re.M)
            yaml_uuid = m_db.group(1) if m_db else manifest.get("rule_id")

            # Also inspect physical sigma_rule.yml on disk if accessible
            yaml_file_uuid = None
            obs_sha = None
            try:
                obs_art = verify_artifact(art_path, {"expected_sha256": art_sha, "expected_hash_source": f"data/app.db::sigma_rules[{db_id}].artifact_sha256"}, root)
                obs_sha = obs_art.get("observed_sha256")
                art_full = resolve_safe(art_path, root)
                if art_full.is_file():
                    m_file = re.search(r"^id:\s*([0-9a-fA-F-]{36})", art_full.read_text(encoding="utf-8"), re.M)
                    yaml_file_uuid = m_file.group(1) if m_file else None
            except Exception:
                pass

            eval_rows = cur.execute("""
                SELECT id, evaluation_status, ground_truth_status, benchmark_type, leakage_status,
                       tp, fp, tn, fn, precision, recall, f1_score, false_positive_rate
                FROM evaluation_runs WHERE rule_id = ? ORDER BY evaluated_at ASC
            """, (db_id,)).fetchall()
            eval_list = []
            for er in eval_rows:
                er_dict = {
                    "id": er[0], "evaluation_status": er[1], "ground_truth_status": er[2],
                    "benchmark_type": er[3], "leakage_status": er[4],
                    "tp": er[5], "fp": er[6], "tn": er[7], "fn": er[8],
                    "precision": er[9], "recall": er[10], "f1_score": er[11], "false_positive_rate": er[12],
                }
                er_dict["canonical_gate_result"] = evaluate_gate(er_dict)
                eval_list.append(er_dict)

            rep_rows = cur.execute("""
                SELECT id, replay_status, telemetry_source, events_evaluated, match_count, execution_error_count, raw_matches
                FROM replay_runs WHERE rule_id = ? ORDER BY executed_at ASC
            """, (db_id,)).fetchall()
            rep_list = []
            c02_mde_count = None
            for r in rep_rows:
                rep_list.append({
                    "id": r[0], "replay_status": r[1], "telemetry_source": r[2],
                    "events_evaluated": r[3], "match_count": r[4], "execution_error_count": r[5],
                })
                if case_id == "case_02_scheduled_task" and r[6]:
                    parsed_m = json.loads(r[6])
                    if isinstance(parsed_m, list):
                        c02_mde_count = sum(1 for m in parsed_m if str(m.get("event_id", "")).startswith("mde_"))

            case_ev_ids = sorted(e["benchmark_event_id"] for e in ev_records if case_id in (e.get("target_case_ids") or []))

            out.append({
                "authoritative_case_id": case_id,
                "selection_policy": "AUTHORITATIVE_AW07_CASE_RULE_BINDINGS (exact id + version match, no LIMIT 1 ordering)",
                "matching_version_rows_count": len(rows),
                "total_case_rule_rows_in_db": total_case_rows,
                "ticket_id": ticket_id,
                "manifest_ticket_id": manifest.get("ticket_id"),
                "manifest_ticket_discrepancy_preserved": (ticket_id != manifest.get("ticket_id")),
                "attack_technique_id": auth["technique_id"],
                "db_rule_id": db_id,
                "logical_rule_id": logical_id,
                "rule_version": ver,
                "sigma_yaml_uuid": yaml_uuid,
                "yaml_file_uuid": yaml_file_uuid,
                "generation_run_id": gr_id,
                "detection_specification_id": ds_id,
                "artifact_path": art_path,
                "artifact_sha256_db": art_sha,
                "artifact_sha256_observed": obs_sha,
                "evaluation_runs": eval_list,
                "replay_runs": rep_list,
                "benchmark_event_ids": case_ev_ids,
                "replay_case02_event_ids_count": c02_mde_count,
            })
    finally:
        con.close()
    return out


def extract_app44b_cohort_reconciliation(root: Path) -> dict[str, Any]:
    """Reconcile the exact 20 paired run IDs in kg_paired_ablation_results.json against snapshot DB & data/app.db."""
    r44b = json.loads(resolve_safe(A44B_JSON, root).read_text(encoding="utf-8"))
    con_snap = _sqlite_ro(resolve_safe(A44B_DB, root))
    con_app = _sqlite_ro(resolve_safe(APP_DB, root))
    try:
        snap_runs = {
            r[0]: {"ticket_pk": r[1], "mode": r[2], "status": r[3], "arch": r[4], "started_at": r[5]}
            for r in con_snap.execute("SELECT id, ticket_id, mode, status, generation_architecture, started_at FROM generation_runs")
        }
        snap_tix = dict(con_snap.execute("SELECT id, ticket_id FROM security_tickets").fetchall())
        app_run_ids = {r[0] for r in con_app.execute("SELECT id FROM generation_runs")}
    finally:
        con_snap.close()
        con_app.close()

    pair_records = []
    pair_run_ids: set[str] = set()
    completed_runs = 0
    failed_runs = 0
    for p in r44b.get("pairs", []):
        fid, kid = p["flat_run_id"], p["kg_run_id"]
        pair_run_ids.update((fid, kid))
        f_row = snap_runs.get(fid)
        k_row = snap_runs.get(kid)
        if f_row:
            completed_runs += 1 if f_row["status"] == "COMPLETED" else 0
            failed_runs += 1 if f_row["status"] == "FAILED" else 0
        if k_row:
            completed_runs += 1 if k_row["status"] == "COMPLETED" else 0
            failed_runs += 1 if k_row["status"] == "FAILED" else 0
        pair_records.append({
            "pair_id": p["pair_id"],
            "ticket_id": p["ticket_id"],
            "cohort": p.get("cohort"),
            "pair_classification": p.get("pair_classification"),
            "flat_run_id": fid,
            "flat_status_in_snapshot": f_row["status"] if f_row else None,
            "flat_ticket_matches": (snap_tix.get(f_row["ticket_pk"]) == p["ticket_id"]) if f_row else False,
            "kg_run_id": kid,
            "kg_status_in_snapshot": k_row["status"] if k_row else None,
            "kg_ticket_matches": (snap_tix.get(k_row["ticket_pk"]) == p["ticket_id"]) if k_row else False,
        })

    non_pair_ids = set(snap_runs.keys()) - pair_run_ids
    preexisting_overlap = len(non_pair_ids & app_run_ids)
    arch_filtered_count = sum(1 for r in snap_runs.values() if r["arch"] in ("KG_ASSISTED", "FLAT_RETRIEVAL_NO_KG"))

    resolved = (
        len(pair_records) == 10
        and len(pair_run_ids) == 20
        and (pair_run_ids <= set(snap_runs.keys()))
        and preexisting_overlap == 54
        and len(snap_runs) == 74
    )
    return {
        "paired_cases_reported": r44b.get("total_paired_experiments"),
        "paired_runs_reported": 2 * r44b.get("total_paired_experiments", 0),
        "matched_pair_run_ids_in_snapshot": len(pair_run_ids & set(snap_runs.keys())),
        "completed_pair_runs_in_snapshot": completed_runs,
        "failed_pair_runs_in_snapshot": failed_runs,
        "preexisting_baseline_runs_in_snapshot": preexisting_overlap,
        "total_snapshot_runs": len(snap_runs),
        "architecture_filtered_snapshot_runs": arch_filtered_count,
        "cohort_resolution_status": (
            "RECONCILED_EXACT_COHORT (20 paired runs from kg_paired_ablation_results.json + 54 pre-existing data/app.db baseline runs = 74 total / 71 KG-or-Flat rows)"
            if resolved else "UNRESOLVED_COHORT_RECONCILIATION"
        ),
        "pair_records": pair_records,
    }


def verify_gate_parity_with_ts(root: Path) -> dict[str, Any]:
    """Compare Python evaluate_gate_full() against canonical frontend/src/utils/evaluationGate.ts."""
    ok, ts_out = run_canonical_ts_gate_batch(GATE_PARITY_FIXTURES, root=root)
    if not ok or not isinstance(ts_out, list) or len(ts_out) != len(GATE_PARITY_FIXTURES):
        return {
            "parity_status": "UNVERIFIED_PORT",
            "fixtures_tested": len(GATE_PARITY_FIXTURES),
            "fixtures_passed": 0,
            "checked_at": utc_now(),
        }
    passed = 0
    for fx, ts_res in zip(GATE_PARITY_FIXTURES, ts_out):
        py_res = evaluate_gate_full(fx["evaluation"], fx["independent_total"])
        if _gate_results_match(py_res, ts_res):
            passed += 1
    status = "PARITY_VERIFIED_WITH_CANONICAL_TS" if passed == len(GATE_PARITY_FIXTURES) else "UNVERIFIED_PORT"
    return {
        "parity_status": status,
        "fixtures_tested": len(GATE_PARITY_FIXTURES),
        "fixtures_passed": passed,
        "checked_at": utc_now(),
    }


def _gate_results_match(py_res: dict, ts_res: dict) -> bool:
    for k in (
        "isEligible", "ineligibilityReason", "countsComplete", "isGroundTruthAvailable",
        "isEvaluatedStatus", "isBenchmarkTypeRecorded", "isLeakageStatusRecorded",
        "matrixSum", "hasCountContradiction", "contradictionReason",
    ):
        if py_res.get(k) != ts_res.get(k):
            return False
    for m in ("precision", "recall", "f1", "fpr"):
        pm, tm = py_res[m], ts_res[m]
        for fk in ("isZeroDenominator", "discrepancy", "formula"):
            if pm.get(fk) != tm.get(fk):
                return False
        for nk in ("value", "recordedValue"):
            pv, tv = pm.get(nk), tm.get(nk)
            if (pv is None) != (tv is None):
                return False
            if pv is not None and abs(float(pv) - float(tv)) > 1e-12:
                return False
    return True


def compute_integrity_rollup(statuses: list[str]) -> str:
    s = set(statuses)
    if not s:
        return "NOT_ASSESSED"
    if s & {"HASH_MISMATCH", "SIZE_MISMATCH", "MISSING", "PATH_REJECTED"}:
        return "HAS_MISMATCH_OR_MISSING"
    if s == {"VERIFIED_MATCH"}:
        return "ALL_VERIFIED_MATCH"
    if "VERIFIED_MATCH" in s:
        return "MIXED_VERIFIED_AND_FINGERPRINT"
    return "FINGERPRINT_ONLY"


def compute_gt_gate_by_case(root: Path) -> dict[str, dict]:
    """Compute canonical AW-07 Ground-Truth Gate decisions for RULE-5 benchmark cases."""
    gt_gate_by_case: dict[str, dict] = {}
    try:
        r5_summary = json.loads(resolve_safe("outputs/rule_evaluation/summary.json", root).read_text(encoding="utf-8"))
        for c, res in r5_summary.get("case_results", {}).items():
            cm = res.get("confusion_matrix", {})
            ev_obj = {
                "ground_truth_status": "AVAILABLE",
                "evaluation_status": res.get("evaluation_status"),
                "benchmark_type": "CONTROLLED_PROCEDURE_DERIVED",
                "leakage_status": res.get("leakage_status"),
                **cm,
            }
            gt_gate_by_case[c] = evaluate_gate(ev_obj, res.get("metrics", {}).get("evaluated_event_count"))
    except Exception:
        gt_gate_by_case = {}
    return gt_gate_by_case


def run_extraction(
    root: Path = REPO_ROOT,
    expected_manifest_path: Path = DEFAULT_EXPECTED_MANIFEST,
    output_dir: Path = PATCH_DIR,
    specs: list[dict] | None = None,
) -> dict:
    specs = specs if specs is not None else SPECS
    expected_map = load_expected_manifest(expected_manifest_path)

    paths = artifact_paths()
    # Include all Case 01-03 rule YAML paths explicitly
    for auth in AUTHORITATIVE_CASE_RULE_BINDINGS.values():
        p = f"outputs/rule_generation/examples/{next(k for k, v in AUTHORITATIVE_CASE_RULE_BINDINGS.items() if v is auth)}/sigma_rule.yml"
        if p not in paths:
            paths.append(p)
    paths = sorted(set(paths))

    artifact_results = verify_all_artifacts(paths, expected_map, root)
    gt_gate_by_case = compute_gt_gate_by_case(root)

    observations = [extract_spec(s, root, artifact_results, gt_gate_by_case) for s in specs]
    obs_by_id = {o["observation_id"]: o for o in observations}

    by_qid: dict[str, list[dict]] = {}
    for obs in observations:
        by_qid.setdefault(obs["qualified_id"], []).append(obs)

    experiments = []
    for qid, qobs in by_qid.items():
        meta = EXPERIMENT_METADATA[qid]
        q_paths = sorted({o["source_artifact_path"] for o in qobs})
        q_art_statuses = [artifact_results[p]["verification_status"] for p in q_paths if p in artifact_results]
        vcounts = {
            "total": len(qobs),
            "confirmed": sum(1 for o in qobs if o["claim_verification_status"] == "RECALCULATION_CONFIRMED"),
            "recorded_only": sum(1 for o in qobs if o["claim_verification_status"] == "RECORDED_ONLY"),
            "derived": sum(1 for o in qobs if o["claim_verification_status"] == "DERIVED_FROM_SOURCE_COUNTS"),
            "discrepant": sum(1 for o in qobs if o["claim_verification_status"] == "RECALCULATION_DISCREPANT"),
            "not_recorded_or_unavailable": sum(
                1 for o in qobs
                if o["claim_verification_status"] in ("NOT_RECORDED", "SOURCE_UNAVAILABLE", "LOCATOR_INVALID", "INCOMPLETE", "INVALID_VALUE", "ZERO_DENOMINATOR")
            ),
        }
        boundaries = []
        for o in qobs:
            if o["interpretation_boundary"] and o["interpretation_boundary"] not in boundaries:
                boundaries.append(o["interpretation_boundary"])

        # Source-backed provider/model attribution (never inferring runtime model from summary strings)
        m_oid = meta.get("model_obs_id")
        rec_model = None
        if m_oid and m_oid in obs_by_id and obs_by_id[m_oid]["claim_extraction_status"] == "EXTRACTED":
            rec_model = obs_by_id[m_oid]["recorded_value"]
        ctrl_id = meta.get("controlled_id")
        if meta.get("controlled_id_obs") and meta["controlled_id_obs"] in obs_by_id and obs_by_id[meta["controlled_id_obs"]]["claim_extraction_status"] == "EXTRACTED":
            ctrl_id = obs_by_id[meta["controlled_id_obs"]]["recorded_value"]

        experiments.append({
            "qualified_id": qid,
            "historical_id": meta["historical_id"],
            "title": meta["title"],
            "experiment_type": meta["experiment_type"],
            "execution_lifecycle": meta["execution_lifecycle"],
            "ground_truth_availability": meta["ground_truth_availability"],
            "metric_eligibility": meta["metric_eligibility"],
            "reproducibility_status": meta["reproducibility_status"],
            "evidence_reconstruction_status": meta["evidence_reconstruction_status"],
            "experimental_reproduction_status": meta["experimental_reproduction_status"],
            "artifact_integrity_status": compute_integrity_rollup(q_art_statuses),
            "claim_verification_summary": vcounts,
            "dataset_scope": {"units": sorted({o["sample_unit"] for o in qobs}), "scopes": sorted({o["evaluation_scope"] for o in qobs})},
            "provider_attribution": {
                "requested_model": None,
                "artifact_recorded_model_identifier": rec_model,
                "independently_established_runtime_model": None,
                "controlled_provider_identity": ctrl_id,
                "provider_metadata_status": meta["provider_status"],
            },
            "hypothesis_provenance": meta["hypothesis_provenance"],
            "interpretation_boundaries": boundaries[:10],
            "artifact_paths": q_paths,
            "observations": qobs,
        })

    ownership = extract_canonical_case_ownership(root, artifact_results)
    cohort_44b = extract_app44b_cohort_reconciliation(root)
    gate_parity = verify_gate_parity_with_ts(root)
    db_art = artifact_results.get(APP_DB) or verify_artifact(APP_DB, expected_map.get(APP_DB), root=root)

    status_counts: dict[str, int] = {}
    for rec in artifact_results.values():
        st = rec["verification_status"]
        status_counts[st] = status_counts.get(st, 0) + 1

    claim_verif_counts: dict[str, int] = {}
    claim_ext_counts: dict[str, int] = {}
    unresolved_ids: list[str] = []
    for o in observations:
        vs = o["claim_verification_status"]
        es = o["claim_extraction_status"]
        claim_verif_counts[vs] = claim_verif_counts.get(vs, 0) + 1
        claim_ext_counts[es] = claim_ext_counts.get(es, 0) + 1
        if vs in ("NOT_RECORDED", "SOURCE_UNAVAILABLE", "LOCATOR_INVALID", "RECALCULATION_DISCREPANT", "INCOMPLETE", "INVALID_VALUE", "ZERO_DENOMINATOR"):
            unresolved_ids.append(o["observation_id"])

    observed_manifest = {
        "schema_version": "1.1.0",
        "generated_at": utc_now(),
        "expected_manifest_reference": expected_manifest_path.name,
        "artifacts": list(artifact_results.values()),
    }

    registry = {
        "schema_version": "2.1.0",
        "generated_at": utc_now(),
        "repository_root_policy": "allowlisted repository-relative paths only; read-only SQLite URI",
        "database_invariant": {
            "path": APP_DB,
            "expected_sha256": db_art["expected_sha256"],
            "observed_sha256": db_art["observed_sha256"],
            "observed_size_bytes": db_art["observed_size_bytes"],
            "verification_status": db_art["verification_status"],
        },
        "canonical_case_ownership": ownership,
        "cohort_reconciliation_app44b": cohort_44b,
        "ground_truth_gate_parity": gate_parity,
        "artifact_manifest_summary": {
            "total_artifacts": len(artifact_results),
            "status_counts": status_counts,
            "expected_manifest_path": expected_manifest_path.name,
            "observed_manifest_path": "AW08_C01_OBSERVED_ARTIFACT_MANIFEST.json",
        },
        "extraction_summary": {
            "total_experiments": len(experiments),
            "total_observations": len(observations),
            "claim_verification_counts": claim_verif_counts,
            "claim_extraction_counts": claim_ext_counts,
            "unresolved_observation_ids": unresolved_ids,
        },
        "experiments": experiments,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "AW08_C01_OBSERVED_ARTIFACT_MANIFEST.json").write_text(json.dumps(observed_manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    (output_dir / "AW08_C01_GENERATED_SCIENTIFIC_REGISTRY.json").write_text(json.dumps(registry, indent=2, ensure_ascii=False), encoding="utf-8")

    with open(output_dir / "AW08_C01_GENERATED_PROVENANCE_LEDGER.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "observation_id", "qualified_id", "historical_id", "metric_kind",
            "source_artifact_path", "source_locator", "observed_sha256",
            "artifact_integrity_status", "recorded_value", "recalculated_value",
            "numerator", "denominator", "contributing_unit_count",
            "claim_extraction_status", "claim_verification_status",
            "aggregation_method", "recalculation_formula", "sample_unit",
            "evaluation_scope", "metric_eligibility", "interpretation_boundary",
        ])
        for o in observations:
            rv = json.dumps(o["recorded_value"], ensure_ascii=False) if isinstance(o["recorded_value"], (dict, list)) else o["recorded_value"]
            cv = json.dumps(o["recalculated_value"], ensure_ascii=False) if isinstance(o["recalculated_value"], (dict, list)) else o["recalculated_value"]
            w.writerow([
                o["observation_id"], o["qualified_id"], o["historical_id"], o["metric_kind"],
                o["source_artifact_path"], o["source_locator"], o["source_artifact_sha256_observed"],
                o["artifact_integrity_status"], rv, cv,
                o.get("numerator"), o.get("denominator"), o.get("contributing_unit_count"),
                o["claim_extraction_status"], o["claim_verification_status"],
                o["aggregation_method"], o.get("recalculation"), o["sample_unit"],
                o["evaluation_scope"], o["metric_eligibility"], o["interpretation_boundary"],
            ])

    return registry


def main() -> int:
    ap = argparse.ArgumentParser(description="Run AW-08 C01 Acceptance-Hardened Evidence Extractor")
    ap.add_argument("--expected-manifest", type=Path, default=DEFAULT_EXPECTED_MANIFEST)
    ap.add_argument("--output-dir", type=Path, default=PATCH_DIR)
    args = ap.parse_args()
    reg = run_extraction(expected_manifest_path=args.expected_manifest, output_dir=args.output_dir)
    print(json.dumps({
        "status": "EXTRACTION_COMPLETE",
        "db_invariant": reg["database_invariant"],
        "ground_truth_gate_parity": reg["ground_truth_gate_parity"],
        "cohort_reconciliation_app44b": {k: v for k, v in reg["cohort_reconciliation_app44b"].items() if k != "pair_records"},
        "artifact_manifest_summary": reg["artifact_manifest_summary"],
        "extraction_summary": reg["extraction_summary"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
