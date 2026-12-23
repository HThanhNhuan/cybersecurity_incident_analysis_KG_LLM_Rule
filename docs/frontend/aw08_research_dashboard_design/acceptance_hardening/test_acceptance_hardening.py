"""
AW-08 C01 Acceptance Hardening -- Adversarial & Contract Test Suite (B01-B08).

Covers all eight acceptance blockers:
  B01: Coordinated source tampering & untrusted locator/recipe mutation
  B02: Zero missing-data fabrication (primary/secondary missing, invalid, zero denominator)
  B03: APP-4.4B exact cohort reconciliation (20 paired runs + 54 baseline = 74 / 71)
  B04: Provider/model provenance & PREREGISTERED rejection
  B05: Live offline parity between Python gate & canonical frontend/src/utils/evaluationGate.ts
  B06: Canonical case ownership & relational SQLite verification + Case 02/03 discrepancies preserved
  B07: Observed manifest completeness, duplicate detection, and stale FINGERPRINT_COMPUTED detection
  B08: Source Decimal precision preservation, metric-specific range hard bounds, and NA handling
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from evidence_lib import (  # noqa: E402
    LocatorError,
    UnsafePathError,
    derive_display,
    evaluate_gate_full,
    namespace_conflicts,
    recalc_ratio,
    resolve_locator_with_precision,
    resolve_safe,
    run_canonical_ts_gate_batch,
    validate_observation,
    verify_artifact,
)
from extract_evidence import (  # noqa: E402
    AUTHORITATIVE_CASE_RULE_BINDINGS,
    GATE_PARITY_FIXTURES,
    REPO_ROOT,
    verify_gate_parity_with_ts,
)
from validate_registry import (  # noqa: E402
    CANONICAL_EXPECTED_DB_SHA256,
    DEFAULT_EXPECTED,
    DEFAULT_OBSERVED,
    DEFAULT_REGISTRY,
    DEFAULT_SCHEMA,
    validate_registry_data,
)


@pytest.fixture(scope="module")
def bundle():
    reg = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
    sch = json.loads(DEFAULT_SCHEMA.read_text(encoding="utf-8"))
    exp = json.loads(DEFAULT_EXPECTED.read_text(encoding="utf-8"))
    obs = json.loads(DEFAULT_OBSERVED.read_text(encoding="utf-8"))
    return reg, sch, exp, obs


def _find_obs(reg: dict, obs_id: str) -> dict:
    for e in reg["experiments"]:
        for o in e["observations"]:
            if o["observation_id"] == obs_id:
                return o
    raise KeyError(obs_id)


def _find_exp(reg: dict, qid: str) -> dict:
    for e in reg["experiments"]:
        if e["qualified_id"] == qid:
            return e
    raise KeyError(qid)


# ------------------------------------------------------------ End-to-End ---
def test_live_repository_pipeline_valid(bundle):
    reg, sch, exp, obs = bundle
    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is True, f"Unexpected validation errors: {rep['errors']}"
    assert rep["error_count"] == 0
    assert rep["experiments_checked"] == 22
    assert rep["observations_checked"] == 269
    assert "APP44B-CLAIMED-RUNS" in rep["scientific_discrepancies_preserved"]


# ------------------------------------------------------------ B01 ----------
def test_b01_rejects_coordinated_tampering_consistent_internally(bundle):
    """Changing recorded_value, recalculated_value, numerator, and formatted_display together
    leaves the registry internally consistent, so ONLY independent source revalidation catches it."""
    reg, sch, exp, obs = copy.deepcopy(bundle)
    prop = _find_obs(reg, "CTI-OCC-PRECISION")
    assert prop["numerator"] == 324 and prop["denominator"] == 466
    prop["numerator"] = 2
    prop["denominator"] = 4
    prop["recorded_value"] = 0.5
    prop["recalculated_value"] = 0.5
    prop["recalculation"] = "2 / 4 = 0.5000"
    prop["formatted_display"] = derive_display(prop)
    # Without source revalidation, single-observation validation sees no internal inconsistency:
    assert validate_observation(prop) == []
    # Full validator independently re-reads live source & rejects:
    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any("SOURCE_VALUE_MISMATCH[CTI-OCC-PRECISION" in e for e in rep["errors"])
    assert any("SOURCE_REVALIDATION_MISMATCH[CTI-OCC-PRECISION::numerator]" in e for e in rep["errors"])


def test_b01_rejects_locator_and_aggregation_rewrites(bundle):
    reg, sch, exp, obs = copy.deepcopy(bundle)
    ob = _find_obs(reg, "CTI-OCC-PRECISION")
    ob["source_locator"] = "json:tampered_field"
    ob["aggregation_method"] = "SIMPLE_PROPORTION"
    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any("UNTRUSTED_SOURCE_LOCATOR[CTI-OCC-PRECISION]" in e for e in rep["errors"])
    assert any("UNTRUSTED_AGGREGATION_METHOD[CTI-OCC-PRECISION]" in e for e in rep["errors"])


# ------------------------------------------------------------ B02 ----------
def test_b02_zero_fabrication_on_missing_and_invalid_recalc():
    # Missing secondary denominator -> status=INCOMPLETE, val=None
    val_missing, err_missing, _ = recalc_ratio({"tp": 3, "fp": None}, [("tp", 1)], [("tp", 1), ("fp", 1)])
    assert err_missing == "INCOMPLETE"
    assert val_missing is None

    # Invalid negative denominator -> INVALID_VALUE, val=None
    val_bad, err_bad, _ = recalc_ratio({"tp": 3, "fp": -1}, [("tp", 1)], [("tp", 1), ("fp", 1)])
    assert err_bad == "INVALID_VALUE"
    assert val_bad is None

    # Zero denominator preserves ZERO_DENOMINATOR and returns None (never 0.0 or 1.0)
    val_zero, err_zero, _ = recalc_ratio({"tp": 0, "fp": 0}, [("tp", 1)], [("tp", 1), ("fp", 1)])
    assert err_zero == "ZERO_DENOMINATOR"
    assert val_zero is None

    # Contradictory historical recorded_value=1.0 with genuine 0/0 counts is preserved honestly!
    obs_zero_contra = {
        "observation_id": "SYN-ZERO-CONTRA",
        "qualified_id": "EXP-SYN",
        "historical_id": "SYN",
        "description": "Zero denominator with contradictory recorded 1.0",
        "metric_kind": "PROPORTION",
        "source_artifact_path": "docs/example.json",
        "source_locator": "json:x",
        "source_artifact_sha256_observed": None,
        "recorded_value": 1.0,
        "recalculated_value": None,
        "recalculation": None,
        "source_decimals": None,
        "numerator": 0,
        "denominator": 0,
        "sample_unit": "events",
        "evaluation_scope": "test",
        "aggregation_method": "SIMPLE_PROPORTION",
        "claim_extraction_status": "EXTRACTED",
        "claim_verification_status": "ZERO_DENOMINATOR",
        "validation_notes": "Preserves recorded_value=1.0 against 0/0",
        "interpretation_boundary": "Cannot divide by zero",
        "value_origin": "HISTORICAL_REPORTED",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "ground_truth_availability": "AVAILABLE",
        "artifact_integrity_status": "VERIFIED_MATCH",
        "expected_value": None,
        "expected_source": None,
    }
    obs_zero_contra["formatted_display"] = derive_display(obs_zero_contra)
    assert validate_observation(obs_zero_contra) == []
    assert "ZERO_DENOMINATOR" in obs_zero_contra["formatted_display"]


def test_b02_absent_cannot_mask_zero_and_missing_source_rejected(tmp_path: Path):
    base_absent = {
        "observation_id": "SYN-ABS",
        "qualified_id": "EXP-SYN",
        "historical_id": "SYN",
        "description": "Missing value",
        "metric_kind": "ABSENT",
        "source_artifact_path": "docs/x.md",
        "source_locator": "md:x",
        "source_artifact_sha256_observed": None,
        "recorded_value": 0,
        "recalculated_value": None,
        "recalculation": None,
        "source_decimals": None,
        "sample_unit": "none",
        "evaluation_scope": "test",
        "aggregation_method": "SCALAR_COUNT",
        "claim_extraction_status": "NOT_RECORDED",
        "claim_verification_status": "NOT_RECORDED",
        "validation_notes": "test",
        "interpretation_boundary": "test",
        "value_origin": "DIAGNOSTIC",
        "metric_eligibility": "NOT_APPLICABLE",
        "ground_truth_availability": "NOT_APPLICABLE",
        "artifact_integrity_status": "VERIFIED_MATCH",
        "expected_value": None,
        "expected_source": None,
    }
    assert any("null values" in e for e in validate_observation(base_absent))

    (tmp_path / "docs").mkdir()
    with pytest.raises(LocatorError):
        resolve_locator_with_precision({"path": "docs/does_not_exist.json", "type": "json", "field": "a"}, tmp_path)


# ------------------------------------------------------------ B03 ----------
def test_b03_app44b_cohort_reconciliation_verified_and_tamper_rejected(bundle):
    reg, sch, exp, obs = copy.deepcopy(bundle)
    coh = reg["cohort_reconciliation_app44b"]
    assert coh["paired_cases_reported"] == 10
    assert coh["paired_runs_reported"] == 20
    assert coh["matched_pair_run_ids_in_snapshot"] == 20
    assert coh["completed_pair_runs_in_snapshot"] == 14
    assert coh["failed_pair_runs_in_snapshot"] == 6
    assert coh["preexisting_baseline_runs_in_snapshot"] == 54
    assert coh["total_snapshot_runs"] == 74
    assert coh["architecture_filtered_snapshot_runs"] == 71

    coh["preexisting_baseline_runs_in_snapshot"] = 51
    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any("APP44B_COHORT_COUNT_MISMATCH[preexisting_baseline_runs_in_snapshot]" in e for e in rep["errors"])


# ------------------------------------------------------------ B04 ----------
def test_b04_rejects_preregistered_and_unverified_runtime_model(bundle):
    reg, sch, exp, obs = copy.deepcopy(bundle)
    prosp = _find_exp(reg, "EXP-PROSP-PREFLIGHT")
    prosp["hypothesis_provenance"] = "PREREGISTERED_PROTOCOL"

    llm12b = _find_exp(reg, "EXP-LLM-12B")
    llm12b["provider_attribution"]["independently_established_runtime_model"] = "gpt-5.4-nano"

    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any("UNSUPPORTED_PREREGISTERED_CLAIM[EXP-PROSP-PREFLIGHT]" in e for e in rep["errors"])
    assert any("UNVERIFIED_RUNTIME_MODEL_CLAIM[EXP-LLM-12B]" in e for e in rep["errors"])


def test_b04_evidence_reconstruction_separated_from_experimental_repro(bundle):
    reg, _, _, _ = bundle
    for exp in reg["experiments"]:
        assert exp["experimental_reproduction_status"] != "EXECUTED"
        assert exp["evidence_reconstruction_status"] in ("VERIFIED_FROM_HISTORICAL_ARTIFACTS", "PARTIAL_RECONSTRUCTION", "PROTOCOL_ONLY")


# ------------------------------------------------------------ B05 ----------
def test_b05_live_typescript_canonical_gate_parity_all_fixtures():
    ok, ts_outs = run_canonical_ts_gate_batch(GATE_PARITY_FIXTURES, REPO_ROOT)
    assert ok is True, f"TypeScript runner failed: {ts_outs}"
    assert len(ts_outs) == len(GATE_PARITY_FIXTURES)
    for fx, ts_res in zip(GATE_PARITY_FIXTURES, ts_outs):
        py_res = evaluate_gate_full(fx["evaluation"], fx["independent_total"])
        assert py_res == ts_res, f"Parity mismatch on {fx['name']}: py={py_res} ts={ts_res}"

    parity = verify_gate_parity_with_ts(REPO_ROOT)
    assert parity["parity_status"] == "PARITY_VERIFIED_WITH_CANONICAL_TS"
    assert parity["fixtures_passed"] == parity["fixtures_tested"] == 12


def test_b05_rejects_tampered_gate_parity_status(bundle):
    reg, sch, exp, obs = copy.deepcopy(bundle)
    reg["ground_truth_gate_parity"]["parity_status"] = "PORT_ASSUMED"
    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any("GATE_PARITY_UNVERIFIED_IN_REGISTRY" in e for e in rep["errors"])


# ------------------------------------------------------------ B06 ----------
def test_b06_rejects_ownership_tampering_and_preserves_ticket_discrepancies(bundle):
    reg, sch, exp, obs = copy.deepcopy(bundle)
    own_by_id = {c["authoritative_case_id"]: c for c in reg["canonical_case_ownership"]}
    assert own_by_id["case_02_scheduled_task"]["ticket_id"] == "TICKET-ST2-002"
    assert own_by_id["case_02_scheduled_task"]["manifest_ticket_id"] == "TICKET-LLM-002"
    assert own_by_id["case_03_c2_network_connection"]["ticket_id"] == "TICKET-DS-003"
    assert own_by_id["case_03_c2_network_connection"]["manifest_ticket_id"] == "TICKET-LLM-003"
    assert len(own_by_id["case_01_powershell_encoded"]["benchmark_event_ids"]) == 6
    assert len(own_by_id["case_02_scheduled_task"]["benchmark_event_ids"]) == 5
    assert len(own_by_id["case_03_c2_network_connection"]["benchmark_event_ids"]) == 4

    # Coordinated ownership tamper: swap db_rule_id on Case 01
    own_by_id["case_01_powershell_encoded"]["db_rule_id"] = AUTHORITATIVE_CASE_RULE_BINDINGS["case_02_scheduled_task"]["db_rule_id"]
    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any("OWNERSHIP_MISMATCH[case_01_powershell_encoded::db_rule_id]" in e for e in rep["errors"])
    assert any("NAMESPACE_CONFLICT" in e for e in rep["errors"])

    # Even directly mutating ticket_id to mask discrepancy fails against live SQLite
    reg2, sch2, exp2, obs2 = copy.deepcopy(bundle)
    own2 = {c["authoritative_case_id"]: c for c in reg2["canonical_case_ownership"]}
    own2["case_02_scheduled_task"]["ticket_id"] = "TICKET-LLM-002"
    rep2 = validate_registry_data(reg2, sch2, expected_manifest=exp2, observed_manifest=obs2, root=REPO_ROOT)
    assert rep2["contract_valid"] is False
    assert any("CROSS_RECORD_DB_OWNERSHIP_MISMATCH[case_02_scheduled_task]" in e for e in rep2["errors"])


def test_b06_namespace_conflict_detector():
    errs = namespace_conflicts([
        {"value": "same-uuid", "namespace": "sigma_yaml_uuid", "owner": "case_01"},
        {"value": "same-uuid", "namespace": "sigma_yaml_uuid", "owner": "case_02"},
    ])
    assert errs


# ------------------------------------------------------------ B07 ----------
def test_b07_detects_missing_duplicate_and_stale_fingerprint_computed_entries(bundle):
    reg, sch, exp, obs = copy.deepcopy(bundle)
    # 1) Missing entry in observed manifest
    obs_missing = copy.deepcopy(obs)
    obs_missing["artifacts"] = [a for a in obs_missing["artifacts"] if "kg_paired_ablation_results.json" not in a["path"]]
    rep1 = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs_missing, root=REPO_ROOT)
    assert rep1["contract_valid"] is False
    assert any("MISSING_OBSERVED_MANIFEST_ENTRIES" in e for e in rep1["errors"])

    # 2) Duplicate manifest entry
    obs_dup = copy.deepcopy(obs)
    obs_dup["artifacts"].append(copy.deepcopy(obs_dup["artifacts"][0]))
    rep2 = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs_dup, root=REPO_ROOT)
    assert rep2["contract_valid"] is False
    assert any("DUPLICATE_OBSERVED_MANIFEST_ENTRIES" in e for e in rep2["errors"])

    # 3) Stale FINGERPRINT_COMPUTED snapshot hash (post-extraction byte change)
    obs_stale = copy.deepcopy(obs)
    comp_entry = next(a for a in obs_stale["artifacts"] if a["verification_status"] == "FINGERPRINT_COMPUTED")
    comp_entry["observed_sha256"] = "0" * 64
    rep3 = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs_stale, root=REPO_ROOT)
    assert rep3["contract_valid"] is False
    assert any(f"STALE_SNAPSHOT_FINGERPRINT[{comp_entry['path']}]" in e for e in rep3["errors"])


def test_b07_path_traversal_and_db_sha_invariant(tmp_path: Path):
    with pytest.raises(UnsafePathError):
        resolve_safe("../../etc/passwd", tmp_path)
    res = verify_artifact("data/app.db", {"expected_sha256": CANONICAL_EXPECTED_DB_SHA256, "expected_hash_source": "invariant"}, root=REPO_ROOT)
    assert res["verification_status"] == "VERIFIED_MATCH"


# ------------------------------------------------------------ B08 ----------
def test_b08_source_decimal_precision_tolerance(tmp_path: Path):
    f = tmp_path / "docs" / "sample.json"
    f.parent.mkdir(parents=True)
    f.write_text('{"mrr": 0.86, "exact": 0.8599, "tiny": 1e-4}\n', encoding="utf-8")

    val_2, dec_2 = resolve_locator_with_precision({"path": "docs/sample.json", "type": "json", "field": "mrr"}, tmp_path)
    assert val_2 == 0.86 and dec_2 == 2

    val_4, dec_4 = resolve_locator_with_precision({"path": "docs/sample.json", "type": "json", "field": "exact"}, tmp_path)
    assert val_4 == 0.8599 and dec_4 == 4

    val_sci, dec_sci = resolve_locator_with_precision({"path": "docs/sample.json", "type": "json", "field": "tiny"}, tmp_path)
    assert val_sci == 0.0001 and dec_sci == 4

    # At 4 source decimals, tolerance is 0.5*1e-4 + 1e-12 = 5e-5 -> 0.859 CANNOT cheat!
    base = {
        "observation_id": "SYN-PREC",
        "qualified_id": "EXP-SYN",
        "historical_id": "SYN",
        "description": "Precision boundary check",
        "metric_kind": "PROPORTION",
        "source_artifact_path": "docs/sample.md",
        "source_locator": "regex:Exact",
        "source_artifact_sha256_observed": None,
        "recorded_value": 0.8599,
        "recalculated_value": 0.8590,
        "recalculation": None,
        "source_decimals": 4,
        "numerator": 859,
        "denominator": 1000,
        "sample_unit": "queries",
        "evaluation_scope": "test",
        "aggregation_method": "MICRO_POOLED",
        "claim_extraction_status": "EXTRACTED",
        "claim_verification_status": "RECALCULATION_CONFIRMED",
        "validation_notes": "test",
        "interpretation_boundary": "test",
        "value_origin": "HISTORICAL_REPORTED",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "ground_truth_availability": "NOT_APPLICABLE",
        "artifact_integrity_status": "VERIFIED_MATCH",
        "expected_value": None,
        "expected_source": None,
    }
    base["formatted_display"] = derive_display(base)
    errs = validate_observation(base)
    assert any("RECALCULATION_DISCREPANT" in e or "RECALCULATION_CONFIRMED" in e for e in errs)


def test_b08_enforces_hard_metric_bounds_and_na_exclusion():
    # Cannot widen PROPORTION range_max beyond 1.0
    prop = {
        "observation_id": "SYN-RNG-PROP",
        "qualified_id": "EXP-SYN",
        "historical_id": "SYN",
        "description": "Bad range on proportion",
        "metric_kind": "PROPORTION",
        "source_artifact_path": "docs/x.json",
        "source_locator": "json:x",
        "source_artifact_sha256_observed": None,
        "recorded_value": 0.5,
        "recalculated_value": 0.5,
        "recalculation": None,
        "source_decimals": 1,
        "numerator": 1,
        "denominator": 2,
        "range_min": 0.0,
        "range_max": 2.0,
        "sample_unit": "items",
        "evaluation_scope": "test",
        "aggregation_method": "SIMPLE_PROPORTION",
        "claim_extraction_status": "EXTRACTED",
        "claim_verification_status": "RECALCULATION_CONFIRMED",
        "validation_notes": "test",
        "interpretation_boundary": "test",
        "value_origin": "HISTORICAL_REPORTED",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "ground_truth_availability": "NOT_APPLICABLE",
        "artifact_integrity_status": "VERIFIED_MATCH",
        "expected_value": None,
        "expected_source": None,
    }
    prop["formatted_display"] = derive_display(prop)
    assert any("INVALID_METRIC_RANGE_OVERRIDE" in e for e in validate_observation(prop))

    # Empty MEAN_AGGREGATE cannot report RECALCULATION_CONFIRMED with unit_count=0
    mean_empty = {
        "observation_id": "SYN-MEAN-0",
        "qualified_id": "EXP-SYN",
        "historical_id": "SYN",
        "description": "Empty unit aggregate",
        "metric_kind": "MEAN_AGGREGATE",
        "source_artifact_path": "docs/x.json",
        "source_locator": "json:x",
        "source_artifact_sha256_observed": None,
        "recorded_value": 0.5,
        "recalculated_value": 0.5,
        "recalculation": None,
        "source_decimals": 1,
        "contributing_unit_count": 0,
        "contributing_unit_name": "units",
        "range_min": 0.0,
        "range_max": 1.0,
        "is_signed_delta": False,
        "sample_unit": "units",
        "evaluation_scope": "test",
        "aggregation_method": "MACRO_AVERAGE_OF_UNITS",
        "claim_extraction_status": "EXTRACTED",
        "claim_verification_status": "RECALCULATION_CONFIRMED",
        "validation_notes": "test",
        "interpretation_boundary": "test",
        "value_origin": "HISTORICAL_REPORTED",
        "metric_eligibility": "DIAGNOSTIC_ONLY",
        "ground_truth_availability": "NOT_APPLICABLE",
        "artifact_integrity_status": "VERIFIED_MATCH",
        "expected_value": None,
        "expected_source": None,
    }
    mean_empty["formatted_display"] = derive_display(mean_empty)
    assert any("contributing_unit_count must be a positive integer" in e for e in validate_observation(mean_empty))

    # Signed delta domain enforces [-1.0, 1.0] vs unsigned [0.0, 1.0]
    mean_empty["contributing_unit_count"] = 5
    mean_empty["recorded_value"] = -0.1
    mean_empty["recalculated_value"] = -0.1
    mean_empty["formatted_display"] = derive_display(mean_empty)
    assert any("outside range" in e for e in validate_observation(mean_empty))
    mean_empty["is_signed_delta"] = True
    mean_empty["range_min"] = -1.0
    assert validate_observation(mean_empty) == []


# ============================================================ F01-F05 =======
def test_f01_rejects_coordinated_metadata_tampering_unchanged_values(bundle):
    """F01: Mutating observation metadata while leaving all numeric values unchanged must fail."""
    reg, sch, exp, obs = copy.deepcopy(bundle)
    ob = _find_obs(reg, "CTI-OCC-PRECISION")
    # Keep recorded_value, recalculated_value, numerator, denominator untouched!
    ob["historical_id"] = "EXP-WRONG"
    ob["source_decimals"] = 2
    ob["metric_eligibility"] = "OFFICIAL_ELIGIBLE"
    ob["ground_truth_availability"] = "PARTIAL"
    ob["evaluation_scope"] = "tampered scope"
    ob["interpretation_boundary"] = "tampered boundary"
    ob["value_origin"] = "DIAGNOSTIC"
    ob["artifact_integrity_status"] = "FINGERPRINT_COMPUTED"

    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    for fld in (
        "historical_id", "source_decimals", "metric_eligibility",
        "ground_truth_availability", "evaluation_scope",
        "interpretation_boundary", "value_origin", "artifact_integrity_status",
    ):
        assert any(f"SOURCE_REVALIDATION_MISMATCH[CTI-OCC-PRECISION::{fld}]" in e for e in rep["errors"]), f"Missed {fld}"

    # Also test experiment container mismatch (moving observation into wrong experiment)
    reg2, sch2, exp2, obs2 = copy.deepcopy(bundle)
    exp_cti = _find_exp(reg2, "EXP-CTI-01")
    exp_er = _find_exp(reg2, "EXP-ER-01")
    moved = exp_cti["observations"].pop(0)
    exp_er["observations"].append(moved)
    rep2 = validate_registry_data(reg2, sch2, expected_manifest=exp2, observed_manifest=obs2, root=REPO_ROOT)
    assert rep2["contract_valid"] is False
    assert any(f"OBSERVATION_OWNERSHIP_MISMATCH[{moved['observation_id']}]" in e for e in rep2["errors"])


def test_f01_rejects_signed_delta_and_range_tampering(bundle):
    reg, sch, exp, obs = copy.deepcopy(bundle)
    delta_ob = _find_obs(reg, "KG4A-DELTA-RECALL-D-VS-FLAT")
    delta_ob["is_signed_delta"] = False
    delta_ob["range_min"] = 0.0
    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any("SIGNED_DELTA_SEMANTICS_MISMATCH[KG4A-DELTA-RECALL-D-VS-FLAT]" in e for e in rep["errors"])
    assert any("SOURCE_REVALIDATION_MISMATCH[KG4A-DELTA-RECALL-D-VS-FLAT::range_min]" in e for e in rep["errors"])


def test_f02_rejects_cohort_membership_and_status_swaps_preserving_counts(bundle):
    """F02: Mutating pair membership or swapping statuses while keeping all aggregate counts identical must fail."""
    reg, sch, exp, obs = copy.deepcopy(bundle)
    pairs = reg["cohort_reconciliation_app44b"]["pair_records"]
    # Swap COMPLETED <-> FAILED between pair 0 and pair 1; aggregate counts remain 10/20/14/6/54/74/71!
    p_comp = next(p for p in pairs if p["flat_status_in_snapshot"] == "COMPLETED")
    p_fail = next(p for p in pairs if p["flat_status_in_snapshot"] == "FAILED")
    p_comp["flat_status_in_snapshot"] = "FAILED"
    p_fail["flat_status_in_snapshot"] = "COMPLETED"
    # Also swap flat_run_id with kg_run_id on a pair
    p_comp["flat_run_id"], p_comp["kg_run_id"] = p_comp["kg_run_id"], p_comp["flat_run_id"]

    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any(f"APP44B_PAIR_RECORD_MISMATCH[{p_comp['pair_id']}]" in e for e in rep["errors"])
    assert any(f"APP44B_PAIR_RECORD_MISMATCH[{p_fail['pair_id']}]" in e for e in rep["errors"])


def test_f03_rejects_experiment_metadata_promotion_and_unsupported_model(bundle):
    """F03: Reject diagnostic->official / controlled->actual LLM promotions & unsupported model headers."""
    reg, sch, exp, obs = copy.deepcopy(bundle)
    llm1 = _find_exp(reg, "EXP-LLM-1")
    llm1["metric_eligibility"] = "OFFICIAL_ELIGIBLE"
    llm1["experiment_type"] = "LIVE_PROVIDER_PILOT"
    llm1["experimental_reproduction_status"] = "EXECUTED" if "EXECUTED" in str(llm1) else "EXTERNAL_PROVIDER_NON_DETERMINISTIC"
    llm1["provider_attribution"]["requested_model"] = "gpt-5-live"
    llm1["provider_attribution"]["controlled_provider_identity"] = "OpenAI"

    app44b = _find_exp(reg, "EXP-APP44B")
    app44b["provider_attribution"]["artifact_recorded_model_identifier"] = "gpt-5-live"

    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any("EXPERIMENT_METADATA_MISMATCH[EXP-LLM-1::metric_eligibility]" in e for e in rep["errors"])
    assert any("EXPERIMENT_METADATA_MISMATCH[EXP-LLM-1::experiment_type]" in e for e in rep["errors"])
    assert any("UNSUPPORTED_REQUESTED_MODEL_CLAIM[EXP-LLM-1]" in e for e in rep["errors"])
    assert any("CONTROLLED_PROVIDER_MISMATCH[EXP-LLM-1]" in e for e in rep["errors"])
    assert any("ARTIFACT_MODEL_ATTRIBUTION_MISMATCH[EXP-APP44B]" in e for e in rep["errors"])


def test_f04_rejects_coordinated_db_evaluation_replay_and_gate_tampering(bundle):
    """F04: Consistently modifying registry evaluation_runs counts + gate output and replay_runs
    must still fail because validator reads authoritative rows from read-only data/app.db."""
    from evidence_lib import evaluate_gate

    reg, sch, exp, obs = copy.deepcopy(bundle)
    own_by_id = {c["authoritative_case_id"]: c for c in reg["canonical_case_ownership"]}
    c01 = own_by_id["case_01_powershell_encoded"]

    # Coordinated tamper: mutate evaluation_runs[0] to look FULLY ELIGIBLE & consistent internally
    er0 = c01["evaluation_runs"][0]
    er0["evaluation_status"] = "EVALUATED"
    er0["leakage_status"] = "CLEAN"
    er0["tp"] = 5
    er0["fp"] = 0
    er0["tn"] = 1
    er0["fn"] = 0
    er0["canonical_gate_result"] = evaluate_gate(er0)
    assert er0["canonical_gate_result"]["eligible"] is True

    # Mutate replay_runs[0]
    c01["replay_runs"][0]["match_count"] = 99
    c01["replay_runs"][0]["replay_status"] = "SUCCEEDED"

    # Mutate Case 02 discrepancy flag
    c02 = own_by_id["case_02_scheduled_task"]
    c02["manifest_ticket_discrepancy_preserved"] = False

    rep = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep["contract_valid"] is False
    assert any(f"DB_EVAL_RECORD_MISMATCH[case_01_powershell_encoded::{er0['id']}" in e for e in rep["errors"])
    assert any(f"DB_DERIVED_GATE_MISMATCH[case_01_powershell_encoded::{er0['id']}]" in e for e in rep["errors"])
    assert any(f"DB_REPLAY_RECORD_MISMATCH[case_01_powershell_encoded::{c01['replay_runs'][0]['id']}" in e for e in rep["errors"])
    assert any("MANIFEST_TICKET_DISCREPANCY_FLAG_MISMATCH[case_02_scheduled_task]" in e for e in rep["errors"])


def test_f05_requires_manifests_and_blocks_computed_fingerprint_promotion(bundle):
    """F05: Official path rejects missing manifests and blocks promoting FINGERPRINT_COMPUTED to VERIFIED_MATCH."""
    reg, sch, exp, obs = copy.deepcopy(bundle)

    rep_no_exp = validate_registry_data(reg, sch, expected_manifest=None, observed_manifest=obs, root=REPO_ROOT)
    assert rep_no_exp["contract_valid"] is False
    assert any("MISSING_EXPECTED_MANIFEST" in e for e in rep_no_exp["errors"])

    rep_no_obs = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=None, root=REPO_ROOT)
    assert rep_no_obs["contract_valid"] is False
    assert any("MISSING_OBSERVED_MANIFEST" in e for e in rep_no_obs["errors"])

    # Attempt to promote a FINGERPRINT_COMPUTED artifact into historical VERIFIED_MATCH by editing BOTH manifests
    comp_entry = next(a for a in obs["artifacts"] if a["verification_status"] == "FINGERPRINT_COMPUTED")
    exp["expected_artifacts"][comp_entry["path"]] = {
        "path": comp_entry["path"],
        "expected_sha256": comp_entry["observed_sha256"],
        "expected_size_bytes": comp_entry["observed_size_bytes"],
        "expected_hash_source": "AW08_C01_OBSERVED_ARTIFACT_MANIFEST.json",
    }
    comp_entry["expected_sha256"] = comp_entry["observed_sha256"]
    comp_entry["expected_size_bytes"] = comp_entry["observed_size_bytes"]
    comp_entry["expected_hash_source"] = "AW08_C01_OBSERVED_ARTIFACT_MANIFEST.json"
    comp_entry["verification_status"] = "VERIFIED_MATCH"

    rep_promo = validate_registry_data(reg, sch, expected_manifest=exp, observed_manifest=obs, root=REPO_ROOT)
    assert rep_promo["contract_valid"] is False
    assert any("UNTRUSTED_EXPECTED_MANIFEST_MUTATION" in e for e in rep_promo["errors"])
    assert any(f"INVALID_EXPECTED_HASH_SOURCE[{comp_entry['path']}]" in e for e in rep_promo["errors"])

