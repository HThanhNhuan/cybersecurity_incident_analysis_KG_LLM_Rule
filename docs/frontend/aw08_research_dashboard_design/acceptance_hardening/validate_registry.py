"""
AW-08 C01 ACCEPTANCE HARDENING -- Independent Registry Validator.

Enforces B01-B08 and Final Targeted Closure (F01-F05) acceptance criteria:
  F01 (B01/B08): Complete trusted observation metadata & value revalidation against SPECS and live files
  F02 (B03):     Independent APP-4.4B cohort reconstruction (pair membership, statuses, baseline, 20+54=74/71)
  F03 (B04):     Scientific experiment metadata & source-backed provider attribution enforcement
  F04 (B06):     Independent DB evaluation_runs, replay_runs, sigma_rules, YAML & Gate derivation for Case 01-03
  F05 (B07):     Mandatory expected/observed manifests, hash/size/status attribution, no computed-hash promotion
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from evidence_lib import (
    REPO_ROOT,
    _sqlite_ro,
    evaluate_gate,
    is_finite_number,
    locator_string,
    namespace_conflicts,
    resolve_safe,
    validate_confusion,
    validate_observation,
    validate_provider_attribution,
    verify_artifact,
)
from extract_evidence import (
    AUTHORITATIVE_CASE_RULE_BINDINGS,
    EXPERIMENT_METADATA,
    compute_gt_gate_by_case,
    compute_integrity_rollup,
    extract_app44b_cohort_reconciliation,
    extract_spec,
    verify_gate_parity_with_ts,
)
from extraction_specs import APP_DB, R5_EV, SPECS, artifact_paths

PATCH_DIR = Path(__file__).resolve().parent
DEFAULT_SCHEMA = PATCH_DIR / "AW08_C01_CONTRACT_SCHEMA.json"
DEFAULT_REGISTRY = PATCH_DIR / "AW08_C01_GENERATED_SCIENTIFIC_REGISTRY.json"
DEFAULT_EXPECTED = PATCH_DIR / "AW08_C01_EXPECTED_ARTIFACT_MANIFEST.json"
DEFAULT_OBSERVED = PATCH_DIR / "AW08_C01_OBSERVED_ARTIFACT_MANIFEST.json"

CANONICAL_EXPECTED_DB_SHA256 = "a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5"
_DISALLOWED_HASH_SOURCE_TOKENS = (
    "acceptance_hardening",
    "OBSERVED_ARTIFACT_MANIFEST",
    "GENERATED_SCIENTIFIC_REGISTRY",
    "final_evidence_patch",
)


def _float_or_eq(a: Any, b: Any, tol: float = 1e-12) -> bool:
    if a is None or b is None:
        return a is None and b is None
    if is_finite_number(a) and is_finite_number(b):
        return abs(float(a) - float(b)) <= tol
    return a == b


def _validate_manifests(
    expected_manifest: dict[str, Any] | None,
    observed_manifest: dict[str, Any] | None,
    root: Path | None,
    trusted_specs: list[dict],
    require_manifests: bool,
    check_trusted_expected: bool,
    errors: list[str],
) -> tuple[dict[str, dict], dict[str, dict]]:
    """F05: Enforce mandatory manifests, attribution, and physical hash/status consistency."""
    live_art_cache: dict[str, dict] = {}
    if expected_manifest is None:
        if require_manifests:
            errors.append("MISSING_EXPECTED_MANIFEST: official acceptance requires expected artifact manifest")
        exp_map: dict[str, dict] = {}
    else:
        exp_map = expected_manifest.get("expected_artifacts", {})
        if check_trusted_expected and trusted_specs is SPECS and DEFAULT_EXPECTED.is_file():
            trusted_exp = json.loads(DEFAULT_EXPECTED.read_text(encoding="utf-8")).get("expected_artifacts", {})
            if exp_map != trusted_exp:
                errors.append("UNTRUSTED_EXPECTED_MANIFEST_MUTATION: expected_artifacts deviates from historical manifest")
        for path, entry in exp_map.items():
            src_ref = str(entry.get("expected_hash_source") or "")
            if not src_ref or any(tok in src_ref for tok in _DISALLOWED_HASH_SOURCE_TOKENS):
                errors.append(f"INVALID_EXPECTED_HASH_SOURCE[{path}]: {src_ref!r}")

    if observed_manifest is None:
        if require_manifests:
            errors.append("MISSING_OBSERVED_MANIFEST: official acceptance requires observed artifact manifest")
        return exp_map, live_art_cache

    if observed_manifest.get("expected_manifest_reference") != DEFAULT_EXPECTED.name:
        errors.append(
            f"UNEXPECTED_MANIFEST_REFERENCE: expected {DEFAULT_EXPECTED.name!r}, "
            f"got {observed_manifest.get('expected_manifest_reference')!r}"
        )

    obs_list = observed_manifest.get("artifacts", [])
    obs_paths = [a.get("path") for a in obs_list]
    if len(obs_paths) != len(set(obs_paths)):
        dups = sorted({p for p in obs_paths if obs_paths.count(p) > 1})
        errors.append(f"DUPLICATE_OBSERVED_MANIFEST_ENTRIES: {dups}")

    if trusted_specs is SPECS:
        expected_required_paths = set(artifact_paths()) | {APP_DB} | {
            f"outputs/rule_generation/examples/{cid}/sigma_rule.yml" for cid in AUTHORITATIVE_CASE_RULE_BINDINGS
        }
        missing_entries = sorted(expected_required_paths - set(obs_paths))
        if missing_entries:
            errors.append(f"MISSING_OBSERVED_MANIFEST_ENTRIES: {missing_entries}")

    for art in obs_list:
        st = art.get("verification_status")
        path = art.get("path")
        exp_entry = exp_map.get(path, {})

        if art.get("expected_sha256") != exp_entry.get("expected_sha256"):
            errors.append(f"EXPECTED_SHA_ATTRIBUTION_MISMATCH[{path}]")
        if art.get("expected_size_bytes") != exp_entry.get("expected_size_bytes"):
            errors.append(f"EXPECTED_SIZE_ATTRIBUTION_MISMATCH[{path}]")
        if art.get("expected_hash_source") != exp_entry.get("expected_hash_source"):
            errors.append(f"EXPECTED_HASH_SOURCE_ATTRIBUTION_MISMATCH[{path}]")

        if st == "VERIFIED_MATCH":
            if not exp_entry or not exp_entry.get("expected_sha256"):
                errors.append(f"FABRICATED_VERIFIED_MATCH[{path}]: reported VERIFIED_MATCH with no historical expected_sha256")
            elif art.get("observed_sha256") != exp_entry.get("expected_sha256"):
                errors.append(f"HASH_MISMATCH_MASKED_AS_VERIFIED[{path}]")
            if exp_entry.get("expected_size_bytes") is not None and art.get("observed_size_bytes") != exp_entry.get("expected_size_bytes"):
                errors.append(f"SIZE_MISMATCH_MASKED_AS_VERIFIED[{path}]")
        if st == "MISSING" and art.get("observed_size_bytes") == 0:
            errors.append(f"MISSING_ARTIFACT_GIVEN_ZERO_SIZE[{path}]")
        if st in ("HASH_MISMATCH", "SIZE_MISMATCH", "MISSING", "PATH_REJECTED"):
            errors.append(f"ARTIFACT_INTEGRITY_FAILURE[{path}]: {st}")

        if root is not None and path:
            fresh = verify_artifact(path, exp_entry, root=root)
            live_art_cache[path] = fresh
            if fresh["verification_status"] in ("HASH_MISMATCH", "SIZE_MISMATCH", "MISSING", "PATH_REJECTED"):
                errors.append(f"PHYSICAL_RECHECK_FAILURE[{path}]: {fresh['verification_status']}")
            if st != fresh.get("verification_status"):
                errors.append(
                    f"INTEGRITY_STATUS_PROMOTION_OR_MISMATCH[{path}]: manifest={st!r} != fresh={fresh.get('verification_status')!r}"
                )
            if fresh.get("observed_sha256") != art.get("observed_sha256") or fresh.get("observed_size_bytes") != art.get("observed_size_bytes"):
                errors.append(
                    f"STALE_SNAPSHOT_FINGERPRINT[{path}]: manifest recorded sha={art.get('observed_sha256')}/sz={art.get('observed_size_bytes')} "
                    f"!= live physical sha={fresh.get('observed_sha256')}/sz={fresh.get('observed_size_bytes')}"
                )
    return exp_map, live_art_cache


def _validate_source_observations(
    registry: dict[str, Any],
    root: Path,
    trusted_specs: list[dict],
    live_art_cache: dict[str, dict],
    obs_by_id: dict[str, dict],
    obs_container_qid: dict[str, str | None],
    errors: list[str],
) -> None:
    """F01: Independent source revalidation of values, counts, and all scientific metadata."""
    live_gt_gate_by_case = compute_gt_gate_by_case(root)
    spec_ids = [s["id"] for s in trusted_specs]
    exact_fields = (
        "metric_kind", "qualified_id", "historical_id",
        "claim_extraction_status", "claim_verification_status",
        "numerator", "denominator", "contributing_unit_count", "contributing_unit_name",
        "source_decimals", "metric_eligibility", "ground_truth_availability",
        "evaluation_scope", "interpretation_boundary",
        "range_min", "range_max", "value_origin", "artifact_integrity_status",
        "expected_value", "expected_source",
    )

    for s in trusted_specs:
        sid = s["id"]
        reg_o = obs_by_id.get(sid)
        if reg_o is None:
            errors.append(f"MISSING_TRUSTED_SPEC_OBSERVATION[{sid}]")
            continue

        if obs_container_qid.get(sid) != s["qid"] or reg_o.get("qualified_id") != obs_container_qid.get(sid):
            errors.append(
                f"OBSERVATION_OWNERSHIP_MISMATCH[{sid}]: spec qid={s['qid']!r}, "
                f"container={obs_container_qid.get(sid)!r}, obs.qualified_id={reg_o.get('qualified_id')!r}"
            )
        if reg_o.get("source_artifact_path") != s["src"]["path"]:
            errors.append(f"UNTRUSTED_SOURCE_PATH[{sid}]: expected {s['src']['path']!r}, got {reg_o.get('source_artifact_path')!r}")
        expected_loc = locator_string(s["src"])
        if reg_o.get("source_locator") != expected_loc:
            errors.append(f"UNTRUSTED_SOURCE_LOCATOR[{sid}]: expected {expected_loc!r}, got {reg_o.get('source_locator')!r}")
        if reg_o.get("aggregation_method") != s["agg"]:
            errors.append(f"UNTRUSTED_AGGREGATION_METHOD[{sid}]: expected {s['agg']!r}, got {reg_o.get('aggregation_method')!r}")
        if reg_o.get("sample_unit") != s["unit"]:
            errors.append(f"UNTRUSTED_SAMPLE_UNIT[{sid}]")

        re_o = extract_spec(s, root, live_art_cache, live_gt_gate_by_case)
        if reg_o.get("source_artifact_sha256_observed") != re_o.get("source_artifact_sha256_observed"):
            errors.append(f"SOURCE_HASH_MISMATCH[{sid}]: registry {reg_o.get('source_artifact_sha256_observed')} != live {re_o.get('source_artifact_sha256_observed')}")

        for fld in exact_fields:
            if not _float_or_eq(reg_o.get(fld), re_o.get(fld)):
                errors.append(f"SOURCE_REVALIDATION_MISMATCH[{sid}::{fld}]: registry={reg_o.get(fld)!r} != live_source={re_o.get(fld)!r}")

        if bool(reg_o.get("is_signed_delta", False)) != bool(re_o.get("is_signed_delta", False)) or (
            ("is_signed_delta" in reg_o) != ("is_signed_delta" in re_o)
        ):
            errors.append(
                f"SIGNED_DELTA_SEMANTICS_MISMATCH[{sid}]: registry={reg_o.get('is_signed_delta')!r} != live={re_o.get('is_signed_delta')!r}"
            )

        for val_fld in ("recorded_value", "recalculated_value"):
            rv_reg, rv_live = reg_o.get(val_fld), re_o.get(val_fld)
            if not _float_or_eq(rv_reg, rv_live):
                errors.append(f"SOURCE_VALUE_MISMATCH[{sid}::{val_fld}]: registry={rv_reg!r} != live_source={rv_live!r}")

    for extra_id in set(obs_by_id.keys()) - set(spec_ids):
        errors.append(f"UNTRUSTED_EXTRA_OBSERVATION[{extra_id}]")


def _validate_experiment_metadata_and_providers(
    registry: dict[str, Any],
    obs_by_id: dict[str, dict],
    errors: list[str],
) -> None:
    """F03: Enforce EXPERIMENT_METADATA policy & source-backed provider attribution across all experiments."""
    exp_by_qid = {e.get("qualified_id"): e for e in registry.get("experiments", [])}
    missing_exps = sorted(set(EXPERIMENT_METADATA.keys()) - set(exp_by_qid.keys()))
    extra_exps = sorted(set(exp_by_qid.keys()) - set(EXPERIMENT_METADATA.keys()))
    if missing_exps:
        errors.append(f"MISSING_EXPERIMENTS: {missing_exps}")
    if extra_exps:
        errors.append(f"UNTRUSTED_EXTRA_EXPERIMENTS: {extra_exps}")

    policy_fields = (
        ("historical_id", "historical_id"),
        ("title", "title"),
        ("experiment_type", "experiment_type"),
        ("execution_lifecycle", "execution_lifecycle"),
        ("ground_truth_availability", "ground_truth_availability"),
        ("metric_eligibility", "metric_eligibility"),
        ("reproducibility_status", "reproducibility_status"),
        ("evidence_reconstruction_status", "evidence_reconstruction_status"),
        ("experimental_reproduction_status", "experimental_reproduction_status"),
        ("hypothesis_provenance", "hypothesis_provenance"),
    )

    for qid, meta in EXPERIMENT_METADATA.items():
        if qid not in exp_by_qid:
            continue
        exp = exp_by_qid[qid]
        for exp_k, meta_k in policy_fields:
            if exp.get(exp_k) != meta[meta_k]:
                errors.append(f"EXPERIMENT_METADATA_MISMATCH[{qid}::{exp_k}]: expected {meta[meta_k]!r}, got {exp.get(exp_k)!r}")

        if exp.get("experimental_reproduction_status") == "EXECUTED":
            errors.append(f"UNSUPPORTED_EXECUTION_PROMOTION[{qid}]")

        qobs = exp.get("observations", [])
        expected_vcounts = {
            "total": len(qobs),
            "confirmed": sum(1 for o in qobs if o.get("claim_verification_status") == "RECALCULATION_CONFIRMED"),
            "recorded_only": sum(1 for o in qobs if o.get("claim_verification_status") == "RECORDED_ONLY"),
            "derived": sum(1 for o in qobs if o.get("claim_verification_status") == "DERIVED_FROM_SOURCE_COUNTS"),
            "discrepant": sum(1 for o in qobs if o.get("claim_verification_status") == "RECALCULATION_DISCREPANT"),
            "not_recorded_or_unavailable": sum(
                1 for o in qobs
                if o.get("claim_verification_status") in ("NOT_RECORDED", "SOURCE_UNAVAILABLE", "LOCATOR_INVALID", "INCOMPLETE", "INVALID_VALUE", "ZERO_DENOMINATOR")
            ),
        }
        if exp.get("claim_verification_summary") != expected_vcounts:
            errors.append(f"EXPERIMENT_SUMMARY_MISMATCH[{qid}]")

        expected_rollup = compute_integrity_rollup([o.get("artifact_integrity_status", "UNAVAILABLE") for o in qobs])
        if exp.get("artifact_integrity_status") != expected_rollup:
            errors.append(f"EXPERIMENT_INTEGRITY_ROLLUP_MISMATCH[{qid}]: expected {expected_rollup!r}, got {exp.get('artifact_integrity_status')!r}")

        pa = exp.get("provider_attribution", {})
        if pa.get("requested_model") is not None:
            errors.append(f"UNSUPPORTED_REQUESTED_MODEL_CLAIM[{qid}]: {pa.get('requested_model')!r}")
        if pa.get("independently_established_runtime_model") is not None:
            errors.append(f"UNVERIFIED_RUNTIME_MODEL_CLAIM[{qid}]: runtime HTTP model headers were never recorded")
        if pa.get("provider_metadata_status") != meta["provider_status"]:
            errors.append(f"PROVIDER_STATUS_MISMATCH[{qid}]: expected {meta['provider_status']!r}, got {pa.get('provider_metadata_status')!r}")

        expected_ctrl = meta.get("controlled_id")
        ctrl_oid = meta.get("controlled_id_obs")
        if ctrl_oid and ctrl_oid in obs_by_id and obs_by_id[ctrl_oid].get("claim_extraction_status") == "EXTRACTED":
            expected_ctrl = obs_by_id[ctrl_oid].get("recorded_value")
        if pa.get("controlled_provider_identity") != expected_ctrl:
            errors.append(f"CONTROLLED_PROVIDER_MISMATCH[{qid}]: expected {expected_ctrl!r}, got {pa.get('controlled_provider_identity')!r}")

        m_oid = meta.get("model_obs_id")
        expected_model = None
        if m_oid and m_oid in obs_by_id and obs_by_id[m_oid].get("claim_extraction_status") == "EXTRACTED":
            expected_model = obs_by_id[m_oid].get("recorded_value")
        if pa.get("artifact_recorded_model_identifier") != expected_model:
            errors.append(
                f"ARTIFACT_MODEL_ATTRIBUTION_MISMATCH[{qid}]: expected {expected_model!r}, got {pa.get('artifact_recorded_model_identifier')!r}"
            )
        if m_oid and m_oid in obs_by_id:
            m_obs = obs_by_id[m_oid]
            claimed = pa.get("artifact_recorded_model_identifier")
            if m_obs["claim_extraction_status"] == "EXTRACTED":
                src_models = [m_obs["recorded_value"]] if isinstance(m_obs.get("recorded_value"), str) else []
                for pe in validate_provider_attribution(claimed, src_models):
                    errors.append(f"PROVIDER_ATTRIBUTION_ERROR[{qid}]: {pe}")
                if isinstance(m_obs.get("recalculated_value"), list):
                    for pe in validate_provider_attribution(claimed, m_obs["recalculated_value"]):
                        errors.append(f"PROVIDER_ATTRIBUTION_INDEPENDENT_ERROR[{qid}]: {pe}")
            elif claimed is not None:
                errors.append(f"PROVIDER_ATTRIBUTION_UNSUPPORTED[{qid}]: model {claimed!r} asserted when artifact probe is NOT_RECORDED")


def _validate_app44b_cohort(
    registry: dict[str, Any],
    obs_by_id: dict[str, dict],
    root: Path | None,
    check_live_db: bool,
    errors: list[str],
) -> None:
    """F02: Reconstruct APP-4.4B cohort directly from artifacts and snapshot/live SQLite DBs."""
    coh = registry.get("cohort_reconciliation_app44b", {})
    expected_counts = {
        "paired_cases_reported": 10,
        "paired_runs_reported": 20,
        "matched_pair_run_ids_in_snapshot": 20,
        "completed_pair_runs_in_snapshot": 14,
        "failed_pair_runs_in_snapshot": 6,
        "preexisting_baseline_runs_in_snapshot": 54,
        "total_snapshot_runs": 74,
        "architecture_filtered_snapshot_runs": 71,
    }
    for k, exp_v in expected_counts.items():
        if coh.get(k) != exp_v:
            errors.append(f"APP44B_COHORT_COUNT_MISMATCH[{k}]: expected {exp_v}, got {coh.get(k)!r}")

    if not str(coh.get("cohort_resolution_status", "")).startswith("RECONCILED_EXACT_COHORT"):
        errors.append(f"APP44B_COHORT_RECONCILIATION_MISMATCH: {coh.get('cohort_resolution_status')}")

    claimed_obs = obs_by_id.get("APP44B-CLAIMED-RUNS")
    if (
        not claimed_obs
        or claimed_obs.get("claim_verification_status") != "RECALCULATION_DISCREPANT"
        or claimed_obs.get("recorded_value") != 20
        or claimed_obs.get("recalculated_value") != 71
    ):
        errors.append("APP44B_CLAIMED_RUNS_DISCREPANCY_NOT_PRESERVED")

    if check_live_db and root is not None:
        live_coh = extract_app44b_cohort_reconciliation(root)
        for k in (
            "paired_cases_reported", "paired_runs_reported", "matched_pair_run_ids_in_snapshot",
            "completed_pair_runs_in_snapshot", "failed_pair_runs_in_snapshot",
            "preexisting_baseline_runs_in_snapshot", "total_snapshot_runs",
            "architecture_filtered_snapshot_runs", "cohort_resolution_status",
        ):
            if coh.get(k) != live_coh.get(k):
                errors.append(f"APP44B_LIVE_COHORT_MISMATCH[{k}]: registry={coh.get(k)!r} != live={live_coh.get(k)!r}")

        reg_pairs = coh.get("pair_records", [])
        live_pairs = live_coh.get("pair_records", [])
        if len(reg_pairs) != len(live_pairs):
            errors.append(f"APP44B_PAIR_COUNT_MISMATCH: registry={len(reg_pairs)} != live={len(live_pairs)}")
        else:
            reg_by_pid = {p.get("pair_id"): p for p in reg_pairs}
            live_by_pid = {p.get("pair_id"): p for p in live_pairs}
            if set(reg_by_pid.keys()) != set(live_by_pid.keys()):
                errors.append("APP44B_PAIR_MEMBERSHIP_MISMATCH")
            for pid, lp in live_by_pid.items():
                rp = reg_by_pid.get(pid)
                if rp != lp:
                    errors.append(f"APP44B_PAIR_RECORD_MISMATCH[{pid}]: registry={rp!r} != live={lp!r}")


def _validate_canonical_ownership(
    registry: dict[str, Any],
    root: Path | None,
    check_live_db: bool,
    errors: list[str],
) -> None:
    """F04: Verify Case 01-03 ownership, DB sigma_rules, evaluation_runs, replay_runs, and DB-derived Gate."""
    ns_records: list[dict] = []
    seen_cases: set[str] = set()
    db_con = _sqlite_ro(resolve_safe(APP_DB, root)) if (check_live_db and root is not None and (root / APP_DB).is_file()) else None
    ev_records: list[dict] = []
    if root is not None:
        ev_p = root / R5_EV
        if ev_p.is_file():
            ev_records = [json.loads(l) for l in ev_p.read_text(encoding="utf-8").splitlines() if l.strip()]

    try:
        for c in registry.get("canonical_case_ownership", []):
            cid = c.get("authoritative_case_id")
            if cid in seen_cases:
                errors.append(f"DUPLICATE_CANONICAL_CASE: {cid}")
            seen_cases.add(cid)
            auth = AUTHORITATIVE_CASE_RULE_BINDINGS.get(cid)
            if not auth:
                errors.append(f"UNKNOWN_CANONICAL_CASE: {cid}")
                continue
            for k_auth, k_rec in (
                ("db_rule_id", "db_rule_id"),
                ("logical_rule_id", "logical_rule_id"),
                ("version", "rule_version"),
                ("yaml_uuid", "sigma_yaml_uuid"),
                ("ticket_id", "ticket_id"),
                ("manifest_ticket_id", "manifest_ticket_id"),
                ("technique_id", "attack_technique_id"),
            ):
                if c.get(k_rec) != auth[k_auth]:
                    errors.append(f"OWNERSHIP_MISMATCH[{cid}::{k_rec}]: expected {auth[k_auth]!r}, got {c.get(k_rec)!r}")
            if c.get("manifest_ticket_discrepancy_preserved") != (c.get("ticket_id") != c.get("manifest_ticket_id")):
                errors.append(f"MANIFEST_TICKET_DISCREPANCY_FLAG_MISMATCH[{cid}]")
            if c.get("yaml_file_uuid") is not None and c.get("yaml_file_uuid") != auth["yaml_uuid"]:
                errors.append(f"YAML_FILE_UUID_MISMATCH[{cid}]: expected {auth['yaml_uuid']!r}, got {c.get('yaml_file_uuid')!r}")
            ns_records.append({"value": c["db_rule_id"], "namespace": "db_sigma_rules_id", "owner": cid})
            ns_records.append({"value": c["sigma_yaml_uuid"], "namespace": "sigma_yaml_uuid", "owner": cid})

            got_eval_ids = sorted(er.get("id") for er in c.get("evaluation_runs", []))
            if got_eval_ids != sorted(auth["expected_eval_ids"]):
                errors.append(f"EVAL_RUN_IDS_MISMATCH[{cid}]: expected {sorted(auth['expected_eval_ids'])}, got {got_eval_ids}")
            got_rep_ids = sorted(rr.get("id") for rr in c.get("replay_runs", []))
            if got_rep_ids != sorted(auth["expected_replay_ids"]):
                errors.append(f"REPLAY_RUN_IDS_MISMATCH[{cid}]: expected {sorted(auth['expected_replay_ids'])}, got {got_rep_ids}")
            if len(c.get("benchmark_event_ids", [])) != auth["expected_benchmark_event_count"]:
                errors.append(f"BENCHMARK_EVENT_OWNERSHIP_COUNT_MISMATCH[{cid}]")
            if ev_records:
                actual_ev = sorted(e["benchmark_event_id"] for e in ev_records if cid in (e.get("target_case_ids") or []))
                if sorted(c.get("benchmark_event_ids", [])) != actual_ev:
                    errors.append(f"BENCHMARK_EVENT_IDS_MISMATCH[{cid}]")

            if db_con is not None:
                tot_case_rows = db_con.execute(
                    "SELECT count(*) FROM sigma_rules WHERE authoritative_case_id = ?", (cid,)
                ).fetchone()[0]
                if c.get("total_case_rule_rows_in_db") != tot_case_rows:
                    errors.append(f"DB_CASE_RULE_ROW_COUNT_MISMATCH[{cid}]: registry={c.get('total_case_rule_rows_in_db')} != db={tot_case_rows}")

                row = db_con.execute("""
                    SELECT sr.id, sr.authoritative_case_id, sr.logical_rule_id, sr.version, sr.generation_run_id,
                           sr.detection_specification_id, sr.artifact_path, sr.artifact_sha256,
                           sr.sigma_yaml, sr.manifest, st.ticket_id
                    FROM sigma_rules sr
                    LEFT JOIN generation_runs gr ON gr.id = sr.generation_run_id
                    LEFT JOIN security_tickets st ON st.id = gr.ticket_id
                    WHERE sr.id = ?
                """, (auth["db_rule_id"],)).fetchone()
                if not row:
                    errors.append(f"DB_RULE_MISSING[{cid}]")
                else:
                    manifest_db = json.loads(row[9]) if row[9] else {}
                    m_yaml = re.search(r"^id:\s*([0-9a-fA-F-]{36})", row[8] or "", re.M)
                    yaml_uuid_db = m_yaml.group(1) if m_yaml else manifest_db.get("rule_id")
                    if (
                        row[1] != cid
                        or c.get("logical_rule_id") != row[2]
                        or c.get("rule_version") != row[3]
                        or c.get("generation_run_id") != row[4]
                        or c.get("detection_specification_id") != row[5]
                        or c.get("artifact_path") != row[6]
                        or c.get("artifact_sha256_db") != row[7]
                        or c.get("sigma_yaml_uuid") != yaml_uuid_db
                        or c.get("manifest_ticket_id") != manifest_db.get("ticket_id")
                        or c.get("ticket_id") != row[10]
                    ):
                        errors.append(f"CROSS_RECORD_DB_OWNERSHIP_MISMATCH[{cid}]: registry contradicts data/app.db sigma_rules/manifest/ticket")

                # Independently read ALL evaluation_runs from data/app.db & derive Gate decisions from DB source
                db_eval_rows = db_con.execute("""
                    SELECT id, evaluation_status, ground_truth_status, benchmark_type, leakage_status,
                           tp, fp, tn, fn, precision, recall, f1_score, false_positive_rate
                    FROM evaluation_runs WHERE rule_id = ? ORDER BY evaluated_at ASC
                """, (auth["db_rule_id"],)).fetchall()
                reg_eval_by_id = {er.get("id"): er for er in c.get("evaluation_runs", [])}
                if sorted(r[0] for r in db_eval_rows) != sorted(reg_eval_by_id.keys()):
                    errors.append(f"DB_EVAL_RUN_SET_MISMATCH[{cid}]")
                for db_r in db_eval_rows:
                    db_er = {
                        "id": db_r[0], "evaluation_status": db_r[1], "ground_truth_status": db_r[2],
                        "benchmark_type": db_r[3], "leakage_status": db_r[4],
                        "tp": db_r[5], "fp": db_r[6], "tn": db_r[7], "fn": db_r[8],
                        "precision": db_r[9], "recall": db_r[10], "f1_score": db_r[11], "false_positive_rate": db_r[12],
                    }
                    reg_er = reg_eval_by_id.get(db_er["id"])
                    if reg_er is None:
                        continue
                    for fld, db_v in db_er.items():
                        if not _float_or_eq(reg_er.get(fld), db_v):
                            errors.append(f"DB_EVAL_RECORD_MISMATCH[{cid}::{db_er['id']}::{fld}]: registry={reg_er.get(fld)!r} != db={db_v!r}")
                    auth_gate = evaluate_gate(db_er)
                    if reg_er.get("canonical_gate_result") != auth_gate:
                        errors.append(f"DB_DERIVED_GATE_MISMATCH[{cid}::{db_er['id']}]: registry gate contradicts DB-derived canonical Gate")
                    if db_er.get("evaluation_status") == "PARTIALLY_EVALUATED" and auth_gate["eligible"]:
                        errors.append(f"GATE_PROMOTED_PARTIALLY_EVALUATED[{cid}::{db_er['id']}]")

                # Independently read ALL replay_runs from data/app.db
                db_rep_rows = db_con.execute("""
                    SELECT id, replay_status, telemetry_source, events_evaluated, match_count, execution_error_count, raw_matches
                    FROM replay_runs WHERE rule_id = ? ORDER BY executed_at ASC
                """, (auth["db_rule_id"],)).fetchall()
                reg_rep_by_id = {rr.get("id"): rr for rr in c.get("replay_runs", [])}
                if sorted(r[0] for r in db_rep_rows) != sorted(reg_rep_by_id.keys()):
                    errors.append(f"DB_REPLAY_RUN_SET_MISMATCH[{cid}]")
                c02_mde_count = None
                for db_r in db_rep_rows:
                    db_rr = {
                        "id": db_r[0], "replay_status": db_r[1], "telemetry_source": db_r[2],
                        "events_evaluated": db_r[3], "match_count": db_r[4], "execution_error_count": db_r[5],
                    }
                    if cid == "case_02_scheduled_task" and db_r[6]:
                        parsed_m = json.loads(db_r[6])
                        if isinstance(parsed_m, list):
                            c02_mde_count = sum(1 for m in parsed_m if str(m.get("event_id", "")).startswith("mde_"))
                    reg_rr = reg_rep_by_id.get(db_rr["id"])
                    if reg_rr is None:
                        continue
                    for fld, db_v in db_rr.items():
                        if reg_rr.get(fld) != db_v:
                            errors.append(f"DB_REPLAY_RECORD_MISMATCH[{cid}::{db_rr['id']}::{fld}]: registry={reg_rr.get(fld)!r} != db={db_v!r}")
                if c.get("replay_case02_event_ids_count") != c02_mde_count:
                    errors.append(f"DB_REPLAY_MDE_COUNT_MISMATCH[{cid}]: registry={c.get('replay_case02_event_ids_count')!r} != db={c02_mde_count!r}")
            else:
                for er in c.get("evaluation_runs", []):
                    expected_gate = evaluate_gate(er)
                    if er.get("canonical_gate_result") != expected_gate:
                        errors.append(f"GATE_DECISION_MISMATCH[{cid}::{er.get('id')}]")
                    if er.get("evaluation_status") == "PARTIALLY_EVALUATED" and expected_gate["eligible"]:
                        errors.append(f"GATE_PROMOTED_PARTIALLY_EVALUATED[{cid}::{er.get('id')}]")
    finally:
        if db_con is not None:
            db_con.close()

    if len(seen_cases) != 3:
        errors.append(f"MISSING_CANONICAL_CASES: found {sorted(seen_cases)}")

    for ne in namespace_conflicts(ns_records):
        errors.append(f"NAMESPACE_CONFLICT: {ne}")


def validate_registry_data(
    registry: dict[str, Any],
    schema: dict[str, Any],
    expected_manifest: dict[str, Any] | None = None,
    observed_manifest: dict[str, Any] | None = None,
    root: Path | None = REPO_ROOT,
    trusted_specs: list[dict] | None = None,
    revalidate_sources: bool = True,
    check_live_db: bool = True,
    check_ts_parity: bool = True,
    require_manifests: bool = True,
    check_trusted_expected: bool = True,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    trusted_specs = trusted_specs if trusted_specs is not None else SPECS

    # 1. JSON Schema Draft 2020-12 strict discriminated union validation
    v = Draft202012Validator(schema)
    for err in sorted(v.iter_errors(registry), key=lambda e: list(e.path)):
        loc = ".".join(str(p) for p in err.path) or "<root>"
        errors.append(f"SCHEMA_ERROR[{loc}]: {err.message}")

    # 2. Duplicate experiment IDs / observation IDs / container index
    qids = [e.get("qualified_id") for e in registry.get("experiments", [])]
    if len(qids) != len(set(qids)):
        dups = sorted({q for q in qids if qids.count(q) > 1})
        errors.append(f"DUPLICATE_EXPERIMENT_IDS: {dups}")

    all_obs: list[dict] = []
    obs_by_id: dict[str, dict] = {}
    obs_container_qid: dict[str, str | None] = {}
    for exp in registry.get("experiments", []):
        if "PREREGISTERED" in str(exp.get("hypothesis_provenance", "")).upper():
            errors.append(f"UNSUPPORTED_PREREGISTERED_CLAIM[{exp.get('qualified_id')}]")
        for o in exp.get("observations", []):
            oid = o.get("observation_id")
            if oid in obs_by_id:
                errors.append(f"DUPLICATE_OBSERVATION_ID: {oid}")
            obs_by_id[oid] = o
            obs_container_qid[oid] = exp.get("qualified_id")
            all_obs.append(o)
            for oe in validate_observation(o):
                errors.append(f"OBS_CONTRACT_ERROR[{oid}]: {oe}")

    # F05 (B07): Mandatory manifest integrity & no computed-fingerprint promotion
    _, live_art_cache = _validate_manifests(
        expected_manifest, observed_manifest, root, trusted_specs,
        require_manifests=require_manifests,
        check_trusted_expected=check_trusted_expected,
        errors=errors,
    )

    # F01 (B01/B08): Complete source & metadata revalidation against trusted SPECS and live files
    if revalidate_sources and root is not None:
        _validate_source_observations(registry, root, trusted_specs, live_art_cache, obs_by_id, obs_container_qid, errors)

    # 3. Confusion matrix + RULE-5 6/5/4 consistency
    for case_code, expected_n in (("C01", 6), ("C02", 5), ("C03", 4)):
        cm = {}
        ok = True
        for k in ("tp", "fp", "tn", "fn"):
            ob = obs_by_id.get(f"R5-{case_code}-{k.upper()}")
            if ob and isinstance(ob.get("recorded_value"), int):
                cm[k] = ob["recorded_value"]
            else:
                ok = False
        ev_ob = obs_by_id.get(f"R5-{case_code}-EVENTS")
        ev_n = ev_ob.get("recorded_value") if ev_ob else None
        if ok:
            if ev_n != expected_n:
                errors.append(f"RULE5_CASE_EVENT_COUNT_ERROR[{case_code}]: expected {expected_n}, got {ev_n}")
            for ce in validate_confusion(cm, ev_n):
                errors.append(f"CONFUSION_MATRIX_ERROR[{case_code}]: {ce}")

    # F04 (B06): Canonical Case 01-03 ownership, evaluation_runs, replay_runs & DB-derived Gate
    _validate_canonical_ownership(registry, root, check_live_db, errors)

    # F03 (B04): Full experiment metadata & provider attribution validation
    _validate_experiment_metadata_and_providers(registry, obs_by_id, errors)

    # F02 (B03): Independent APP-4.4B cohort reconciliation
    _validate_app44b_cohort(registry, obs_by_id, root, check_live_db, errors)

    # B05: Live Canonical TypeScript Ground-Truth Gate parity check
    parity_rec = registry.get("ground_truth_gate_parity", {})
    if parity_rec.get("parity_status") != "PARITY_VERIFIED_WITH_CANONICAL_TS":
        errors.append(f"GATE_PARITY_UNVERIFIED_IN_REGISTRY: {parity_rec}")
    if check_ts_parity and root is not None:
        live_parity = verify_gate_parity_with_ts(root)
        if live_parity["parity_status"] != "PARITY_VERIFIED_WITH_CANONICAL_TS":
            errors.append(f"LIVE_TS_GATE_PARITY_FAILED: {live_parity}")

    # Deferred Prospective Protocol preservation
    exp_by_qid = {e.get("qualified_id"): e for e in registry.get("experiments", [])}
    prosp = exp_by_qid.get("EXP-PROSP-PREFLIGHT")
    if not prosp or prosp.get("execution_lifecycle") not in ("DEFERRED", "NOT_RUN"):
        errors.append("PROSPECTIVE_LIFECYCLE_VIOLATION")
    if obs_by_id.get("PROSP01-CALL-BUDGET", {}).get("recorded_value") != 3 or obs_by_id.get("PROSP02-CALL-BUDGET", {}).get("recorded_value") != 30:
        errors.append("PROSPECTIVE_BUDGET_VIOLATION")
    if obs_by_id.get("PROSP01-MANIFEST-CALLS-CONSUMED", {}).get("recorded_value") != 0 or obs_by_id.get("PROSP02-MANIFEST-CALLS-CONSUMED", {}).get("recorded_value") != 0:
        errors.append("PROSPECTIVE_CALLS_CONSUMED_VIOLATION")

    # Database invariant verification
    db_inv = registry.get("database_invariant", {})
    if db_inv.get("observed_sha256") != CANONICAL_EXPECTED_DB_SHA256:
        errors.append(f"DATABASE_SHA256_VIOLATION: {db_inv.get('observed_sha256')} != {CANONICAL_EXPECTED_DB_SHA256}")
    if check_live_db and root is not None:
        live_db = verify_artifact(APP_DB, {"expected_sha256": CANONICAL_EXPECTED_DB_SHA256, "expected_hash_source": "contract_invariant"}, root=root)
        if live_db["verification_status"] != "VERIFIED_MATCH":
            errors.append(f"LIVE_DB_INVARIANT_FAILURE: {live_db}")

    # Preserve scientific discrepancies & unrecorded fields explicitly
    discrepant = [o["observation_id"] for o in all_obs if o.get("claim_verification_status") == "RECALCULATION_DISCREPANT"]
    not_recorded = [o["observation_id"] for o in all_obs if o.get("claim_verification_status") in ("NOT_RECORDED", "SOURCE_UNAVAILABLE", "LOCATOR_INVALID", "INCOMPLETE", "INVALID_VALUE", "ZERO_DENOMINATOR")]
    for oid in discrepant:
        warnings.append(f"SCIENTIFIC_DISCREPANCY_PRESERVED[{oid}]")
    for oid in not_recorded:
        warnings.append(f"SCIENTIFIC_NOT_RECORDED_PRESERVED[{oid}]")

    return {
        "contract_valid": len(errors) == 0,
        "error_count": len(errors),
        "errors": errors,
        "scientific_discrepancies_preserved": discrepant,
        "scientific_not_recorded_preserved": not_recorded,
        "warning_count": len(warnings),
        "warnings": warnings,
        "experiments_checked": len(registry.get("experiments", [])),
        "observations_checked": len(all_obs),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate AW-08 C01 Acceptance-Hardened Registry")
    ap.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    ap.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA)
    ap.add_argument("--expected-manifest", type=Path, default=DEFAULT_EXPECTED)
    ap.add_argument("--observed-manifest", type=Path, default=DEFAULT_OBSERVED)
    args = ap.parse_args()

    reg = json.loads(args.registry.read_text(encoding="utf-8"))
    sch = json.loads(args.schema.read_text(encoding="utf-8"))
    exp_m = json.loads(args.expected_manifest.read_text(encoding="utf-8")) if args.expected_manifest.is_file() else None
    obs_m = json.loads(args.observed_manifest.read_text(encoding="utf-8")) if args.observed_manifest.is_file() else None

    report = validate_registry_data(reg, sch, expected_manifest=exp_m, observed_manifest=obs_m, root=REPO_ROOT)
    print(json.dumps(report, indent=2))
    return 0 if report["contract_valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
