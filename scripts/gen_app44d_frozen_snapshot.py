#!/usr/bin/env python3
"""
scripts/gen_app44d_frozen_snapshot.py

Deterministic generator and verifier for APP-4.4D Frozen Research Evidence Snapshot.
Extracts authoritative frozen research artifacts declared in APP44D_FREEZE_MANIFEST_V2.json
and generates type-safe TypeScript snapshot for frontend consumption.

Modes:
  default:            Generates frontend/src/data/app44dFrozenEvidence.generated.ts
  --verify-only:      Validates manifest & compares in-memory generation to on-disk snapshot. Zero writes.
  --manifest-path P:  Override path to manifest
  --snapshot-path P:  Override path to snapshot
  --simulate-mismatch: Inverts verification comparison for negative test verification
"""

import argparse
import csv
import hashlib
import json
import math
import os
import re
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_MANIFEST = os.path.join(REPO_ROOT, "docs", "research", "app44d", "APP44D_FREEZE_MANIFEST_V2.json")
DEFAULT_SNAPSHOT = os.path.join(REPO_ROOT, "frontend", "src", "data", "app44dFrozenEvidence.generated.ts")

CANONICAL_CASES = [
    {
        "case_id": "case_01_powershell_encoded",
        "title": "PowerShell Encoded Command Execution",
        "slug": "powershell-encoded",
        "mitre_attack": ["T1059.001"],
        "sigma_rel": "outputs/rule_generation/examples/case_01_powershell_encoded/sigma_rule.yml",
        "spl_rel": "outputs/rule_backend/cases/case_01_powershell_encoded/query.spl",
        "spec_rel": "outputs/rule_generation/examples/case_01_powershell_encoded/detection_specification.json",
        "metrics_rel": "outputs/experiments/app44d_controlled/20261118T040153919179Z/case_01_powershell_encoded/metrics.json",
    },
    {
        "case_id": "case_02_scheduled_task",
        "title": "Scheduled Task Persistence Creation",
        "slug": "scheduled-task",
        "mitre_attack": ["T1053.005"],
        "sigma_rel": "outputs/rule_generation/examples/case_02_scheduled_task/sigma_rule.yml",
        "spl_rel": "outputs/rule_backend/cases/case_02_scheduled_task/query.spl",
        "spec_rel": "outputs/rule_generation/examples/case_02_scheduled_task/detection_specification.json",
        "metrics_rel": "outputs/experiments/app44d_controlled/20261118T040153919179Z/case_02_scheduled_task/metrics.json",
    },
    {
        "case_id": "case_03_c2_network_connection",
        "title": "Command and Control Network Beaconing",
        "slug": "c2-network-connection",
        "mitre_attack": ["T1071.001"],
        "sigma_rel": "outputs/rule_generation/examples/case_03_c2_network_connection/sigma_rule.yml",
        "spl_rel": "outputs/rule_backend/cases/case_03_c2_network_connection/query.spl",
        "spec_rel": "outputs/rule_generation/examples/case_03_c2_network_connection/detection_specification.json",
        "metrics_rel": "outputs/experiments/app44d_controlled/20261118T040153919179Z/case_03_c2_network_connection/metrics.json",
    },
]

EXPERIMENT_PARITY_SUMMARY_REL = "outputs/experiments/app44d_splunk_parity_verified/20261118T054357956770Z/summary.json"
EXPERIMENT_COUNTEREXAMPLES_REL = "outputs/experiments/app44d_splunk_parity_verified/20261118T054357956770Z/counterexamples.json"
EXPERIMENT_PER_EVENT_CSV_REL = "outputs/experiments/app44d_splunk_parity_verified/20261118T054357956770Z/per_event_comparison.csv"
EXPERIMENT_CONTROLLED_SUMMARY_REL = "outputs/experiments/app44d_controlled/20261118T040153919179Z/summary.json"
DOCS_CONTROLLED_REPLAY_REL = "docs/research/app44d/D3_CONTROLLED_REPLAY_RESULTS.md"


SUPPORTED_LEDGER_SCHEMA_VERSIONS = {"1.0.0"}
AUTHORIZED_OPERATIONAL_DELTA_PATHS = {"backend/rule_generation/sigma_compiler.py"}
FORBIDDEN_EXCEPTION_PREFIXES = (
    "outputs/",
    "datasets/",
    "data/",
    "docs/",
    "tests/",
    "frontend/",
)
FORBIDDEN_EXCEPTION_EXTENSIONS = (
    ".db",
    ".sqlite",
    ".sqlite3",
    ".yml",
    ".yaml",
    ".json",
    ".csv",
    ".jsonl",
    ".md",
    ".generated.ts",
)
SIBLING_AW06_FORBIDDEN_PATHS = {
    "backend/detection_spec/detection_spec_validator.py",
    "tests/integration/test_stage8_provenance_and_field_grounding.py",
}
LEDGER_TOP_LEVEL_KEYS = {
    "schema_version",
    "reviewer_authorization",
    "source_attribution",
    "attribution_ref",
    "historical_manifest",
    "policy",
    "approved_operational_deltas",
    "informational_sibling_aw06_history",
}
LEDGER_ENTRY_KEYS = {
    "path",
    "historical_sha256",
    "approved_operational_sha256",
    "authorization_phase",
    "attribution_ref",
    "rationale",
}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def compute_sha256(filepath: str) -> str:
    with open(filepath, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _fatal(msg: str) -> None:
    sys.stderr.write(f"[FATAL] {msg}\n")
    sys.exit(1)


def _require_nonempty_str(d: dict, key: str, source: str) -> str:
    val = require_field(d, key, source, str).strip()
    if not val:
        _fatal(f"Empty required metadata field '{key}' in '{source}'")
    return val


def _validate_sha256_hex(val: object, field_name: str, source: str) -> str:
    if not isinstance(val, str) or not SHA256_HEX_RE.fullmatch(val):
        _fatal(f"Invalid 64-character lowercase hex SHA-256 for '{field_name}' in '{source}': {val!r}")
    return val


def _resolve_repo_relative_file(rel_path: str, repo_root: str, field_name: str, source: str) -> str:
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or ".." in norm.split("/"):
        _fatal(f"Invalid attribution path '{rel_path}' in '{field_name}' ({source})")
    abs_root = os.path.realpath(repo_root)
    abs_target = os.path.realpath(os.path.join(abs_root, norm))
    if abs_target != abs_root and not abs_target.startswith(abs_root + os.sep):
        _fatal(f"Path escape detected for '{field_name}' in '{source}': {rel_path}")
    if not os.path.isfile(abs_target):
        _fatal(f"Attribution reference file does not exist for '{field_name}' in '{source}': {rel_path}")
    return abs_target


def validate_ledger_rel_path(rel_path: object, source: str) -> str:
    if not isinstance(rel_path, str) or not rel_path:
        _fatal(f"Invalid delta path in '{source}': {rel_path!r}")
    if "\\" in rel_path or rel_path.startswith("/") or rel_path.startswith("~") or ":" in rel_path:
        _fatal(f"Path traversal or non-canonical path rejected in '{source}': {rel_path!r}")
    if any(ch in rel_path for ch in ("*", "?", "[", "]")) or any(ch.isspace() for ch in rel_path):
        _fatal(f"Wildcard or whitespace path rejected in '{source}': {rel_path!r}")
    parts = rel_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        _fatal(f"Path traversal or dot-segment rejected in '{source}': {rel_path!r}")
    if rel_path in SIBLING_AW06_FORBIDDEN_PATHS:
        _fatal(f"Forbidden exception targeting sibling AW-06 file in '{source}': {rel_path}")
    lower_path = rel_path.lower()
    if lower_path.startswith(FORBIDDEN_EXCEPTION_PREFIXES) or lower_path.endswith(FORBIDDEN_EXCEPTION_EXTENSIONS):
        _fatal(f"Forbidden exception targeting protected scientific/generated artifact in '{source}': {rel_path}")
    return rel_path


def load_and_validate_evolution_ledger(
    ledger_path: str,
    manifest_path: str,
    manifest_map: dict,
    repo_root: str,
) -> dict:
    if not os.path.isfile(ledger_path):
        _fatal(f"Evolution delta ledger file missing: {ledger_path}")
    try:
        with open(ledger_path, "r", encoding="utf-8") as f:
            ledger = json.load(f)
    except Exception as e:
        _fatal(f"Failed to parse evolution ledger {ledger_path}: {e}")

    if not isinstance(ledger, dict):
        _fatal(f"Evolution ledger root must be a JSON object: {ledger_path}")
    unknown_top = set(ledger.keys()) - LEDGER_TOP_LEVEL_KEYS
    if unknown_top:
        _fatal(f"Unknown top-level ledger keys in '{ledger_path}': {sorted(unknown_top)}")

    schema_ver = _require_nonempty_str(ledger, "schema_version", ledger_path)
    if schema_ver not in SUPPORTED_LEDGER_SCHEMA_VERSIONS:
        _fatal(f"Unsupported ledger schema_version '{schema_ver}' in '{ledger_path}'")

    _require_nonempty_str(ledger, "reviewer_authorization", ledger_path)
    _require_nonempty_str(ledger, "source_attribution", ledger_path)
    top_attr_ref = _require_nonempty_str(ledger, "attribution_ref", ledger_path)
    _resolve_repo_relative_file(top_attr_ref, repo_root, "attribution_ref", ledger_path)
    _require_nonempty_str(ledger, "policy", ledger_path)

    hist_meta = require_field(ledger, "historical_manifest", ledger_path, dict)
    if set(hist_meta.keys()) != {"path", "sha256"}:
        _fatal(f"Invalid historical_manifest metadata keys in '{ledger_path}': {sorted(hist_meta.keys())}")
    declared_manifest_path = _require_nonempty_str(hist_meta, "path", ledger_path)
    declared_manifest_sha = _validate_sha256_hex(hist_meta.get("sha256"), "historical_manifest.sha256", ledger_path)
    actual_manifest_sha = compute_sha256(manifest_path).lower()
    if declared_manifest_sha != actual_manifest_sha:
        _fatal(
            f"Ledger historical_manifest.sha256 mismatch: expected '{declared_manifest_sha}', "
            f"actual '{actual_manifest_sha}'"
        )
    actual_manifest_rel = os.path.relpath(os.path.realpath(manifest_path), os.path.realpath(repo_root)).replace("\\", "/")
    if declared_manifest_path != actual_manifest_rel:
        _fatal(
            f"Ledger historical_manifest.path mismatch: declared '{declared_manifest_path}', "
            f"actual '{actual_manifest_rel}'"
        )

    deltas = require_field(ledger, "approved_operational_deltas", ledger_path, list)
    if not deltas:
        _fatal(f"approved_operational_deltas cannot be empty in '{ledger_path}'")

    seen_paths: set[str] = set()
    delta_map: dict[str, dict] = {}
    for entry in deltas:
        if not isinstance(entry, dict):
            _fatal(f"Delta entry must be an object in '{ledger_path}'")
        extra_keys = set(entry.keys()) - LEDGER_ENTRY_KEYS
        missing_keys = LEDGER_ENTRY_KEYS - set(entry.keys())
        if extra_keys or missing_keys:
            _fatal(
                f"Malformed delta entry schema in '{ledger_path}': missing={sorted(missing_keys)}, extra={sorted(extra_keys)}"
            )
        rel_path = validate_ledger_rel_path(entry["path"], ledger_path)
        if rel_path in seen_paths:
            _fatal(f"Duplicate ledger entry rejected for '{rel_path}' in '{ledger_path}'")
        seen_paths.add(rel_path)

        if rel_path not in manifest_map:
            _fatal(f"Unknown manifest entry in ledger (not in APP44D V2 manifest): '{rel_path}'")
        if rel_path not in AUTHORIZED_OPERATIONAL_DELTA_PATHS:
            _fatal(f"Unauthorized operational delta path rejected (not in reviewed allowlist): '{rel_path}'")

        hist_sha = _validate_sha256_hex(entry["historical_sha256"], "historical_sha256", ledger_path)
        op_sha = _validate_sha256_hex(entry["approved_operational_sha256"], "approved_operational_sha256", ledger_path)
        _require_nonempty_str(entry, "authorization_phase", ledger_path)
        _require_nonempty_str(entry, "rationale", ledger_path)
        entry_attr = _require_nonempty_str(entry, "attribution_ref", ledger_path)
        _resolve_repo_relative_file(entry_attr, repo_root, "entry.attribution_ref", ledger_path)

        if hist_sha != manifest_map[rel_path].lower():
            _fatal(
                f"Ledger historical_sha256 mismatch for '{rel_path}': ledger has '{hist_sha}', "
                f"manifest has '{manifest_map[rel_path]}'"
            )
        delta_map[rel_path] = {
            "historical_sha256": hist_sha,
            "approved_operational_sha256": op_sha,
            "authorization_phase": entry["authorization_phase"],
        }

    if len(delta_map) != 1:
        _fatal(f"Ledger must authorize exactly 1 operational delta, found {len(delta_map)}")

    return delta_map


def is_numeric_type(expected_type) -> bool:
    if expected_type is None:
        return False
    if expected_type in (int, float):
        return True
    if isinstance(expected_type, tuple) and any(t in (int, float) for t in expected_type):
        return True
    return False


def require_field(d: dict, key: str, path: str, expected_type=None):
    """
    Fail-closed field extractor: raises fatal verification error if field is missing,
    has wrong type, represents a boolean when numeric is expected, or represents a
    non-finite number. Zero silent fallbacks.
    """
    if key not in d:
        sys.stderr.write(f"[FATAL] Missing required scientific field '{key}' in '{path}'\n")
        sys.exit(1)
    val = d[key]

    # Strict boolean rejection for numeric types:
    # In Python, isinstance(True, int) is True and isinstance(False, int) is True.
    # When numeric types are expected (int, float, or tuples containing them), reject boolean instances.
    if is_numeric_type(expected_type) and isinstance(val, bool):
        sys.stderr.write(
            f"[FATAL] Invalid type for field '{key}' in '{path}'. "
            f"Expected numeric ({expected_type}), got bool: {val}\n"
        )
        sys.exit(1)

    if expected_type is not None and not isinstance(val, expected_type):
        sys.stderr.write(
            f"[FATAL] Invalid type for field '{key}' in '{path}'. "
            f"Expected {expected_type}, got {type(val).__name__}\n"
        )
        sys.exit(1)
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if math.isnan(val) or math.isinf(val):
            sys.stderr.write(f"[FATAL] Non-finite number encountered for field '{key}' in '{path}': {val}\n")
            sys.exit(1)
    return val


def verify_manifest(manifest_path: str, repo_root: str, evolution_ledger_path: str | None = None) -> dict:
    if not os.path.exists(manifest_path):
        sys.stderr.write(f"[FATAL] Manifest file missing: {manifest_path}\n")
        sys.exit(1)

    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as e:
        sys.stderr.write(f"[FATAL] Failed to parse manifest {manifest_path}: {e}\n")
        sys.exit(1)

    files = require_field(manifest, "files", manifest_path, list)
    if len(files) != 72:
        sys.stderr.write(f"[FATAL] Manifest expected 72 files, found {len(files)}\n")
        sys.exit(1)

    manifest_map = {}
    for entry in files:
        rel_path = require_field(entry, "path", manifest_path, str)
        expected_sha = require_field(entry, "sha256", manifest_path, str)
        manifest_map[rel_path] = expected_sha

    delta_map: dict[str, dict] = {}
    if evolution_ledger_path is not None:
        delta_map = load_and_validate_evolution_ledger(
            evolution_ledger_path, manifest_path, manifest_map, repo_root
        )

    historical_matches = 0
    operational_deltas_verified = 0
    for rel_path, expected_sha in manifest_map.items():
        full_path = os.path.join(repo_root, rel_path)
        if not os.path.exists(full_path):
            sys.stderr.write(f"[FATAL] Manifest verification failed: declared file does not exist: {rel_path}\n")
            sys.exit(1)
        actual_sha = compute_sha256(full_path).lower()
        if rel_path in delta_map:
            approved_sha = delta_map[rel_path]["approved_operational_sha256"]
            if actual_sha != approved_sha:
                sys.stderr.write(
                    f"[FATAL] Approved operational delta verification failed for '{rel_path}'. "
                    f"Ledger approved operational SHA-256: {approved_sha}, Found: {actual_sha}\n"
                )
                sys.exit(1)
            operational_deltas_verified += 1
            print(
                f"[INFO] Verified approved operational delta '{rel_path}' "
                f"({delta_map[rel_path]['authorization_phase']}: historical={expected_sha[:12]}.. -> operational={actual_sha[:12]}..)"
            )
            continue
        if actual_sha != expected_sha.lower():
            sys.stderr.write(
                f"[FATAL] Manifest verification failed for '{rel_path}'. "
                f"Expected: {expected_sha}, Found: {actual_sha}\n"
            )
            sys.exit(1)
        historical_matches += 1

    if evolution_ledger_path is not None:
        print(
            f"[OK] Manifest operational check: {historical_matches}/{len(manifest_map)} historical matches, "
            f"{operational_deltas_verified}/{len(delta_map)} approved operational deltas verified."
        )
    else:
        print(f"[OK] Manifest strict historical check: {historical_matches}/{len(manifest_map)} matches.")

    return manifest_map


def validate_and_cross_check_parity_csv(repo_root: str, parity_summary_raw: dict, counterexamples_raw: list) -> dict:
    """
    Parses outputs/experiments/app44d_splunk_parity_verified/20261118T054357956770Z/per_event_comparison.csv
    and mathematically cross-checks event counts, comparable denominator, excluded EventID 3 events,
    domain-constrained denominator, and counterexample direction against summary.json.
    """
    csv_full = os.path.join(repo_root, EXPERIMENT_PER_EVENT_CSV_REL)
    if not os.path.exists(csv_full):
        sys.stderr.write(f"[FATAL] Parity CSV file missing: {EXPERIMENT_PER_EVENT_CSV_REL}\n")
        sys.exit(1)

    with open(csv_full, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    expected_total = require_field(parity_summary_raw, "total_events", EXPERIMENT_PARITY_SUMMARY_REL, int)
    if len(rows) != expected_total:
        sys.stderr.write(
            f"[FATAL] Event count mismatch in {EXPERIMENT_PER_EVENT_CSV_REL}. "
            f"Expected {expected_total}, found {len(rows)}\n"
        )
        sys.exit(1)

    # Classify event status counts
    counts_by_case = {}
    total_parity = 0
    total_indeterminate = 0
    total_mismatch = 0
    mismatch_rows = []

    for r in rows:
        cid = require_field(r, "case_id", EXPERIMENT_PER_EVENT_CSV_REL, str)
        p_status = require_field(r, "parity", EXPERIMENT_PER_EVENT_CSV_REL, str)

        if cid not in counts_by_case:
            counts_by_case[cid] = {"PARITY": 0, "INDETERMINATE": 0, "MISMATCH": 0}

        if p_status == "PARITY":
            total_parity += 1
            counts_by_case[cid]["PARITY"] += 1
        elif p_status == "INDETERMINATE":
            total_indeterminate += 1
            counts_by_case[cid]["INDETERMINATE"] += 1
        elif p_status == "MISMATCH":
            total_mismatch += 1
            counts_by_case[cid]["MISMATCH"] += 1
            mismatch_rows.append(r)
        else:
            sys.stderr.write(f"[FATAL] Unrecognized parity status in CSV: {p_status}\n")
            sys.exit(1)

    # Cross-check overall counts against summary.json
    expected_counts = require_field(parity_summary_raw, "counts", EXPERIMENT_PARITY_SUMMARY_REL, dict)
    if total_parity != expected_counts["PARITY"]:
        sys.stderr.write(f"[FATAL] PARITY count mismatch: CSV has {total_parity}, summary has {expected_counts['PARITY']}\n")
        sys.exit(1)
    if total_indeterminate != expected_counts["INDETERMINATE"]:
        sys.stderr.write(f"[FATAL] INDETERMINATE count mismatch: CSV has {total_indeterminate}, summary has {expected_counts['INDETERMINATE']}\n")
        sys.exit(1)
    if total_mismatch != expected_counts["MISMATCH"]:
        sys.stderr.write(f"[FATAL] MISMATCH count mismatch: CSV has {total_mismatch}, summary has {expected_counts['MISMATCH']}\n")
        sys.exit(1)

    # Comparable events: binary determinate MATCH or NO_MATCH (PARITY + MISMATCH)
    comparable_events = total_parity + total_mismatch
    expected_comparable = require_field(parity_summary_raw, "comparable_events", EXPERIMENT_PARITY_SUMMARY_REL, int)
    if comparable_events != expected_comparable:
        sys.stderr.write(f"[FATAL] Comparable events mismatch: calculated {comparable_events}, summary has {expected_comparable}\n")
        sys.exit(1)

    observed_parity = total_parity / comparable_events
    expected_observed_parity = require_field(parity_summary_raw, "observed_parity", EXPERIMENT_PARITY_SUMMARY_REL, (int, float))
    if abs(observed_parity - expected_observed_parity) > 1e-6:
        sys.stderr.write(f"[FATAL] Observed parity rate mismatch: calculated {observed_parity}, summary has {expected_observed_parity}\n")
        sys.exit(1)

    # Domain constraint: exclude Case 01 where EventID != '1' (EventID 3 wrong logsource events)
    constrained_comparable = [
        r for r in rows
        if not (r["case_id"] == "case_01_powershell_encoded" and r["EventID"] != "1")
        and r["parity"] != "INDETERMINATE"
    ]
    constrained_matches = [r for r in constrained_comparable if r["parity"] == "PARITY"]

    expected_constrained_comp = require_field(parity_summary_raw, "domain_constrained_comparable", EXPERIMENT_PARITY_SUMMARY_REL, int)
    if len(constrained_comparable) != expected_constrained_comp:
        sys.stderr.write(
            f"[FATAL] Domain constrained comparable mismatch: calculated {len(constrained_comparable)}, "
            f"summary has {expected_constrained_comp}\n"
        )
        sys.exit(1)

    constrained_parity = len(constrained_matches) / len(constrained_comparable)
    expected_constrained_parity = require_field(parity_summary_raw, "domain_constrained_parity", EXPERIMENT_PARITY_SUMMARY_REL, (int, float))
    if abs(constrained_parity - expected_constrained_parity) > 1e-6:
        sys.stderr.write(f"[FATAL] Domain constrained parity rate mismatch: calculated {constrained_parity}, summary has {expected_constrained_parity}\n")
        sys.exit(1)

    # Counterexample validation: cross-check all fields between CSV and counterexamples.json (B5-C05)
    if len(mismatch_rows) != len(counterexamples_raw):
        sys.stderr.write(f"[FATAL] Counterexample count mismatch between CSV ({len(mismatch_rows)}) and counterexamples.json ({len(counterexamples_raw)})\n")
        sys.exit(1)

    ce_csv = mismatch_rows[0]
    ce_json = counterexamples_raw[0]

    # Field-by-field cross-validation directly between sources without hardcoded substitute statuses
    for fld in ["event_uid", "case_id", "test_category", "scenario", "python_status", "splunk_status", "parity"]:
        val_csv = require_field(ce_csv, fld, EXPERIMENT_PER_EVENT_CSV_REL, str)
        val_json = require_field(ce_json, fld, EXPERIMENT_COUNTEREXAMPLES_REL, str)
        if val_csv != val_json:
            sys.stderr.write(
                f"[FATAL] Counterexample source discrepancy for field '{fld}': "
                f"CSV='{val_csv}' vs JSON='{val_json}'\n"
            )
            sys.exit(1)

    # Validated numeric normalization for EventID
    raw_csv_eid = require_field(ce_csv, "EventID", EXPERIMENT_PER_EVENT_CSV_REL)
    try:
        norm_csv_eid = int(raw_csv_eid)
    except (ValueError, TypeError):
        sys.stderr.write(f"[FATAL] Non-integer EventID in CSV: {raw_csv_eid}\n")
        sys.exit(1)

    norm_json_eid = require_field(ce_json, "EventID", EXPERIMENT_COUNTEREXAMPLES_REL, int)
    if norm_csv_eid != norm_json_eid:
        sys.stderr.write(
            f"[FATAL] Counterexample EventID discrepancy: "
            f"CSV={norm_csv_eid} vs JSON={norm_json_eid}\n"
        )
        sys.exit(1)

    return {
        "total_rows": len(rows),
        "parity_count": total_parity,
        "indeterminate_count": total_indeterminate,
        "mismatch_count": total_mismatch,
        "comparable_events": comparable_events,
        "observed_parity": observed_parity,
        "domain_constrained_comparable": len(constrained_comparable),
        "domain_constrained_matches": len(constrained_matches),
        "domain_constrained_parity": constrained_parity,
        "counts_by_case": counts_by_case,
    }


def parse_recorded_micro_f1_from_doc(repo_root: str) -> float:
    """
    Parses docs/research/app44d/D3_CONTROLLED_REPLAY_RESULTS.md Section 2 table
    to dynamically extract the recorded Micro total F1 without hardcoding.
    """
    doc_path = os.path.join(repo_root, DOCS_CONTROLLED_REPLAY_REL)
    if not os.path.exists(doc_path):
        sys.stderr.write(f"[FATAL] Controlled replay documentation missing: {DOCS_CONTROLLED_REPLAY_REL}\n")
        sys.exit(1)

    with open(doc_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Search for '| **Micro total** | **15** | ... | **0.9333** |'
    match = re.search(r"\|\s*\*\*Micro total\*\*\s*\|[^|]+\|[^|]+\|[^|]+\|[^|]+\|[^|]+\|[^|]+\|[^|]+\|\s*\*\*([0-9.]+)\*\*\s*\|", content)
    if not match:
        sys.stderr.write(f"[FATAL] Failed to parse Micro total F1 from {DOCS_CONTROLLED_REPLAY_REL}\n")
        sys.exit(1)

    return float(match.group(1))


def build_snapshot_data(repo_root: str, manifest_path: str, manifest_map: dict) -> dict:
    manifest_sha256 = compute_sha256(manifest_path)

    cases_data = {}
    for c in CANONICAL_CASES:
        cid = c["case_id"]

        # Read Sigma YAML
        sigma_full = os.path.join(repo_root, c["sigma_rel"])
        with open(sigma_full, "r", encoding="utf-8") as f:
            sigma_content = f.read()

        # Read SPL
        spl_full = os.path.join(repo_root, c["spl_rel"])
        with open(spl_full, "r", encoding="utf-8") as f:
            spl_content = f.read().strip()

        # Read Spec
        spec_full = os.path.join(repo_root, c["spec_rel"])
        with open(spec_full, "r", encoding="utf-8") as f:
            spec_raw = json.load(f)

        log_source_raw = require_field(spec_raw, "log_source", c["spec_rel"], dict)
        target_logsource = {}
        if "category" in log_source_raw and log_source_raw["category"] is not None:
            target_logsource["category"] = log_source_raw["category"]
        if "product" in log_source_raw and log_source_raw["product"] is not None:
            target_logsource["product"] = log_source_raw["product"]
        if "service" in log_source_raw and log_source_raw["service"] is not None:
            target_logsource["service"] = log_source_raw["service"]

        approved_spec = {
            "specification_id": require_field(spec_raw, "ticket_id", c["spec_rel"], str),
            "title": require_field(spec_raw, "title", c["spec_rel"], str),
            "authoritative_case_id": cid,
            "target_logsource": target_logsource,
            "primary_indicator": {
                "condition": require_field(spec_raw, "condition", c["spec_rel"], str),
                "detection_objective": require_field(spec_raw, "detection_objective", c["spec_rel"], str),
            },
            "behavioral_attributes": {
                "validation_status": require_field(spec_raw, "validation_status", c["spec_rel"], str),
                "rationale": require_field(spec_raw, "rationale", c["spec_rel"], str),
            },
            "correlation_requirements": [],
        }

        # Read metrics
        metrics_full = os.path.join(repo_root, c["metrics_rel"])
        with open(metrics_full, "r", encoding="utf-8") as f:
            metrics_raw = json.load(f)

        total_events = require_field(metrics_raw, "total_events", c["metrics_rel"], int)
        evaluated_events = require_field(metrics_raw, "evaluated_events", c["metrics_rel"], int)
        eval_cov = require_field(metrics_raw, "evaluation_coverage", c["metrics_rel"], (int, float))

        cm = require_field(metrics_raw, "confusion_matrix", c["metrics_rel"], dict)
        tp = require_field(cm, "tp", c["metrics_rel"], int)
        fp = require_field(cm, "fp", c["metrics_rel"], int)
        tn = require_field(cm, "tn", c["metrics_rel"], int)
        fn = require_field(cm, "fn", c["metrics_rel"], int)

        # Denominator consistency validation
        if evaluated_events != (tp + fp + tn + fn):
            sys.stderr.write(f"[FATAL] Denominator inconsistency in {c['metrics_rel']}: evaluated_events != tp+fp+tn+fn\n")
            sys.exit(1)
        if total_events < evaluated_events:
            sys.stderr.write(f"[FATAL] Inconsistency in {c['metrics_rel']}: total_events < evaluated_events\n")
            sys.exit(1)

        m = require_field(metrics_raw, "metrics", c["metrics_rel"], dict)
        precision = require_field(m, "precision", c["metrics_rel"], (int, float))
        recall = require_field(m, "recall", c["metrics_rel"], (int, float))
        f1_score = require_field(m, "f1_score", c["metrics_rel"], (int, float))
        fpr = require_field(m, "false_positive_rate", c["metrics_rel"], (int, float))
        accuracy = require_field(m, "accuracy", c["metrics_rel"], (int, float))

        # Precision / recall mathematical validation
        if (tp + fp) > 0 and abs(precision - (tp / (tp + fp))) > 1e-4:
            sys.stderr.write(f"[FATAL] Precision calculation mismatch in {c['metrics_rel']}\n")
            sys.exit(1)
        if (tp + fn) > 0 and abs(recall - (tp / (tp + fn))) > 1e-4:
            sys.stderr.write(f"[FATAL] Recall calculation mismatch in {c['metrics_rel']}\n")
            sys.exit(1)

        replay_metrics = {
            "total_events": total_events,
            "evaluated_events": evaluated_events,
            "evaluation_coverage": eval_cov,
            "confusion_matrix": {
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
            },
            "precision": precision,
            "recall": recall,
            "f1_score": f1_score,
            "false_positive_rate": fpr,
            "accuracy": accuracy,
            "evaluation_scope": require_field(metrics_raw, "evaluation_scope", c["metrics_rel"], str),
        }

        cases_data[cid] = {
            "case_id": cid,
            "title": c["title"],
            "slug": c["slug"],
            "mitre_attack": c["mitre_attack"],
            "sigma_yaml": sigma_content,
            "splunk_spl": spl_content,
            "detection_spec": approved_spec,
            "replay_metrics": replay_metrics,
            "source_provenance": {
                "sigma_path": c["sigma_rel"],
                "sigma_sha256": manifest_map[c["sigma_rel"]],
                "spl_path": c["spl_rel"],
                "spl_sha256": manifest_map[c["spl_rel"]],
                "spec_path": c["spec_rel"],
                "spec_sha256": manifest_map[c["spec_rel"]],
                "metrics_path": c["metrics_rel"],
                "metrics_sha256": manifest_map[c["metrics_rel"]],
            },
        }

    # Splunk parity summary
    parity_summary_full = os.path.join(repo_root, EXPERIMENT_PARITY_SUMMARY_REL)
    with open(parity_summary_full, "r", encoding="utf-8") as f:
        parity_summary_raw = json.load(f)

    # Counterexamples
    counterexamples_full = os.path.join(repo_root, EXPERIMENT_COUNTEREXAMPLES_REL)
    with open(counterexamples_full, "r", encoding="utf-8") as f:
        counterexamples_raw = json.load(f)

    # Controlled replay summary
    controlled_summary_full = os.path.join(repo_root, EXPERIMENT_CONTROLLED_SUMMARY_REL)
    with open(controlled_summary_full, "r", encoding="utf-8") as f:
        controlled_summary_raw = json.load(f)

    # Event-level parity CSV validation & cross-check (F06)
    csv_validation = validate_and_cross_check_parity_csv(repo_root, parity_summary_raw, counterexamples_raw)

    parity_summary = {
        "experiment": require_field(parity_summary_raw, "experiment", EXPERIMENT_PARITY_SUMMARY_REL, str),
        "status": require_field(parity_summary_raw, "status", EXPERIMENT_PARITY_SUMMARY_REL, str),
        "splunk_version": require_field(parity_summary_raw, "splunk_version", EXPERIMENT_PARITY_SUMMARY_REL, str),
        "splunk_build": require_field(parity_summary_raw, "splunk_build", EXPERIMENT_PARITY_SUMMARY_REL, str),
        "splunk_index": require_field(parity_summary_raw, "splunk_index", EXPERIMENT_PARITY_SUMMARY_REL, str),
        "dataset_tag": require_field(parity_summary_raw, "dataset_tag", EXPERIMENT_PARITY_SUMMARY_REL, str),
        "total_events": require_field(parity_summary_raw, "total_events", EXPERIMENT_PARITY_SUMMARY_REL, int),
        "comparable_events": require_field(parity_summary_raw, "comparable_events", EXPERIMENT_PARITY_SUMMARY_REL, int),
        "observed_parity": require_field(parity_summary_raw, "observed_parity", EXPERIMENT_PARITY_SUMMARY_REL, (int, float)),
        "domain_constrained_comparable": require_field(parity_summary_raw, "domain_constrained_comparable", EXPERIMENT_PARITY_SUMMARY_REL, int),
        "domain_constrained_parity": require_field(parity_summary_raw, "domain_constrained_parity", EXPERIMENT_PARITY_SUMMARY_REL, (int, float)),
        "counts": require_field(parity_summary_raw, "counts", EXPERIMENT_PARITY_SUMMARY_REL, dict),
        "counts_by_case": require_field(parity_summary_raw, "counts_by_case", EXPERIMENT_PARITY_SUMMARY_REL, dict),
        "counterexamples": counterexamples_raw,
        "dataset_sha256": require_field(parity_summary_raw, "dataset_sha256", EXPERIMENT_PARITY_SUMMARY_REL, str),
        "limitations": require_field(parity_summary_raw, "limitations", EXPERIMENT_PARITY_SUMMARY_REL, list),
        "source_provenance": {
            "summary_path": EXPERIMENT_PARITY_SUMMARY_REL,
            "summary_sha256": manifest_map[EXPERIMENT_PARITY_SUMMARY_REL],
            "counterexamples_path": EXPERIMENT_COUNTEREXAMPLES_REL,
            "counterexamples_sha256": manifest_map[EXPERIMENT_COUNTEREXAMPLES_REL],
        },
    }

    # Micro total controlled replay: calculated dynamically (F02)
    total_tp = sum(c["replay_metrics"]["confusion_matrix"]["tp"] for c in cases_data.values())
    total_fp = sum(c["replay_metrics"]["confusion_matrix"]["fp"] for c in cases_data.values())
    total_tn = sum(c["replay_metrics"]["confusion_matrix"]["tn"] for c in cases_data.values())
    total_fn = sum(c["replay_metrics"]["confusion_matrix"]["fn"] for c in cases_data.values())
    total_events = sum(c["replay_metrics"]["total_events"] for c in cases_data.values())

    micro_precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 0.0
    micro_recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0.0
    micro_f1 = (2 * micro_precision * micro_recall) / (micro_precision + micro_recall) if (micro_precision + micro_recall) > 0 else 0.0
    micro_accuracy = (total_tp + total_tn) / total_events if total_events > 0 else 0.0

    # Cross-check micro F1 against D3_CONTROLLED_REPLAY_RESULTS.md (explicit tolerance check)
    recorded_micro_f1 = parse_recorded_micro_f1_from_doc(repo_root)
    if abs(micro_f1 - recorded_micro_f1) > 1e-3:
        sys.stderr.write(
            f"[FATAL] Calculated micro F1 ({micro_f1}) differs from recorded "
            f"F1 in {DOCS_CONTROLLED_REPLAY_REL} ({recorded_micro_f1})\n"
        )
        sys.exit(1)

    controlled_replay_micro_total = {
        "total_events": total_events,
        "confusion_matrix": {
            "tp": total_tp,
            "fp": total_fp,
            "tn": total_tn,
            "fn": total_fn,
        },
        "precision": micro_precision,
        "recall": micro_recall,
        "f1_score": round(micro_f1, 4),
        "accuracy": micro_accuracy,
        "experiment_id": "20261118T040153919179Z",
        "source_provenance": {
            "summary_path": EXPERIMENT_CONTROLLED_SUMMARY_REL,
            "summary_sha256": manifest_map[EXPERIMENT_CONTROLLED_SUMMARY_REL],
        },
    }

    snapshot = {
        "manifest_version": "V2",
        "manifest_path": "docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json",
        "manifest_sha256": manifest_sha256,
        "declared_frozen_count": len(manifest_map),
        "experiment_runs": {
            "controlled_replay_id": "20261118T040153919179Z",
            "splunk_parity_id": "20261118T054357956770Z",
        },
        "cases": cases_data,
        "controlled_replay_summary": controlled_replay_micro_total,
        "parity_summary": parity_summary,
        "scientific_disclaimer": "Recorded research artifact. Not a live run. Controlled benchmark evaluation; does not imply live SIEM connectivity or production detection readiness.",
    }

    return snapshot


def generate_typescript_code(snapshot: dict) -> str:
    # Deterministic JSON string with sorted keys and indent 2
    json_str = json.dumps(snapshot, indent=2, sort_keys=True)

    header = [
        "/**",
        " * AUTO-GENERATED BY scripts/gen_app44d_frozen_snapshot.py",
        " * STRICTLY DETERMINISTIC - ZERO WALL-CLOCK TIMESTAMPS",
        " * SOURCE MANIFEST: docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json",
        f" * MANIFEST SHA256: {snapshot['manifest_sha256']}",
        " *",
        " * DO NOT EDIT MANUALLY. REGENERATE WITH:",
        " *   npm run generate:frozen-evidence",
        " */",
        "",
        "import type { FrozenResearchSnapshot } from '@/types/frozenResearch';",
        "",
        f"export const app44dFrozenEvidence: FrozenResearchSnapshot = {json_str};",
        "",
        "export default app44dFrozenEvidence;",
        "",
    ]
    return "\n".join(header)


def main():
    parser = argparse.ArgumentParser(description="Deterministic generator and verifier for APP-4.4D evidence snapshot.")
    parser.add_argument("--verify-only", action="store_true", help="Verify manifest and existing snapshot without writing.")
    parser.add_argument("--manifest-path", default=DEFAULT_MANIFEST, help="Path to APP44D_FREEZE_MANIFEST_V2.json")
    parser.add_argument("--snapshot-path", default=DEFAULT_SNAPSHOT, help="Path to output .generated.ts file")
    parser.add_argument("--evolution-ledger", default=None, help="Optional approved evolution delta ledger JSON for operational verification.")
    parser.add_argument("--repo-root", default=REPO_ROOT, help="Override repository root for isolated verification fixtures.")
    parser.add_argument("--simulate-mismatch", action="store_true", help="Simulate a verification mismatch for testing failure abort.")

    args = parser.parse_args()

    repo_root = os.path.abspath(args.repo_root)

    # 1. Verify Manifest (strict historical by default; optional approved delta ledger when explicitly supplied)
    manifest_map = verify_manifest(args.manifest_path, repo_root, evolution_ledger_path=args.evolution_ledger)

    # 2. Build In-Memory Snapshot Data
    snapshot_data = build_snapshot_data(repo_root, args.manifest_path, manifest_map)

    # 3. Generate Expected TypeScript Code
    expected_code = generate_typescript_code(snapshot_data)

    # Allow simulation via argument or environment variable for isolated build abort testing
    is_simulated_mismatch = args.simulate_mismatch or (os.environ.get("SIGMAGEN_SIMULATE_MISMATCH") == "1")

    if is_simulated_mismatch:
        expected_code += "\n// SIMULATED MISMATCH\n"

    expected_bytes = expected_code.encode("utf-8")
    expected_sha = hashlib.sha256(expected_bytes).hexdigest()

    if args.verify_only:
        # Check existence of snapshot
        if not os.path.exists(args.snapshot_path):
            sys.stderr.write(
                f"[FATAL] Missing frozen evidence snapshot: {args.snapshot_path}\n"
                f"Run 'npm run generate:frozen-evidence' to generate it.\n"
            )
            sys.exit(1)

        # Read on-disk snapshot
        try:
            with open(args.snapshot_path, "rb") as f:
                disk_bytes = f.read()
        except Exception as e:
            sys.stderr.write(f"[FATAL] Failed to read on-disk snapshot {args.snapshot_path}: {e}\n")
            sys.exit(1)

        disk_sha = hashlib.sha256(disk_bytes).hexdigest()

        if disk_sha != expected_sha:
            sys.stderr.write(
                f"[FATAL] Snapshot is STALE or CORRUPT/MODIFIED.\n"
                f"Expected SHA-256: {expected_sha}\n"
                f"On-Disk SHA-256:  {disk_sha}\n"
                f"Run 'npm run generate:frozen-evidence' and commit the updated snapshot.\n"
            )
            sys.exit(1)

        print(f"[OK] Frozen evidence snapshot verified successfully. Hash: {disk_sha}")
        sys.exit(0)

    # Generation Mode
    os.makedirs(os.path.dirname(args.snapshot_path), exist_ok=True)
    with open(args.snapshot_path, "wb") as f:
        f.write(expected_bytes)

    print(f"[OK] Snapshot generated successfully at {args.snapshot_path}")
    print(f"[OK] Snapshot SHA-256: {expected_sha}")
    sys.exit(0)


if __name__ == "__main__":
    main()
