"""
AW-08 C01 ACCEPTANCE HARDENING -- Core Library.

Hardened source-driven evidence extraction, physical artifact verification,
discriminated metric validation (zero missing-data fabrication), raw source-precision
checking via Decimal parsing, and canonical AW-07 Ground-Truth Gate parity.
"""
from __future__ import annotations

import csv
import datetime as _dt
import decimal
import hashlib
import json
import math
import re
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]

ALLOWED_PREFIXES = (
    "outputs/", "docs/", "tests/", "frontend/src/utils/", "data/app.db",
)


class UnsafePathError(ValueError):
    pass


class LocatorError(ValueError):
    """Raised when a locator cannot be resolved against its source."""


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


# ----------------------------------------------------------------- paths --
def resolve_safe(rel: Any, root: Path | None = None, allow: tuple[str, ...] = ALLOWED_PREFIXES) -> Path:
    root = (root or REPO_ROOT).resolve()
    if not isinstance(rel, str) or not rel.strip():
        raise UnsafePathError("empty or non-string path")
    if "\x00" in rel:
        raise UnsafePathError("NUL byte in path")
    r = rel.replace("\\", "/")
    if r.startswith("/") or re.match(r"^[A-Za-z]:", r):
        raise UnsafePathError(f"absolute path rejected: {rel!r}")
    p = PurePosixPath(r)
    if ".." in p.parts:
        raise UnsafePathError(f"path traversal rejected: {rel!r}")
    norm = str(p)
    if not any(norm == a or norm.startswith(a) for a in allow):
        raise UnsafePathError(f"path outside allowlist: {rel!r}")
    full = (root / norm).resolve()
    if full != root and root not in full.parents:
        raise UnsafePathError(f"path escapes repository root: {rel!r}")
    return full


# --------------------------------------------------------------- hashing --
def hash_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


INTEGRITY_STATUSES = (
    "VERIFIED_MATCH", "HASH_MISMATCH", "SIZE_MISMATCH", "SIZE_ONLY_MATCH",
    "MISSING", "FINGERPRINT_COMPUTED", "PATH_REJECTED",
)


def verify_artifact(rel: str, expected: dict | None, root: Path | None = None) -> dict:
    """Compare physical bytes with an independently preserved expectation without overwriting it."""
    expected = expected or {}
    exp_sha = expected.get("expected_sha256")
    exp_sha = exp_sha.lower() if isinstance(exp_sha, str) else None
    exp_size = expected.get("expected_size_bytes")
    rec = {
        "path": rel,
        "expected_sha256": exp_sha,
        "expected_hash_source": expected.get("expected_hash_source"),
        "observed_sha256": None,
        "expected_size_bytes": exp_size,
        "observed_size_bytes": None,
        "verification_timestamp": utc_now(),
        "verification_status": None,
        "notes": [],
    }
    try:
        full = resolve_safe(rel, root)
    except UnsafePathError as e:
        rec["verification_status"] = "PATH_REJECTED"
        rec["notes"].append(str(e))
        return rec
    if not full.is_file():
        rec["verification_status"] = "MISSING"
        return rec
    sha, size = hash_file(full)
    rec["observed_sha256"], rec["observed_size_bytes"] = sha, size
    sha_known, size_known = exp_sha is not None, isinstance(exp_size, int)
    sha_ok = sha_known and sha == exp_sha
    size_ok = size_known and size == exp_size
    if not sha_known and not size_known:
        rec["verification_status"] = "FINGERPRINT_COMPUTED"
        rec["notes"].append("no historical expectation preserved; observed hash is a physical snapshot fingerprint, not proof of historical integrity")
    elif sha_known and not sha_ok:
        rec["verification_status"] = "HASH_MISMATCH"
        if size_known and not size_ok:
            rec["notes"].append("size also differs")
    elif sha_known and sha_ok and size_known and not size_ok:
        rec["verification_status"] = "SIZE_MISMATCH"
    elif sha_known and sha_ok:
        rec["verification_status"] = "VERIFIED_MATCH"
    elif size_known and size_ok:
        rec["verification_status"] = "SIZE_ONLY_MATCH"
    else:
        rec["verification_status"] = "SIZE_MISMATCH"
    return rec


# ------------------------------------------------------------- locators --
_SEG = re.compile(r"^([^\[\]]*)((?:\[[^\]]+\])*)$")


def get_json_path(obj: Any, path: str) -> Any:
    """Resolve dotted/indexed/key-filtered paths inside parsed JSON."""
    cur = obj
    if path == "":
        return cur
    for seg in path.split("."):
        m = _SEG.match(seg)
        if not m:
            raise LocatorError(f"bad segment {seg!r}")
        key, brackets = m.group(1), re.findall(r"\[([^\]]+)\]", m.group(2))
        if key:
            if not isinstance(cur, dict) or key not in cur:
                raise LocatorError(f"key {key!r} not found (path {path!r})")
            cur = cur[key]
        for b in brackets:
            if not isinstance(cur, list):
                raise LocatorError(f"selector [{b}] applied to non-list (path {path!r})")
            if "=" in b:
                k, v = b.split("=", 1)
                hits = [e for e in cur if isinstance(e, dict) and str(e.get(k)) == v]
                if len(hits) != 1:
                    raise LocatorError(f"selector [{b}] matched {len(hits)} records")
                cur = hits[0]
            else:
                try:
                    cur = cur[int(b)]
                except (ValueError, IndexError):
                    raise LocatorError(f"index [{b}] invalid")
    return cur


def _read_text(full: Path) -> str:
    return full.read_text(encoding="utf-8", errors="replace")


def _csv_rows(full: Path) -> list[dict]:
    with open(full, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _match_where(rec: dict, where: dict) -> bool:
    for k, v in where.items():
        if k.endswith("__startswith"):
            fld = k[: -len("__startswith")]
            if fld not in rec:
                raise LocatorError(f"where-field {fld!r} not present in records")
            if not str(rec[fld]).startswith(str(v)):
                return False
            continue
        try:
            val = get_json_path(rec, k) if "." in k or "[" in k else rec[k]
        except (LocatorError, KeyError):
            raise LocatorError(f"where-field {k!r} not present in records")
        if isinstance(val, list):
            if v not in val:
                return False
        elif str(val) != str(v):
            return False
    return True


def _sqlite_ro(full: Path) -> sqlite3.Connection:
    uri = f"file:{full.as_posix()}?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True)
    con.execute("PRAGMA query_only=ON")
    return con


_SQL_OK = re.compile(r"^\s*select\b", re.I)
_SQL_BAD = re.compile(r"\b(insert|update|delete|drop|alter|create|replace|attach|detach|pragma|vacuum|reindex)\b|;", re.I)


def check_select_only(sql: str) -> None:
    body = sql.strip().rstrip(";")
    if not _SQL_OK.match(body) or _SQL_BAD.search(body):
        raise LocatorError("only single read-only SELECT statements are permitted")


def collect_keys(obj: Any, rx: re.Pattern) -> list[str]:
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if rx.search(str(k)):
                out.append(str(k))
            out.extend(collect_keys(v, rx))
    elif isinstance(obj, list):
        for e in obj:
            out.extend(collect_keys(e, rx))
    return out


def resolve_locator_with_precision(loc: dict, root: Path | None = None) -> tuple[Any, int | None]:
    """Resolve one locator dict and capture original Decimal decimal-places if numeric JSON leaf."""
    t = loc.get("type")
    full = resolve_safe(loc.get("path"), root)
    if not full.is_file():
        raise LocatorError(f"SOURCE_UNAVAILABLE: {loc.get('path')}")
    if t == "json":
        txt = _read_text(full)
        val = get_json_path(json.loads(txt), loc["field"])
        dec_places: int | None = None
        if is_finite_number(val) and not isinstance(val, bool):
            # Parse again with parse_float=Decimal to obtain the exact source lexeme scale
            dec_val = get_json_path(json.loads(txt, parse_float=decimal.Decimal), loc["field"])
            if isinstance(dec_val, decimal.Decimal):
                exp = dec_val.as_tuple().exponent
                dec_places = max(0, -int(exp)) if isinstance(exp, int) else 0
            elif isinstance(dec_val, int):
                dec_places = 0
        return val, dec_places
    return resolve_locator(loc, root=root), None


def resolve_locator(loc: dict, root: Path | None = None) -> Any:
    """Resolve one locator dict against physical source bytes. Raises LocatorError / UnsafePathError."""
    t = loc.get("type")
    full = resolve_safe(loc.get("path"), root)
    if not full.is_file():
        raise LocatorError(f"SOURCE_UNAVAILABLE: {loc.get('path')}")
    if t == "json":
        return get_json_path(json.loads(_read_text(full)), loc["field"])
    if t == "json_len":
        v = get_json_path(json.loads(_read_text(full)), loc["field"])
        if not isinstance(v, (list, dict)):
            raise LocatorError("json_len on scalar")
        return len(v)
    if t == "json_keys_probe":
        return collect_keys(json.loads(_read_text(full)), re.compile(loc["key_regex"], re.I))
    if t == "json_regex":
        s = get_json_path(json.loads(_read_text(full)), loc["field"])
        if not isinstance(s, str):
            raise LocatorError("json_regex target is not a string")
        m = re.search(loc["pattern"], s)
        if not m:
            raise LocatorError("NO_MATCH for json_regex pattern")
        g = m.group(loc.get("group", 1))
        return int(g) if loc.get("convert") == "int" else g
    if t == "json_dict_map":
        d = get_json_path(json.loads(_read_text(full)), loc["field"])
        if not isinstance(d, dict):
            raise LocatorError("json_dict_map target is not an object")
        return {k: get_json_path(v, loc["value_field"]) for k, v in d.items()}
    if t == "json_sum_field":
        lst = get_json_path(json.loads(_read_text(full)), loc["field"])
        if not isinstance(lst, list):
            raise LocatorError("json_sum_field target is not a list")
        vals = [get_json_path(e, loc["item_field"]) for e in lst]
        if not all(is_count(v) for v in vals):
            raise LocatorError("json_sum_field contains non-count values")
        return sum(vals)
    if t == "csv_count":
        rows = _csv_rows(full)
        return sum(1 for r in rows if _match_where(r, loc.get("where", {})))
    if t == "csv_distinct":
        rows = [r for r in _csv_rows(full) if _match_where(r, loc.get("where", {}))]
        col = loc["column"]
        if rows and col not in rows[0]:
            raise LocatorError(f"csv column {col!r} not present")
        return sorted({r[col] for r in rows})
    if t == "csv_value_counts":
        rows = _csv_rows(full)
        col = loc["column"]
        if rows and col not in rows[0]:
            raise LocatorError(f"csv column {col!r} not present")
        out: dict[str, int] = {}
        for r in rows:
            if _match_where(r, loc.get("where", {})):
                out[r[col]] = out.get(r[col], 0) + 1
        return out
    if t == "jsonl_count":
        recs = [json.loads(l) for l in _read_text(full).splitlines() if l.strip()]
        return sum(1 for r in recs if _match_where(r, loc.get("where", {})))
    if t == "jsonl_distinct":
        recs = [json.loads(l) for l in _read_text(full).splitlines() if l.strip()]
        vals = {str(get_json_path(r, loc["field"])) for r in recs if _match_where(r, loc.get("where", {}))}
        return sorted(vals)
    if t in ("sqlite_scalar", "sqlite_rows"):
        check_select_only(loc["sql"])
        con = _sqlite_ro(full)
        try:
            cur = con.execute(loc["sql"], loc.get("params", []))
            rows = cur.fetchall()
        finally:
            con.close()
        if t == "sqlite_rows":
            return [list(r) for r in rows]
        if len(rows) != 1 or len(rows[0]) != 1:
            raise LocatorError("sqlite_scalar must return exactly one value")
        return rows[0][0]
    if t == "md_regex":
        m = re.search(loc["pattern"], _read_text(full), re.M | re.S if loc.get("dotall") else re.M)
        if not m:
            raise LocatorError("NO_MATCH for markdown excerpt pattern")
        return m.group(loc.get("group", 0))
    if t == "md_count":
        return len(re.findall(loc["pattern"], _read_text(full), re.M))
    if t == "text_regex_probe":
        return re.findall(loc["pattern"], _read_text(full), re.I)
    raise LocatorError(f"unknown locator type {t!r}")


def locator_string(loc: dict) -> str:
    t = loc.get("type")
    core = {k: v for k, v in loc.items() if k not in ("type", "path")}
    return f"{t}:{json.dumps(core, sort_keys=True, ensure_ascii=False)}"


# ---------------------------------------------------------- numerics ----
def is_finite_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def is_count(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 2**53 - 1


def source_tolerance(source_decimals: int | None, override_tolerance: float | None = None) -> float:
    """Use explicit metric tolerance or source-recorded decimal lexeme precision (NOT Python float repr)."""
    if override_tolerance is not None and override_tolerance >= 0:
        return override_tolerance
    if source_decimals is not None and source_decimals >= 1:
        return 0.5 * (10.0 ** (-source_decimals)) + 1e-12
    # Exact/integer-like lexeme (e.g. 1.0 or 0.0) or non-JSON source: strict 1e-6 unless metric override provided
    return 1e-6


def values_agree(recorded: float, recalculated: float, source_decimals: int | None = None, override_tolerance: float | None = None) -> bool:
    tol = source_tolerance(source_decimals, override_tolerance)
    return abs(float(recorded) - float(recalculated)) <= tol


def recalc_ratio(inputs: dict, num: list, den: list) -> tuple[float | None, str | None, str | None]:
    """Validate each input count individually. Returns (value, error_code, detail)."""
    for name, _ in num + den:
        v = inputs.get(name)
        if v is None:
            return None, "INCOMPLETE", f"count input {name!r} is null/unavailable"
        if not is_count(v):
            return None, "INVALID_VALUE", f"count input {name!r}={v!r} is not a non-negative safe integer"
    n = sum(inputs[a] * c for a, c in num)
    d = sum(inputs[a] * c for a, c in den)
    if d == 0:
        return None, "ZERO_DENOMINATOR", "recalculated denominator is 0"
    return n / d, None, None


# --------------------------------------------- Ground-Truth Gate (Full Python Port + TS Parity) --
def _calc_gate_metric(eligible: bool, counts_complete: bool, num: int, den: int, rec_raw: Any, formula: str) -> dict:
    zero_den = counts_complete and (den == 0)
    val = (num / den) if (eligible and not zero_den and den > 0) else None
    rec = float(rec_raw) if is_finite_number(rec_raw) else None
    disc = (val is not None) and (rec is not None) and (abs(val - rec) > 0.02)
    return {
        "value": val,
        "isZeroDenominator": zero_den,
        "recordedValue": rec,
        "discrepancy": disc,
        "formula": formula,
    }


def evaluate_gate_full(ev: dict | None, independent_total: Any = None) -> dict:
    """Full Python port of frontend/src/utils/evaluationGate.ts::evaluateGroundTruthGate."""
    def _empty_m(formula: str) -> dict:
        return {"value": None, "isZeroDenominator": False, "recordedValue": None, "discrepancy": False, "formula": formula}

    if not isinstance(ev, dict):
        return {
            "isEligible": False,
            "ineligibilityReason": "No evaluation run recorded for this rule.",
            "countsComplete": False,
            "isGroundTruthAvailable": False,
            "isEvaluatedStatus": False,
            "isBenchmarkTypeRecorded": False,
            "isLeakageStatusRecorded": False,
            "matrixSum": None,
            "independentEventsEvaluated": independent_total if independent_total is not None else None,
            "hasCountContradiction": False,
            "contradictionReason": None,
            "precision": _empty_m("TP / (TP + FP)"),
            "recall": _empty_m("TP / (TP + FN)"),
            "f1": _empty_m("2 * TP / (2 * TP + FP + FN)"),
            "fpr": _empty_m("FP / (FP + TN)"),
        }

    gt = ev.get("ground_truth_status").strip().upper() if isinstance(ev.get("ground_truth_status"), str) else ""
    is_gt_avail = gt == "AVAILABLE"

    raw_st_src = ev.get("evaluation_status") if isinstance(ev.get("evaluation_status"), str) else (ev.get("status") if isinstance(ev.get("status"), str) else "")
    raw_st = raw_st_src.strip().upper()
    is_eval_status = raw_st == "EVALUATED"

    tp_r, fp_r, tn_r, fn_r = ev.get("tp"), ev.get("fp"), ev.get("tn"), ev.get("fn")
    counts_valid = all(is_count(x) for x in (tp_r, fp_r, tn_r, fn_r))
    matrix_sum = (tp_r + fp_r + tn_r + fn_r) if counts_valid else None
    safe_sum = counts_valid and is_count(matrix_sum)
    counts_complete = counts_valid and safe_sum

    bench_rec = isinstance(ev.get("benchmark_type"), str) and ev["benchmark_type"].strip() != ""
    leak_rec = isinstance(ev.get("leakage_status"), str) and ev["leakage_status"].strip() != ""

    has_contra = False
    contra_reason = None
    if independent_total is not None:
        if not is_count(independent_total):
            has_contra = True
            if isinstance(independent_total, (int, float)) and not isinstance(independent_total, bool):
                contra_reason = f"Malformed independent evaluated events total ({independent_total}): expected non-negative safe integer."
            else:
                js_type = (
                    "boolean" if isinstance(independent_total, bool)
                    else "string" if isinstance(independent_total, str)
                    else "object" if isinstance(independent_total, (dict, list))
                    else type(independent_total).__name__
                )
                contra_reason = f"Malformed independent evaluated events total: expected non-negative safe integer, received {js_type}."
        elif matrix_sum is not None and independent_total != matrix_sum:
            has_contra = True
            contra_reason = f"Independent evaluated events total ({independent_total}) contradicts confusion matrix sum ({matrix_sum})."

    is_eligible = False
    inelig_reason = None
    if not is_gt_avail:
        inelig_reason = "Ground truth unavailable. Classification metrics (Precision, Recall, F1, FPR) cannot be calculated without authoritative ground truth labels."
    elif not is_eval_status:
        if raw_st == "PARTIALLY_EVALUATED":
            inelig_reason = "Evaluation status is PARTIALLY_EVALUATED (expected EVALUATED). Metrics are withheld."
        else:
            inelig_reason = f"Evaluation status is {raw_st or 'NOT_RECORDED'} (expected EVALUATED). Metrics are withheld."
    elif not counts_complete:
        inelig_reason = "Unsafe arithmetic overflow in confusion matrix counts. Metrics are withheld." if (counts_valid and not safe_sum) else "Incomplete confusion matrix counts. One or more of TP, FP, TN, FN are unrecorded or negative."
    elif not bench_rec:
        inelig_reason = "Benchmark type is unrecorded. Evaluation scope and methodology cannot be verified."
    elif not leak_rec:
        inelig_reason = "Leakage status is unrecorded. Independent data-leakage assessment is missing."
    elif has_contra:
        inelig_reason = contra_reason or "Authoritative evaluated-event total contradicts confusion matrix sum. Metrics are withheld."
    else:
        is_eligible = True

    tp = tp_r if counts_complete else 0
    fp = fp_r if counts_complete else 0
    tn = tn_r if counts_complete else 0
    fn = fn_r if counts_complete else 0

    return {
        "isEligible": is_eligible,
        "ineligibilityReason": inelig_reason,
        "countsComplete": counts_complete,
        "isGroundTruthAvailable": is_gt_avail,
        "isEvaluatedStatus": is_eval_status,
        "isBenchmarkTypeRecorded": bench_rec,
        "isLeakageStatusRecorded": leak_rec,
        "matrixSum": matrix_sum,
        "independentEventsEvaluated": independent_total if independent_total is not None else None,
        "hasCountContradiction": has_contra,
        "contradictionReason": contra_reason,
        "precision": _calc_gate_metric(is_eligible, counts_complete, tp, tp + fp, ev.get("precision"), "TP / (TP + FP)"),
        "recall": _calc_gate_metric(is_eligible, counts_complete, tp, tp + fn, ev.get("recall"), "TP / (TP + FN)"),
        "f1": _calc_gate_metric(is_eligible, counts_complete, 2 * tp, 2 * tp + fp + fn, ev.get("f1_score"), "2 * TP / (2 * TP + FP + FN)"),
        "fpr": _calc_gate_metric(is_eligible, counts_complete, fp, fp + tn, ev.get("false_positive_rate"), "FP / (FP + TN)"),
    }


def evaluate_gate(ev: dict | None, independent_total: Any = None) -> dict:
    """Compact summary projection of evaluate_gate_full."""
    full = evaluate_gate_full(ev, independent_total)
    return {
        "eligible": full["isEligible"],
        "reason": full["ineligibilityReason"],
        "contradiction": full["hasCountContradiction"],
        "matrix_sum": full["matrixSum"],
    }


def run_canonical_ts_gate_batch(cases: list[dict[str, Any]], root: Path = REPO_ROOT) -> tuple[bool, list[dict[str, Any]] | str]:
    """Bundle and execute canonical frontend/src/utils/evaluationGate.ts offline via Node + local esbuild."""
    ts_rel = "frontend/src/utils/evaluationGate.ts"
    ts_path = resolve_safe(ts_rel, root)
    esbuild_bin = root / "frontend" / "node_modules" / ".bin" / ("esbuild.cmd" if Path("C:/Windows").exists() else "esbuild")
    node_bin = shutil.which("node")
    if not ts_path.is_file() or not esbuild_bin.is_file() or not node_bin:
        return False, "UNVERIFIED_PORT: canonical TS file, esbuild, or node binary unavailable"

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        bundle_p = td_p / "gate_bundle.cjs"
        b_res = subprocess.run(
            [str(esbuild_bin), str(ts_path), "--bundle", "--format=cjs", "--platform=node", f"--outfile={bundle_p}"],
            capture_output=True, text=True, timeout=20,
        )
        if b_res.returncode != 0 or not bundle_p.is_file():
            return False, f"UNVERIFIED_PORT: esbuild failed ({b_res.stderr})"
        runner_js = td_p / "run.js"
        in_json = td_p / "in.json"
        in_json.write_text(json.dumps(cases), encoding="utf-8")
        runner_js.write_text(
            "const fs = require('fs');\n"
            f"const g = require({json.dumps(str(bundle_p))});\n"
            f"const cases = JSON.parse(fs.readFileSync({json.dumps(str(in_json))}, 'utf8'));\n"
            "const out = cases.map(c => g.evaluateGroundTruthGate(c.evaluation, c.independent_total));\n"
            "process.stdout.write(JSON.stringify(out));\n",
            encoding="utf-8",
        )
        r_res = subprocess.run([node_bin, str(runner_js)], capture_output=True, text=True, timeout=20)
        if r_res.returncode != 0:
            return False, f"UNVERIFIED_PORT: node run failed ({r_res.stderr})"
        return True, json.loads(r_res.stdout)


# ------------------------------------------------- contract / enums ------
EXPERIMENT_TYPES = ("CONTROLLED_BENCHMARK", "LIVE_PROVIDER_PILOT", "SYNTHETIC_CONTROL",
                    "AUTOMATED_REGRESSION_SUITE", "IMPLEMENTATION_CAPABILITY", "PROSPECTIVE_PROTOCOL")
LIFECYCLES = ("HISTORICAL_RECORDED", "PARTIALLY_EVALUATED", "NOT_RUN", "DEFERRED", "INCOMPLETE_EXECUTION")
GT_AVAILABILITY = ("AVAILABLE", "PARTIAL", "UNAVAILABLE", "NOT_APPLICABLE")
ELIGIBILITY = ("OFFICIAL_ELIGIBLE", "DIAGNOSTIC_ONLY", "WITHHELD_UNLABELED", "WITHHELD_CONTRADICTION",
               "WITHHELD_STATUS", "NOT_APPLICABLE")
REPRODUCIBILITY = ("EVIDENCE_RECONSTRUCTION_VERIFIED_OFFLINE", "EXPERIMENTAL_REPRODUCTION_NOT_RUN",
                   "NOT_REPRODUCIBLE_EXTERNAL_PROVIDER", "PROTOCOL_ONLY_NOT_RUN", "NOT_ASSESSED")
CLAIM_STATUSES = ("RECALCULATION_CONFIRMED", "RECALCULATION_DISCREPANT", "RECORDED_ONLY", "NOT_RECORDED",
                  "SOURCE_UNAVAILABLE", "LOCATOR_INVALID", "INCOMPLETE", "ZERO_DENOMINATOR", "INVALID_VALUE",
                  "DERIVED_FROM_SOURCE_COUNTS")
VALUE_ORIGINS = ("HISTORICAL_REPORTED", "RECALCULATED", "DIAGNOSTIC")
AGGREGATIONS = ("SIMPLE_PROPORTION", "MICRO_POOLED", "MACRO_AVERAGE_OF_UNITS", "MEAN_OF_PER_QUERY",
                "MEAN_OF_PER_TICKET", "SCALAR_COUNT", "CATEGORICAL")
METRIC_KINDS = ("PROPORTION", "RATE_NO_COUNTS", "MEAN_AGGREGATE", "COUNT", "CATEGORICAL", "ABSENT")

_COMMON = {
    "observation_id", "qualified_id", "historical_id", "description", "metric_kind",
    "source_artifact_path", "source_locator", "source_artifact_sha256_observed",
    "recorded_value", "recalculated_value", "recalculation", "source_decimals",
    "sample_unit", "evaluation_scope", "aggregation_method",
    "claim_extraction_status", "claim_verification_status",
    "validation_notes", "interpretation_boundary", "value_origin",
    "metric_eligibility", "ground_truth_availability", "artifact_integrity_status",
    "formatted_display", "expected_value", "expected_source",
}
_KIND_FIELDS = {
    "PROPORTION": {"numerator", "denominator", "range_min", "range_max"},
    "RATE_NO_COUNTS": {"range_min", "range_max"},
    "MEAN_AGGREGATE": {"contributing_unit_count", "contributing_unit_name", "range_min", "range_max", "is_signed_delta"},
    "COUNT": set(),
    "CATEGORICAL": set(),
    "ABSENT": set(),
}
_KIND_REQUIRED = {
    "PROPORTION": {"numerator", "denominator"},
    "RATE_NO_COUNTS": set(),
    "MEAN_AGGREGATE": {"contributing_unit_count", "contributing_unit_name", "range_min", "range_max"},
    "COUNT": set(),
    "CATEGORICAL": set(),
    "ABSENT": set(),
}
_KIND_AGG = {
    "PROPORTION": {"SIMPLE_PROPORTION", "MICRO_POOLED"},
    "RATE_NO_COUNTS": {"SIMPLE_PROPORTION", "MICRO_POOLED"},
    "MEAN_AGGREGATE": {"MACRO_AVERAGE_OF_UNITS", "MEAN_OF_PER_QUERY", "MEAN_OF_PER_TICKET"},
    "COUNT": {"SCALAR_COUNT"},
    "CATEGORICAL": {"CATEGORICAL"},
    "ABSENT": {"SCALAR_COUNT", "CATEGORICAL", "SIMPLE_PROPORTION", "MICRO_POOLED",
               "MACRO_AVERAGE_OF_UNITS", "MEAN_OF_PER_QUERY", "MEAN_OF_PER_TICKET"},
}


def derive_display(o: dict) -> str:
    """Display string is always computed deterministically from validated fields."""
    k = o.get("metric_kind")
    v = o.get("recorded_value")
    if v is None and o.get("value_origin") == "RECALCULATED":
        v = o.get("recalculated_value")
    if k == "ABSENT" or (v is None and k != "PROPORTION"):
        return o.get("claim_extraction_status", "NOT_RECORDED")
    if k == "RATE_NO_COUNTS":
        return f"{v:.4f} (counts unavailable)"
    if k == "PROPORTION":
        n, d = o.get("numerator"), o.get("denominator")
        if d == 0:
            rec_part = f"recorded={v!r}, " if v is not None else ""
            return f"ZERO_DENOMINATOR ({rec_part}{n}/0)"
        if n is None or d is None:
            return f"{v:.4f} ({o.get('claim_verification_status')}; counts unavailable)" if v is not None else str(o.get("claim_verification_status"))
        return f"{v:.4f} ({n}/{d})"
    if k == "MEAN_AGGREGATE":
        cu = o.get("contributing_unit_count")
        cn = o.get("contributing_unit_name")
        if cu is None:
            return f"{v:.4f} (unit count unavailable)" if v is not None else str(o.get("claim_verification_status"))
        return f"{v:.4f} (mean over {cu} {cn})"
    return str(v)


def validate_observation(o: Any) -> list[str]:
    """Strict discriminated-union validation with zero missing-data fabrication."""
    errs: list[str] = []
    if not isinstance(o, dict):
        return ["observation is not an object"]
    kind = o.get("metric_kind")
    if kind not in METRIC_KINDS:
        return [f"unknown or missing metric_kind {kind!r} (no unrestricted base type allowed)"]
    allowed = _COMMON | _KIND_FIELDS[kind]
    for k in o:
        if k not in allowed:
            errs.append(f"field {k!r} not permitted for metric_kind {kind}")
    for k in ("observation_id", "qualified_id", "historical_id", "claim_extraction_status",
              "claim_verification_status", "aggregation_method"):
        if not isinstance(o.get(k), str) or not o.get(k):
            errs.append(f"missing {k}")
    if o.get("claim_extraction_status") not in ("EXTRACTED", "NOT_RECORDED", "SOURCE_UNAVAILABLE", "LOCATOR_INVALID"):
        errs.append("invalid claim_extraction_status")
    if o.get("claim_verification_status") not in CLAIM_STATUSES:
        errs.append("invalid claim_verification_status")
    if o.get("value_origin") not in VALUE_ORIGINS:
        errs.append("invalid value_origin")
    if o.get("metric_eligibility") not in ELIGIBILITY:
        errs.append("invalid metric_eligibility")
    if o.get("ground_truth_availability") not in GT_AVAILABILITY:
        errs.append("invalid ground_truth_availability")
    if o.get("aggregation_method") not in _KIND_AGG[kind]:
        errs.append(f"aggregation_method {o.get('aggregation_method')!r} incompatible with {kind}")
    for k in _KIND_REQUIRED[kind]:
        if k not in o:
            errs.append(f"{kind} requires key {k!r}")

    rv, cv = o.get("recorded_value"), o.get("recalculated_value")
    status = o.get("claim_extraction_status")
    verif = o.get("claim_verification_status")

    if kind == "ABSENT":
        if rv is not None or cv is not None:
            errs.append("ABSENT observation must have null values (missing != zero)")
        if status == "EXTRACTED":
            errs.append("ABSENT observation cannot have EXTRACTED status")
    else:
        if status != "EXTRACTED":
            errs.append(f"{kind} observation requires EXTRACTED status (use ABSENT for unavailable data)")
        derived = o.get("value_origin") == "RECALCULATED"
        if derived:
            if cv is None and verif != "ZERO_DENOMINATOR":
                errs.append("derived-only observation requires recalculated_value")
        elif rv is None and verif not in ("ZERO_DENOMINATOR", "INCOMPLETE", "INVALID_VALUE", "SOURCE_UNAVAILABLE"):
            errs.append("recorded_value is null for a non-derived observation")

    # Enforce metric-specific hard bounds (ranges must NEVER widen beyond natural domain bounds)
    if kind in ("PROPORTION", "RATE_NO_COUNTS"):
        for rkey in ("range_min", "range_max"):
            if rkey in o and o[rkey] is not None:
                if not is_finite_number(o[rkey]) or o["range_min"] < 0.0 or o.get("range_max", 1.0) > 1.0:
                    errs.append("INVALID_METRIC_RANGE_OVERRIDE: PROPORTION/RATE_NO_COUNTS range cannot exceed [0,1]")
        for name, val in (("recorded_value", rv), ("recalculated_value", cv)):
            if val is not None:
                if not is_finite_number(val):
                    errs.append(f"{name} not a finite number")
                elif not (0.0 <= val <= 1.0):
                    errs.append(f"proportion {name}={val} outside [0,1]")
                elif "range_min" in o and "range_max" in o and not (o["range_min"] <= val <= o["range_max"]):
                    errs.append(f"{name} {val} outside declared range [{o['range_min']},{o['range_max']}]")

    if kind == "MEAN_AGGREGATE":
        is_delta = bool(o.get("is_signed_delta", False))
        hard_min, hard_max = (-1.0, 1.0) if is_delta else (0.0, 1.0)
        rmin, rmax = o.get("range_min"), o.get("range_max")
        if not is_finite_number(rmin) or not is_finite_number(rmax) or rmin < hard_min or rmax > hard_max or rmin > rmax:
            errs.append(f"INVALID_METRIC_RANGE_OVERRIDE: MEAN_AGGREGATE range [{rmin},{rmax}] exceeds allowed domain [{hard_min},{hard_max}]")
        for name, val in (("recorded_value", rv), ("recalculated_value", cv)):
            if val is not None:
                if not is_finite_number(val):
                    errs.append(f"{name} not a finite number")
                elif is_finite_number(rmin) and is_finite_number(rmax) and not (rmin <= val <= rmax):
                    errs.append(f"{name} {val} outside range [{rmin},{rmax}]")
        cu = o.get("contributing_unit_count")
        if verif in ("RECALCULATION_CONFIRMED", "RECALCULATION_DISCREPANT", "DERIVED_FROM_SOURCE_COUNTS"):
            if not is_count(cu) or cu == 0:
                errs.append("contributing_unit_count must be a positive integer when recalculated")
        elif cu is not None and (not is_count(cu) or cu == 0):
            errs.append("contributing_unit_count if present must be positive integer or null")

    if kind == "PROPORTION":
        n, d = o.get("numerator"), o.get("denominator")
        if n is None or d is None:
            # Nullable counts only permitted when secondary source is unavailable/incomplete/invalid/recorded_only
            if verif in ("RECALCULATION_CONFIRMED", "DERIVED_FROM_SOURCE_COUNTS"):
                errs.append(f"{verif} cannot have null numerator/denominator")
            if verif not in ("INCOMPLETE", "INVALID_VALUE", "SOURCE_UNAVAILABLE", "LOCATOR_INVALID", "RECORDED_ONLY"):
                errs.append("null numerator/denominator requires an explicit unavailable/incomplete/invalid/recorded_only status")
        else:
            if not is_count(n):
                errs.append("numerator must be a non-negative integer")
            if not is_count(d):
                errs.append("denominator must be a non-negative integer")
            if is_count(n) and is_count(d):
                if n > d:
                    errs.append("numerator exceeds denominator")
                if d == 0:
                    # Notice: contradictory historical recorded_value CAN be preserved while cv MUST be null!
                    if cv is not None:
                        errs.append("zero denominator requires null recalculated_value")
                    if verif != "ZERO_DENOMINATOR":
                        errs.append("zero denominator must be flagged ZERO_DENOMINATOR (distinct from NOT_RECORDED)")
                else:
                    src_dec = o.get("source_decimals")
                    basis = rv if rv is not None else cv
                    if basis is not None and is_finite_number(basis) and not values_agree(basis, n / d, source_decimals=src_dec):
                        if verif != "RECALCULATION_DISCREPANT":
                            errs.append("value contradicts numerator/denominator but not flagged RECALCULATION_DISCREPANT")

    if kind == "COUNT":
        val = cv if (o.get("value_origin") == "RECALCULATED" and rv is None) else rv
        if not is_count(val):
            errs.append("COUNT value must be a non-negative integer")
    if kind == "CATEGORICAL":
        val = cv if (o.get("value_origin") == "RECALCULATED" and rv is None) else rv
        if not isinstance(val, (str, dict, list, bool)):
            errs.append("CATEGORICAL value must be string/object/list/bool")

    if "formatted_display" in o and o["formatted_display"] != derive_display(o):
        errs.append("formatted_display does not match the validated numerical observation (display must never override values)")

    if verif == "RECALCULATION_CONFIRMED":
        if cv is None or rv is None:
            errs.append("RECALCULATION_CONFIRMED requires both recorded and recalculated values")
        elif kind == "CATEGORICAL":
            agree = (rv == cv) or (isinstance(cv, list) and cv == [str(rv)])
            if not agree:
                errs.append("RECALCULATION_CONFIRMED CATEGORICAL values do not match")
        else:
            src_dec = o.get("source_decimals")
            if not (is_finite_number(rv) and is_finite_number(cv) and values_agree(rv, cv, source_decimals=src_dec)):
                errs.append("RECALCULATION_CONFIRMED without agreeing recorded/recalculated values")
    if verif == "RECALCULATION_DISCREPANT":
        if cv is None or rv is None:
            errs.append("RECALCULATION_DISCREPANT requires both recorded and recalculated values")
    return errs


def validate_confusion(cm: dict, evaluated_total: Any = None) -> list[str]:
    errs = []
    for k in ("tp", "fp", "tn", "fn"):
        if not is_count(cm.get(k)):
            errs.append(f"{k} not a non-negative integer")
    if not errs and evaluated_total is not None and sum(cm[k] for k in ("tp", "fp", "tn", "fn")) != evaluated_total:
        errs.append("confusion matrix total contradicts evaluated total")
    return errs


def validate_provider_attribution(claimed_model: Any, artifact_models: list[str]) -> list[str]:
    """Provider/model attribution must match models recorded in physical artifacts."""
    if not artifact_models:
        return ["no model identifier recorded in source artifact"]
    if claimed_model not in artifact_models:
        return [f"claimed model {claimed_model!r} not among artifact-recorded models {artifact_models}"]
    return []


def namespace_conflicts(records: list[dict]) -> list[str]:
    """Detect any identifier claimed across multiple namespaces or owners."""
    errs = []
    by_val: dict[str, set[tuple[str, str]]] = {}
    for r in records:
        by_val.setdefault(r["value"], set()).add((r["namespace"], r["owner"]))
    for v, s in by_val.items():
        if len({ns for ns, _ in s}) > 1:
            errs.append(f"identifier {v} appears in multiple namespaces {sorted(ns for ns, _ in s)}")
        if len({o for _, o in s}) > 1:
            errs.append(f"identifier {v} claimed by multiple owners {sorted(o for _, o in s)}")
    return errs
