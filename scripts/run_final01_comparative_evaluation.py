"""FINAL-01: Full Benchmark Integrity & Controlled Comparative Evaluation (0 LLM calls).

Executes Checkpoints F1-F9 (read-only over frozen E1, E2, Task 04A, Task 04B,
and APP-4.4 artifacts) and emits deliverables to:
docs/research_finalization/final01_comparative_evaluation/
"""

from __future__ import annotations

import csv
import hashlib
import json
import statistics
import sys
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.detection_spec.task01_semantic_refinement import _canonical_predicate_key
from backend.services.task03j_e2_brgdg import _ast_to_dnf, parse_condition
from scripts.run_task03_experiment import BAL_GT_PATH, _sha256_file, replay_task03_rule
from scripts.run_task03j_e1_benchmark import build_all_48_task03j_e1_cells
from scripts.run_task04b_reconciliation import (
    compute_conditional_metrics,
    reconcile_benign_cell,
    reconcile_sied_cell,
)

CLOSURE_DIR = ROOT / "docs" / "research_refinement" / "task03j_e2_execution_closure"
MANIFEST_PATH = CLOSURE_DIR / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json"
RUN_DIR = ROOT / "docs" / "research_refinement" / "task03j_e2_closure_runs" / "e944ef14ed95"
E1_JOURNAL_PATH = ROOT / "docs" / "research_refinement" / "task03j_e1_runs" / "35e357a10498" / "TASK03J_E1_DISPATCH_JOURNAL.jsonl"
TASK04A_DIR = ROOT / "docs" / "research_refinement" / "task04a_deterministic_baseline"
TASK04B_DIR = ROOT / "docs" / "research_refinement" / "task04b_deterministic_reconciliation"
OUT_DIR = ROOT / "docs" / "research_finalization" / "final01_comparative_evaluation"

EXPECTED_MANIFEST_SHA = "e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127"
EXPECTED_MODEL_DIGEST = "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _verify_f1_and_f2(manifest: Dict[str, Any], manifest_sha: str) -> Tuple[Dict[str, Any], Dict[Tuple[str, str], Dict[str, Any]]]:
    """Checkpoints F1 (Batch 04 & Complete E2 Integrity) and F2 (Task 04A-04B Freeze)."""
    input_mismatches = [
        {"path": rel, "expected": exp, "actual": _sha256_file(ROOT / rel)}
        for rel, exp in manifest["input_hashes"].items()
        if _sha256_file(ROOT / rel) != exp
    ]

    sub_field_map = [
        ("requests", "request_payload_sha256"),
        ("registries", "canonical_registry_sha256"),
        ("alias_maps", "alias_map_sha256"),
        ("requirements", "requirement_bundle_sha256"),
    ]
    frozen_192_missing: List[str] = []
    frozen_192_hash_mismatches: List[str] = []
    for mc in manifest["cells"]:
        key = f"{mc['case_id']}__{mc['config']}"
        for sub, sha_field in sub_field_map:
            fp = CLOSURE_DIR / sub / f"{key}.json"
            if not fp.exists():
                frozen_192_missing.append(str(fp.relative_to(ROOT)))
            elif _sha256_file(fp) != mc[sha_field]:
                frozen_192_hash_mismatches.append(f"{sub}/{key}.json")

    ckpt_dir = RUN_DIR / "checkpoints"
    resp_dir = RUN_DIR / "responses"
    ckpts = sorted(ckpt_dir.glob("*.json"))
    resps = sorted(resp_dir.glob("*.json"))

    expected_rc = manifest["runtime_config"]
    expected_model = expected_rc["model"]

    migrated_e1 = 0
    new_e2 = 0
    response_content_hash_mismatches: List[str] = []
    response_runtime_mismatches: List[str] = []
    resp_by_pair: Dict[Tuple[str, str], Dict[str, Any]] = {}
    resp_file_by_pair: Dict[Tuple[str, str], Path] = {}

    for rf in resps:
        rd = json.loads(rf.read_text(encoding="utf-8"))
        pair = (str(rd.get("request_sha256") or ""), str(rd.get("alias_map_sha256") or ""))
        resp_by_pair[pair] = rd
        resp_file_by_pair[pair] = rf
        if rd.get("migrated_from_e1_manifest_sha256") or rd.get("migrated_from_e1_response_file"):
            migrated_e1 += 1
        else:
            new_e2 += 1

        content_str = str(rd.get("content") or "")
        if _sha256_text(content_str) != rd.get("response_content_sha256"):
            response_content_hash_mismatches.append(rf.name)

        raw = rd.get("raw_response") or {}
        raw_msg_content = str((raw.get("message") or {}).get("content") or "")
        if raw_msg_content and raw_msg_content != content_str:
            response_content_hash_mismatches.append(f"{rf.name}:raw_msg_mismatch")

        rc = rd.get("runtime_config") or {}
        if rd.get("model_digest") != EXPECTED_MODEL_DIGEST:
            response_runtime_mismatches.append(f"{rf.name}:model_digest={rd.get('model_digest')}")
        if raw.get("model") != expected_model:
            response_runtime_mismatches.append(f"{rf.name}:raw_model={raw.get('model')}")
        if rd.get("transport_status") != "OK" or rd.get("done_reason") != "stop" or raw.get("done_reason") != "stop":
            response_runtime_mismatches.append(f"{rf.name}:transport={rd.get('transport_status')}/done={rd.get('done_reason')}")
        for rc_k in ("model", "pinned_model_digest", "temperature", "num_gpu", "num_ctx", "num_predict"):
            if rc.get(rc_k) != expected_rc.get(rc_k):
                response_runtime_mismatches.append(f"{rf.name}:rc.{rc_k}={rc.get(rc_k)}")

    manifest_by_key = {f"{mc['case_id']}__{mc['config']}": mc for mc in manifest["cells"]}
    ckpt_mismatches: List[str] = []
    response_backed_ckpts = 0
    reused_response_ckpts = 0
    deterministic_no_resp_ckpts = 0
    batch_actual: Dict[str, List[str]] = {}
    for cf in ckpts:
        cd = json.loads(cf.read_text(encoding="utf-8"))
        key = f"{cd['case_id']}__{cd['config']}"
        mc = manifest_by_key.get(key)
        if mc is None:
            ckpt_mismatches.append(f"{key}:not_in_manifest")
            continue
        if cd.get("manifest_sha256") != manifest_sha:
            ckpt_mismatches.append(f"{key}:manifest_sha256")
        bid = str(cd.get("batch_id") or "")
        batch_actual.setdefault(bid, []).append(key)

        if mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            if cd.get("response_sha256") not in (None, "", "NONE") or cd.get("inference_source") != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                ckpt_mismatches.append(f"{key}:unexpected_resp_on_abstention")
            else:
                deterministic_no_resp_ckpts += 1
        else:
            pair = (mc["request_payload_sha256"], mc["alias_map_sha256"])
            rd = resp_by_pair.get(pair)
            if rd is None:
                ckpt_mismatches.append(f"{key}:missing_response")
            elif cd.get("response_sha256") != rd.get("response_content_sha256"):
                ckpt_mismatches.append(f"{key}:response_sha256_mismatch")
            else:
                response_backed_ckpts += 1
                if mc["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE":
                    reused_response_ckpts += 1

    expected_b04 = sorted(f"{mc['case_id']}__{mc['config']}" for mc in manifest["cells"] if mc.get("batch_id") == "batch_04")
    actual_b04 = sorted(batch_actual.get("batch_04", []))

    # Journals: E1 (10 pairs) + E2 (27 pairs)
    def _audit_journal(path: Path, expected_completed: int) -> Dict[str, Any]:
        entries = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
        started: Dict[Tuple[str, str], Dict[str, Any]] = {}
        completed: List[Tuple[str, str]] = []
        errs: List[str] = []
        for idx, je in enumerate(entries):
            ev_name = str(je.get("event") or "")
            k = (str(je.get("key") or ""), str(je.get("request_sha256") or ""))
            if ev_name == "DISPATCH_STARTED":
                if k in started:
                    errs.append(f"dup_start@{idx}:{k}")
                started[k] = je
            elif ev_name == "DISPATCH_COMPLETED":
                if k not in started:
                    errs.append(f"unmatched_complete@{idx}:{k}")
                else:
                    started.pop(k)
                    if je.get("transport_status") != "OK":
                        errs.append(f"bad_transport@{idx}:{je.get('transport_status')}")
                    completed.append(k)
            else:
                errs.append(f"unexpected_event@{idx}:{ev_name}")
        if started:
            errs.append(f"unclosed:{list(started.keys())}")
        if len(completed) != len(set(completed)):
            errs.append("dup_completed")
        if len({r for _, r in completed}) != len(completed):
            errs.append("dup_req_sha256")
        if len(completed) != expected_completed:
            errs.append(f"expected_{expected_completed}_got_{len(completed)}")
        return {"entries": len(entries), "completed_pairs": len(completed), "errors": errs}

    e1_j = _audit_journal(E1_JOURNAL_PATH, 10)
    e2_j = _audit_journal(RUN_DIR / "TASK03J_E2_DISPATCH_JOURNAL.jsonl", 27)

    # Prior acceptances (batch_01, batch_02, batch_03)
    acc_dir = RUN_DIR / "batch_acceptances"
    acc_errors: List[str] = []
    verified_acceptances: Dict[str, Dict[str, int]] = {}
    for bid in ("batch_01", "batch_02", "batch_03"):
        ap = acc_dir / f"{bid}_ACCEPTED.json"
        if not ap.exists():
            acc_errors.append(f"missing:{bid}")
            continue
        ad = json.loads(ap.read_text(encoding="utf-8"))
        if ad.get("manifest_sha256") != manifest_sha:
            acc_errors.append(f"{bid}:manifest_sha256")
        for ck_key, exp_sha in (ad.get("checkpoint_hashes") or {}).items():
            cf = ckpt_dir / f"{ck_key}.json"
            if not cf.exists() or _sha256_file(cf) != exp_sha:
                acc_errors.append(f"{bid}:ckpt:{ck_key}")
        for r_key, exp_sha in (ad.get("response_hashes") or {}).items():
            mc = manifest_by_key[r_key]
            rf = resp_file_by_pair.get((mc["request_payload_sha256"], mc["alias_map_sha256"]))
            if rf is None or _sha256_file(rf) != exp_sha:
                acc_errors.append(f"{bid}:resp:{r_key}")
        verified_acceptances[bid] = {
            "checkpoint_hashes_verified": len(ad.get("checkpoint_hashes") or {}),
            "response_hashes_verified": len(ad.get("response_hashes") or {}),
        }
    b04_accepted_prematurely = (acc_dir / "batch_04_ACCEPTED.json").exists()
    locks = [x.name for x in RUN_DIR.glob("*lock*")]

    # Checkpoint F2: Task 04A-04B Freeze Verification
    f2_expected = {
        "TASK04A_EXECUTION_MANIFEST.json": (TASK04A_DIR / "TASK04A_EXECUTION_MANIFEST.json", "e525e4283307975a0806de8d698259f14391ef88103573ac17fc0d18ac5eff08"),
        "TASK04A_REVIEW_PACKAGE.zip": (TASK04A_DIR / "TASK04A_REVIEW_PACKAGE.zip", "abcf7c5523f48da3c63fb2af2261bba28e51cb872e81c51f1e094f9f38d26d41"),
        "TASK04B_CORRECTED_METRICS.json": (TASK04B_DIR / "TASK04B_CORRECTED_METRICS.json", "5bc173ad2faef7cca66bf2e1f82059ffad8f4bd75e0cc6fa754bfd3da9cab476"),
        "TASK04B_REVIEW_PACKAGE.zip": (TASK04B_DIR / "TASK04B_REVIEW_PACKAGE.zip", "9488bd9b927a9efca6b3ac00b5abfd0464c502aa3114426b977f680201ac929a"),
    }
    f2_mismatches: List[str] = []
    f2_actual: Dict[str, str] = {}
    for name, (fp, exp_sha) in f2_expected.items():
        act = _sha256_file(fp)
        f2_actual[name] = act
        if act != exp_sha:
            f2_mismatches.append(name)

    with zipfile.ZipFile(TASK04A_DIR / "TASK04A_REVIEW_PACKAGE.zip", "r") as zf:
        z_bad = zf.testzip()
        z_decs = [n for n in zf.namelist() if "frozen_decisions/" in n and n.endswith(".json")]
        z_yamls = [n for n in zf.namelist() if "frozen_decisions/" in n and n.endswith(".yml")]
    if z_bad is not None or len(z_decs) != 32 or len(z_yamls) != 24:
        f2_mismatches.append(f"zip_contents(bad={z_bad},decs={len(z_decs)},yamls={len(z_yamls)})")

    f1_ok = (
        manifest_sha == EXPECTED_MANIFEST_SHA
        and not input_mismatches
        and not frozen_192_missing
        and not frozen_192_hash_mismatches
        and len(resps) == 37
        and migrated_e1 == 10
        and new_e2 == 27
        and not response_content_hash_mismatches
        and not response_runtime_mismatches
        and len(ckpts) == 48
        and response_backed_ckpts == 39
        and reused_response_ckpts == 2
        and deterministic_no_resp_ckpts == 9
        and not ckpt_mismatches
        and actual_b04 == expected_b04
        and not e1_j["errors"]
        and not e2_j["errors"]
        and not acc_errors
        and not b04_accepted_prematurely
        and not locks
    )
    report = {
        "manifest_sha256": manifest_sha,
        "manifest_match": manifest_sha == EXPECTED_MANIFEST_SHA,
        "input_hash_mismatches": input_mismatches,
        "frozen_192_artifacts_present": 192 - len(frozen_192_missing),
        "frozen_192_hash_mismatches": frozen_192_hash_mismatches,
        "unique_responses": len(resps),
        "migrated_e1_responses": migrated_e1,
        "newly_executed_e2_responses": new_e2,
        "response_content_hash_mismatches": response_content_hash_mismatches,
        "response_runtime_mismatches": response_runtime_mismatches,
        "unique_checkpoints": len(ckpts),
        "response_backed_checkpoints": response_backed_ckpts,
        "reused_response_checkpoints": reused_response_ckpts,
        "deterministic_preflight_abstentions": deterministic_no_resp_ckpts,
        "checkpoint_mismatches": ckpt_mismatches,
        "batch_04_expected": expected_b04,
        "batch_04_actual": actual_b04,
        "batch_04_membership_match": actual_b04 == expected_b04,
        "e1_dispatch_journal": e1_j,
        "e2_dispatch_journal": e2_j,
        "prior_acceptances_verified": verified_acceptances,
        "acceptance_errors": acc_errors,
        "batch_04_accepted_prematurely": b04_accepted_prematurely,
        "lock_files_present": locks,
        "f1_integrity_passed": f1_ok,
        "f2_deterministic_baseline_hashes": f2_actual,
        "f2_mismatches": f2_mismatches,
        "f2_integrity_passed": len(f2_mismatches) == 0,
    }
    return report, resp_by_pair


def _normalized_dnf_signature(spec_dict: Optional[Dict[str, Any]], logcat: str) -> Tuple[str, ...]:
    if not spec_dict:
        return ()
    sel_by_id = {str(s["selection_id"]): s for s in (spec_dict.get("selection_conditions") or [])}
    dnf = _ast_to_dnf(parse_condition(str(spec_dict.get("condition") or "")))
    branches: List[str] = []
    for br in dnf:
        preds: List[str] = []
        for sid in br:
            s = sel_by_id.get(sid)
            if s:
                ck = _canonical_predicate_key(s, platform="windows", logsource_category=logcat)
                preds.append("|".join(ck) if ck is not None else f"{s['field']}|{s['operator']}|{s['value']}".lower())
        branches.append(" & ".join(sorted(set(preds))))
    return tuple(sorted(set(branches)))


def _canonical_pred_id(sc: Dict[str, Any], logcat: str) -> str:
    return f"{logcat}:{sc.get('field')}:{sc.get('operator')}:{sc.get('value')}"


def _lookup_provenance(
    pid: str,
    logcat: str,
    sc_or_h: Dict[str, Any],
    attr_by_pred: Dict[str, str],
) -> str:
    ac = attr_by_pred.get(pid)
    if ac in ("FLAT_ONLY", "BOTH", "GRAPH_ONLY", "OBSERVED_ONLY"):
        return ac
    f_low = str(sc_or_h.get("field") or "").lower()
    op_low = str(sc_or_h.get("operator") or "").lower()
    v_low = str(sc_or_h.get("value") or "").lower()
    for k_pid, k_ac in attr_by_pred.items():
        parts = k_pid.split(":", 3)
        if len(parts) == 4 and parts[0].lower() == logcat.lower() and parts[1].lower() == f_low and parts[2].lower() == op_low and parts[3].lower() == v_low:
            if k_ac in ("FLAT_ONLY", "BOTH", "GRAPH_ONLY", "OBSERVED_ONLY"):
                return k_ac
    return "UNRESOLVED_PROVENANCE"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest_sha = _sha256_file(MANIFEST_PATH)

    # F1 & F2 Gate
    integrity_report, resp_by_pair = _verify_f1_and_f2(manifest, manifest_sha)
    (OUT_DIR / "FINAL01_EXECUTION_INTEGRITY_REPORT.json").write_text(
        json.dumps(integrity_report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    if not (integrity_report["f1_integrity_passed"] and integrity_report["f2_integrity_passed"]):
        raise RuntimeError(f"F1/F2 integrity check failed: {json.dumps(integrity_report, indent=2)}")

    all_48 = build_all_48_task03j_e1_cells()
    cell_by_key = {f"{c['case_id']}__{c['config']}": c for c in all_48}
    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    gt_by_case = {c["case_id"]: list(c.get("events") or []) for c in gt["cases"]}
    manifest_by_key = {f"{mc['case_id']}__{mc['config']}": mc for mc in manifest["cells"]}

    registry_rows: List[Dict[str, Any]] = []
    batch04_rows: List[Dict[str, Any]] = []
    sied_ledger_rows: List[Dict[str, Any]] = []
    benign_ledger_rows: List[Dict[str, Any]] = []
    lineage_rows: List[Dict[str, Any]] = []
    semantic_register_rows: List[Dict[str, Any]] = []

    counts_by_cfg: Dict[str, Dict[str, int]] = {}
    cohort_by_cfg: Dict[str, Dict[str, int]] = {}
    benign_by_cfg: Dict[str, Dict[str, int]] = {}
    cell_eval_store: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def _add_cohort(cfg: str, sied_traces: Optional[List[Dict[str, Any]]], gt_events: List[Dict[str, Any]], is_pos: bool, compiled: bool) -> None:
        cdict = cohort_by_cfg.setdefault(cfg, {
            "exact_e2e_tp": 0, "exact_e2e_total": 0,
            "exact_cond_tp": 0, "exact_cond_fn": 0,
            "unseen_e2e_tp": 0, "unseen_e2e_total": 0,
            "unseen_cond_tp": 0, "unseen_cond_fn": 0,
        })
        tr_by_uid = {t["event_id"]: t for t in (sied_traces or [])}
        for ge in gt_events:
            if not is_pos or str(ge.get("final_label") or "").upper() != "ATTACK":
                continue
            vk = str(ge.get("final_variant_kind") or "")
            tr = tr_by_uid.get(ge["event_uid"])
            st = str(tr.get("status") or "") if (compiled and tr) else "NO_RULE"
            if vk == "EXACT_REPEAT_POSITIVE":
                cdict["exact_e2e_total"] += 1
                if compiled and st == "MATCH":
                    cdict["exact_e2e_tp"] += 1
                    cdict["exact_cond_tp"] += 1
                elif compiled and st == "NO_MATCH":
                    cdict["exact_cond_fn"] += 1
            elif vk == "UNSEEN_POSITIVE_VARIANT":
                cdict["unseen_e2e_total"] += 1
                if compiled and st == "MATCH":
                    cdict["unseen_e2e_tp"] += 1
                    cdict["unseen_cond_tp"] += 1
                elif compiled and st == "NO_MATCH":
                    cdict["unseen_cond_fn"] += 1

    # 1. Load 32 frozen Task 04A-04B deterministic cells
    det_04b_rows = {
        (r["config"], r["case_id"]): r
        for r in csv.DictReader((TASK04B_DIR / "TASK04B_CORRECTED_32_CELL_RESULTS.csv").open("r", encoding="utf-8"))
    }
    det_cfg_map = {"D-A": "M2_A", "D-G": "M3"}
    for (det_cfg, case_id), r04b in det_04b_rows.items():
        src_cfg = det_cfg_map[det_cfg]
        cell = cell_by_key[f"{case_id}__{src_cfg}"]
        mc = manifest_by_key[f"{case_id}__{src_cfg}"]
        dec_path = TASK04A_DIR / "frozen_decisions" / f"{det_cfg}__{case_id}.json"
        yaml_path = TASK04A_DIR / "frozen_decisions" / f"{det_cfg}__{case_id}.yml"
        fdec = json.loads(dec_path.read_text(encoding="utf-8"))
        ev = fdec["downstream_eval"]
        compiled = ev["overall_status"] == "SUCCEEDED"
        rep_path = TASK04A_DIR / "replay_traces" / f"{det_cfg}__{case_id}_replay.json"
        rep_data = json.loads(rep_path.read_text(encoding="utf-8")) if rep_path.exists() else None
        case_role = str(cell.get("case_role") or "")
        logcat = str(cell["ticket"].get("logsource_category") or "")

        lrows, scounts = reconcile_sied_cell(
            config=det_cfg,
            source_e2_config=src_cfg,
            case_id=case_id,
            case_role=case_role,
            compiled_sigma=compiled,
            gt_events=gt_by_case[case_id],
            sied_traces=rep_data.get("sied_v1_traces") if rep_data else None,
        )
        for lr in lrows:
            lr["stream"] = "DETERMINISTIC_FROZEN_04B"
        sied_ledger_rows.extend(lrows)
        _add_cohort(det_cfg, rep_data.get("sied_v1_traces") if rep_data else None, gt_by_case[case_id], case_role == "POSITIVE_CASE", compiled)

        bres = reconcile_benign_cell(
            compiled_sigma=compiled,
            benign_metrics=rep_data.get("benign_robustness_metrics") if rep_data else None,
            benign_traces=rep_data.get("benign_robustness_traces") if rep_data else None,
        )
        if rep_data and rep_data.get("benign_robustness_traces"):
            for bt in rep_data["benign_robustness_traces"]:
                benign_ledger_rows.append({
                    "config": det_cfg,
                    "case_id": case_id,
                    "event_id": bt["event_id"],
                    "ground_truth_label": bt["ground_truth_label"],
                    "status": bt["status"],
                    "outcome": "FP" if bt["status"] == "MATCH" else "TN",
                })

        agg_c = counts_by_cfg.setdefault(det_cfg, {k: 0 for k in scounts})
        for k, v in scounts.items():
            agg_c[k] += v
        agg_b = benign_by_cfg.setdefault(det_cfg, {"fp": 0, "tn": 0, "evaluated": 0})
        if bres["benign_fp"] is not None:
            agg_b["fp"] += bres["benign_fp"]
            agg_b["tn"] += bres["benign_tn"]
            agg_b["evaluated"] += bres["benign_evaluated"]

        beh = ev.get("behavioral_verification") or {}
        spec = ev.get("final_spec_dict")
        dnf_sig = _normalized_dnf_signature(spec, logcat) if compiled else ()
        registry_rows.append({
            "case_id": case_id,
            "ticket_title": cell["ticket"].get("title", ""),
            "logsource_category": logcat,
            "case_role": case_role,
            "config": det_cfg,
            "batch_id": "task04a_frozen",
            "input_request_sha256": mc["request_payload_sha256"],
            "input_registry_sha256": mc["canonical_registry_sha256"],
            "input_alias_map_sha256": mc["alias_map_sha256"],
            "input_req_bundle_sha256": mc["requirement_bundle_sha256"],
            "decision_origin": fdec["decision_origin"],
            "deterministic_feasible": bool(cell["feas_3j"].get("deterministic_feasible")),
            "feasibility_status": cell["feas_3j"].get("feasibility_status", ""),
            "inference_source": "NO_LLM_DETERMINISTIC",
            "c0_accepted": bool(ev.get("c0_accepted")),
            "behavioral_accepted": bool(beh.get("behavioral_accepted")),
            "original_incident_coverage": beh.get("original_incident_coverage", ""),
            "terminal_outcome": ev.get("terminal_outcome", ""),
            "overall_status": ev["overall_status"],
            "compiled_sigma": compiled,
            "pysigma_valid": compiled,
            "structural_coverage": ev.get("terminal_outcome") == "COMPILED_STRUCTURALLY_COVERED",
            "partial_scope": ev.get("terminal_outcome") == "COMPILED_PARTIAL_SCOPE",
            "rejection_reasons": " | ".join(str(x) for x in (ev.get("errors") or [])),
            "abstention_reasons": fdec["decision"].get("abstention_or_partial_scope_reason", "") if ev.get("abstained") else "",
            "spec_artifact_ref": str(dec_path.relative_to(ROOT)),
            "yaml_artifact_ref": str(yaml_path.relative_to(ROOT)) if compiled else "",
        })

        # Lineage & Semantic Register
        attr_by_pred = {str(a.get("canonical_predicate_identity") or ""): str(a.get("attribution_class") or "") for a in (cell.get("attrs") or [])}
        alias_to_cid = cell["alias_maps"].get("candidate_alias_to_id") or {}
        cand_by_id = {h.candidate_id: h for h in cell["gb"].behavioral_hypotheses}
        sel_als = list(fdec["decision"].get("selected_aliases") or [])
        sel_prov = Counter()
        for al in sel_als:
            h = cand_by_id.get(alias_to_cid.get(al, ""))
            if h:
                sel_prov[_lookup_provenance(f"{h.logsource_category}:{h.field}:{h.operator}:{h.value}", logcat, {"field": h.field, "operator": h.operator, "value": h.value}, attr_by_pred)] += 1
            else:
                sel_prov["UNRESOLVED_PROVENANCE"] += 1
        comp_prov = Counter()
        if compiled and spec:
            for sc in spec.get("selection_conditions") or []:
                comp_prov[_lookup_provenance(_canonical_pred_id(sc, logcat), logcat, sc, attr_by_pred)] += 1
        lineage_rows.append({
            "config": det_cfg,
            "case_id": case_id,
            "overall_status": ev["overall_status"],
            "retrieved_graph_refs": sum(1 for r in (cell["fus"].get("reference_guidance") or []) if "GRAPH" in str(r.get("retrieval_origin") or "").upper()),
            "cand_flat_only": sum(1 for a in (cell.get("attrs") or []) if a.get("attribution_class") == "FLAT_ONLY"),
            "cand_both": sum(1 for a in (cell.get("attrs") or []) if a.get("attribution_class") == "BOTH"),
            "cand_graph_only": sum(1 for a in (cell.get("attrs") or []) if a.get("attribution_class") == "GRAPH_ONLY"),
            "selected_count": len(sel_als),
            "sel_flat_only": sel_prov["FLAT_ONLY"],
            "sel_both": sel_prov["BOTH"],
            "sel_graph_only": sel_prov["GRAPH_ONLY"],
            "sel_unresolved": sel_prov["UNRESOLVED_PROVENANCE"],
            "verified_count": len(sel_als) if compiled else 0,
            "compiled_count": len((spec or {}).get("selection_conditions") or []) if compiled else 0,
            "comp_flat_only": comp_prov["FLAT_ONLY"],
            "comp_both": comp_prov["BOTH"],
            "comp_graph_only": comp_prov["GRAPH_ONLY"],
            "comp_unresolved": comp_prov["UNRESOLVED_PROVENANCE"],
        })

        cell_eval_store[(det_cfg, case_id)] = {
            "compiled": compiled,
            "overall_status": ev["overall_status"],
            "terminal_outcome": ev.get("terminal_outcome", ""),
            "dnf_sig": dnf_sig,
            "pred_ids": sorted({_canonical_pred_id(sc, logcat) for sc in ((spec or {}).get("selection_conditions") or [])}) if compiled else [],
            "tp": scounts["TP"], "fp": scounts["FP"], "tn": scounts["TN"], "fn": scounts["FN"],
            "benign_fp": bres["benign_fp"], "benign_tn": bres["benign_tn"],
            "latency_s": float(fdec["end_to_end_latency_s"]),
            "comp_prov": comp_prov,
        }

        if compiled:
            semantic_register_rows.append({
                "config": det_cfg,
                "case_id": case_id,
                "ticket_title": cell["ticket"].get("title", ""),
                "ticket_description": cell["ticket"].get("description", ""),
                "logsource_category": logcat,
                "authorized_observations_json": json.dumps(cell["fus"].get("observed_facts") or [], ensure_ascii=False),
                "behavioral_requirements_json": json.dumps([r.model_dump() for r in cell["req_bundle"].requirements], ensure_ascii=False),
                "selection_decision_json": fdec["decision_json"],
                "final_spec_json": json.dumps(spec, ensure_ascii=False),
                "normalized_dnf": " OR ".join(dnf_sig),
                "sigma_yaml": yaml_path.read_text(encoding="utf-8") if yaml_path.exists() else "",
                "actor": "PENDING_RESEARCHER_REVIEW",
                "action": "PENDING_RESEARCHER_REVIEW",
                "target": "PENDING_RESEARCHER_REVIEW",
                "context": "PENDING_RESEARCHER_REVIEW",
                "telemetry": "PENDING_RESEARCHER_REVIEW",
                "boolean_logic": "PENDING_RESEARCHER_REVIEW",
                "evidence_grounding": "PENDING_RESEARCHER_REVIEW",
                "objective_consistency": "PENDING_RESEARCHER_REVIEW",
                "behavioral_alignment": "PENDING_RESEARCHER_REVIEW",
                "detection_scope": "PENDING_RESEARCHER_REVIEW",
                "semantic_acceptance": "PENDING_RESEARCHER_REVIEW",
            })

    # 2. Load 48 E2 cells (batches 01-04)
    for mc in manifest["cells"]:
        case_id = mc["case_id"]
        cfg = mc["config"]
        key = f"{case_id}__{cfg}"
        cf = RUN_DIR / "checkpoints" / f"{key}.json"
        cd = json.loads(cf.read_text(encoding="utf-8"))
        res = cd.get("result") or {}
        cell = cell_by_key[key]
        case_role = mc["case_role"]
        logcat = str(cell["ticket"].get("logsource_category") or "")
        compiled = res.get("overall_status") == "SUCCEEDED"

        rep_data = None
        if compiled and res.get("final_spec_dict"):
            rep_data = replay_task03_rule(case_id=case_id, spec_dict=res["final_spec_dict"], include_benign_robustness=True)

        lrows, scounts = reconcile_sied_cell(
            config=cfg,
            source_e2_config=cfg,
            case_id=case_id,
            case_role=case_role,
            compiled_sigma=compiled,
            gt_events=gt_by_case[case_id],
            sied_traces=rep_data.get("sied_v1_traces") if rep_data else None,
        )
        for lr in lrows:
            lr["stream"] = "E2_LIVE_BENCHMARK"
        sied_ledger_rows.extend(lrows)
        _add_cohort(cfg, rep_data.get("sied_v1_traces") if rep_data else None, gt_by_case[case_id], case_role == "POSITIVE_CASE", compiled)

        bres = reconcile_benign_cell(
            compiled_sigma=compiled,
            benign_metrics=rep_data.get("benign_robustness_metrics") if rep_data else None,
            benign_traces=rep_data.get("benign_robustness_traces") if rep_data else None,
        )
        if rep_data and rep_data.get("benign_robustness_traces"):
            for bt in rep_data["benign_robustness_traces"]:
                benign_ledger_rows.append({
                    "config": cfg,
                    "case_id": case_id,
                    "event_id": bt["event_id"],
                    "ground_truth_label": bt["ground_truth_label"],
                    "status": bt["status"],
                    "outcome": "FP" if bt["status"] == "MATCH" else "TN",
                })

        agg_c = counts_by_cfg.setdefault(cfg, {k: 0 for k in scounts})
        for k, v in scounts.items():
            agg_c[k] += v
        agg_b = benign_by_cfg.setdefault(cfg, {"fp": 0, "tn": 0, "evaluated": 0})
        if bres["benign_fp"] is not None:
            agg_b["fp"] += bres["benign_fp"]
            agg_b["tn"] += bres["benign_tn"]
            agg_b["evaluated"] += bres["benign_evaluated"]

        beh = res.get("behavioral_verification") or {}
        spec = res.get("final_spec_dict")
        dnf_sig = _normalized_dnf_signature(spec, logcat) if compiled else ()
        beh_reasons = " | ".join(str(x) for x in (res.get("errors") or []))
        registry_rows.append({
            "case_id": case_id,
            "ticket_title": cell["ticket"].get("title", ""),
            "logsource_category": logcat,
            "case_role": case_role,
            "config": cfg,
            "batch_id": cd["batch_id"],
            "input_request_sha256": mc["request_payload_sha256"],
            "input_registry_sha256": mc["canonical_registry_sha256"],
            "input_alias_map_sha256": mc["alias_map_sha256"],
            "input_req_bundle_sha256": mc["requirement_bundle_sha256"],
            "decision_origin": "gpt-oss:20b" if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION" else "DETERMINISTIC_PREFLIGHT",
            "deterministic_feasible": bool(cell["feas_3j"].get("deterministic_feasible")),
            "feasibility_status": cell["feas_3j"].get("feasibility_status", ""),
            "inference_source": cd.get("inference_source", ""),
            "c0_accepted": bool(res.get("c0_accepted")),
            "behavioral_accepted": bool(beh.get("behavioral_accepted")),
            "original_incident_coverage": beh.get("original_incident_coverage", ""),
            "terminal_outcome": cd.get("terminal_outcome", ""),
            "overall_status": res.get("overall_status", ""),
            "compiled_sigma": compiled,
            "pysigma_valid": compiled,
            "structural_coverage": cd.get("terminal_outcome") == "COMPILED_STRUCTURALLY_COVERED",
            "partial_scope": cd.get("terminal_outcome") == "COMPILED_PARTIAL_SCOPE",
            "rejection_reasons": beh_reasons,
            "abstention_reasons": cell["feas_3j"].get("feasibility_status", "") if res.get("abstained") else "",
            "spec_artifact_ref": str(cf.relative_to(ROOT)),
            "yaml_artifact_ref": str(cf.relative_to(ROOT)) + "#result.sigma_yaml" if compiled else "",
        })

        if cd["batch_id"] == "batch_04":
            batch04_rows.append({
                "config": cfg,
                "case_id": case_id,
                "case_role": case_role,
                "overall_status": res.get("overall_status", ""),
                "terminal_outcome": cd.get("terminal_outcome", ""),
                "c0_accepted": bool(res.get("c0_accepted")),
                "compiled_sigma": compiled,
                "rejection_reasons": beh_reasons,
                "tp": scounts["TP"], "fp": scounts["FP"], "tn": scounts["TN"], "fn": scounts["FN"],
                "skipped": scounts["SKIPPED"], "unknown_label": scounts["UNKNOWN_LABEL"], "indeterminate": scounts["INDETERMINATE"],
                "benign_fp": bres["benign_fp"] if bres["benign_fp"] is not None else "N/A",
                "benign_tn": bres["benign_tn"] if bres["benign_tn"] is not None else "N/A",
            })

        # Response content for selected aliases & cost
        sel_als: List[str] = []
        rjson: Dict[str, Any] = {}
        if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            rjson = resp_by_pair.get((mc["request_payload_sha256"], mc["alias_map_sha256"])) or {}
            try:
                parsed = json.loads(str(rjson.get("content") or ""))
                sel_als = list(parsed.get("selected_aliases") or [])
            except Exception:
                sel_als = []

        attr_by_pred = {str(a.get("canonical_predicate_identity") or ""): str(a.get("attribution_class") or "") for a in (cell.get("attrs") or [])}
        alias_to_cid = cell["alias_maps"].get("candidate_alias_to_id") or {}
        cand_by_id = {h.candidate_id: h for h in cell["gb"].behavioral_hypotheses}
        sel_prov = Counter()
        for al in sel_als:
            h = cand_by_id.get(alias_to_cid.get(al, ""))
            if h:
                sel_prov[_lookup_provenance(f"{h.logsource_category}:{h.field}:{h.operator}:{h.value}", logcat, {"field": h.field, "operator": h.operator, "value": h.value}, attr_by_pred)] += 1
            else:
                sel_prov["UNRESOLVED_PROVENANCE"] += 1
        comp_prov = Counter()
        if compiled and spec:
            for sc in spec.get("selection_conditions") or []:
                comp_prov[_lookup_provenance(_canonical_pred_id(sc, logcat), logcat, sc, attr_by_pred)] += 1
        lineage_rows.append({
            "config": cfg,
            "case_id": case_id,
            "overall_status": res.get("overall_status", ""),
            "retrieved_graph_refs": sum(1 for r in (cell["fus"].get("reference_guidance") or []) if "GRAPH" in str(r.get("retrieval_origin") or "").upper()),
            "cand_flat_only": sum(1 for a in (cell.get("attrs") or []) if a.get("attribution_class") == "FLAT_ONLY"),
            "cand_both": sum(1 for a in (cell.get("attrs") or []) if a.get("attribution_class") == "BOTH"),
            "cand_graph_only": sum(1 for a in (cell.get("attrs") or []) if a.get("attribution_class") == "GRAPH_ONLY"),
            "selected_count": len(sel_als),
            "sel_flat_only": sel_prov["FLAT_ONLY"],
            "sel_both": sel_prov["BOTH"],
            "sel_graph_only": sel_prov["GRAPH_ONLY"],
            "sel_unresolved": sel_prov["UNRESOLVED_PROVENANCE"],
            "verified_count": len(sel_als) if compiled else 0,
            "compiled_count": len((spec or {}).get("selection_conditions") or []) if compiled else 0,
            "comp_flat_only": comp_prov["FLAT_ONLY"],
            "comp_both": comp_prov["BOTH"],
            "comp_graph_only": comp_prov["GRAPH_ONLY"],
            "comp_unresolved": comp_prov["UNRESOLVED_PROVENANCE"],
        })

        cell_eval_store[(cfg, case_id)] = {
            "compiled": compiled,
            "overall_status": res.get("overall_status", ""),
            "terminal_outcome": cd.get("terminal_outcome", ""),
            "dnf_sig": dnf_sig,
            "pred_ids": sorted({_canonical_pred_id(sc, logcat) for sc in ((spec or {}).get("selection_conditions") or [])}) if compiled else [],
            "tp": scounts["TP"], "fp": scounts["FP"], "tn": scounts["TN"], "fn": scounts["FN"],
            "benign_fp": bres["benign_fp"], "benign_tn": bres["benign_tn"],
            "latency_s": float(rjson.get("inference_latency_seconds") or 0.0),
            "comp_prov": comp_prov,
        }

        if compiled:
            semantic_register_rows.append({
                "config": cfg,
                "case_id": case_id,
                "ticket_title": cell["ticket"].get("title", ""),
                "ticket_description": cell["ticket"].get("description", ""),
                "logsource_category": logcat,
                "authorized_observations_json": json.dumps(cell["fus"].get("observed_facts") or [], ensure_ascii=False),
                "behavioral_requirements_json": json.dumps([r.model_dump() for r in cell["req_bundle"].requirements], ensure_ascii=False),
                "selection_decision_json": str(rjson.get("content") or ""),
                "final_spec_json": json.dumps(spec, ensure_ascii=False),
                "normalized_dnf": " OR ".join(dnf_sig),
                "sigma_yaml": str(res.get("sigma_yaml") or ""),
                "actor": "PENDING_RESEARCHER_REVIEW",
                "action": "PENDING_RESEARCHER_REVIEW",
                "target": "PENDING_RESEARCHER_REVIEW",
                "context": "PENDING_RESEARCHER_REVIEW",
                "telemetry": "PENDING_RESEARCHER_REVIEW",
                "boolean_logic": "PENDING_RESEARCHER_REVIEW",
                "evidence_grounding": "PENDING_RESEARCHER_REVIEW",
                "objective_consistency": "PENDING_RESEARCHER_REVIEW",
                "behavioral_alignment": "PENDING_RESEARCHER_REVIEW",
                "detection_scope": "PENDING_RESEARCHER_REVIEW",
                "semantic_acceptance": "PENDING_RESEARCHER_REVIEW",
            })

    assert len(registry_rows) == 80, f"Expected 80 registry rows, got {len(registry_rows)}"
    assert len(sied_ledger_rows) == 285, f"Expected 285 SIED ledger rows, got {len(sied_ledger_rows)}"

    # Checkpoint F5: Paired LLM Contribution Analysis (D-A vs M2_A, D-G vs M3)
    case_ids_16 = [c["case_id"] for c in gt["cases"]]
    llm_paired_rows: List[Dict[str, Any]] = []
    for det_cfg, llm_cfg in (("D-A", "M2_A"), ("D-G", "M3")):
        for cid in case_ids_16:
            d = cell_eval_store[(det_cfg, cid)]
            l = cell_eval_store[(llm_cfg, cid)]
            if d["compiled"] and l["compiled"]:
                comp_pair = "BOTH_COMPILED"
                if d["dnf_sig"] == l["dnf_sig"]:
                    logic_rel = "IDENTICAL_DETECTION_LOGIC"
                elif set(d["pred_ids"]) == set(l["pred_ids"]):
                    logic_rel = "EQUIVALENT_DETECTION_LOGIC"
                elif len(l["pred_ids"]) > len(d["pred_ids"]):
                    logic_rel = "ADDITIONAL_SUPPORTED_COVERAGE"
                else:
                    logic_rel = "DIFFERENT_ALTERNATIVE_BRANCHES"
            elif d["compiled"] and not l["compiled"]:
                comp_pair = "DET_ONLY"
                logic_rel = "NOT_BOTH_COMPILED"
            elif l["compiled"] and not d["compiled"]:
                comp_pair = "LLM_ONLY"
                logic_rel = "NOT_BOTH_COMPILED"
            else:
                comp_pair = "NEITHER_COMPILED"
                logic_rel = "NOT_BOTH_COMPILED"
            llm_paired_rows.append({
                "pair_comparison": f"{det_cfg}_vs_{llm_cfg}",
                "case_id": cid,
                "det_status": d["overall_status"],
                "llm_status": l["overall_status"],
                "compilation_pair": comp_pair,
                "logic_classification": logic_rel,
                "det_tp": d["tp"], "det_fp": d["fp"], "det_tn": d["tn"], "det_fn": d["fn"],
                "llm_tp": l["tp"], "llm_fp": l["fp"], "llm_tn": l["tn"], "llm_fn": l["fn"],
                "tp_diff_llm_minus_det": l["tp"] - d["tp"],
                "fp_diff_llm_minus_det": l["fp"] - d["fp"],
            })

    # Checkpoint F6: Paired KG Contribution Analysis (M3 vs M2_A, M3 vs M2_B, D-G vs D-A)
    kg_paired_rows: List[Dict[str, Any]] = []
    for cfg_a, cfg_b in (("M3", "M2_A"), ("M3", "M2_B"), ("D-G", "D-A")):
        for cid in case_ids_16:
            a = cell_eval_store[(cfg_a, cid)]
            b = cell_eval_store[(cfg_b, cid)]
            same_logic = a["compiled"] and b["compiled"] and (a["dnf_sig"] == b["dnf_sig"])
            kg_paired_rows.append({
                "pair_comparison": f"{cfg_a}_vs_{cfg_b}",
                "case_id": cid,
                "a_status": a["overall_status"],
                "b_status": b["overall_status"],
                "a_compiled_both": a["comp_prov"]["BOTH"],
                "a_compiled_graph_only": a["comp_prov"]["GRAPH_ONLY"],
                "normalized_dnf_identical": same_logic,
                "a_tp": a["tp"], "a_fp": a["fp"], "b_tp": b["tp"], "b_fp": b["fp"],
                "tp_diff_a_minus_b": a["tp"] - b["tp"],
                "fp_diff_a_minus_b": a["fp"] - b["fp"],
            })

    def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    _write_csv(OUT_DIR / "FINAL01_BATCH04_7_CELL_RESULTS.csv", batch04_rows)
    _write_csv(OUT_DIR / "FINAL01_80_CELL_EXPERIMENTAL_REGISTRY.csv", registry_rows)
    _write_csv(OUT_DIR / "FINAL01_285_EVENT_LEDGER.csv", sied_ledger_rows)
    _write_csv(OUT_DIR / "FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv", benign_ledger_rows)
    _write_csv(OUT_DIR / "FINAL01_LLM_CONTRIBUTION_PAIRED_ANALYSIS.csv", llm_paired_rows)
    _write_csv(OUT_DIR / "FINAL01_KG_CONTRIBUTION_PAIRED_ANALYSIS.csv", kg_paired_rows)
    _write_csv(OUT_DIR / "FINAL01_PREDICATE_LINEAGE_AUDIT.csv", lineage_rows)
    _write_csv(OUT_DIR / "FINAL01_SEMANTIC_REVIEW_REGISTER.csv", semantic_register_rows)

    # Checkpoint F4: Five-Configuration Metrics JSON
    five_cfg_metrics: Dict[str, Any] = {}
    for cfg in ("D-A", "D-G", "M2_A", "M3", "M2_B"):
        sub_reg = [r for r in registry_rows if r["config"] == cfg]
        pos_reg = [r for r in sub_reg if r["case_role"] == "POSITIVE_CASE"]
        neg_reg = [r for r in sub_reg if r["case_role"] != "POSITIVE_CASE"]
        coh = cohort_by_cfg[cfg]
        binfo = benign_by_cfg[cfg]
        cond_m = compute_conditional_metrics(counts_by_cfg[cfg])
        five_cfg_metrics[cfg] = {
            "total_cells": len(sub_reg),
            "positive_generation_coverage": f"{sum(1 for r in pos_reg if r['compiled_sigma'])}/15",
            "compiled_positive_cases": sum(1 for r in pos_reg if r["compiled_sigma"]),
            "structural_coverage_count": sum(1 for r in pos_reg if r["structural_coverage"]),
            "partial_scope_count": sum(1 for r in pos_reg if r["partial_scope"]),
            "c0_rejection_count": sum(1 for r in pos_reg if r["overall_status"] == "C0_REJECTED"),
            "behavioral_rejection_count": sum(1 for r in pos_reg if r["overall_status"] == "BEHAVIORAL_VERIFICATION_REJECTED"),
            "valid_abstention_positive_count": sum(1 for r in pos_reg if r["terminal_outcome"] == "VALID_ABSTENTION"),
            "negative_control_outcome": neg_reg[0]["terminal_outcome"] if neg_reg else "MISSING",
            **cond_m,
            "exact_repeat_end_to_end_recall": round(coh["exact_e2e_tp"] / coh["exact_e2e_total"], 6) if coh["exact_e2e_total"] else "N/A",
            "exact_repeat_e2e_fraction": f"{coh['exact_e2e_tp']}/{coh['exact_e2e_total']}",
            "unseen_variant_end_to_end_recall": round(coh["unseen_e2e_tp"] / coh["unseen_e2e_total"], 6) if coh["unseen_e2e_total"] else "N/A",
            "unseen_variant_e2e_fraction": f"{coh['unseen_e2e_tp']}/{coh['unseen_e2e_total']}",
            "conditional_exact_repeat_recall": round(coh["exact_cond_tp"] / (coh["exact_cond_tp"] + coh["exact_cond_fn"]), 6) if (coh["exact_cond_tp"] + coh["exact_cond_fn"]) else "N/A",
            "conditional_unseen_variant_recall": round(coh["unseen_cond_tp"] / (coh["unseen_cond_tp"] + coh["unseen_cond_fn"]), 6) if (coh["unseen_cond_tp"] + coh["unseen_cond_fn"]) else "N/A",
            "benign_robustness_fp": binfo["fp"],
            "benign_robustness_tn": binfo["tn"],
            "benign_robustness_evaluated": binfo["evaluated"],
            "benign_robustness_fpr": round(binfo["fp"] / binfo["evaluated"], 6) if binfo["evaluated"] > 0 else "N/A",
        }
    (OUT_DIR / "FINAL01_FIVE_CONFIGURATION_METRICS.json").write_text(
        json.dumps(five_cfg_metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # Checkpoint F8: Computational Cost JSON across all 37 unique responses
    all_resps = [json.loads(rf.read_text(encoding="utf-8")) for rf in sorted((RUN_DIR / "responses").glob("*.json"))]
    lats = [float(r.get("inference_latency_seconds") or 0.0) for r in all_resps]
    ptoks = [int(r.get("prompt_eval_count") or (r.get("raw_response") or {}).get("prompt_eval_count") or 0) for r in all_resps]
    otoks = [int(r.get("eval_count") or (r.get("raw_response") or {}).get("eval_count") or 0) for r in all_resps]
    e1_resps = [r for r in all_resps if r.get("migrated_from_e1_manifest_sha256") or r.get("migrated_from_e1_response_file")]
    e2_new_resps = [r for r in all_resps if r not in e1_resps]

    by_batch: Dict[str, Dict[str, Any]] = {}
    for r in all_resps:
        bid = str(r.get("batch_id") or "unknown")
        b = by_batch.setdefault(bid, {"unique_responses": 0, "latency_s": 0.0, "prompt_tokens": 0, "output_tokens": 0})
        b["unique_responses"] += 1
        b["latency_s"] = round(b["latency_s"] + float(r.get("inference_latency_seconds") or 0.0), 3)
        b["prompt_tokens"] += int(r.get("prompt_eval_count") or 0)
        b["output_tokens"] += int(r.get("eval_count") or 0)

    by_cfg_cost: Dict[str, Dict[str, Any]] = {}
    for cfg in ("M2_A", "M3", "M2_B"):
        seen_pairs = set()
        c_lat = 0.0
        c_pt = c_ot = c_reused = 0
        for mc in manifest["cells"]:
            if mc["config"] != cfg or mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                continue
            pair = (mc["request_payload_sha256"], mc["alias_map_sha256"])
            if mc["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE":
                c_reused += 1
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            r = resp_by_pair[pair]
            c_lat += float(r.get("inference_latency_seconds") or 0.0)
            c_pt += int(r.get("prompt_eval_count") or 0)
            c_ot += int(r.get("eval_count") or 0)
        by_cfg_cost[cfg] = {
            "unique_responses_attributed": len(seen_pairs),
            "reused_identical_batch_cells": c_reused,
            "latency_s": round(c_lat, 3),
            "prompt_tokens": c_pt,
            "output_tokens": c_ot,
            "total_tokens": c_pt + c_ot,
        }

    comp_cost = {
        "unique_responses_total": len(all_resps),
        "migrated_e1_responses": len(e1_resps),
        "newly_executed_e2_responses": len(e2_new_resps),
        "reused_responses_not_double_counted": 2,
        "total_inference_latency_seconds": round(sum(lats), 3),
        "mean_latency_seconds": round(statistics.mean(lats), 3),
        "median_latency_seconds": round(statistics.median(lats), 3),
        "min_latency_seconds": round(min(lats), 3),
        "max_latency_seconds": round(max(lats), 3),
        "total_prompt_tokens": sum(ptoks),
        "total_output_tokens": sum(otoks),
        "total_tokens": sum(ptoks) + sum(otoks),
        "by_batch": by_batch,
        "by_e2_config_including_shared_syn03": by_cfg_cost,
        "deterministic_baseline_partial_latency_scope": "selection_plus_downstream_verification_and_compilation_latency_s",
    }
    (OUT_DIR / "FINAL01_COMPUTATIONAL_COST.json").write_text(
        json.dumps(comp_cost, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    print("F1/F2 integrity passed:", integrity_report["f1_integrity_passed"], integrity_report["f2_integrity_passed"])
    print(json.dumps(five_cfg_metrics, indent=2))
    print(json.dumps(comp_cost, indent=2))


if __name__ == "__main__":
    main()
