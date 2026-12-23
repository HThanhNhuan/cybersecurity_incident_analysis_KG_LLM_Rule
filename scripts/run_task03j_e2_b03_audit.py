"""Task 03J-E2 Batch 03 Read-Only Acceptance Audit & Cumulative 41-Cell Reconciliation.

Zero LLM inference executed. Preserves all E1, E2, Task 04A, Task 04B, and frozen
E2 runner/manifest/response/checkpoint artifacts.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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
TASK04B_CELL_CSV = ROOT / "docs" / "research_refinement" / "task04b_deterministic_reconciliation" / "TASK04B_CORRECTED_32_CELL_RESULTS.csv"
OUT_DIR = ROOT / "docs" / "research_refinement" / "task03j_e2_batch03_audit"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _verify_execution_integrity(manifest: Dict[str, Any], manifest_sha: str) -> Dict[str, Any]:
    input_mismatches = [
        {"path": rel, "expected": exp, "actual": _sha256_file(ROOT / rel)}
        for rel, exp in manifest["input_hashes"].items()
        if _sha256_file(ROOT / rel) != exp
    ]

    # 192 frozen per-cell artifacts (48 x 4): verify BOTH existence AND exact SHA-256 hashes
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
    expected_digest = expected_rc["pinned_model_digest"]
    expected_model = expected_rc["model"]

    migrated_e1 = 0
    new_e2 = 0
    response_content_hash_mismatches: List[str] = []
    response_runtime_mismatches: List[str] = []
    resp_by_pair: Dict[Tuple[str, str], Dict[str, Any]] = {}
    resp_file_by_pair: Dict[Tuple[str, str], Path] = {}

    total_latency_s = 0.0
    total_prompt_tokens = 0
    total_output_tokens = 0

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
        rc = rd.get("runtime_config") or {}
        if rd.get("model_digest") != expected_digest:
            response_runtime_mismatches.append(f"{rf.name}:model_digest={rd.get('model_digest')}")
        if raw.get("model") != expected_model:
            response_runtime_mismatches.append(f"{rf.name}:raw_model={raw.get('model')}")
        if rd.get("transport_status") != "OK" or rd.get("done_reason") != "stop" or raw.get("done_reason") != "stop":
            response_runtime_mismatches.append(f"{rf.name}:transport={rd.get('transport_status')}/done={rd.get('done_reason')}")
        for rc_k in ("model", "pinned_model_digest", "temperature", "num_gpu", "num_ctx", "num_predict"):
            if rc.get(rc_k) != expected_rc.get(rc_k):
                response_runtime_mismatches.append(f"{rf.name}:rc.{rc_k}={rc.get(rc_k)}")

        total_latency_s += float(rd.get("inference_latency_seconds") or 0.0)
        total_prompt_tokens += int(rd.get("prompt_eval_count") or raw.get("prompt_eval_count") or 0)
        total_output_tokens += int(rd.get("eval_count") or raw.get("eval_count") or 0)

    # Checkpoints: 32 response-backed (incl. 2 reused) + 9 deterministic abstentions
    manifest_by_key = {f"{mc['case_id']}__{mc['config']}": mc for mc in manifest["cells"]}
    ckpt_mismatches: List[str] = []
    response_backed_ckpts = 0
    reused_response_ckpts = 0
    deterministic_no_resp_ckpts = 0
    b04_ckpts: List[str] = []
    b03_keys: List[str] = []

    for cf in ckpts:
        cd = json.loads(cf.read_text(encoding="utf-8"))
        key = f"{cd['case_id']}__{cd['config']}"
        mc = manifest_by_key[key]
        if cd.get("manifest_sha256") != manifest_sha:
            ckpt_mismatches.append(f"{key}:manifest_sha256")
        if cd.get("batch_id") == "batch_04":
            b04_ckpts.append(key)
        if cd.get("batch_id") == "batch_03":
            b03_keys.append(key)

        if mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            if cd.get("response_sha256") not in (None, "", "NONE") or cd.get("inference_source") != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                ckpt_mismatches.append(f"{key}:unexpected_response_sha256_on_abstention:{cd.get('response_sha256')}")
            else:
                deterministic_no_resp_ckpts += 1
        else:
            pair = (mc["request_payload_sha256"], mc["alias_map_sha256"])
            rd = resp_by_pair.get(pair)
            if rd is None:
                ckpt_mismatches.append(f"{key}:missing_response_artifact")
            elif cd.get("response_sha256") != rd.get("response_content_sha256"):
                ckpt_mismatches.append(f"{key}:response_sha256_mismatch")
            else:
                response_backed_ckpts += 1
                if mc["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE":
                    reused_response_ckpts += 1

    expected_b03 = sorted(
        f"{mc['case_id']}__{mc['config']}"
        for mc in manifest["cells"]
        if mc.get("batch_id") == "batch_03"
    )

    # Dispatch journals: E2 DISPATCH_STARTED / DISPATCH_COMPLETED pairing, order, hashes, no duplicates
    e2_journal = [
        json.loads(l)
        for l in (RUN_DIR / "TASK03J_E2_DISPATCH_JOURNAL.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    e1_journal = (
        [
            json.loads(l)
            for l in E1_JOURNAL_PATH.read_text(encoding="utf-8").splitlines()
            if l.strip()
        ]
        if E1_JOURNAL_PATH.exists()
        else []
    )

    started_stack: Dict[Tuple[str, str], Dict[str, Any]] = {}
    completed_pairs: List[Tuple[str, str]] = []
    journal_errors: List[str] = []
    for idx, je in enumerate(e2_journal):
        ev_name = str(je.get("event") or "")
        k = (str(je.get("key") or ""), str(je.get("request_sha256") or ""))
        if ev_name == "DISPATCH_STARTED":
            if k in started_stack:
                journal_errors.append(f"duplicate_start@{idx}:{k}")
            started_stack[k] = je
        elif ev_name == "DISPATCH_COMPLETED":
            if k not in started_stack:
                journal_errors.append(f"unmatched_complete@{idx}:{k}")
            else:
                st = started_stack.pop(k)
                if je.get("cache_filename") != st.get("cache_filename"):
                    journal_errors.append(f"cache_mismatch@{idx}:{k}")
                if je.get("transport_status") != "OK":
                    journal_errors.append(f"bad_transport@{idx}:{je.get('transport_status')}")
                completed_pairs.append(k)
        else:
            journal_errors.append(f"unexpected_event@{idx}:{ev_name}")

    if started_stack:
        journal_errors.append(f"unclosed_starts:{list(started_stack.keys())}")
    if len(completed_pairs) != len(set(completed_pairs)):
        journal_errors.append("duplicate_completed_dispatches")
    if len({r for _, r in completed_pairs}) != len(completed_pairs):
        journal_errors.append("duplicate_request_sha256_dispatches")

    # Prior batch acceptance content verification
    acc_dir = RUN_DIR / "batch_acceptances"
    acceptance_content_errors: List[str] = []
    verified_acceptances: Dict[str, Dict[str, int]] = {}
    for bid in ("batch_01", "batch_02"):
        ap = acc_dir / f"{bid}_ACCEPTED.json"
        if not ap.exists():
            acceptance_content_errors.append(f"missing:{bid}")
            continue
        ad = json.loads(ap.read_text(encoding="utf-8"))
        if ad.get("manifest_sha256") != manifest_sha:
            acceptance_content_errors.append(f"{bid}:manifest_sha256")
        if ad.get("methodology_version") != manifest["methodology_version"]:
            acceptance_content_errors.append(f"{bid}:methodology_version")
        for ck_key, exp_sha in (ad.get("checkpoint_hashes") or {}).items():
            cf = ckpt_dir / f"{ck_key}.json"
            if not cf.exists() or _sha256_file(cf) != exp_sha:
                acceptance_content_errors.append(f"{bid}:ckpt:{ck_key}")
        for r_key, exp_sha in (ad.get("response_hashes") or {}).items():
            mc = manifest_by_key[r_key]
            rf = resp_file_by_pair.get((mc["request_payload_sha256"], mc["alias_map_sha256"]))
            if rf is None or _sha256_file(rf) != exp_sha:
                acceptance_content_errors.append(f"{bid}:resp:{r_key}")
        verified_acceptances[bid] = {
            "checkpoint_hashes_verified": len(ad.get("checkpoint_hashes") or {}),
            "response_hashes_verified": len(ad.get("response_hashes") or {}),
        }

    acc_b03 = (acc_dir / "batch_03_ACCEPTED.json").exists()
    locks = [x.name for x in RUN_DIR.glob("*lock*")]

    return {
        "manifest_sha256": manifest_sha,
        "expected_manifest_sha256": "e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127",
        "manifest_match": manifest_sha == "e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127",
        "input_hash_mismatches": input_mismatches,
        "frozen_192_artifacts_present": 192 - len(frozen_192_missing),
        "frozen_192_missing": frozen_192_missing,
        "frozen_192_hash_mismatches": frozen_192_hash_mismatches,
        "unique_response_artifacts": len(resps),
        "migrated_e1_responses": migrated_e1,
        "newly_executed_e2_responses": new_e2,
        "response_content_hash_mismatches": response_content_hash_mismatches,
        "response_runtime_mismatches": response_runtime_mismatches,
        "cumulative_inference_accounting": {
            "unique_responses": len(resps),
            "inference_latency_seconds": round(total_latency_s, 3),
            "prompt_tokens": total_prompt_tokens,
            "output_tokens": total_output_tokens,
        },
        "checkpoint_count": len(ckpts),
        "response_backed_checkpoints": response_backed_ckpts,
        "reused_response_checkpoints": reused_response_ckpts,
        "deterministic_abstention_no_response_checkpoints": deterministic_no_resp_ckpts,
        "checkpoint_manifest_or_binding_mismatches": ckpt_mismatches,
        "prior_batch_acceptances_verified": verified_acceptances,
        "acceptance_content_errors": acceptance_content_errors,
        "batch_03_accepted_prematurely": acc_b03,
        "batch_03_expected_keys": expected_b03,
        "batch_03_actual_keys": sorted(b03_keys),
        "batch_03_membership_exact_match": sorted(b03_keys) == expected_b03,
        "batch_04_checkpoints_count": len(b04_ckpts),
        "e1_dispatch_journal_entries": len(e1_journal),
        "e2_dispatch_journal_entries": len(e2_journal),
        "e2_dispatch_completed_pairs": len(completed_pairs),
        "e2_dispatch_journal_errors": journal_errors,
        "lock_files_present": locks,
        "runtime_config": expected_rc,
        "integrity_passed": (
            manifest_sha == "e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127"
            and not input_mismatches
            and not frozen_192_missing
            and not frozen_192_hash_mismatches
            and len(resps) == 30
            and migrated_e1 == 10
            and new_e2 == 20
            and not response_content_hash_mismatches
            and not response_runtime_mismatches
            and len(ckpts) == 41
            and response_backed_ckpts == 32
            and reused_response_ckpts == 2
            and deterministic_no_resp_ckpts == 9
            and not ckpt_mismatches
            and not acceptance_content_errors
            and not acc_b03
            and sorted(b03_keys) == expected_b03
            and len(b04_ckpts) == 0
            and not journal_errors
            and len(completed_pairs) == 20
            and not locks
        ),
    }


def _kg_counts_for_cell(
    cell: Dict[str, Any],
    result: Dict[str, Any],
    compiled: bool,
    selected_aliases: List[str],
) -> Dict[str, int]:
    """P56: Trace KG contribution across retrieved, candidate, selected, verified, and compiled stages."""
    refs = cell["fus"].get("reference_guidance") or []
    retrieved_graph = sum(1 for r in refs if "GRAPH" in str(r.get("retrieval_origin") or "").upper())

    attrs = cell.get("attrs") or []
    cand_both = sum(1 for a in attrs if a.get("attribution_class") == "BOTH")
    cand_graph_only = sum(1 for a in attrs if a.get("attribution_class") == "GRAPH_ONLY")

    attr_by_pred = {
        str(a.get("canonical_predicate_identity") or ""): str(a.get("attribution_class") or "")
        for a in attrs
    }
    alias_to_cid = cell["alias_maps"].get("candidate_alias_to_id") or {}
    cand_by_id = {h.candidate_id: h for h in cell["gb"].behavioral_hypotheses}

    sel_flat_only = sel_both = sel_graph_only = sel_unresolved = 0
    for al in selected_aliases:
        h = cand_by_id.get(alias_to_cid.get(al, ""))
        if not h:
            sel_unresolved += 1
            continue
        pid = f"{h.logsource_category}:{h.field}:{h.operator}:{h.value}"
        ac = attr_by_pred.get(pid)
        if ac == "BOTH":
            sel_both += 1
        elif ac == "GRAPH_ONLY":
            sel_graph_only += 1
        elif ac == "FLAT_ONLY":
            sel_flat_only += 1
        else:
            sel_unresolved += 1

    comp_flat_only = comp_both = comp_graph_only = comp_unresolved = 0
    spec = result.get("final_spec_dict")
    if compiled and spec:
        logcat = str((spec.get("log_source") or {}).get("category") or cell["ticket"].get("logsource_category") or "")
        for sc in spec.get("selection_conditions") or []:
            pid = f"{logcat}:{sc.get('field')}:{sc.get('operator')}:{sc.get('value')}"
            ac = attr_by_pred.get(pid)
            if ac is None:
                f_low = str(sc.get("field") or "").lower()
                op_low = str(sc.get("operator") or "").lower()
                v_low = str(sc.get("value") or "").lower()
                for k_pid, k_ac in attr_by_pred.items():
                    parts = k_pid.split(":", 3)
                    if (
                        len(parts) == 4
                        and parts[0].lower() == logcat.lower()
                        and parts[1].lower() == f_low
                        and parts[2].lower() == op_low
                        and parts[3].lower() == v_low
                    ):
                        ac = k_ac
                        break
            if ac == "BOTH":
                comp_both += 1
            elif ac == "GRAPH_ONLY":
                comp_graph_only += 1
            elif ac == "FLAT_ONLY":
                comp_flat_only += 1
            else:
                comp_unresolved += 1

    beh_ver = result.get("behavioral_verification") or {}
    beh_ok = bool(result.get("c0_accepted")) and not bool(beh_ver.get("violations")) and compiled
    return {
        "retrieved_graph_refs": retrieved_graph,
        "cand_both": cand_both,
        "cand_graph_only": cand_graph_only,
        "sel_flat_only": sel_flat_only,
        "sel_both": sel_both,
        "sel_graph_only": sel_graph_only,
        "sel_unresolved": sel_unresolved,
        "ver_flat_only": sel_flat_only if beh_ok else 0,
        "ver_both": sel_both if beh_ok else 0,
        "ver_graph_only": sel_graph_only if beh_ok else 0,
        "comp_flat_only": comp_flat_only,
        "comp_both": comp_both,
        "comp_graph_only": comp_graph_only,
        "comp_unresolved": comp_unresolved,
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest_sha = _sha256_file(MANIFEST_PATH)

    integrity = _verify_execution_integrity(manifest, manifest_sha)
    (OUT_DIR / "TASK03J_E2_B03_INTEGRITY_REPORT.json").write_text(
        json.dumps(integrity, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # Index responses by (request_sha256, alias_map_sha256)
    resp_by_pair: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for rf in (RUN_DIR / "responses").glob("*.json"):
        rd = json.loads(rf.read_text(encoding="utf-8"))
        resp_by_pair[(str(rd.get("request_sha256") or ""), str(rd.get("alias_map_sha256") or ""))] = rd

    all_48 = build_all_48_task03j_e1_cells()
    cell_by_key = {f"{c['case_id']}__{c['config']}": c for c in all_48}
    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    gt_by_case = {c["case_id"]: list(c.get("events") or []) for c in gt["cases"]}

    ckpt_dir = RUN_DIR / "checkpoints"
    b03_rows: List[Dict[str, Any]] = []
    cum_rows: List[Dict[str, Any]] = []
    counts_by_cfg: Dict[str, Dict[str, int]] = {}
    benign_by_cfg: Dict[str, Dict[str, int]] = {}
    kg_by_cfg: Dict[str, Dict[str, int]] = {}

    for mc in manifest["cells"]:
        key = f"{mc['case_id']}__{mc['config']}"
        cf = ckpt_dir / f"{key}.json"
        if not cf.exists():
            continue
        cd = json.loads(cf.read_text(encoding="utf-8"))
        res = cd.get("result") or {}
        cell = cell_by_key[key]
        cfg = mc["config"]
        case_id = mc["case_id"]
        case_role = mc["case_role"]
        batch_id = cd["batch_id"]
        compiled = res.get("overall_status") == "SUCCEEDED"

        rep_data = None
        if compiled and res.get("final_spec_dict"):
            rep_data = replay_task03_rule(
                case_id=case_id,
                spec_dict=res["final_spec_dict"],
                include_benign_robustness=True,
            )

        _, sied_counts = reconcile_sied_cell(
            config=cfg,
            source_e2_config=cfg,
            case_id=case_id,
            case_role=case_role,
            compiled_sigma=compiled,
            gt_events=gt_by_case[case_id],
            sied_traces=rep_data.get("sied_v1_traces") if rep_data else None,
        )
        benign_res = reconcile_benign_cell(
            compiled_sigma=compiled,
            benign_metrics=rep_data.get("benign_robustness_metrics") if rep_data else None,
            benign_traces=rep_data.get("benign_robustness_traces") if rep_data else None,
        )

        agg_c = counts_by_cfg.setdefault(cfg, {k: 0 for k in sied_counts})
        for k, v in sied_counts.items():
            agg_c[k] += v

        agg_b = benign_by_cfg.setdefault(cfg, {"fp": 0, "tn": 0, "evaluated": 0})
        if benign_res["benign_fp"] is not None:
            agg_b["fp"] += benign_res["benign_fp"]
            agg_b["tn"] += benign_res["benign_tn"]
            agg_b["evaluated"] += benign_res["benign_evaluated"]

        selected_aliases: List[str] = []
        if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            rjson = resp_by_pair.get((mc["request_payload_sha256"], mc["alias_map_sha256"])) or {}
            content = rjson.get("content") or ""
            try:
                parsed = json.loads(content) if isinstance(content, str) and content.strip() else {}
                selected_aliases = list(parsed.get("selected_aliases") or [])
            except Exception:
                selected_aliases = []

        kg = _kg_counts_for_cell(cell, res, compiled, selected_aliases)
        agg_kg = kg_by_cfg.setdefault(cfg, {k: 0 for k in kg})
        for k, v in kg.items():
            agg_kg[k] += v

        beh = res.get("behavioral_verification") or {}
        row = {
            "batch_id": batch_id,
            "config": cfg,
            "case_id": case_id,
            "case_role": case_role,
            "dispatch_action": mc["dispatch_action"],
            "inference_source": cd.get("inference_source", ""),
            "overall_status": res.get("overall_status", ""),
            "terminal_outcome": cd.get("terminal_outcome", ""),
            "c0_accepted": bool(res.get("c0_accepted")),
            "behavioral_accepted": bool(beh.get("behavioral_accepted")),
            "original_incident_coverage": beh.get("original_incident_coverage", ""),
            "compiled_sigma": compiled,
            "pysigma_valid": compiled,
            "rejection_reasons": " | ".join(str(x) for x in (res.get("errors") or [])),
            "tp": sied_counts["TP"],
            "fp": sied_counts["FP"],
            "tn": sied_counts["TN"],
            "fn": sied_counts["FN"],
            "unknown_label": sied_counts["UNKNOWN_LABEL"],
            "skipped": sied_counts["SKIPPED"],
            "indeterminate": sied_counts["INDETERMINATE"],
            "error_events": sied_counts["ERROR"],
            "missing_trace": sied_counts["MISSING_TRACE"],
            "benign_fp": benign_res["benign_fp"] if benign_res["benign_fp"] is not None else "N/A",
            "benign_tn": benign_res["benign_tn"] if benign_res["benign_tn"] is not None else "N/A",
            **kg,
        }
        cum_rows.append(row)
        if batch_id == "batch_03":
            b03_rows.append(row)

    def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    _write_csv(OUT_DIR / "TASK03J_E2_B03_10_CELL_RESULTS.csv", b03_rows)
    _write_csv(OUT_DIR / "TASK03J_E2_CUMULATIVE_41_CELL_RESULTS.csv", cum_rows)

    det_rows = {
        (r["source_e2_config"], r["case_id"]): r
        for r in csv.DictReader(TASK04B_CELL_CSV.open("r", encoding="utf-8"))
    }
    matched_pairs: Dict[str, Dict[str, Any]] = {}
    for cfg in ("M2_A", "M3"):
        done_cases = sorted({r["case_id"] for r in cum_rows if r["config"] == cfg})
        e2_sub = [r for r in cum_rows if r["config"] == cfg and r["case_id"] in done_cases]
        det_sub = [det_rows[(cfg, cid)] for cid in done_cases if (cfg, cid) in det_rows]
        matched_pairs[cfg] = {
            "completed_case_count": len(done_cases),
            "completed_cases": done_cases,
            "e2_compiled": sum(1 for r in e2_sub if r["compiled_sigma"]),
            "det_compiled": sum(1 for r in det_sub if r["compiled_sigma"] == "True"),
            "e2_tp": sum(r["tp"] for r in e2_sub),
            "e2_fp": sum(r["fp"] for r in e2_sub),
            "e2_tn": sum(r["tn"] for r in e2_sub),
            "e2_fn": sum(r["fn"] for r in e2_sub),
            "det_tp": sum(int(r["tp"]) for r in det_sub),
            "det_fp": sum(int(r["fp"]) for r in det_sub),
            "det_tn": sum(int(r["tn"]) for r in det_sub),
            "det_fn": sum(int(r["fn"]) for r in det_sub),
        }

    per_cfg_metrics: Dict[str, Any] = {}
    for cfg in ("M2_A", "M3", "M2_B"):
        sub = [r for r in cum_rows if r["config"] == cfg]
        pos_sub = [r for r in sub if r["case_role"] == "POSITIVE_CASE"]
        pending_count = sum(
            1 for mc in manifest["cells"]
            if mc["config"] == cfg and f"{mc['case_id']}__{mc['config']}" not in {f"{r['case_id']}__{r['config']}" for r in sub}
        )
        b_info = benign_by_cfg.get(cfg, {"fp": 0, "tn": 0, "evaluated": 0})
        per_cfg_metrics[cfg] = {
            "completed_checkpoints": len(sub),
            "pending_checkpoints": pending_count,
            "positive_denominator": 15,
            "compiled_positive_cases": sum(1 for r in pos_sub if r["compiled_sigma"]),
            "compiled_structurally_covered": sum(1 for r in pos_sub if r["terminal_outcome"] == "COMPILED_STRUCTURALLY_COVERED"),
            "compiled_partial_scope": sum(1 for r in pos_sub if r["terminal_outcome"] == "COMPILED_PARTIAL_SCOPE"),
            "grounding_rejections": sum(1 for r in pos_sub if r["overall_status"] == "C0_REJECTED"),
            "behavioral_rejections": sum(1 for r in pos_sub if r["overall_status"] == "BEHAVIORAL_VERIFICATION_REJECTED"),
            "abstentions_positive": sum(1 for r in pos_sub if r["terminal_outcome"] == "VALID_ABSTENTION"),
            "abstentions_negative_control": sum(1 for r in sub if r["case_role"] != "POSITIVE_CASE" and r["terminal_outcome"] == "VALID_ABSTENTION"),
            "conditional_sied_metrics": compute_conditional_metrics(counts_by_cfg[cfg]),
            "benign_robustness": {
                "fp": b_info["fp"],
                "tn": b_info["tn"],
                "evaluated": b_info["evaluated"],
                "fpr": round(b_info["fp"] / b_info["evaluated"], 6) if b_info["evaluated"] > 0 else "N/A",
            },
            "kg_provenance": kg_by_cfg[cfg],
            "unique_inference_requests_used": sum(
                1 for r in sub if r["dispatch_action"] == "NEW_LIVE_REQUEST"
            ),
        }

    cum_metrics = {
        "task": "TASK03J_E2_BATCH_03_CUMULATIVE_AUDIT",
        "additional_llm_inference_executed": 0,
        "remaining_unique_inference_budget": 7,
        "completed_checkpoints": len(cum_rows),
        "pending_checkpoints": 48 - len(cum_rows),
        "cumulative_inference_accounting": integrity["cumulative_inference_accounting"],
        "by_config": per_cfg_metrics,
        "matched_comparison_vs_task04b": matched_pairs,
    }
    (OUT_DIR / "TASK03J_E2_CUMULATIVE_METRICS.json").write_text(
        json.dumps(cum_metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps({"integrity_passed": integrity["integrity_passed"], "cumulative_inference_accounting": integrity["cumulative_inference_accounting"]}, indent=2))
    print(json.dumps(cum_metrics, indent=2))


if __name__ == "__main__":
    main()
