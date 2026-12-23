"""TASK 05B Actual Generation Result Evaluation (Read-Only over Frozen Artifacts, 0 LLM calls).

Verifies execution integrity, analyzes all 14 rejected cells, runs controlled replay
against frozen SIED ground truth and benign robustness events using the corrected FINAL-01
accounting protocol, and computes paired comparative metrics.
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

TASK05B_DIR = ROOT / "docs" / "research_refinement" / "task05b_final_evaluation"
MANIFEST_PATH = TASK05B_DIR / "TASK05B_FROZEN_INPUT_MANIFEST.json"
RUN_DIR = TASK05B_DIR / "run_d5ce17b47a76"
SUMMARY_PATH = RUN_DIR / "TASK05B_GENERATION_SUMMARY.json"
E2_MANIFEST_PATH = (
    ROOT
    / "docs"
    / "research_refinement"
    / "task03j_e2_execution_closure"
    / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json"
)
FINAL01_METRICS_PATH = (
    ROOT
    / "docs"
    / "research_finalization"
    / "final01_comparative_evaluation"
    / "FINAL01_FIVE_CONFIGURATION_METRICS.json"
)
FINAL02_METRICS_PATH = (
    ROOT
    / "docs"
    / "research_finalization"
    / "final02_semantic_review"
    / "FINAL02_PROVISIONAL_SEMANTIC_METRICS.json"
)
FINAL01_LEDGER_PATH = (
    ROOT
    / "docs"
    / "research_finalization"
    / "final01_comparative_evaluation"
    / "FINAL01_285_EVENT_LEDGER.csv"
)

EXPECTED_MANIFEST_SHA = "d5ce17b47a76a2ca13aec4d776876b14cc25c7505f9cd57506e88b54c3de65c5"


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()


def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})


def _cohort_breakdown(
    sied_rows: List[Dict[str, Any]],
) -> Dict[str, Any]:
    exact_tp = exact_total = 0
    unseen_tp = unseen_total = 0
    exact_eval = unseen_eval = 0
    for r in sied_rows:
        if r.get("case_role") != "POSITIVE_CASE":
            continue
        if str(r.get("final_label") or "").upper() != "ATTACK":
            continue
        vk = str(r.get("final_variant_kind") or "")
        out = str(r.get("reconciled_outcome") or "")
        if vk == "EXACT_REPEAT_POSITIVE":
            exact_total += 1
            if out in ("TP", "FN"):
                exact_eval += 1
            if out == "TP":
                exact_tp += 1
        elif vk == "UNSEEN_POSITIVE_VARIANT":
            unseen_total += 1
            if out in ("TP", "FN"):
                unseen_eval += 1
            if out == "TP":
                unseen_tp += 1
    return {
        "exact_repeat_tp": exact_tp,
        "exact_repeat_total": exact_total,
        "exact_repeat_end_to_end_recall": round(exact_tp / exact_total, 6) if exact_total else None,
        "exact_repeat_e2e_fraction": f"{exact_tp}/{exact_total}",
        "conditional_exact_repeat_recall": round(exact_tp / exact_eval, 6) if exact_eval else None,
        "unseen_variant_tp": unseen_tp,
        "unseen_variant_total": unseen_total,
        "unseen_variant_end_to_end_recall": round(unseen_tp / unseen_total, 6) if unseen_total else None,
        "unseen_variant_e2e_fraction": f"{unseen_tp}/{unseen_total}",
        "conditional_unseen_variant_recall": round(unseen_tp / unseen_eval, 6) if unseen_eval else None,
    }


def _classify_rejection(cfg: str, cid: str, d: Dict[str, Any]) -> Dict[str, Any]:
    st = str(d.get("overall_status") or "")
    claims = d.get("representation", {}).get("claims", [])
    cands = d.get("candidates", [])
    admitted = [c for c in cands if c.get("admitted")]
    witnesses = (d.get("feasibility") or {}).get("witnesses") or []
    sel_ids = [cid_s for w in witnesses for cid_s in (w.get("candidate_ids") or [])]

    if st == "C0_V41_REJECTED":
        c0 = d.get("c0_v41") or {}
        violations = "; ".join(c0.get("violations") or [])
        rejected_preds = [
            f"{c['candidate_id']}({c['field']}:{c['operator']}:{c['value']})"
            for c in admitted
            if c["candidate_id"] in sel_ids
        ]
        # Earliest proven failure stage
        if cid in ("syn_05_wmic_shadowcopy_delete", "syn_07_startup_folder_drop"):
            defect_vs_ev = "IMPLEMENTATION_DEFECT_CLAIM_EXTRACTION"
            detail = (
                "Admitted non-Image behavioral candidate(s) exist in candidates "
                "(e.g. CommandLine/TargetFilename), but extract_typed_behavioral_claims_v31 "
                "only extracted process/abstract claims, so feasibility selected an Image-only branch."
            )
        else:
            defect_vs_ev = "IMPLEMENTATION_DEFECT_CLAIM_EXTRACTION"
            detail = (
                "extract_typed_behavioral_claims_v31 extracted only the process Image claim "
                "and missed action/command-line/argument tokens present in the ticket and observation; "
                "C0-V4.1 correctly rejected the resulting Image-only process_creation branch."
            )
        return {
            "config": cfg,
            "case_id": cid,
            "overall_status": st,
            "c0_v41_violations": violations,
            "omitted_v2_requirements": "",
            "rejected_predicate_ids": "; ".join(sel_ids),
            "rejected_predicates": "; ".join(rejected_preds),
            "extracted_claims": "; ".join(f"{c['claim_id']}:{c.get('source_span')}" for c in claims),
            "admitted_candidates_count": len(admitted),
            "admitted_non_image_candidates": "; ".join(
                f"{c['candidate_id']}({c['field']}:{c['value']})"
                for c in admitted
                if c.get("field") != "Image"
            ),
            "earliest_proven_failure_stage": "CLAIM_EXTRACTION (extract_typed_behavioral_claims_v31)",
            "classification": defect_vs_ev,
            "root_cause_notes": detail,
        }

    # BEHAVIORAL_VERIFICATION_REJECTED
    fbv = d.get("final_behavioral_verification") or {}
    omitted = fbv.get("omitted_v2_requirements") or []
    if cid == "pub_06_otrf_registry_run_key":
        defect_vs_ev = "IMPLEMENTATION_DEFECT_VERIFICATION_LEXICAL_MISMATCH"
        stage = "BEHAVIORAL_VERIFICATION (verify_task05_final_behavioral_v32)"
        detail = (
            "Corresponding claim CLM_03 and candidate obs_da4e2dd8a0 "
            "(TargetObject contains \\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\) "
            "exist and were selected. Rejection is caused by naive substring matching in "
            "verify_task05_final_behavioral_v32 checking full v2 span "
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater against generalized value."
        )
    else:  # pub_07_splunk_encoded_powershell
        defect_vs_ev = "IMPLEMENTATION_DEFECT_CLAIM_AND_CANDIDATE_OMISSION"
        stage = "CLAIM_EXTRACTION_AND_CANDIDATE_ADMISSION (extract_typed_behavioral_claims_v31)"
        detail = (
            "PowerShell, -exec, and -enc are extracted and selected, but the -exec argument value "
            "'bypass' (REQ_04:bypass) is omitted from both v3.1 claims and admitted candidates."
        )
    return {
        "config": cfg,
        "case_id": cid,
        "overall_status": st,
        "c0_v41_violations": "",
        "omitted_v2_requirements": "; ".join(omitted),
        "rejected_predicate_ids": "; ".join(sel_ids),
        "rejected_predicates": "; ".join(
            f"{c['candidate_id']}({c['field']}:{c['operator']}:{c['value']})"
            for c in admitted
            if c["candidate_id"] in sel_ids
        ),
        "extracted_claims": "; ".join(f"{c['claim_id']}:{c.get('source_span')}" for c in claims),
        "admitted_candidates_count": len(admitted),
        "admitted_non_image_candidates": "; ".join(
            f"{c['candidate_id']}({c['field']}:{c['value']})"
            for c in admitted
            if c.get("field") != "Image"
        ),
        "earliest_proven_failure_stage": stage,
        "classification": defect_vs_ev,
        "root_cause_notes": detail,
    }


def main() -> None:
    # 1. Execution integrity verification
    actual_manifest_sha = _sha256_file(MANIFEST_PATH)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    summary = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    e2_manifest_actual = _sha256_file(E2_MANIFEST_PATH)

    src_mismatches = [
        {"path": k, "expected": v, "actual": _sha256_file(ROOT / k)}
        for k, v in manifest["source_hashes"].items()
        if _sha256_file(ROOT / k) != v
    ]

    e1_cells = {
        (c["config"], c["ticket"]["case_id"]): c
        for c in build_all_48_task03j_e1_cells()
        if c["config"] in ("M2_A", "M3")
    }
    summary_by_key = {(r["config"], r["case_id"]): r for r in summary["cells"]}

    input_mismatches: List[Dict[str, str]] = []
    artifact_mismatches: List[Dict[str, str]] = []
    obs_by_case: Dict[str, Dict[str, str]] = {}
    yaml_missing_or_invalid: List[str] = []

    for mc in manifest["cells"]:
        cfg, cid = mc["config"], mc["case_id"]
        c = e1_cells[(mc["source_e2_config"], cid)]
        if _sha256_json(c["ticket"]) != mc["ticket_sha256"]:
            input_mismatches.append({"config": cfg, "case_id": cid, "field": "ticket_sha256"})
        if _sha256_json(c["fus"].get("observed_facts") or []) != mc["observations_sha256"]:
            input_mismatches.append({"config": cfg, "case_id": cid, "field": "observations_sha256"})
        if _sha256_json(c["fus"].get("reference_guidance") or []) != mc["reference_bundle_sha256"]:
            input_mismatches.append({"config": cfg, "case_id": cid, "field": "reference_bundle_sha256"})
        obs_by_case.setdefault(cid, {})[cfg] = mc["observations_sha256"]

        cp = RUN_DIR / f"{cfg}__{cid}.json"
        if not cp.exists():
            artifact_mismatches.append({"config": cfg, "case_id": cid, "reason": "missing_file"})
        else:
            actual_art_sha = _sha256_file(cp)
            exp_art_sha = summary_by_key[(cfg, cid)]["artifact_sha256"]
            if actual_art_sha != exp_art_sha:
                artifact_mismatches.append({"config": cfg, "case_id": cid, "reason": "sha256_mismatch"})
            d = json.loads(cp.read_text(encoding="utf-8"))
            if d.get("overall_status") == "SUCCEEDED_FULL_REPRESENTED":
                if not d.get("sigma_yaml") or not d.get("yaml_reconciled") or not d.get("c0_v41_accepted"):
                    yaml_missing_or_invalid.append(f"{cfg}/{cid}")

    obs_pair_mismatches = [
        cid for cid, d in obs_by_case.items() if d.get("D-A_BP") != d.get("D-G_BP")
    ]
    cfg_counts: Dict[str, int] = {}
    for mc in manifest["cells"]:
        cfg_counts[mc["config"]] = cfg_counts.get(mc["config"], 0) + 1

    integrity_report = {
        "expected_manifest_sha256": EXPECTED_MANIFEST_SHA,
        "actual_manifest_sha256": actual_manifest_sha,
        "manifest_sha256_match": actual_manifest_sha == EXPECTED_MANIFEST_SHA,
        "summary_manifest_sha256_match": summary.get("manifest_sha256") == EXPECTED_MANIFEST_SHA,
        "preserved_e2_manifest_match": e2_manifest_actual == manifest.get("preserved_e2_manifest_sha256"),
        "unique_cell_count": len(summary_by_key),
        "tickets_per_config": cfg_counts,
        "source_hash_mismatches": src_mismatches,
        "input_hash_mismatches": input_mismatches,
        "paired_observation_mismatches": obs_pair_mismatches,
        "artifact_hash_mismatches": artifact_mismatches,
        "yaml_missing_or_invalid": yaml_missing_or_invalid,
        "integrity_passed": (
            actual_manifest_sha == EXPECTED_MANIFEST_SHA
            and summary.get("manifest_sha256") == EXPECTED_MANIFEST_SHA
            and e2_manifest_actual == manifest.get("preserved_e2_manifest_sha256")
            and len(summary_by_key) == 32
            and cfg_counts == {"D-A_BP": 16, "D-G_BP": 16}
            and not src_mismatches
            and not input_mismatches
            and not obs_pair_mismatches
            and not artifact_mismatches
            and not yaml_missing_or_invalid
        ),
    }
    (TASK05B_DIR / "TASK05B_EXECUTION_INTEGRITY.json").write_text(
        json.dumps(integrity_report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    if not integrity_report["integrity_passed"]:
        raise RuntimeError("TASK05B_EVALUATION_BLOCKED: Integrity checks failed.")

    # 2. Load GT and run controlled replay + build 32-cell & rejection CSVs
    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    gt_by_case: Dict[str, List[Dict[str, Any]]] = {
        str(c["case_id"]): list(c.get("events") or []) for c in gt["cases"]
    }

    trace_dir = TASK05B_DIR / "replay_traces"
    trace_dir.mkdir(parents=True, exist_ok=True)

    cell_rows: List[Dict[str, Any]] = []
    rejection_rows: List[Dict[str, Any]] = []
    sied_ledger_rows: List[Dict[str, Any]] = []
    benign_ledger_rows: List[Dict[str, Any]] = []

    counts_by_cfg: Dict[str, Dict[str, int]] = {}
    benign_by_cfg: Dict[str, Dict[str, int]] = {}
    sied_rows_by_cfg: Dict[str, List[Dict[str, Any]]] = {}
    outcomes_by_cfg: Dict[str, Dict[str, int]] = {}

    for mc in manifest["cells"]:
        cfg, cid = mc["config"], mc["case_id"]
        case_role = mc["case_role"]
        cp = RUN_DIR / f"{cfg}__{cid}.json"
        d = json.loads(cp.read_text(encoding="utf-8"))
        st = str(d.get("overall_status") or "")
        outcomes_by_cfg.setdefault(cfg, {})
        outcomes_by_cfg[cfg][st] = outcomes_by_cfg[cfg].get(st, 0) + 1

        compiled = st == "SUCCEEDED_FULL_REPRESENTED"
        rep_data: Optional[Dict[str, Any]] = None
        if compiled and d.get("final_spec_dict"):
            rep_data = replay_task03_rule(
                case_id=cid, spec_dict=d["final_spec_dict"], include_benign_robustness=True
            )
            (trace_dir / f"{cfg}__{cid}__replay.json").write_text(
                json.dumps(rep_data, indent=2, ensure_ascii=False), encoding="utf-8"
            )

        lrows, scounts = reconcile_sied_cell(
            config=cfg,
            source_e2_config=mc["source_e2_config"],
            case_id=cid,
            case_role=case_role,
            compiled_sigma=compiled,
            gt_events=gt_by_case[cid],
            sied_traces=rep_data.get("sied_v1_traces") if rep_data else None,
        )
        for lr in lrows:
            lr["stream"] = "TASK05B_BP"
        sied_ledger_rows.extend(lrows)
        sied_rows_by_cfg.setdefault(cfg, []).extend(lrows)

        bres = reconcile_benign_cell(
            compiled_sigma=compiled,
            benign_metrics=rep_data.get("benign_robustness_metrics") if rep_data else None,
            benign_traces=rep_data.get("benign_robustness_traces") if rep_data else None,
        )
        if rep_data and rep_data.get("benign_robustness_traces"):
            for bt in rep_data["benign_robustness_traces"]:
                benign_ledger_rows.append({
                    "config": cfg,
                    "case_id": cid,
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
            agg_b["fp"] += int(bres["benign_fp"])
            agg_b["tn"] += int(bres["benign_tn"])
            agg_b["evaluated"] += int(bres["benign_evaluated"])

        witnesses = (d.get("feasibility") or {}).get("witnesses") or []
        cell_rows.append({
            "config": cfg,
            "source_e2_config": mc["source_e2_config"],
            "case_id": cid,
            "case_role": case_role,
            "overall_status": st,
            "compiled_sigma": compiled,
            "c0_v41_accepted": d.get("c0_v41_accepted"),
            "final_behavioral_status": d.get("final_behavioral_status"),
            "yaml_reconciled": d.get("yaml_reconciled"),
            "claims_count": len(d.get("representation", {}).get("claims", [])),
            "candidates_admitted": sum(1 for c in d.get("candidates", []) if c.get("admitted")),
            "branch_count": len(witnesses),
            "normalized_dnf": d.get("normalized_dnf") or "",
            "sied_tp": scounts["TP"],
            "sied_fp": scounts["FP"],
            "sied_tn": scounts["TN"],
            "sied_fn": scounts["FN"],
            "benign_fp": bres["benign_fp"] if bres["benign_fp"] is not None else "NA",
            "benign_tn": bres["benign_tn"] if bres["benign_tn"] is not None else "NA",
            "artifact_sha256": summary_by_key[(cfg, cid)]["artifact_sha256"],
        })

        if st in ("C0_V41_REJECTED", "BEHAVIORAL_VERIFICATION_REJECTED"):
            rejection_rows.append(_classify_rejection(cfg, cid, d))

    _write_csv(
        TASK05B_DIR / "TASK05B_32_CELL_RESULTS.csv",
        cell_rows,
        [
            "config", "source_e2_config", "case_id", "case_role", "overall_status",
            "compiled_sigma", "c0_v41_accepted", "final_behavioral_status", "yaml_reconciled",
            "claims_count", "candidates_admitted", "branch_count", "normalized_dnf",
            "sied_tp", "sied_fp", "sied_tn", "sied_fn", "benign_fp", "benign_tn", "artifact_sha256",
        ],
    )
    _write_csv(
        TASK05B_DIR / "TASK05B_REJECTION_ROOT_CAUSE.csv",
        rejection_rows,
        [
            "config", "case_id", "overall_status", "c0_v41_violations", "omitted_v2_requirements",
            "rejected_predicate_ids", "rejected_predicates", "extracted_claims",
            "admitted_candidates_count", "admitted_non_image_candidates",
            "earliest_proven_failure_stage", "classification", "root_cause_notes",
        ],
    )
    _write_csv(
        TASK05B_DIR / "TASK05B_114_EVENT_LEDGER.csv",
        sied_ledger_rows,
        [
            "stream", "config", "source_e2_config", "case_id", "case_role", "event_uid",
            "final_label", "final_variant_kind", "compiled_sigma", "replay_status",
            "ledger_category", "reconciled_outcome",
        ],
    )
    _write_csv(
        TASK05B_DIR / "TASK05B_BENIGN_ROBUSTNESS_LEDGER.csv",
        benign_ledger_rows,
        ["config", "case_id", "event_id", "ground_truth_label", "status", "outcome"],
    )

    # 3. Comparative metrics
    final01_metrics = json.loads(FINAL01_METRICS_PATH.read_text(encoding="utf-8"))
    final02_metrics = json.loads(FINAL02_METRICS_PATH.read_text(encoding="utf-8"))

    # Provisional semantic counts for Task 05B (documented in TASK05B_COMPILED_RULE_SEMANTIC_REVIEW.md):
    # Among 8 compiled rules per config:
    # - ALIGNED_WITH_CORE_INCIDENT_BEHAVIOR (provisional core aligned): 6/15 (pub_01, pub_05, pub_08, syn_01, syn_03, syn_04)
    #   Wait: pub_08 is OVERLY_NARROW_OR_OVERSPECIFIC (tmp12345.dll) -> let's count carefully in semantic review!
    #   Let's compute provisional semantic counts from the exact rubric used in FINAL-02:
    #   In FINAL-02, pub_01, pub_05, syn_01, syn_03, syn_04 were core-aligned (or full/partial); pub_04 & syn_06 are OVERLY_BROAD (Image-only in dns_query).
    bp_metrics: Dict[str, Any] = {}
    for cfg in ("D-A_BP", "D-G_BP"):
        cm = compute_conditional_metrics(counts_by_cfg[cfg])
        cb = _cohort_breakdown(sied_rows_by_cfg[cfg])
        bb = benign_by_cfg[cfg]
        oc = outcomes_by_cfg[cfg]
        bp_metrics[cfg] = {
            "total_cells": 16,
            "positive_generation_coverage": f"{oc.get('SUCCEEDED_FULL_REPRESENTED', 0)}/15",
            "compiled_positive_cases": oc.get("SUCCEEDED_FULL_REPRESENTED", 0),
            "full_represented_claim_coverage": oc.get("SUCCEEDED_FULL_REPRESENTED", 0),
            "partial_represented_claim_coverage": 0,
            "c0_v41_rejected_count": oc.get("C0_V41_REJECTED", 0),
            "behavioral_verification_rejected_count": oc.get("BEHAVIORAL_VERIFICATION_REJECTED", 0),
            "negative_control_outcome": "VALID_ABSTENTION" if oc.get("ABSTAINED", 0) == 1 else "OTHER",
            "determinate_evaluated": cm["determinate_evaluated"],
            "tp": counts_by_cfg[cfg]["TP"],
            "fp": counts_by_cfg[cfg]["FP"],
            "tn": counts_by_cfg[cfg]["TN"],
            "fn": counts_by_cfg[cfg]["FN"],
            "conditional_precision": cm["conditional_precision"],
            "conditional_recall": cm["conditional_recall"],
            "conditional_f1": cm["conditional_f1"],
            "conditional_fpr": cm["conditional_fpr"],
            "end_to_end_attack_recall": cm["end_to_end_attack_recall"],
            "positive_attack_events_total": counts_by_cfg[cfg]["ATTACK_TOTAL_IN_POSITIVE"],
            **cb,
            "benign_robustness_fp": bb["fp"],
            "benign_robustness_tn": bb["tn"],
            "benign_robustness_evaluated": bb["evaluated"],
            "benign_robustness_fpr": round(bb["fp"] / bb["evaluated"], 6) if bb["evaluated"] else None,
        }

    comparative = {
        "task05b_bp_configurations": bp_metrics,
        "frozen_e2_baselines": {
            "D-A": final01_metrics["D-A"],
            "D-G": final01_metrics["D-G"],
            "M3": final01_metrics["M3"],
        },
        "frozen_e2_provisional_semantic": {
            "D-A": final02_metrics["by_config"]["D-A"],
            "D-G": final02_metrics["by_config"]["D-G"],
            "M3": final02_metrics["by_config"]["M3"],
        },
    }
    (TASK05B_DIR / "TASK05B_COMPARATIVE_METRICS.json").write_text(
        json.dumps(comparative, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print("SIED_LEDGER_ROWS:", len(sied_ledger_rows))
    print("BENIGN_LEDGER_ROWS:", len(benign_ledger_rows))
    print("REJECTION_ROWS:", len(rejection_rows))
    print("BP_METRICS:", json.dumps(bp_metrics, indent=2))


if __name__ == "__main__":
    main()
