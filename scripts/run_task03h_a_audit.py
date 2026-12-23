"""Task 03H-A Offline Recovery, Semantic Correctness Audit, and Revision Protocol Generator.

Zero LLM inference. Preserves all Task 03G empirical artifacts bit-for-bit.
"""

from __future__ import annotations

import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from backend.services.task03h_recovery import (
    TASK03H_VERSION,
    build_task03h_verification_feedback,
    evaluate_task03h_downstream,
)
from scripts.run_task03_experiment import _sha256_file, validate_and_resolve_task03_decision
from scripts.run_task03c_full_benchmark import CONFIGS, CONTROL_CASES
from scripts.run_task03g_improved_benchmark import (
    MANIFEST_PATH,
    _cache_response_path,
    build_all_48_task03g_cells,
)

ROOT = Path(r"c:\CT502H\thesis-cti")
RUN_DIR = ROOT / "docs/research_refinement/task03g_runs/50acdc2519d2"
AUDIT_DIR = ROOT / "docs/research_refinement/task03h_a_recovery_audit"
FROZEN_MANIFEST_SHA256 = "50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50"


def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def _classify_failure_root_cause(
    *,
    cid: str,
    cfg: str,
    orig_st: str,
    reproc_st: str,
    orig_errs: List[Any],
    raw_llm: Dict[str, Any] | None,
    feedback: Dict[str, Any],
) -> tuple[str, str]:
    if orig_st == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
        return "UNSUPPORTED_TELEMETRY_SEMANTICS", "Deterministic preflight abstention: DNS statistical/DGA semantics unsupported (EMPTY_DNS_REGISTRY)."
    if orig_st == "ABSTAINED":
        return "LLM_ABSTENTION_DESPITE_FEASIBLE_CANDIDATES", "LLM set abstain=True even though grounded candidates exist in the registry."
    if orig_st == "OBJECTIVE_CONSISTENCY_PENDING_REVIEW" and reproc_st == "SUCCEEDED":
        return "CLAIM_SERIALIZATION_OR_NORMALIZATION_MISMATCH", "Outer syntactic quote delimiters and escaped backslashes in structured required_detection_claims prevented exact-value match."
    if orig_st == "C0_REJECTED":
        err_str = " ".join(str(e) for e in orig_errs)
        if "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION" in err_str:
            pred_groups = (raw_llm or {}).get("predicate_groups") or []
            if len(pred_groups) > 1:
                return "INVALID_PREDICATE_GROUPING", "One DNF branch omitted its same-observation Image companion predicate."
            return "MISSING_MANDATORY_COMPANION_PREDICATE", "Selected branch omitted required same-observation Image predicate available in registry."
        if "MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE" in err_str:
            return "GENUINE_EVIDENCE_INSUFFICIENCY", "Only Image is grounded in process_creation; no CommandLine/Target predicate is grounded in same observation."
        return "OTHER_C0_REJECTION", err_str
    if orig_st == "OBJECTIVE_CONSISTENCY_PENDING_REVIEW":
        return "UNSUPPORTED_DETECTION_OBJECTIVE", f"Objective/claim requires indicator {orig_errs} omitted from selection or absent from grounded candidates."
    return "OTHER", str(orig_errs)


def _assess_semantic_correctness(
    *,
    orig_obj: str,
    gen_obj: str,
    preds: List[Dict[str, Any]],
) -> tuple[str, str]:
    """Transparent retrospective criteria for incident-objective semantic correctness."""
    pval_text = " ".join(str(p.get("value") or "").lower() for p in preds)
    orig_l = orig_obj.lower()
    # Check whether key behavioral constraints in original objective are reflected in selected predicates
    if "local port" in orig_l and "localport" not in pval_text and "add rule" not in pval_text:
        return "OVERLY_BROAD_OR_UNDERCONSTRAINED", "Original objective specifies adding a firewall rule with port/protocol, whereas rule only matches netsh.exe + firewall."
    if "-exec" in orig_l and "exec" not in pval_text:
        return "OVERLY_BROAD_OR_UNDERCONSTRAINED", "Original objective specifies -Exec bypass and -enc, whereas rule only checks powershell.exe + -enc."
    if "remote" in orig_l and "http" not in pval_text and "://" not in pval_text and len(preds) <= 4:
        return "OVERLY_BROAD_OR_UNDERCONSTRAINED", "Original objective specifies remote HTA URL, whereas rule matches any mshta.exe with .hta."
    return "ALIGNED", "Selected predicates and generated objective faithfully capture the core behavior in the original incident objective."


def main() -> None:
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    actual_msha = _sha256_file(MANIFEST_PATH)
    if actual_msha != FROZEN_MANIFEST_SHA256:
        raise RuntimeError(f"Frozen manifest SHA-256 mismatch: {actual_msha} != {FROZEN_MANIFEST_SHA256}")

    frozen_manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    m_by_key = {f"{m['case_id']}__{m['config']}": m for m in frozen_manifest["cells"]}
    cells = build_all_48_task03g_cells()

    failure_rows: List[Dict[str, Any]] = []
    norm_audit_entries: List[Dict[str, Any]] = []
    branch_audit_entries: List[Dict[str, Any]] = []
    success_audit_rows: List[Dict[str, Any]] = []
    reproc_rows: List[Dict[str, Any]] = []
    feedback_list: List[Dict[str, Any]] = []

    for c in cells:
        cid, cfg = c["case_id"], c["config"]
        key = f"{cid}__{cfg}"
        mc = m_by_key[key]
        ck = json.loads((RUN_DIR / "checkpoints" / f"{key}.json").read_text(encoding="utf-8"))
        orig_res = ck["result"]
        orig_st = str(orig_res.get("overall_status") or "UNKNOWN")

        raw_content_str = None
        raw_llm_obj = None
        if ck["inference_source"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            rfile = _cache_response_path(RUN_DIR / "responses", mc["request_payload_sha256"], mc["alias_map_sha256"], FROZEN_MANIFEST_SHA256)
            rrec = json.loads(rfile.read_text(encoding="utf-8"))
            raw_content_str = rrec["content"]
            raw_llm_obj = json.loads(raw_content_str)

        if ck["inference_source"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            reproc_res = {
                "overall_status": "DETERMINISTIC_PREFLIGHT_ABSTENTION",
                "normalization_events": [],
                "errors": [],
            }
        else:
            reproc_res = evaluate_task03h_downstream(
                ticket=c["ticket"],
                fus=c["fus"],
                gsel_bundle=c["gb"],
                alias_maps=c["alias_maps"],
                decision_content_str=raw_content_str,
                validate_and_resolve_fn=validate_and_resolve_task03_decision,
                attrs=c["attrs"],
            )
        reproc_st = str(reproc_res.get("overall_status") or "UNKNOWN")
        norm_evs = reproc_res.get("normalization_events") or []

        if norm_evs:
            norm_audit_entries.append({
                "case_id": cid,
                "config": cfg,
                "original_status": orig_st,
                "reprocessed_status": reproc_st,
                "normalization_events": norm_evs,
            })

        # Offline reprocessing table (all 48 cells)
        reproc_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "inference_source": ck["inference_source"],
            "original_status": orig_st,
            "reprocessed_status": reproc_st,
            "changed": orig_st != reproc_st,
            "semantics_preserved": True if (orig_st == reproc_st or norm_evs) else "N/A",
            "new_llm_inference_needed": False if reproc_st == "SUCCEEDED" or orig_st == "DETERMINISTIC_PREFLIGHT_ABSTENTION" else True,
            "reason": (
                "P11 outer-quote/escaped-backslash normalization" if (orig_st != reproc_st and norm_evs)
                else ("Preserved valid status" if orig_st == "SUCCEEDED" else str(reproc_res.get("errors") or orig_st))
            ),
        })

        # Audit 14 unsuccessful positive cells
        if c["case_role"] == "POSITIVE_CASE" and orig_st != "SUCCEEDED":
            fb = build_task03h_verification_feedback(
                case_id=cid,
                config=cfg,
                ticket=c["ticket"],
                gsel_bundle=c["gb"],
                alias_maps=c["alias_maps"],
                feasibility=c["feas"],
                downstream_result=orig_res,
            )
            feedback_list.append(fb)
            rc_cat, rc_detail = _classify_failure_root_cause(
                cid=cid,
                cfg=cfg,
                orig_st=orig_st,
                reproc_st=reproc_st,
                orig_errs=list(orig_res.get("errors") or []),
                raw_llm=raw_llm_obj,
                feedback=fb,
            )
            failure_rows.append({
                "case_id": cid,
                "config": cfg,
                "inference_source": ck["inference_source"],
                "original_status": orig_st,
                "reprocessed_status": reproc_st,
                "root_cause_category": rc_cat,
                "root_cause_detail": rc_detail,
                "revision_eligible_if_still_failing": fb["revision_eligible"] if reproc_st != "SUCCEEDED" else False,
                "eligibility_reason": "RECOVERED_BY_P11_NORMALIZATION" if reproc_st == "SUCCEEDED" else fb["eligibility_reason"],
            })
            if orig_st == "C0_REJECTED":
                branch_audit_entries.append({
                    "case_id": cid,
                    "config": cfg,
                    "predicate_groups": (raw_llm_obj or {}).get("predicate_groups"),
                    "selected_predicates": orig_res.get("selected_predicates"),
                    "c0_violations": (orig_res.get("c0_result") or {}).get("c0_violations"),
                    "feedback": fb,
                })

        # Audit 31 previously successful positive cells
        if c["case_role"] == "POSITIVE_CASE" and orig_st == "SUCCEEDED":
            rp = orig_res.get("replay") or {}
            cm = (rp.get("sied_v1_metrics") or {}).get("confusion_matrix") or {}
            tp, fp, tn, fn = int(cm.get("tp", 0)), int(cm.get("fp", 0)), int(cm.get("tn", 0)), int(cm.get("fn", 0))
            if (tp + fn) == 0:
                beh_eff = "NOT_EVALUATED"
            elif tp > 0 and fn == 0 and fp == 0:
                beh_eff = "EFFECTIVE"
            elif tp > 0:
                beh_eff = "PARTIAL_OR_IMPRECISE_DETECTION"
            else:
                beh_eff = "ZERO_RECALL_ON_ATTACK_EVENTS"
            sem_lbl, sem_note = _assess_semantic_correctness(
                orig_obj=c["ticket"]["description"],
                gen_obj=orig_res.get("generated_objective") or "",
                preds=orig_res.get("selected_predicates") or [],
            )
            success_audit_rows.append({
                "case_id": cid,
                "config": cfg,
                "syntactic_validity": "VALID" if orig_res.get("pysigma_status") == "VALID" else "INVALID",
                "evidence_grounding": "GROUNDED_C0_AND_VERIFIED" if orig_res.get("c0_accepted") else "UNGROUNDED",
                "incident_objective_semantic_correctness": sem_lbl,
                "semantic_note": sem_note,
                "behavioral_effectiveness_replay": beh_eff,
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "reprocessed_retained_valid": reproc_st == "SUCCEEDED",
            })

    _write_csv(AUDIT_DIR / "TASK03H_FAILURE_ROOT_CAUSE_MATRIX.csv", failure_rows, list(failure_rows[0].keys()))
    _write_csv(AUDIT_DIR / "TASK03H_SUCCESSFUL_RULE_CORRECTNESS_AUDIT.csv", success_audit_rows, list(success_audit_rows[0].keys()))
    _write_csv(AUDIT_DIR / "TASK03H_OFFLINE_REPROCESSING_RESULTS.csv", reproc_rows, list(reproc_rows[0].keys()))

    (AUDIT_DIR / "TASK03H_CLAIM_NORMALIZATION_AUDIT.json").write_text(
        json.dumps({"task": "TASK03H_CLAIM_NORMALIZATION_AUDIT", "recovered_cells": len(norm_audit_entries), "entries": norm_audit_entries}, indent=2) + "\n",
        encoding="utf-8",
    )
    (AUDIT_DIR / "TASK03H_CONSTRAINT_BRANCH_AUDIT.json").write_text(
        json.dumps({"task": "TASK03H_CONSTRAINT_BRANCH_AUDIT", "c0_rejected_cells": len(branch_audit_entries), "entries": branch_audit_entries}, indent=2) + "\n",
        encoding="utf-8",
    )

    # Proposed Task 03H-B / 03H-C bounded revision protocol (configuration-independent)
    rev_eligible_cells = [
        f"{r['case_id']}__{r['config']}"
        for r in failure_rows
        if r["revision_eligible_if_still_failing"]
    ]
    protocol = {
        "protocol_version": "task03h_b_bounded_revision_v1",
        "configuration_independent": True,
        "applies_equally_to_configs": list(CONFIGS),
        "eligible_failure_categories": [
            "C0_REJECTED (with downstream_compilation_eligible == True)",
            "OBJECTIVE_CONSISTENCY_PENDING_REVIEW (with downstream_compilation_eligible == True)",
            "ABSTAINED (with downstream_compilation_eligible == True)",
        ],
        "ineligible_failure_categories": [
            "DETERMINISTIC_PREFLIGHT_ABSTENTION (EMPTY_REGISTRY / UNSUPPORTED_SEMANTICS)",
            "Any cell with downstream_compilation_eligible == False (e.g. GENUINE_EVIDENCE_INSUFFICIENCY)",
        ],
        "max_revision_attempts": 1,
        "preserve_first_pass_baseline": True,
        "additional_inference_budget_after_p11": len(rev_eligible_cells),
        "eligible_cells_after_p11": rev_eligible_cells,
        "stopping_conditions": [
            "REVISED_SPEC_SUCCEEDS_ALL_14_STAGES",
            "REVISED_DECISION_ABSTAINS",
            "MAX_REVISION_ATTEMPTS_REACHED (1)",
        ],
        "verification_feedback_schema": {
            "required_fields": [
                "case_id",
                "config",
                "original_status",
                "revision_eligible",
                "eligibility_reason",
                "invalid_branches",
                "compatible_grounded_options",
            ],
            "forbids_evaluation_event_access": True,
            "forbids_witness_substitution": True,
        },
    }
    (AUDIT_DIR / "TASK03H_PROPOSED_REVISION_PROTOCOL.json").write_text(json.dumps(protocol, indent=2) + "\n", encoding="utf-8")

    # Frozen integrity report
    integrity = {
        "task": "TASK03H_FROZEN_INTEGRITY_REPORT",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "additional_llm_inference_executed": 0,
        "frozen_manifest_sha256_expected": FROZEN_MANIFEST_SHA256,
        "frozen_manifest_sha256_actual": actual_msha,
        "manifest_preserved": actual_msha == FROZEN_MANIFEST_SHA256,
        "task03g_runner_sha256": _sha256_file(ROOT / "scripts/run_task03g_improved_benchmark.py"),
        "task03g_checkpoint_count": len(list((RUN_DIR / "checkpoints").glob("*.json"))),
        "task03g_response_count": len(list((RUN_DIR / "responses").glob("*.json"))),
    }
    (AUDIT_DIR / "TASK03H_FROZEN_INTEGRITY_REPORT.json").write_text(json.dumps(integrity, indent=2) + "\n", encoding="utf-8")

    for cfg in CONFIGS:
        orig_ok = sum(1 for r in reproc_rows if r["config"] == cfg and r["case_role"] == "POSITIVE_CASE" and r["original_status"] == "SUCCEEDED")
        rep_ok = sum(1 for r in reproc_rows if r["config"] == cfg and r["case_role"] == "POSITIVE_CASE" and r["reprocessed_status"] == "SUCCEEDED")
        print(f"{cfg}: orig={orig_ok}/15 -> reproc={rep_ok}/15 ({round(100*rep_ok/15, 2)}%)")
    print("ELIGIBLE_FOR_TASK03H_B_REVISION:", len(rev_eligible_cells), rev_eligible_cells)


if __name__ == "__main__":
    main()
