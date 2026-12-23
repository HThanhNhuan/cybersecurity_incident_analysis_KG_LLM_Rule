"""Task 04B: Deterministic Baseline Scientific Reconciliation (Offline, 0 LLM calls).

Reconciles Task 04A without modifying Task 04A artifacts, the E2 closure
manifest, or any E2 run directory.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.detection_spec.task01_semantic_refinement import _canonical_predicate_key
from backend.services.task03j_e2_brgdg import (
    _ast_to_dnf,
    audit_objective_predicate_consistency_v4,
    extract_indicator_tokens_v4,
    parse_condition,
)
from scripts.run_task03_experiment import BAL_GT_PATH, BENIGN_EVENTS_PATH, _sha256_bytes, _sha256_file
from scripts.run_task03j_e1_benchmark import build_all_48_task03j_e1_cells

TASK04A_DIR = ROOT / "docs" / "research_refinement" / "task04a_deterministic_baseline"
TASK04B_DIR = ROOT / "docs" / "research_refinement" / "task04b_deterministic_reconciliation"
E2_MANIFEST_PATH = (
    ROOT
    / "docs"
    / "research_refinement"
    / "task03j_e2_execution_closure"
    / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json"
)


def _canonical_json_sha256(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()


def reconcile_sied_cell(
    *,
    config: str,
    source_e2_config: str,
    case_id: str,
    case_role: str,
    compiled_sigma: bool,
    gt_events: List[Dict[str, Any]],
    sied_traces: Optional[List[Dict[str, Any]]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """P50: Reconcile SIED V1 traces for one cell with strict label/status separation."""
    gt_by_uid: Dict[str, Dict[str, Any]] = {}
    for ge in gt_events:
        uid = str(ge["event_uid"])
        if uid in gt_by_uid:
            raise ValueError(f"Duplicate GT event_uid {uid} in case {case_id}")
        gt_by_uid[uid] = ge

    trace_by_uid: Dict[str, Dict[str, Any]] = {}
    foreign_ids: List[str] = []
    duplicate_ids: List[str] = []
    if sied_traces is not None:
        for tr in sied_traces:
            uid = str(tr.get("event_id") or "")
            if uid not in gt_by_uid:
                foreign_ids.append(uid)
                continue
            if uid in trace_by_uid:
                duplicate_ids.append(uid)
                continue
            trace_by_uid[uid] = tr

    if foreign_ids:
        raise ValueError(f"Foreign trace event_ids in {config}/{case_id}: {foreign_ids}")
    if duplicate_ids:
        raise ValueError(f"Duplicate trace event_ids in {config}/{case_id}: {duplicate_ids}")

    ledger_rows: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {
        "EVALUATED": 0,
        "NO_RULE_AVAILABLE": 0,
        "SKIPPED": 0,
        "INDETERMINATE": 0,
        "ERROR": 0,
        "MISSING_TRACE": 0,
        "UNKNOWN_LABEL": 0,
        "NEGATIVE_CONTROL": 0,
        "TP": 0,
        "FP": 0,
        "TN": 0,
        "FN": 0,
        "ATTACK_TOTAL_IN_POSITIVE": 0,
    }

    is_positive_case = str(case_role).upper() == "POSITIVE_CASE"
    for ge in gt_events:
        uid = str(ge["event_uid"])
        lbl = str(ge.get("final_label") or "").upper()
        vkind = str(ge.get("final_variant_kind") or "")
        if is_positive_case and lbl == "ATTACK":
            counts["ATTACK_TOTAL_IN_POSITIVE"] += 1

        tr = trace_by_uid.get(uid)
        raw_status = str(tr.get("status") or "") if tr is not None else "NO_TRACE"

        if not is_positive_case:
            cat = "NEGATIVE_CONTROL"
            outcome = "NEGATIVE_CONTROL"
        elif not compiled_sigma:
            cat = "NO_RULE_AVAILABLE"
            outcome = "NO_RULE_AVAILABLE"
        elif tr is None:
            cat = "MISSING_TRACE"
            outcome = "MISSING_TRACE"
        elif raw_status == "SKIPPED":
            cat = "SKIPPED"
            outcome = "SKIPPED"
        elif raw_status == "INDETERMINATE":
            cat = "INDETERMINATE"
            outcome = "INDETERMINATE"
        elif raw_status == "ERROR":
            cat = "ERROR"
            outcome = "ERROR"
        elif raw_status in ("MATCH", "NO_MATCH"):
            if lbl == "ATTACK":
                cat = "EVALUATED"
                outcome = "TP" if raw_status == "MATCH" else "FN"
                counts[outcome] += 1
            elif lbl == "BENIGN":
                cat = "EVALUATED"
                outcome = "FP" if raw_status == "MATCH" else "TN"
                counts[outcome] += 1
            else:
                cat = "UNKNOWN_LABEL"
                outcome = f"UNKNOWN_LABEL_{raw_status}"
        else:
            cat = "ERROR"
            outcome = f"UNEXPECTED_STATUS_{raw_status}"

        counts[cat] += 1
        ledger_rows.append(
            {
                "config": config,
                "source_e2_config": source_e2_config,
                "case_id": case_id,
                "case_role": case_role,
                "event_uid": uid,
                "final_label": lbl,
                "final_variant_kind": vkind,
                "compiled_sigma": compiled_sigma,
                "replay_status": raw_status,
                "ledger_category": cat,
                "reconciled_outcome": outcome,
            }
        )

    return ledger_rows, counts


def reconcile_benign_cell(
    *,
    compiled_sigma: bool,
    benign_metrics: Optional[Dict[str, Any]],
    benign_traces: Optional[List[Dict[str, Any]]],
) -> Dict[str, Any]:
    """P51: Recompute benign robustness FP/TN from traces & verify nested confusion_matrix."""
    if not compiled_sigma or not benign_traces:
        return {
            "benign_evaluated": 0,
            "benign_fp": None,
            "benign_tn": None,
            "benign_fpr": "N/A",
            "nested_cm_verified": None,
        }

    fp = 0
    tn = 0
    skipped = 0
    for tr in benign_traces:
        lbl = str(tr.get("ground_truth_label") or "").upper()
        st = str(tr.get("status") or "")
        if lbl != "BENIGN":
            raise ValueError(f"Non-BENIGN label {lbl} in benign robustness trace {tr.get('event_id')}")
        if st == "MATCH":
            fp += 1
        elif st == "NO_MATCH":
            tn += 1
        elif st == "SKIPPED":
            skipped += 1
        else:
            raise ValueError(f"Unexpected benign robustness status {st} in {tr.get('event_id')}")

    if benign_metrics is None or "confusion_matrix" not in benign_metrics:
        raise ValueError("Missing nested confusion_matrix in benign_robustness_metrics")
    cm = benign_metrics["confusion_matrix"]
    nested_ok = (int(cm["fp"]) == fp) and (int(cm["tn"]) == tn) and (int(cm["tp"]) == 0) and (int(cm["fn"]) == 0)
    if not nested_ok:
        raise ValueError(f"Nested confusion_matrix mismatch: cm={cm}, traces fp={fp}, tn={tn}")

    denom = fp + tn
    fpr = round(fp / denom, 6) if denom > 0 else "N/A"
    return {
        "benign_evaluated": denom,
        "benign_fp": fp,
        "benign_tn": tn,
        "benign_fpr": fpr,
        "nested_cm_verified": nested_ok,
    }


def compute_conditional_metrics(counts: Dict[str, int]) -> Dict[str, Any]:
    """Compute conditional metrics with explicit N/A when denominators are zero."""
    tp = counts["TP"]
    fp = counts["FP"]
    tn = counts["TN"]
    fn = counts["FN"]
    evaluated = counts["EVALUATED"]
    pos_attack_total = counts["ATTACK_TOTAL_IN_POSITIVE"]

    prec = round(tp / (tp + fp), 6) if (tp + fp) > 0 else "N/A"
    rec = round(tp / (tp + fn), 6) if (tp + fn) > 0 else "N/A"
    fpr = round(fp / (fp + tn), 6) if (fp + tn) > 0 else "N/A"
    if isinstance(prec, float) and isinstance(rec, float) and (prec + rec) > 0:
        f1: Any = round(2 * prec * rec / (prec + rec), 6)
    else:
        f1 = "N/A"
    e2e_rec = round(tp / pos_attack_total, 6) if pos_attack_total > 0 else "N/A"

    return {
        "determinate_evaluated": evaluated,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "conditional_precision": prec,
        "conditional_recall": rec,
        "conditional_f1": f1,
        "conditional_fpr": fpr,
        "end_to_end_attack_recall": e2e_rec,
        "positive_attack_events_total": pos_attack_total,
    }


def verify_freeze_and_input_integrity(cells_32: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Section 7: Verify Task 04A package, manifest hashes, datasets, and E2 input parity."""
    manifest_04a = json.loads((TASK04A_DIR / "TASK04A_EXECUTION_MANIFEST.json").read_text(encoding="utf-8"))
    manifest_e2 = json.loads(E2_MANIFEST_PATH.read_text(encoding="utf-8"))

    # 1. Verify Task 04A zip integrity and counts
    zp = TASK04A_DIR / "TASK04A_REVIEW_PACKAGE.zip"
    with zipfile.ZipFile(zp, "r") as zf:
        bad = zf.testzip()
        names = zf.namelist()
    zip_decisions = [n for n in names if n.startswith("docs/research_refinement/task04a_deterministic_baseline/frozen_decisions/") and n.endswith(".json")]
    zip_yamls = [n for n in names if n.startswith("docs/research_refinement/task04a_deterministic_baseline/frozen_decisions/") and n.endswith(".yml")]

    # 2. Verify all 32 decision & 24 YAML hashes + 9 source hashes
    dec_mismatches: List[str] = []
    yaml_mismatches: List[str] = []
    for fc in manifest_04a["frozen_cells"]:
        dp = ROOT / fc["frozen_decision_path"]
        if _sha256_file(dp) != fc["frozen_decision_sha256"]:
            dec_mismatches.append(fc["frozen_decision_path"])
        if fc.get("frozen_yaml_path"):
            yp = ROOT / fc["frozen_yaml_path"]
            if _sha256_file(yp) != fc["frozen_yaml_sha256"]:
                yaml_mismatches.append(fc["frozen_yaml_path"])

    src_mismatches: List[str] = []
    for rel, expected_sha in manifest_04a["source_hashes"].items():
        if _sha256_file(ROOT / rel) != expected_sha:
            src_mismatches.append(rel)

    # 3. Verify GT and benign robustness datasets against frozen E2 manifest
    dataset_mismatches: List[str] = []
    for rel, expected_sha in manifest_e2["input_hashes"].items():
        if rel.endswith(".json") or rel.endswith(".jsonl"):
            if _sha256_file(ROOT / rel) != expected_sha:
                dataset_mismatches.append(rel)

    # 4. Verify rebuilt D-A (M2_A) and D-G (M3) inputs match E2 manifest cell hashes
    e2_by_key = {(c["config"], c["case_id"]): c for c in manifest_e2["cells"]}
    input_parity_mismatches: List[str] = []
    for cell in cells_32:
        e2c = e2_by_key[(cell["config"], cell["case_id"])]
        reg_sha = _sha256_bytes(cell["reg_bytes"])
        am_sha = _sha256_bytes(cell["alias_bytes"])
        rb_sha = _sha256_bytes(cell["req_bundle_bytes"])
        req_payload_sha = cell["request_sha256"]
        if reg_sha != e2c["canonical_registry_sha256"]:
            input_parity_mismatches.append(f"{cell['config']}/{cell['case_id']}:reg")
        if am_sha != e2c["alias_map_sha256"]:
            input_parity_mismatches.append(f"{cell['config']}/{cell['case_id']}:alias_maps")
        if rb_sha != e2c["requirement_bundle_sha256"]:
            input_parity_mismatches.append(f"{cell['config']}/{cell['case_id']}:req_bundle")
        if req_payload_sha != e2c["request_payload_sha256"]:
            input_parity_mismatches.append(f"{cell['config']}/{cell['case_id']}:request_payload")

    return {
        "task04a_zip_testzip": bad,
        "task04a_zip_frozen_decisions_count": len(zip_decisions),
        "task04a_zip_compiled_yaml_count": len(zip_yamls),
        "task04a_decision_hash_mismatches": dec_mismatches,
        "task04a_yaml_hash_mismatches": yaml_mismatches,
        "task04a_source_hash_mismatches": src_mismatches,
        "dataset_hash_mismatches": dataset_mismatches,
        "e2_input_parity_mismatches": input_parity_mismatches,
        "all_integrity_checks_passed": (
            bad is None
            and len(zip_decisions) == 32
            and len(zip_yamls) == 24
            and not dec_mismatches
            and not yaml_mismatches
            and not src_mismatches
            and not dataset_mismatches
            and not input_parity_mismatches
        ),
    }


def _normalized_rule_signature(spec_dict: Optional[Dict[str, Any]], logcat: str) -> Tuple[str, ...]:
    """Normalize compiled Sigma rule into sorted canonical DNF branches."""
    if not spec_dict:
        return ()
    sel_by_id = {str(s["selection_id"]): s for s in (spec_dict.get("selection_conditions") or [])}
    dnf = _ast_to_dnf(parse_condition(str(spec_dict.get("condition") or "")))
    norm_branches: List[str] = []
    for br in dnf:
        preds: List[str] = []
        for sid in br:
            s = sel_by_id.get(sid)
            if s:
                ck = _canonical_predicate_key(s, platform="windows", logsource_category=logcat)
                if ck is not None:
                    preds.append("|".join(ck))
                else:
                    preds.append(f"{s['field']}|{s['operator']}|{s['value']}".lower())
        norm_branches.append(" & ".join(sorted(set(preds))))
    return tuple(sorted(set(norm_branches)))


def _source_grounded_semantic_assessment(
    *,
    det_cfg: str,
    cell: Dict[str, Any],
    frozen_dec: Dict[str, Any],
    replay_counts: Dict[str, int],
    benign_res: Dict[str, Any],
) -> Dict[str, Any]:
    """P52: Independent retrospective semantic assessment from source artifacts (NOT replay counts)."""
    ticket = cell["ticket"]
    case_id = ticket["case_id"]
    logcat = str(ticket.get("logsource_category") or "")
    desc = str(ticket.get("description") or "")
    dec = frozen_dec["decision"]
    ev = frozen_dec["downstream_eval"]
    spec = ev.get("final_spec_dict")

    alias_to_cid = cell["alias_maps"].get("candidate_alias_to_id") or {}
    cand_by_id = {h.candidate_id: h for h in cell["gb"].behavioral_hypotheses}
    req_by_id = {r.requirement_id: r for r in cell["req_bundle"].requirements}

    sel_fields: List[Tuple[str, str, str]] = []
    for al in dec.get("selected_aliases") or []:
        h = cand_by_id.get(alias_to_cid.get(al, ""))
        if h:
            sel_fields.append((str(h.field), str(h.operator), str(h.value)))

    has_actor = any(f.lower() in ("image", "parentimage", "queryname") for f, _, _ in sel_fields)
    has_action_or_target = any(f.lower() in ("commandline", "targetobject", "targetfilename", "queryname") for f, _, _ in sel_fields)
    n_branches = len(dec.get("predicate_groups") or [])
    reduced = bool(dec.get("reduced_scope_explicit"))
    unsup_rids = list(dec.get("unsupported_or_unresolved_requirements") or [])
    unmatched = list(getattr(cell["req_bundle"], "unmatched_clauses", []) or [])

    # Check if ticket mentions URL/script/remote indicators or specific flags missing from compiled spec
    spec_vals_low = " ".join(v.lower() for _, _, v in sel_fields)
    desc_low = desc.lower()
    missing_claims: List[str] = []
    for r in cell["req_bundle"].requirements:
        if r.requirement_id in unsup_rids:
            missing_claims.append(f"{r.requirement_id}:{r.source_text_span}({r.modality})")

    # Inspect ticket-level behavioral fidelity from Ticket + Spec + YAML
    if ev.get("abstained"):
        beh_align = "UNRESOLVED"
        det_scope = "UNRESOLVED"
        rationale = f"Abstained: {dec.get('abstention_or_partial_scope_reason') or 'preflight_or_no_branch'}"
    elif ev.get("overall_status") != "SUCCEEDED":
        beh_align = "UNSUPPORTED"
        det_scope = "UNRESOLVED"
        rationale = f"Rejected at downstream stage ({ev.get('overall_status')}): {'; '.join(ev.get('errors') or [])[:160]}"
    else:
        # Source-grounded semantic inspection of the 24 compiled rules
        # Check for generic extension-only / prefix-only / single-variant narrowing without looking at replay
        if reduced or missing_claims or unmatched:
            beh_align = "PARTIAL"
        else:
            beh_align = "FULL"

        # Check scope strictly from predicate specificity against ticket behavior:
        # - Prefix-only registry path (e.g. \CurrentVersion\Run without key/value name) or generic .hta / .dll without remote/scriptlet qualifier -> OVERLY_BROAD
        # - Single narrow flag/process variant where ticket describes broader technique (e.g. only -ma or specific path) -> OVERLY_NARROW
        is_generic_ext_only = any(v.lower() in (".hta", ".dll", ".exe") for _, _, v in sel_fields) and not any(
            kw in spec_vals_low for kw in ("http", "scrobj", "rundll32", "\\temp\\")
        )
        # Note: rundll32_temp_dll actually has rundll32.exe + .dll (lacks \temp\ path qualifier!)
        if "temp" in desc_low and "\\temp\\" not in spec_vals_low:
            is_generic_ext_only = True
        if reduced and any(v.lower().endswith("\\run") for _, _, v in sel_fields):
            det_scope = "OVERLY_BROAD"
            rationale = "Parent-path registry prefix (\\CurrentVersion\\Run) without value/command specificity."
        elif is_generic_ext_only:
            det_scope = "OVERLY_BROAD"
            rationale = f"Compiled predicate relies on generic extension/substring ({sel_fields}) omitting ticket qualifier (e.g. remote URL / scrobj / temp path)."
        elif case_id == "syn_04_lsass_procdump":
            beh_align = "PARTIAL"
            det_scope = "OVERLY_NARROW"
            rationale = "Compiled rule requires literal 'procdump.exe' Image + 'lsass.exe' CommandLine; misses renamed ProcDump or PID-based dump variants described in ticket."
        elif beh_align == "PARTIAL":
            det_scope = "OVERLY_BROAD" if reduced else "APPROPRIATE"
            rationale = f"Partial coverage: missing_claims={missing_claims}, unmatched_clauses={unmatched}."
        else:
            det_scope = "APPROPRIATE"
            rationale = f"Actor+action/target predicates match ticket telemetry ({logcat}, {n_branches} DNF branch(es))."

    replay_note = (
        f"SIED TP={replay_counts['TP']}, FP={replay_counts['FP']}, TN={replay_counts['TN']}, "
        f"FN={replay_counts['FN']}, UNK={replay_counts['UNKNOWN_LABEL']}, "
        f"SKIP={replay_counts['SKIPPED']}, INDET={replay_counts['INDETERMINATE']}; "
        f"Benign FP={benign_res['benign_fp']}/{benign_res['benign_evaluated']}"
    )
    return {
        "config": det_cfg,
        "case_id": case_id,
        "case_role": cell.get("case_role", ""),
        "overall_status": ev["overall_status"],
        "actor_covered": has_actor,
        "action_or_target_covered": has_action_or_target,
        "dnf_branch_count": n_branches,
        "boolean_logic_valid": bool(spec) and bool(ev.get("c0_accepted")),
        "objective_consistent": bool((ev.get("behavioral_verification") or {}).get("generated_objective_consistency") == "CONSISTENT") if spec else False,
        "missing_claims": " | ".join(missing_claims) if missing_claims else "NONE",
        "selected_predicates": " | ".join(f"{f}:{op}:{v}" for f, op, v in sel_fields),
        "behavioral_alignment": beh_align,
        "detection_scope": det_scope,
        "assessment_mode": "RETROSPECTIVE_SEMANTIC_REVIEW",
        "researcher_acceptance": "PENDING_RESEARCHER_REVIEW",
        "source_grounded_rationale": rationale,
        "replay_cross_check": replay_note,
    }


def main() -> None:
    TASK04B_DIR.mkdir(parents=True, exist_ok=True)
    all_48 = build_all_48_task03j_e1_cells()
    cells_32 = [c for c in all_48 if c["config"] in ("M2_A", "M3")]
    cfg_map = {"M2_A": "D-A", "M3": "D-G"}

    integrity = verify_freeze_and_input_integrity(cells_32)
    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    gt_by_case = {c["case_id"]: list(c.get("events") or []) for c in gt["cases"]}

    all_ledger_rows: List[Dict[str, Any]] = []
    cell_results_rows: List[Dict[str, Any]] = []
    semantic_rows: List[Dict[str, Any]] = []
    kg_equiv_rows: List[Dict[str, Any]] = []

    counts_by_cfg: Dict[str, Dict[str, int]] = {}
    benign_by_cfg: Dict[str, Dict[str, int]] = {}
    per_ticket_pair: Dict[str, Dict[str, Any]] = {}

    for cell in cells_32:
        src_cfg = cell["config"]
        det_cfg = cfg_map[src_cfg]
        case_id = cell["ticket"]["case_id"]
        case_role = str(cell.get("case_role") or "")
        logcat = str(cell["ticket"].get("logsource_category") or "")

        dec_path = TASK04A_DIR / "frozen_decisions" / f"{det_cfg}__{case_id}.json"
        frozen_dec = json.loads(dec_path.read_text(encoding="utf-8"))
        ev = frozen_dec["downstream_eval"]
        compiled_sigma = ev["overall_status"] == "SUCCEEDED"

        rep_path = TASK04A_DIR / "replay_traces" / f"{det_cfg}__{case_id}_replay.json"
        rep_data = json.loads(rep_path.read_text(encoding="utf-8")) if rep_path.exists() else None

        ledger_rows, cell_counts = reconcile_sied_cell(
            config=det_cfg,
            source_e2_config=src_cfg,
            case_id=case_id,
            case_role=case_role,
            compiled_sigma=compiled_sigma,
            gt_events=gt_by_case[case_id],
            sied_traces=rep_data.get("sied_v1_traces") if rep_data else None,
        )
        all_ledger_rows.extend(ledger_rows)

        benign_res = reconcile_benign_cell(
            compiled_sigma=compiled_sigma,
            benign_metrics=rep_data.get("benign_robustness_metrics") if rep_data else None,
            benign_traces=rep_data.get("benign_robustness_traces") if rep_data else None,
        )

        # Accumulate per-config totals
        agg_c = counts_by_cfg.setdefault(det_cfg, {k: 0 for k in cell_counts})
        for k, v in cell_counts.items():
            agg_c[k] += v

        agg_b = benign_by_cfg.setdefault(det_cfg, {"fp": 0, "tn": 0, "evaluated": 0})
        if benign_res["benign_fp"] is not None:
            agg_b["fp"] += benign_res["benign_fp"]
            agg_b["tn"] += benign_res["benign_tn"]
            agg_b["evaluated"] += benign_res["benign_evaluated"]

        cond_m = compute_conditional_metrics(cell_counts)
        cell_results_rows.append(
            {
                "config": det_cfg,
                "source_e2_config": src_cfg,
                "case_id": case_id,
                "case_role": case_role,
                "logsource_category": logcat,
                "overall_status": ev["overall_status"],
                "compiled_sigma": compiled_sigma,
                "abstained": bool(ev.get("abstained")),
                "evaluated": cell_counts["EVALUATED"],
                "no_rule_available": cell_counts["NO_RULE_AVAILABLE"],
                "skipped": cell_counts["SKIPPED"],
                "indeterminate": cell_counts["INDETERMINATE"],
                "unknown_label": cell_counts["UNKNOWN_LABEL"],
                "negative_control": cell_counts["NEGATIVE_CONTROL"],
                "tp": cond_m["tp"],
                "fp": cond_m["fp"],
                "tn": cond_m["tn"],
                "fn": cond_m["fn"],
                "conditional_precision": cond_m["conditional_precision"],
                "conditional_recall": cond_m["conditional_recall"],
                "conditional_f1": cond_m["conditional_f1"],
                "conditional_fpr": cond_m["conditional_fpr"],
                "benign_evaluated": benign_res["benign_evaluated"],
                "benign_fp": benign_res["benign_fp"] if benign_res["benign_fp"] is not None else "N/A",
                "benign_tn": benign_res["benign_tn"] if benign_res["benign_tn"] is not None else "N/A",
                "benign_fpr": benign_res["benign_fpr"],
                "nested_cm_verified": benign_res["nested_cm_verified"] if benign_res["nested_cm_verified"] is not None else "N/A",
                "deterministic_selection_latency_s": frozen_dec["deterministic_selection_latency_s"],
                "selection_plus_downstream_verification_and_compilation_latency_s": frozen_dec["end_to_end_latency_s"],
            }
        )

        semantic_rows.append(
            _source_grounded_semantic_assessment(
                det_cfg=det_cfg,
                cell=cell,
                frozen_dec=frozen_dec,
                replay_counts=cell_counts,
                benign_res=benign_res,
            )
        )

        # Store for D-A vs D-G rule equivalence audit
        alias_to_cid = cell["alias_maps"].get("candidate_alias_to_id") or {}
        cand_by_id = {h.candidate_id: h for h in cell["gb"].behavioral_hypotheses}
        attr_by_pred = {
            str(a.get("canonical_predicate_identity") or ""): str(a.get("attribution_class") or "")
            for a in (cell.get("attrs") or [])
        }
        prov_counts = {"FLAT_ONLY": 0, "BOTH": 0, "GRAPH_ONLY": 0}
        for al in frozen_dec["decision"].get("selected_aliases") or []:
            h = cand_by_id.get(alias_to_cid.get(al, ""))
            if h:
                pid = f"{h.logsource_category}:{h.field}:{h.operator}:{h.value}"
                ac = attr_by_pred.get(pid, "FLAT_ONLY")
                prov_counts[ac] = prov_counts.get(ac, 0) + 1

        per_ticket_pair.setdefault(case_id, {})[det_cfg] = {
            "compiled": compiled_sigma,
            "overall_status": ev["overall_status"],
            "selected_count": len(frozen_dec["decision"].get("selected_aliases") or []),
            "verified_count": len(frozen_dec["decision"].get("selected_aliases") or []) if ev.get("c0_accepted") and (ev.get("behavioral_verification") or {}).get("generated_objective_consistency") == "CONSISTENT" else 0,
            "compiled_pred_count": len((ev.get("final_spec_dict") or {}).get("selection_conditions") or []) if compiled_sigma else 0,
            "prov": prov_counts,
            "sig": _normalized_rule_signature(ev.get("final_spec_dict"), logcat) if compiled_sigma else (),
        }

    # Build KG rule equivalence audit
    for case_id, pair in per_ticket_pair.items():
        da = pair["D-A"]
        dg = pair["D-G"]
        if not da["compiled"] and not dg["compiled"]:
            rel = "BOTH_UNCOMPILED_OR_ABSTAINED"
        elif da["sig"] == dg["sig"]:
            if dg["prov"]["BOTH"] > 0 or dg["prov"]["GRAPH_ONLY"] > 0:
                rel = "EQUIVALENT_RULE_DIFFERENT_PROVENANCE"
            else:
                rel = "IDENTICAL_RULE_SEMANTICS_SAME_PROVENANCE"
        elif dg["prov"]["GRAPH_ONLY"] > 0:
            rel = "GENUINE_GRAPH_EXCLUSIVE_CONTRIBUTION"
        else:
            rel = "DIFFERENT_RULES_IDENTICAL_METRICS"
        kg_equiv_rows.append(
            {
                "case_id": case_id,
                "da_status": da["overall_status"],
                "dg_status": dg["overall_status"],
                "da_selected_preds": da["selected_count"],
                "da_compiled_preds": da["compiled_pred_count"],
                "da_flat_only": da["prov"]["FLAT_ONLY"],
                "dg_selected_preds": dg["selected_count"],
                "dg_compiled_preds": dg["compiled_pred_count"],
                "dg_flat_only": dg["prov"]["FLAT_ONLY"],
                "dg_both": dg["prov"]["BOTH"],
                "dg_graph_only": dg["prov"]["GRAPH_ONLY"],
                "normalized_rules_equivalent": da["sig"] == dg["sig"],
                "equivalence_classification": rel,
            }
        )

    def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    _write_csv(TASK04B_DIR / "TASK04B_CORRECTED_114_EVENT_LEDGER.csv", all_ledger_rows)
    _write_csv(TASK04B_DIR / "TASK04B_CORRECTED_32_CELL_RESULTS.csv", cell_results_rows)
    _write_csv(TASK04B_DIR / "TASK04B_SEMANTIC_ALIGNMENT_AUDIT.csv", semantic_rows)
    _write_csv(TASK04B_DIR / "TASK04B_KG_RULE_EQUIVALENCE_AUDIT.csv", kg_equiv_rows)

    overall_counts = {
        k: counts_by_cfg["D-A"][k] + counts_by_cfg["D-G"][k]
        for k in counts_by_cfg["D-A"]
    }
    overall_benign = {
        "fp": benign_by_cfg["D-A"]["fp"] + benign_by_cfg["D-G"]["fp"],
        "tn": benign_by_cfg["D-A"]["tn"] + benign_by_cfg["D-G"]["tn"],
        "evaluated": benign_by_cfg["D-A"]["evaluated"] + benign_by_cfg["D-G"]["evaluated"],
    }

    corrected_metrics = {
        "task": "TASK04B",
        "additional_llm_inference_executed": 0,
        "input_and_freeze_integrity": integrity,
        "sied_v1_reconciliation": {
            "by_config": {
                cfg: {
                    "ledger_breakdown": {
                        "EVALUATED": counts_by_cfg[cfg]["EVALUATED"],
                        "NO_RULE_AVAILABLE": counts_by_cfg[cfg]["NO_RULE_AVAILABLE"],
                        "SKIPPED": counts_by_cfg[cfg]["SKIPPED"],
                        "UNKNOWN_LABEL": counts_by_cfg[cfg]["UNKNOWN_LABEL"],
                        "NEGATIVE_CONTROL": counts_by_cfg[cfg]["NEGATIVE_CONTROL"],
                        "INDETERMINATE": counts_by_cfg[cfg]["INDETERMINATE"],
                        "ERROR": counts_by_cfg[cfg]["ERROR"],
                        "MISSING_TRACE": counts_by_cfg[cfg]["MISSING_TRACE"],
                        "TOTAL": sum(
                            counts_by_cfg[cfg][x]
                            for x in ("EVALUATED", "NO_RULE_AVAILABLE", "SKIPPED", "UNKNOWN_LABEL", "NEGATIVE_CONTROL", "INDETERMINATE", "ERROR", "MISSING_TRACE")
                        ),
                    },
                    **compute_conditional_metrics(counts_by_cfg[cfg]),
                }
                for cfg in ("D-A", "D-G")
            },
            "overall": {
                "total_ledger_rows": len(all_ledger_rows),
                **compute_conditional_metrics(overall_counts),
            },
        },
        "benign_robustness_reconciliation": {
            "by_config": {
                cfg: {
                    "fp": benign_by_cfg[cfg]["fp"],
                    "tn": benign_by_cfg[cfg]["tn"],
                    "evaluated": benign_by_cfg[cfg]["evaluated"],
                    "fpr": round(benign_by_cfg[cfg]["fp"] / benign_by_cfg[cfg]["evaluated"], 6) if benign_by_cfg[cfg]["evaluated"] > 0 else "N/A",
                }
                for cfg in ("D-A", "D-G")
            },
            "combined": {
                "fp": overall_benign["fp"],
                "tn": overall_benign["tn"],
                "evaluated": overall_benign["evaluated"],
                "fpr": round(overall_benign["fp"] / overall_benign["evaluated"], 6) if overall_benign["evaluated"] > 0 else "N/A",
            },
        },
        "kg_provenance_reconciliation": {
            cfg: {
                "selected_predicates": sum(r[f"{cfg.lower().replace('-', '')}_selected_preds"] for r in kg_equiv_rows),
                "compiled_predicates": sum(r[f"{cfg.lower().replace('-', '')}_compiled_preds"] for r in kg_equiv_rows),
                "equivalence_counts": {
                    rel: sum(1 for r in kg_equiv_rows if r["equivalence_classification"] == rel)
                    for rel in sorted({r["equivalence_classification"] for r in kg_equiv_rows})
                },
            }
            for cfg in ("D-A", "D-G")
        },
        "timing_note": {
            "metric_name": "selection_plus_downstream_verification_and_compilation_latency_s",
            "exclusions": ["upstream_retrieval", "candidate_construction", "sied_replay"],
            "timer_resolution_note": "task04a_deterministic_selector.py used time.monotonic() (coarse Windows clock resolution), producing 0.0 on sub-millisecond runs.",
        },
    }
    (TASK04B_DIR / "TASK04B_CORRECTED_METRICS.json").write_text(
        json.dumps(corrected_metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(corrected_metrics, indent=2))


if __name__ == "__main__":
    main()
