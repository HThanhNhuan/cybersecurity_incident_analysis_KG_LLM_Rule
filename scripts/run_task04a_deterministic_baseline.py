"""Task 04A: Controlled Deterministic No-LLM Baseline Runner.

Runs D-A (frozen M2_A inputs) and D-G (frozen M3 inputs) across all 32 cells
(16 tickets x 2 configs; 15 positive + 1 negative control syn_08) with ZERO
LLM inference.

Strict execution order:
1. Freeze policy, parity report, source hashes, and all 32 deterministic
   decisions / specs / C0+E2 verifications / compiled Sigma YAML BEFORE replay.
2. Replay frozen compiled rules against SIED V1 (114 event-ledger rows = 57 x 2)
   and benign robustness events.
3. Emit all CSV/JSON/MD deliverables and package TASK04A_REVIEW_PACKAGE.zip.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.services.task03j_e2_brgdg import _ast_to_dnf, parse_condition
from backend.services.task04a_deterministic_selector import (
    TASK04A_VERSION,
    select_deterministic_baseline_decision,
)
from scripts.run_task03_experiment import (
    BAL_GT_PATH,
    BENIGN_EVENTS_PATH,
    _sha256_file,
    replay_task03_rule,
)
from scripts.run_task03j_e1_benchmark import build_all_48_task03j_e1_cells
from scripts.run_task03j_e2_benchmark import evaluate_task03j_e2_downstream

OUT_DIR = ROOT / "docs" / "research_refinement" / "task04a_deterministic_baseline"
FROZEN_DIR = OUT_DIR / "frozen_decisions"
REPLAY_DIR = OUT_DIR / "replay_traces"
E2_MANIFEST_PATH = (
    ROOT
    / "docs"
    / "research_refinement"
    / "task03j_e2_execution_closure"
    / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json"
)
E2_RUN_DIR = ROOT / "docs" / "research_refinement" / "task03j_e2_closure_runs" / "e944ef14ed95"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _source_hashes() -> Dict[str, str]:
    rel_paths = [
        "backend/services/task04a_deterministic_selector.py",
        "backend/services/task03j_e_brgdg.py",
        "backend/services/task03j_e2_brgdg.py",
        "backend/services/task03i_c_methodology.py",
        "backend/services/task03g_evaluator.py",
        "scripts/run_task03j_e1_benchmark.py",
        "scripts/run_task03j_e2_benchmark.py",
        "scripts/run_task04a_deterministic_baseline.py",
        "tests/unit/test_task04a_deterministic_baseline.py",
    ]
    return {p: _sha256_file(ROOT / p) for p in rel_paths}


def _write_policy_and_parity_docs(e2_manifest_sha: str) -> None:
    policy_md = f"""# Task 04A Deterministic Selection Policy (`{TASK04A_VERSION}`)

## 1. Purpose & Scope
This policy defines an **a priori, deterministic, zero-LLM selection baseline** (`D-A` from frozen `M2_A` inputs; `D-G` from frozen `M3` inputs) to measure the incremental contribution of LLM-assisted behavioral analysis and predicate selection in SigmaGen.

## 2. Authorized Inputs Only
The selector (`select_deterministic_baseline_decision` in `backend/services/task04a_deterministic_selector.py`) accesses ONLY:
- `ticket` (`case_id`, `title`, `description`, `logsource_category`, `platform`)
- `gsel_bundle` (`observed_facts`, `reference_guidance`, `behavioral_hypotheses`)
- `alias_maps` (`candidate_alias_to_id`, `candidate_id_to_alias`)
- `req_bundle` (`BehavioralRequirementBundle` from `extract_behavioral_requirements_v2`)
- `req_mapping` (deterministic requirement-to-candidate mapping from `map_requirements_to_candidates_v2`)
- `feasibility` (from `assess_task03j_e_feasibility`) and `analyze_task03i_c_constraint_closure`

## 3. Prohibited Data & Constraints
- **Zero LLM inference**: `Additional LLM inference executed = 0`.
- **No LLM decision access**: Never reads E1/E2 model responses, checkpoints, or prompts.
- **No ground-truth or replay access**: Never reads `BAL_GT_PATH`, `evaluation_events.jsonl`, `BENIGN_EVENTS_PATH`, or expected Sigma YAML.
- **No case-ID-specific exceptions**: Selection logic is 100% ticket-agnostic.
- **No fabricated model requirements**: `identified_requirements = []` and `requirement_to_candidate_mappings = []`.

## 4. Deterministic Selection Algorithm
1. **Abstention Gate**: Abstain immediately if `gsel_bundle.behavioral_hypotheses` is empty, if any `GLOBAL_REQUIRED` or `UNRESOLVED` deterministic requirement lacks a valid candidate mapping, or if any `ALTERNATIVE_GROUP` lacks at least one mapped branch.
2. **Observation-Local Closure & Combination Search**: Enumerate valid per-observation predicate combinations from `analyze_task03i_c_constraint_closure` (`MAX_BRANCH_COMBINATIONS_PER_OBS = 32`, `MAX_TOTAL_DNF_BRANCHES = 12`).
3. **Mandatory & Alternative Coverage Filtering**:
   - Filter candidate combinations to those covering all `GLOBAL_REQUIRED` requirements (without collapsing `ALTERNATIVE_GROUP` into a single `AND`).
   - Require every selected `Image` candidate with `MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE` to pair with a companion non-Image predicate in the same branch.
   - Verify each branch with `verify_task03g_c0`.
4. **Deterministic Ranking & Deduplication**:
   - Rank branches by support strength (`LITERAL_REFERENCE_SUPPORT` < `SEMANTIC_REFERENCE_SUPPORT` < `LEXICAL_REFERENCE_MENTION_ONLY` < `UNVERIFIED_BEHAVIORAL_HYPOTHESIS`), companion completeness, and canonical alias order.
   - Deduplicate branches with identical `(field, operator, normalized_value)` signatures across observations.
5. **Reduced Scope & Objective Synthesis**:
   - Explicitly set `reduced_scope_explicit = True` when any `GLOBAL_REQUIRED` requirement is `PARTIAL_PARENT_SCOPE` or any selected candidate carries `PARENT_PATH_PREFIX_SCOPE`.
   - Synthesize a Boolean-accurate `detection_objective` purely from selected predicates (`_synthesize_deterministic_objective`), intersecting common `(field, token)` pairs across all branches and joining branch-varying tokens with `or`.
"""
    (OUT_DIR / "TASK04A_DETERMINISTIC_SELECTION_POLICY.md").write_text(policy_md, encoding="utf-8")

    parity_md = f"""# Task 04A Verification & Evaluation Parity Report

## 1. Upstream Input Parity
- `D-A` receives the exact frozen generation inputs of `M2_A` (`build_all_48_task03j_e1_cells()`).
- `D-G` receives the exact frozen generation inputs of `M3` (`build_all_48_task03j_e1_cells()`).
- Preserved E2 closure manifest SHA-256: `{e2_manifest_sha}`.

## 2. Downstream Verification Parity
Every `D-A` and `D-G` decision passes through the **exact unmodified E2 downstream pipeline** (`evaluate_task03j_e2_downstream` in `scripts/run_task03j_e2_benchmark.py`):
1. Schema validation & alias resolution (`validate_and_resolve_task03j_e1_decision`)
2. Candidate materialization (`materialize_gsel_v2_candidates`)
3. C0 grounding verification (`verify_task03g_c0`)
4. Task 03J-E2 behavioral verifier (`verify_task03j_e2_behavioral_alignment` — P43-P46)
5. DNF canonicalizer & post-canonicalization C0 (`canonicalize_task03g_spec`)
6. Sigma YAML compilation & `pySigma` validation

## 3. Ground-Truth Replay Parity
- Executed **only after** all 32 deterministic decisions, specs, and Sigma YAML artifacts are frozen and hashed.
- Uses the exact `replay_task03_rule(case_id=..., spec_dict=..., include_benign_robustness=True)` against `BAL_GT_PATH` (`114` event-ledger rows = `57` SIED V1 events x `2` configs) and `BENIGN_EVENTS_PATH`.
- Uncompiled / abstained cells score `NON_MATCH` on every event for that ticket in the 114-row ledger.
"""
    (OUT_DIR / "TASK04A_VERIFICATION_PARITY_REPORT.md").write_text(parity_md, encoding="utf-8")


def _pred_origin_bucket(h: Any, ref_origin_by_id: Dict[str, str], attr_class_by_pred_id: Dict[str, str]) -> str:
    """Classify a selected candidate's provenance into FLAT_ONLY / BOTH / GRAPH_ONLY / OBSERVED_ONLY."""
    pred_id = f"{h.logsource_category}:{h.field}:{h.operator}:{h.value}"
    ac = str(attr_class_by_pred_id.get(pred_id, "") or "").upper()
    if ac in ("FLAT_ONLY", "BOTH", "GRAPH_ONLY"):
        return ac
    rk_id = str(getattr(h, "reference_knowledge_id", "") or "")
    ro = str(ref_origin_by_id.get(rk_id, "") or "").upper()
    if ro == "BOTH":
        return "BOTH"
    if "GRAPH" in ro:
        return "GRAPH_ONLY"
    if "FLAT" in ro:
        return "FLAT_ONLY"
    return "OBSERVED_ONLY"


def _compute_alignment_labels(
    *,
    cell_res: Dict[str, Any],
    ev: Dict[str, Any],
    sel_dec: Any,
    tp: int,
    fp: int,
    fn: int,
    benign_fp: int,
    case_role: str,
) -> Tuple[str, str, str]:
    """Return (behavioral_alignment, detection_scope, notes)."""
    if ev.get("abstained"):
        if case_role != "POSITIVE_CASE":
            return "UNRESOLVED", "UNRESOLVED", "Negative control abstained as expected."
        return "UNRESOLVED", "UNRESOLVED", f"Abstained: {sel_dec.abstention_or_partial_scope_reason or 'unsupported_mandatory_or_no_valid_branch'}"
    if ev.get("overall_status") != "SUCCEEDED":
        errs = "; ".join(str(x) for x in (ev.get("errors") or []))[:180]
        return "UNSUPPORTED", "UNRESOLVED", f"Downstream rejected ({ev.get('overall_status')}): {errs}"

    # Compiled SUCCEEDED
    reduced = bool(getattr(sel_dec, "reduced_scope_explicit", False))
    beh_align = "PARTIAL" if (reduced or fn > 0) else "FULL"
    if fp > 0 or benign_fp > 0:
        det_scope = "OVERLY_BROAD"
    elif fn > 0:
        det_scope = "OVERLY_NARROW"
    elif reduced:
        det_scope = "OVERLY_BROAD"
    else:
        det_scope = "APPROPRIATE"
    note = f"TP={tp}, FP={fp}, FN={fn}, benign_FP={benign_fp}, reduced_scope={reduced}"
    return beh_align, det_scope, note


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    FROZEN_DIR.mkdir(parents=True, exist_ok=True)
    REPLAY_DIR.mkdir(parents=True, exist_ok=True)

    if not E2_MANIFEST_PATH.exists():
        raise FileNotFoundError(f"Missing frozen E2 manifest: {E2_MANIFEST_PATH}")
    e2_manifest_sha = _sha256_file(E2_MANIFEST_PATH)

    # 1. Freeze policy & parity docs BEFORE generation
    _write_policy_and_parity_docs(e2_manifest_sha)
    src_hashes = _source_hashes()

    # 2. Load exact frozen M2_A (-> D-A) and M3 (-> D-G) cells
    all_48 = build_all_48_task03j_e1_cells()
    target_cells = [c for c in all_48 if c["config"] in ("M2_A", "M3")]
    assert len(target_cells) == 32, f"Expected 32 cells, got {len(target_cells)}"

    cfg_map = {"M2_A": "D-A", "M3": "D-G"}
    frozen_records: List[Dict[str, Any]] = []

    # 3. Deterministic generation + E2 downstream verification + FREEZE (no GT replay yet!)
    for cell in target_cells:
        src_cfg = cell["config"]
        det_cfg = cfg_map[src_cfg]
        ticket = cell["ticket"]
        case_id = ticket["case_id"]
        t_start = time.perf_counter()

        sel = select_deterministic_baseline_decision(
            ticket=ticket,
            gsel_bundle=cell["gb"],
            alias_maps=cell["alias_maps"],
            req_bundle=cell["req_bundle"],
            req_mapping=cell["req_map"],
            feasibility=cell["feas_3j"],
        )
        ev = evaluate_task03j_e2_downstream(
            ticket=ticket,
            fus=cell["fus"],
            gsel_bundle=cell["gb"],
            alias_maps=cell["alias_maps"],
            req_bundle=cell["req_bundle"],
            req_mapping=cell["req_map"],
            decision_content_str=sel["decision_json"],
            allow_unambiguous_rank_refs=False,
        )
        e2e_lat = round(time.perf_counter() - t_start, 6)

        yaml_path = FROZEN_DIR / f"{det_cfg}__{case_id}.yml"
        yaml_sha = ""
        if ev.get("sigma_yaml"):
            yaml_path.write_text(ev["sigma_yaml"], encoding="utf-8")
            yaml_sha = _sha256_file(yaml_path)

        dec_obj = sel["decision"]
        dnf_count = 0
        if ev.get("final_spec_dict") and ev["final_spec_dict"].get("condition"):
            try:
                dnf_count = len(_ast_to_dnf(parse_condition(str(ev["final_spec_dict"]["condition"]))))
            except Exception:
                dnf_count = len(dec_obj.predicate_groups)

        frozen_payload = {
            "config": det_cfg,
            "source_e2_config": src_cfg,
            "case_id": case_id,
            "case_role": cell.get("case_role", ""),
            "logsource_category": ticket.get("logsource_category", ""),
            "decision_origin": sel["decision_origin"],
            "deterministic_selection_latency_s": sel["deterministic_selection_latency_s"],
            "end_to_end_latency_s": e2e_lat,
            "decision": dec_obj.model_dump(),
            "decision_json": sel["decision_json"],
            "downstream_eval": {
                k: v
                for k, v in ev.items()
                if k != "sigma_yaml"
            },
            "frozen_yaml_path": str(yaml_path.relative_to(ROOT)) if yaml_sha else None,
            "frozen_yaml_sha256": yaml_sha or None,
        }
        dec_path = FROZEN_DIR / f"{det_cfg}__{case_id}.json"
        dec_path.write_text(json.dumps(frozen_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        dec_sha = _sha256_file(dec_path)

        frozen_records.append(
            {
                "cell": cell,
                "det_cfg": det_cfg,
                "src_cfg": src_cfg,
                "case_id": case_id,
                "sel": sel,
                "ev": ev,
                "e2e_lat": e2e_lat,
                "dnf_count": dnf_count,
                "dec_path": str(dec_path.relative_to(ROOT)),
                "dec_sha": dec_sha,
                "yaml_path": str(yaml_path.relative_to(ROOT)) if yaml_sha else "",
                "yaml_sha": yaml_sha,
            }
        )

    # Write TASK04A_EXECUTION_MANIFEST.json BEFORE ground-truth replay
    manifest = {
        "manifest_version": TASK04A_VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "frozen_before_ground_truth_replay": True,
        "additional_llm_inference_executed": 0,
        "preserved_e2_closure_manifest_path": str(E2_MANIFEST_PATH.relative_to(ROOT)),
        "preserved_e2_closure_manifest_sha256": e2_manifest_sha,
        "source_hashes": src_hashes,
        "configurations": {"D-A": "frozen M2_A generation inputs", "D-G": "frozen M3 generation inputs"},
        "cell_count": len(frozen_records),
        "frozen_cells": [
            {
                "config": r["det_cfg"],
                "source_e2_config": r["src_cfg"],
                "case_id": r["case_id"],
                "overall_status": r["ev"]["overall_status"],
                "frozen_decision_path": r["dec_path"],
                "frozen_decision_sha256": r["dec_sha"],
                "frozen_yaml_path": r["yaml_path"] or None,
                "frozen_yaml_sha256": r["yaml_sha"] or None,
            }
            for r in frozen_records
        ],
    }
    (OUT_DIR / "TASK04A_EXECUTION_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # 4. Ground-Truth Replay (AFTER freeze)
    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    gt_events_by_case: Dict[str, List[Dict[str, Any]]] = {
        c["case_id"]: list(c.get("events") or []) for c in (gt.get("cases") or [])
    }

    cell_rows: List[Dict[str, Any]] = []
    ledger_rows: List[Dict[str, Any]] = []
    kg_rows: List[Dict[str, Any]] = []
    align_rows: List[Dict[str, Any]] = []

    for r in frozen_records:
        cell = r["cell"]
        det_cfg = r["det_cfg"]
        case_id = r["case_id"]
        ticket = cell["ticket"]
        ev = r["ev"]
        dec_obj = r["sel"]["decision"]
        case_role = str(cell.get("case_role") or "")

        tp = fp = tn = fn = benign_fp = benign_total = 0
        recall = precision = fpr = 0.0
        exact_rep = unseen_var = "N/A"
        sied_traces: List[Dict[str, Any]] = []

        if ev.get("overall_status") == "SUCCEEDED" and ev.get("final_spec_dict"):
            rep = replay_task03_rule(
                case_id=case_id,
                spec_dict=ev["final_spec_dict"],
                include_benign_robustness=True,
            )
            (REPLAY_DIR / f"{det_cfg}__{case_id}_replay.json").write_text(
                json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            sm = rep["sied_v1_metrics"]
            exact_rep = str(sm.get("exact_repeat_recall", "N/A"))
            unseen_var = str(sm.get("unseen_variant_recall", "N/A"))
            sied_traces = list(rep.get("sied_v1_traces") or [])
            for tr in sied_traces:
                lbl = str(tr.get("ground_truth_label") or "unknown").lower()
                is_pos = lbl in ("attack", "malicious", "positive")
                matched = tr.get("status") == "MATCH"
                if is_pos and matched:
                    tp += 1
                elif is_pos and not matched:
                    fn += 1
                elif (not is_pos) and matched:
                    fp += 1
                else:
                    tn += 1
            recall = tp / (tp + fn) if (tp + fn) else 0.0
            precision = tp / (tp + fp) if (tp + fp) else 0.0
            fpr = fp / (fp + tn) if (fp + tn) else 0.0
            bm = rep.get("benign_robustness_metrics") or {}
            benign_fp = int(bm.get("fp", 0))
            benign_total = int(bm.get("total_events", 0))
        else:
            # Score every SIED event for this case_id as NON_MATCH
            for ge in gt_events_by_case.get(case_id, []):
                lbl = str(ge.get("final_label") or "unknown").lower()
                if lbl in ("attack", "malicious", "positive"):
                    fn += 1
                else:
                    tn += 1
                sied_traces.append(
                    {
                        "event_id": ge["event_uid"],
                        "ground_truth_label": lbl,
                        "status": "NON_MATCH",
                        "matched_branches": [],
                    }
                )

        trace_by_uid = {t["event_id"]: t for t in sied_traces}
        for ge in gt_events_by_case.get(case_id, []):
            uid = ge["event_uid"]
            tr = trace_by_uid.get(uid, {})
            lbl = str(ge.get("final_label") or "unknown").lower()
            pred_match = tr.get("status") == "MATCH"
            is_pos = lbl in ("attack", "malicious", "positive")
            outcome = (
                "TP" if (is_pos and pred_match)
                else "FN" if (is_pos and not pred_match)
                else "FP" if ((not is_pos) and pred_match)
                else "TN"
            )
            ledger_rows.append(
                {
                    "config": det_cfg,
                    "source_e2_config": r["src_cfg"],
                    "case_id": case_id,
                    "event_uid": uid,
                    "final_label": lbl,
                    "final_variant_kind": str(ge.get("final_variant_kind") or ""),
                    "compiled_sigma": ev.get("overall_status") == "SUCCEEDED",
                    "predicted_match": pred_match,
                    "outcome": outcome,
                }
            )

        # KG attribution on selected predicates
        alias_to_cid = cell["alias_maps"].get("candidate_alias_to_id") or {}
        cand_by_id = {h.candidate_id: h for h in cell["gb"].behavioral_hypotheses}
        ref_origin_by_id = {
            str(ref.get("evidence_id") or ""): str(ref.get("retrieval_origin") or "")
            for ref in (cell["fus"].get("reference_guidance") or [])
        }
        attr_class_by_pred_id = {
            str(a.get("canonical_predicate_identity") or ""): str(a.get("attribution_class") or "")
            for a in (cell.get("attrs") or [])
        }

        counts = {"FLAT_ONLY": 0, "BOTH": 0, "GRAPH_ONLY": 0, "OBSERVED_ONLY": 0}
        selected_summary_parts: List[str] = []
        for al in dec_obj.selected_aliases:
            cid = alias_to_cid.get(al, "")
            h = cand_by_id.get(cid)
            if h:
                bkt = _pred_origin_bucket(h, ref_origin_by_id, attr_class_by_pred_id)
                counts[bkt] = counts.get(bkt, 0) + 1
                selected_summary_parts.append(f"{al}:{h.field}:{h.operator}:{h.value}[{bkt}]")

        kg_rows.append(
            {
                "config": det_cfg,
                "source_e2_config": r["src_cfg"],
                "case_id": case_id,
                "overall_status": ev["overall_status"],
                "selected_predicate_count": len(dec_obj.selected_aliases),
                "FLAT_ONLY": counts["FLAT_ONLY"],
                "BOTH": counts["BOTH"],
                "GRAPH_ONLY": counts["GRAPH_ONLY"],
                "OBSERVED_ONLY": counts["OBSERVED_ONLY"],
            }
        )

        beh_align, det_scope, align_note = _compute_alignment_labels(
            cell_res=r,
            ev=ev,
            sel_dec=dec_obj,
            tp=tp,
            fp=fp,
            fn=fn,
            benign_fp=benign_fp,
            case_role=case_role,
        )
        align_rows.append(
            {
                "config": det_cfg,
                "case_id": case_id,
                "ticket_title": ticket.get("title", ""),
                "logsource_category": ticket.get("logsource_category", ""),
                "overall_status": ev["overall_status"],
                "abstained": bool(ev.get("abstained")),
                "selected_predicates_summary": " | ".join(selected_summary_parts),
                "behavioral_alignment": beh_align,
                "detection_scope": det_scope,
                "researcher_review_status": "PENDING_RESEARCHER_REVIEW",
                "audit_notes": align_note,
            }
        )

        beh_ver = ev.get("behavioral_verification") or {}
        cell_rows.append(
            {
                "config": det_cfg,
                "source_e2_config": r["src_cfg"],
                "case_id": case_id,
                "case_role": case_role,
                "logsource_category": ticket.get("logsource_category", ""),
                "abstained": bool(ev.get("abstained")),
                "overall_status": ev["overall_status"],
                "terminal_outcome": ev.get("terminal_outcome", ""),
                "c0_accepted": bool(ev.get("c0_accepted")),
                "behavioral_accepted": bool(beh_ver.get("behavioral_accepted")),
                "compiled_sigma": ev.get("overall_status") == "SUCCEEDED",
                "pysigma_valid": ev.get("overall_status") == "SUCCEEDED",
                "predicate_count": len(dec_obj.selected_aliases),
                "dnf_branch_count": r["dnf_count"],
                "reduced_scope_explicit": bool(dec_obj.reduced_scope_explicit),
                "deterministic_selection_latency_s": r["sel"]["deterministic_selection_latency_s"],
                "end_to_end_latency_s": r["e2e_lat"],
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "recall": round(recall, 4),
                "precision": round(precision, 4),
                "fpr": round(fpr, 4),
                "exact_repeat_recall": exact_rep,
                "unseen_variant_recall": unseen_var,
                "benign_fp": benign_fp,
                "benign_total": benign_total,
                "frozen_decision_sha256": r["dec_sha"],
                "frozen_yaml_sha256": r["yaml_sha"],
            }
        )

    assert len(cell_rows) == 32, f"Expected 32 cell rows, got {len(cell_rows)}"
    assert len(ledger_rows) == 114, f"Expected 114 ledger rows, got {len(ledger_rows)}"

    def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
        if not rows:
            return
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    _write_csv(OUT_DIR / "TASK04A_32_CELL_RESULTS.csv", cell_rows)
    _write_csv(OUT_DIR / "TASK04A_114_EVENT_LEDGER.csv", ledger_rows)
    _write_csv(OUT_DIR / "TASK04A_KG_ATTRIBUTION.csv", kg_rows)
    _write_csv(OUT_DIR / "TASK04A_SEMANTIC_ALIGNMENT_AUDIT.csv", align_rows)

    # Compute summary metrics
    def _agg(sub_cells: List[Dict[str, Any]], sub_ledger: List[Dict[str, Any]]) -> Dict[str, Any]:
        tp = sum(1 for x in sub_ledger if x["outcome"] == "TP")
        fp = sum(1 for x in sub_ledger if x["outcome"] == "FP")
        tn = sum(1 for x in sub_ledger if x["outcome"] == "TN")
        fn = sum(1 for x in sub_ledger if x["outcome"] == "FN")
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        sel_lats = [c["deterministic_selection_latency_s"] for c in sub_cells]
        e2e_lats = [c["end_to_end_latency_s"] for c in sub_cells]
        return {
            "cells": len(sub_cells),
            "compiled_sigma": sum(1 for c in sub_cells if c["compiled_sigma"]),
            "abstained": sum(1 for c in sub_cells if c["abstained"]),
            "behavioral_rejected": sum(1 for c in sub_cells if c["overall_status"] == "BEHAVIORAL_VERIFICATION_REJECTED"),
            "sied_events": len(sub_ledger),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "recall": round(rec, 4),
            "precision": round(prec, 4),
            "fpr": round(fpr, 4),
            "f1": round(f1, 4),
            "benign_fp": sum(c["benign_fp"] for c in sub_cells),
            "benign_total": sum(c["benign_total"] for c in sub_cells),
            "mean_deterministic_selection_latency_s": round(sum(sel_lats) / len(sel_lats), 6) if sel_lats else 0.0,
            "mean_end_to_end_latency_s": round(sum(e2e_lats) / len(e2e_lats), 6) if e2e_lats else 0.0,
        }

    eval_metrics = {
        "task": "TASK04A",
        "version": TASK04A_VERSION,
        "additional_llm_inference_executed": 0,
        "overall_32_cells": _agg(cell_rows, ledger_rows),
        "by_config": {
            cfg: _agg(
                [c for c in cell_rows if c["config"] == cfg],
                [l for l in ledger_rows if l["config"] == cfg],
            )
            for cfg in ("D-A", "D-G")
        },
        "positive_30_cells": _agg(
            [c for c in cell_rows if not c["case_id"].startswith("syn_08")],
            [l for l in ledger_rows if not l["case_id"].startswith("syn_08")],
        ),
        "negative_control_syn_08": {
            c["config"]: {"case_id": c["case_id"], "abstained": c["abstained"], "overall_status": c["overall_status"], "fp": c["fp"]}
            for c in cell_rows
            if c["case_id"].startswith("syn_08")
        },
        "kg_attribution_totals": {
            cfg: {
                k: sum(r[k] for r in kg_rows if r["config"] == cfg)
                for k in ("selected_predicate_count", "FLAT_ONLY", "BOTH", "GRAPH_ONLY", "OBSERVED_ONLY")
            }
            for cfg in ("D-A", "D-G")
        },
    }
    (OUT_DIR / "TASK04A_EVALUATION_METRICS.json").write_text(
        json.dumps(eval_metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(eval_metrics, indent=2))


if __name__ == "__main__":
    main()
