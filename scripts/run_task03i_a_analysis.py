"""Task 03I-A Offline Analysis: P15-R, P16-R, P17-R, P18 Trace, and P19 Accounting.

Zero LLM inference. Zero modifications to frozen Task 03G / Task 03H-C artifacts.
"""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from backend.services.task03i_behavioral_coverage import (
    evaluate_spec_branch_coverage,
    extract_behavioral_requirements,
)
from backend.services.task03i_constraint_closure import analyze_constraint_closure
from scripts.run_task03_experiment import BAL_GT_PATH, BENIGN_EVENTS_PATH, _sha256_file
from scripts.run_task03c_full_benchmark import CONFIGS, CONTROL_CASES
from scripts.run_task03h_revision_benchmark import (
    FROZEN_TASK03G_MANIFEST_SHA256,
    TASK03G_MANIFEST_PATH,
    build_all_48_task03h_plan,
)

ROOT = Path(r"c:\CT502H\thesis-cti")
OUT_DIR = ROOT / "docs/research_refinement/task03i_a_behavioral_coverage"
TASK03H_C_MANIFEST_PATH = ROOT / "docs/research_refinement/task03h_c_release/TASK03H_REVISION_EXECUTION_MANIFEST.json"
FROZEN_TASK03H_C_MANIFEST_SHA256 = "0ab1cf1e54923ef200153a0164b784d162475fd4b68ed33067ae36db8b55375f"
RUN_3HC_DIR = ROOT / "docs/research_refinement/task03h_runs/0ab1cf1e5492"
TASK03C_AGG_PATH = ROOT / "docs/research_refinement/task03_full_benchmark/TASK03C_AGGREGATE_METRICS.csv"


def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def _classify_p18_gap(
    *,
    in_obs: bool,
    in_flat_or_graph: bool,
    in_typed: bool,
    in_canon: bool,
    in_sel: bool,
    in_comp: bool,
    ls_cat: str,
) -> str:
    if in_comp:
        return "COVERED_IN_COMPILED_RULE"
    if ls_cat == "dns_query" and not in_canon:
        return "UNSUPPORTED_TELEMETRY_SEMANTICS"
    if not in_obs:
        return "ABSENT_FROM_GENERATION_EVIDENCE"
    if not in_flat_or_graph:
        return "RETRIEVAL_REFERENCE_GAP"
    if not in_typed:
        return "CANDIDATE_EXTRACTION_GAP"
    if not in_canon:
        return "REGISTRY_ADMISSION_REJECTION"
    if not in_sel:
        return "MODEL_SELECTION_OMISSION"
    if not in_comp:
        return "COMPILATION_SCOPE_LOSS"
    return "UNRESOLVED"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    m3hc_sha = _sha256_file(TASK03H_C_MANIFEST_PATH)
    if m3hc_sha != FROZEN_TASK03H_C_MANIFEST_SHA256:
        raise RuntimeError(f"Task 03H-C manifest mismatch: {m3hc_sha}")

    plan = build_all_48_task03h_plan()

    closure_reports: List[Dict[str, Any]] = []
    req_matrix_entries: List[Dict[str, Any]] = []
    trace_rows: List[Dict[str, Any]] = []
    branch_rows: List[Dict[str, Any]] = []
    feas_rows: List[Dict[str, Any]] = []
    worksheet_rows: List[Dict[str, Any]] = []
    m3_review_rows: List[Dict[str, Any]] = []

    for pc in plan["plan_cells"]:
        cid, cfg = pc["case_id"], pc["config"]
        key = f"{cid}__{cfg}"
        c_obj = pc["cell"]
        ck = json.loads((RUN_3HC_DIR / "checkpoints" / f"{key}.json").read_text(encoding="utf-8"))
        res = ck["result"]
        st = res.get("overall_status")
        spec = res.get("final_spec_dict")

        # P15-R Constraint Closure
        cl_rep = analyze_constraint_closure(
            ticket=c_obj["ticket"],
            gsel_bundle=c_obj["gb"],
            alias_maps=c_obj["alias_maps"],
        )
        closure_reports.append({"config": cfg, **cl_rep})

        # P16-R Behavioral Requirements
        req_b = extract_behavioral_requirements(
            ticket=c_obj["ticket"],
            fus=c_obj["fus"],
            gsel_bundle=c_obj["gb"],
        )
        req_matrix_entries.append({"config": cfg, **req_b})

        # Branch coverage for compiled rules
        br_cov = evaluate_spec_branch_coverage(req_bundle=req_b, spec_dict=spec) if (st == "SUCCEEDED" and spec) else None
        if br_cov:
            for b in br_cov["branches"]:
                branch_rows.append({
                    "case_id": cid,
                    "config": cfg,
                    "branch_index": b["branch_index"],
                    "predicates": "; ".join(b["predicates"]),
                    "covered_requirements": "; ".join(b["covered_requirements"]),
                    "missing_resolved_requirements": "; ".join(b["missing_resolved_requirements"]),
                    "unresolved_requirements": "; ".join(b["unresolved_requirements"]),
                    "all_resolved_covered": b["all_resolved_requirements_covered"],
                    "all_including_unresolved_covered": b["all_requirements_covered_including_unresolved"],
                })

        # Offline Feasibility Matrix (all 48 cells)
        feas_rows.append({
            "case_id": cid,
            "case_role": pc["case_role"],
            "config": cfg,
            "local_role_availability": cl_rep["local_role_availability"],
            "candidate_compatibility": cl_rep["candidate_compatibility"],
            "requirement_closure": cl_rep["requirement_closure"],
            "structural_feasibility": cl_rep["structural_feasibility"],
            "complete_c0_feasibility": cl_rep["complete_c0_feasibility"],
            "resolved_requirements_count": req_b["resolved_count"],
            "unresolved_requirements_count": req_b["unresolved_count"],
            "all_core_requirements_candidate_supported": req_b["all_core_requirements_candidate_supported"],
            "task03hc_empirical_status": st,
        })

        # P18 Evidence-to-Candidate Trace (positive cases)
        if pc["case_role"] == "POSITIVE_CASE":
            flat_refs = [r for r in c_obj["fus"]["reference_guidance"] if r.get("retrieval_origin") != "GRAPH_DISCOVERED"]
            graph_refs = [r for r in c_obj["fus"]["reference_guidance"] if r.get("retrieval_origin") == "GRAPH_DISCOVERED"]
            flat_blob = " ".join(str(r.get("canonical_text") or "").lower() for r in flat_refs)
            graph_blob = " ".join(str(r.get("canonical_text") or "").lower() for r in graph_refs)
            typed_hyps = c_obj["gb"].behavioral_hypotheses
            canon_cands = c_obj["reg"]["canonical_candidates"]
            sel_preds = res.get("selected_predicates") or []
            comp_preds = (spec or {}).get("selection_conditions") or []

            for r in req_b["requirements"]:
                if r["dimension"] == "LOGSOURCE_SEMANTICS":
                    continue
                tl = str(r["token"] or "").lower().strip("\\")
                in_obs = r["observed_evidence_id"] is not None
                in_flat = tl in flat_blob
                in_graph = tl in graph_blob
                in_typed = any(tl in h.value.lower() for h in typed_hyps)
                in_canon = any(tl in cc["value"].lower() for cc in canon_cands)
                in_sel = any(tl in str(p.get("value") or "").lower() for p in sel_preds)
                in_comp = any(tl in str(p.get("value") or "").lower() for p in comp_preds)
                gap_cls = _classify_p18_gap(
                    in_obs=in_obs,
                    in_flat_or_graph=(in_flat or in_graph),
                    in_typed=in_typed,
                    in_canon=in_canon,
                    in_sel=in_sel,
                    in_comp=in_comp,
                    ls_cat=c_obj["ticket"]["logsource_category"],
                )
                trace_rows.append({
                    "case_id": cid,
                    "config": cfg,
                    "requirement_id": r["requirement_id"],
                    "dimension": r["dimension"],
                    "token": r["token"],
                    "in_description": True,
                    "observed_evidence_id": r["observed_evidence_id"] or "NONE",
                    "in_normalized_telemetry": in_obs,
                    "in_flat_refs": in_flat,
                    "in_graph_refs": in_graph,
                    "in_typed_candidates": in_typed,
                    "in_canonical_registry": in_canon,
                    "in_llm_selection": in_sel,
                    "in_compiled_spec": in_comp,
                    "gap_classification": gap_cls,
                    "evidence_limitation": r["evidence_limitations"] or "NONE",
                })

        # Semantic Researcher Worksheet (36 compiled rules) & M3 15-case Review
        if pc["case_role"] == "POSITIVE_CASE" and st == "SUCCEEDED" and spec:
            obs_summary = "; ".join(
                f"{o['evidence_id']}:{json.dumps(o.get('normalized_fields') or {}, ensure_ascii=False)[:120]}"
                for o in c_obj["fus"]["observed_facts"]
            )
            preds_str = "; ".join(f"{s['field']} {s['operator']} {s['value']}" for s in spec["selection_conditions"])
            ev_spans = "; ".join(
                f"{s['selection_id']}->{s.get('evidence_ids')}" for s in spec["selection_conditions"]
            )
            prelim_finding = (
                "ALL_EXTRACTED_REQUIREMENTS_COVERED"
                if (br_cov and br_cov["all_branches_cover_all_resolved"] and req_b["unresolved_count"] == 0)
                else f"PARTIAL_OR_UNRESOLVED_REQUIREMENTS(unresolved={req_b['unresolved_count']})"
            )
            wrow = {
                "case_id": cid,
                "config": cfg,
                "source_category": ck["source_category"],
                "original_incident_objective": c_obj["ticket"]["description"],
                "authorized_generation_observations": obs_summary,
                "generated_objective": res.get("generated_objective") or "",
                "final_sigma_yaml": (res.get("sigma_yaml") or "").replace("\n", "\\n"),
                "final_predicate_identities": preds_str,
                "parsed_dnf_branches": json.dumps([b["selection_ids"] for b in (br_cov["branches"] if br_cov else [])]),
                "behavioral_requirement_coverage": json.dumps(br_cov["branches"] if br_cov else []),
                "evidence_spans_and_provenance": ev_spans,
                "explicit_limitations": f"unresolved_reqs={req_b['unresolved_count']}; c0_accepted={res.get('c0_accepted')}",
                "preliminary_machine_findings": prelim_finding,
                "researcher_semantic_acceptance": "PENDING_RESEARCHER_REVIEW",
            }
            worksheet_rows.append(wrow)

        if pc["case_role"] == "POSITIVE_CASE" and cfg == "M3":
            m3_review_rows.append({
                "case_id": cid,
                "overall_status": st,
                "source_category": ck["source_category"],
                "requirement_closure": cl_rep["requirement_closure"],
                "complete_c0_feasibility": cl_rep["complete_c0_feasibility"],
                "all_core_requirements_candidate_supported": req_b["all_core_requirements_candidate_supported"],
                "unresolved_requirements_count": req_b["unresolved_count"],
                "compiled_predicates": "; ".join(f"{s['field']} {s['operator']} {s['value']}" for s in (spec or {}).get("selection_conditions", [])) if spec else "NO_COMPILED_RULE",
                "preliminary_machine_findings": worksheet_rows[-1]["preliminary_machine_findings"] if (st == "SUCCEEDED" and spec) else f"NOT_COMPILED:{st}",
                "researcher_semantic_acceptance": "PENDING_RESEARCHER_REVIEW",
            })

    # P19 Complete Event Ledger (all 57 GT events x 3 configs = 171 rows)
    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    ledger_rows: List[Dict[str, Any]] = []
    for cfg in CONFIGS:
        for c_gt in gt["cases"]:
            cid_gt = c_gt["case_id"]
            key = f"{cid_gt}__{cfg}"
            ck = json.loads((RUN_3HC_DIR / "checkpoints" / f"{key}.json").read_text(encoding="utf-8"))
            res = ck["result"]
            traces = ((res.get("replay") or {}).get("sied_v1_traces")) or []
            tr_by_uid = {str(t["event_id"]): t for t in traces}

            for ev in c_gt["events"]:
                uid = str(ev["event_uid"])
                lbl = str(ev.get("final_label") or "UNKNOWN").upper()
                vk = str(ev.get("final_variant_kind") or "")
                tr = tr_by_uid.get(uid)
                if res.get("overall_status") != "SUCCEEDED" or not tr:
                    ev_cat = "NO_RULE_AVAILABLE"
                    ev_st = res.get("overall_status")
                else:
                    r_st = str(tr.get("status") or "UNKNOWN").upper()
                    ev_st = r_st
                    if r_st in ("SKIPPED", "INDETERMINATE", "ERROR"):
                        ev_cat = r_st
                    elif lbl == "UNKNOWN":
                        ev_cat = "UNKNOWN_LABEL"
                    else:
                        ev_cat = "EVALUATED"
                ledger_rows.append({
                    "config": cfg,
                    "case_id": cid_gt,
                    "case_role": "CONTROL_CASE" if cid_gt in CONTROL_CASES else "POSITIVE_CASE",
                    "event_uid": uid,
                    "ground_truth_label": lbl,
                    "variant_kind": vk,
                    "ledger_category": ev_cat,
                    "replay_status": ev_st,
                })

    # P19 KG Attribution Reconciliation
    kg_rows: List[Dict[str, Any]] = []
    for cfg in CONFIGS:
        cfg_pcs = [pc for pc in plan["plan_cells"] if pc["config"] == cfg and pc["case_role"] == "POSITIVE_CASE"]
        graph_refs_avail = sum(
            sum(1 for r in pc["cell"]["fus"]["reference_guidance"] if r.get("retrieval_origin") == "GRAPH_DISCOVERED")
            for pc in cfg_pcs
        )
        flat_only_cnt = sum(1 for pc in cfg_pcs for a in pc["cell"]["attrs"] if a["attribution_class"] == "FLAT_ONLY")
        both_cnt = sum(1 for pc in cfg_pcs for a in pc["cell"]["attrs"] if a["attribution_class"] == "BOTH")
        graph_only_cnt = sum(1 for pc in cfg_pcs for a in pc["cell"]["attrs"] if a["attribution_class"] == "GRAPH_ONLY")
        rep_graph_orig = sum(1 for pc in cfg_pcs for cc in pc["cell"]["reg"]["canonical_candidates"] if cc.get("has_graph_support"))

        kg_cited = 0
        sel_graph = 0
        ver_graph = 0
        comp_graph = 0
        for pc in cfg_pcs:
            ck = json.loads((RUN_3HC_DIR / "checkpoints" / f"{pc['case_id']}__{cfg}.json").read_text(encoding="utf-8"))
            res = ck["result"]
            kg_cited += len(res.get("llm_cited_graph_evidence_ids") or [])
            gp = res.get("graph_provenance") or {}
            sel_graph += int(gp.get("graph_supported_selected_count", 0))
            if res.get("c0_accepted"):
                ver_graph += int(gp.get("graph_supported_selected_count", 0))
            comp_graph += int(gp.get("graph_supported_compiled_count", 0))

        kg_rows.append({
            "config": cfg,
            "graph_reference_availability": graph_refs_avail,
            "graph_citations": kg_cited,
            "attribution_flat_only": flat_only_cnt,
            "attribution_both": both_cnt,
            "attribution_graph_only": graph_only_cnt,
            "representative_graph_origin_candidates": rep_graph_orig,
            "selected_graph_origin_predicates": sel_graph,
            "verified_graph_origin_predicates": ver_graph,
            "compiled_graph_origin_predicates": comp_graph,
            "graph_exclusive_compiled_predicates": 0,
            "causal_contribution": "NOT_ESTABLISHED",
        })

    # P19 Historical Metrics Correction (Task 03C, 03G, 03H-A, 03H-C)
    with TASK03C_AGG_PATH.open(encoding="utf-8") as f:
        rows_3c = {r["config"]: r for r in csv.DictReader(f)}
    sum_3g = json.loads((ROOT / "docs/research_refinement/task03g_gate2_postrun_finalization/TASK03G_FINALIZED_SUMMARY.json").read_text(encoding="utf-8"))
    sum_3hc = json.loads((RUN_3HC_DIR / "finalized" / "TASK03H_FINALIZED_SUMMARY.json").read_text(encoding="utf-8"))

    hist_rows: List[Dict[str, Any]] = []
    for cfg in CONFIGS:
        # Task 03C actuals
        c3_m = rows_3c[cfg]
        hist_rows.append({
            "stage": "Task 03C",
            "config": cfg,
            "generation_coverage": f"{c3_m['positive_cases_compiled_valid']}/15 ({c3_m['positive_coverage_pct']}%)",
            "cond_precision": c3_m["cond_precision"],
            "cond_recall": c3_m["cond_recall"],
            "cond_f1": c3_m["cond_f1"],
            "cond_fpr": c3_m["cond_fpr"],
            "e2e_pos_recall": c3_m["end_to_end_pos_recall"],
            "unique_live_inferences": c3_m["new_live_requests"],
            "reused_responses": 16 - int(c3_m["new_live_requests"]),
        })
    for a in sum_3g["aggregate"]:
        hist_rows.append({
            "stage": "Task 03G",
            "config": a["config"],
            "generation_coverage": f"{a['positive_cases_compiled_valid']}/15 ({a['positive_coverage_pct']}%)",
            "cond_precision": a["precision"],
            "cond_recall": a["recall"],
            "cond_f1": a["f1_score"],
            "cond_fpr": a["false_positive_rate"],
            "e2e_pos_recall": a["end_to_end_pos_recall"],
            "unique_live_inferences": a["unique_executed_inferences"],
            "reused_responses": a["reused_identical_batch"],
        })
    for a in sum_3hc["aggregate"]:
        hist_rows.append({
            "stage": "Task 03H-C (Combined)",
            "config": a["config"],
            "generation_coverage": f"{a['positive_cases_compiled_valid']}/15 ({a['positive_coverage_pct']}%)",
            "cond_precision": a["precision"],
            "cond_recall": a["recall"],
            "cond_f1": a["f1_score"],
            "cond_fpr": a["false_positive_rate"],
            "e2e_pos_recall": a["end_to_end_pos_recall"],
            "unique_live_inferences": "38 (03G) + 5 (03H-C rev)",
            "reused_responses": 4,
        })

    # Write all outputs
    (OUT_DIR / "TASK03I_A_CONSTRAINT_CLOSURE_REPORT.json").write_text(
        json.dumps({"task": "TASK03I_A_CONSTRAINT_CLOSURE_REPORT", "cells": closure_reports}, indent=2) + "\n",
        encoding="utf-8",
    )
    (OUT_DIR / "TASK03I_A_BEHAVIORAL_REQUIREMENT_MATRIX.json").write_text(
        json.dumps({"task": "TASK03I_A_BEHAVIORAL_REQUIREMENT_MATRIX", "cells": req_matrix_entries}, indent=2) + "\n",
        encoding="utf-8",
    )
    _write_csv(OUT_DIR / "TASK03I_A_EVIDENCE_TO_CANDIDATE_TRACE.csv", trace_rows, list(trace_rows[0].keys()))
    _write_csv(OUT_DIR / "TASK03I_A_BRANCH_COVERAGE_MATRIX.csv", branch_rows, list(branch_rows[0].keys()))
    _write_csv(OUT_DIR / "TASK03I_A_OFFLINE_FEASIBILITY_MATRIX.csv", feas_rows, list(feas_rows[0].keys()))
    _write_csv(OUT_DIR / "TASK03I_A_SEMANTIC_RESEARCHER_WORKSHEET.csv", worksheet_rows, list(worksheet_rows[0].keys()))
    _write_csv(OUT_DIR / "TASK03I_A_M3_RESEARCHER_REVIEW.csv", m3_review_rows, list(m3_review_rows[0].keys()))
    _write_csv(OUT_DIR / "TASK03I_A_COMPLETE_EVENT_LEDGER.csv", ledger_rows, list(ledger_rows[0].keys()))
    _write_csv(OUT_DIR / "TASK03I_A_KG_ATTRIBUTION_RECONCILIATION.csv", kg_rows, list(kg_rows[0].keys()))
    _write_csv(OUT_DIR / "TASK03I_A_HISTORICAL_METRICS_CORRECTION.csv", hist_rows, list(hist_rows[0].keys()))

    integrity = {
        "task": "TASK03I_A_FROZEN_INTEGRITY_REPORT",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "additional_llm_inference_executed": 0,
        "task03g_manifest_sha256": _sha256_file(TASK03G_MANIFEST_PATH),
        "task03h_c_manifest_sha256": m3hc_sha,
        "task03h_c_checkpoints": len(list((RUN_3HC_DIR / "checkpoints").glob("*.json"))),
        "task03h_c_revision_responses": len(list((RUN_3HC_DIR / "responses").glob("*.json"))),
        "bal_gt_sha256": _sha256_file(BAL_GT_PATH),
        "benign_events_sha256": _sha256_file(BENIGN_EVENTS_PATH),
    }
    (OUT_DIR / "TASK03I_A_FROZEN_INTEGRITY_REPORT.json").write_text(json.dumps(integrity, indent=2) + "\n", encoding="utf-8")
    print("TASK03I_A_OK", f"trace={len(trace_rows)}", f"branches={len(branch_rows)}", f"worksheet={len(worksheet_rows)}", f"ledger={len(ledger_rows)}")


if __name__ == "__main__":
    main()
