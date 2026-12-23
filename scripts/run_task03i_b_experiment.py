"""Task 03I-B 48-Cell Offline Comparative Experiment (Frozen Task 03I-A vs Task 03I-B Extraction).

Zero LLM inference. Preserves all frozen Task 03C, Task 03G, Task 03H-C, and Task 03I-A artifacts.
"""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from backend.services.task03e_recovery import build_canonical_candidate_registry
from backend.services.task03g_evaluator import evaluate_task03g_feasibility
from backend.services.task03i_b_extraction import build_task03i_b_candidates
from backend.services.task03i_behavioral_coverage import extract_behavioral_requirements
from backend.services.task03i_constraint_closure import analyze_constraint_closure
from scripts.run_task03_experiment import BAL_GT_PATH, BENIGN_EVENTS_PATH, _sha256_file
from scripts.run_task03c_full_benchmark import CONFIGS
from scripts.run_task03g_improved_benchmark import build_all_48_task03g_cells

ROOT = Path(r"c:\CT502H\thesis-cti")
OUT_DIR = ROOT / "docs/research_refinement/task03i_b_candidate_recovery"
TASK03G_MANIFEST_PATH = ROOT / "docs/research_refinement/task03g_gate1_closure/TASK03G_FINAL_EXECUTION_MANIFEST.json"
TASK03HC_MANIFEST_PATH = ROOT / "docs/research_refinement/task03h_c_release/TASK03H_REVISION_EXECUTION_MANIFEST.json"
TASK03E_PATH = ROOT / "backend/services/task03e_recovery.py"


def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cells_before = build_all_48_task03g_cells()

    delta_rows: List[Dict[str, Any]] = []
    lineage_entries: List[Dict[str, Any]] = []
    feas_rows: List[Dict[str, Any]] = []
    req_rows: List[Dict[str, Any]] = []

    for c in cells_before:
        cid, cfg = c["case_id"], c["config"]
        ticket = c["ticket"]
        fus = c["fus"]
        gb_old = c["gb"]
        reg_old = c["reg"]

        gb_new = build_task03i_b_candidates(
            logsource_category=ticket["logsource_category"],
            detection_objective=ticket["description"],
            observed_records=fus["observed_facts"],
            reference_records=fus["reference_guidance"],
        )
        reg_new = build_canonical_candidate_registry(gsel_bundle=gb_new, reference_records=fus["reference_guidance"])

        old_preds = {f"{cc['field']}:{cc['operator']}:{cc['value'].lower()}" for cc in reg_old["canonical_candidates"]}
        new_preds = {f"{cc['field']}:{cc['operator']}:{cc['value'].lower()}" for cc in reg_new["canonical_candidates"]}
        added = sorted(new_preds - old_preds)
        removed = sorted(old_preds - new_preds)

        delta_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "candidates_before": reg_old["canonical_candidate_count"],
            "candidates_after": reg_new["canonical_candidate_count"],
            "unique_predicates_before": reg_old["unique_predicate_count"],
            "unique_predicates_after": reg_new["unique_predicate_count"],
            "added_predicates": "; ".join(added) or "NONE",
            "removed_predicates": "; ".join(removed) or "NONE",
        })

        if added:
            added_cands = [
                {
                    "predicate": f"{h.field}:{h.operator}:{h.value}",
                    "observed_source_ref": h.observed_source_ref,
                    "observed_source_span": h.observed_source_span,
                    "reference_knowledge_id": h.reference_knowledge_id,
                    "support_strength": h.support_strength,
                    "verification_requirements": h.verification_requirements,
                }
                for h in gb_new.behavioral_hypotheses
                if f"{h.field}:{h.operator}:{h.value.lower()}" in added
            ]
            lineage_entries.append({"case_id": cid, "config": cfg, "added_candidates": added_cands})

        # Evaluate feasibility & constraint closure on Task 03I-B registry
        feas_new = evaluate_task03g_feasibility(ticket=ticket, fus=fus, gsel_bundle=gb_new, canonical_registry=reg_new)
        alias_map_new = {"candidate_id_to_alias": {h.candidate_id: f"C{i+1:02d}" for i, h in enumerate(gb_new.behavioral_hypotheses)}}
        closure_new = analyze_constraint_closure(ticket=ticket, gsel_bundle=gb_new, alias_maps=alias_map_new)

        req_old = extract_behavioral_requirements(ticket=ticket, fus=fus, gsel_bundle=gb_old)
        req_new = extract_behavioral_requirements(ticket=ticket, fus=fus, gsel_bundle=gb_new)

        feas_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "feasibility_class": feas_new["feasibility_class"],
            "structural_feasibility": closure_new["structural_feasibility"],
            "requirement_closure": closure_new["requirement_closure"],
            "complete_c0_feasibility": closure_new["complete_c0_feasibility"],
            "downstream_compilation_eligible": feas_new["downstream_compilation_eligible"],
            "full_path_eligible": feas_new["full_path_eligible"],
            "joint_core_requirements_supported_before": req_old["all_core_requirements_candidate_supported"],
            "joint_core_requirements_supported_after": req_new["all_core_requirements_candidate_supported"],
            "unresolved_requirements_after": req_new["unresolved_count"],
            "semantic_sufficiency": "NOT_ESTABLISHED_BY_FEASIBILITY",
            "blocker": feas_new.get("blocker") or "NONE",
        })

        req_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "resolved_before": req_old["resolved_count"],
            "unresolved_before": req_old["unresolved_count"],
            "resolved_after": req_new["resolved_count"],
            "unresolved_after": req_new["unresolved_count"],
            "all_core_supported_before": req_old["all_core_requirements_candidate_supported"],
            "all_core_supported_after": req_new["all_core_requirements_candidate_supported"],
            "remaining_unresolved_tokens": "; ".join(
                r["token"] for r in req_new["requirements"] if r["uncertainty_status"] != "RESOLVED"
            ) or "NONE",
        })

    _write_csv(OUT_DIR / "TASK03I_B_CANDIDATE_DELTA.csv", delta_rows, list(delta_rows[0].keys()))
    _write_csv(OUT_DIR / "TASK03I_B_OFFLINE_FEASIBILITY_MATRIX.csv", feas_rows, list(feas_rows[0].keys()))
    _write_csv(OUT_DIR / "TASK03I_B_REQUIREMENT_COVERAGE_MATRIX.csv", req_rows, list(req_rows[0].keys()))
    (OUT_DIR / "TASK03I_B_EVIDENCE_LINEAGE.json").write_text(
        json.dumps({"task": "TASK03I_B_EVIDENCE_LINEAGE", "entries": lineage_entries}, indent=2) + "\n",
        encoding="utf-8",
    )

    integrity = {
        "task": "TASK03I_B_FROZEN_INTEGRITY_REPORT",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "additional_llm_inference_executed": 0,
        "task03e_recovery_sha256": _sha256_file(TASK03E_PATH),
        "task03g_manifest_sha256": _sha256_file(TASK03G_MANIFEST_PATH),
        "task03hc_manifest_sha256": _sha256_file(TASK03HC_MANIFEST_PATH),
        "bal_gt_sha256": _sha256_file(BAL_GT_PATH),
        "benign_events_sha256": _sha256_file(BENIGN_EVENTS_PATH),
    }
    (OUT_DIR / "TASK03I_B_FROZEN_INTEGRITY_REPORT.json").write_text(json.dumps(integrity, indent=2) + "\n", encoding="utf-8")

    for cfg in CONFIGS:
        sub = [r for r in feas_rows if r["config"] == cfg and r["case_role"] == "POSITIVE_CASE"]
        c0_cnt = sum(1 for r in sub if r["complete_c0_feasibility"])
        ds_cnt = sum(1 for r in sub if r["downstream_compilation_eligible"])
        fp_cnt = sum(1 for r in sub if r["full_path_eligible"])
        req_b_cnt = sum(1 for r in sub if r["joint_core_requirements_supported_before"])
        req_a_cnt = sum(1 for r in sub if r["joint_core_requirements_supported_after"])
        ctrl = [r for r in feas_rows if r["config"] == cfg and r["case_role"] == "CONTROL_CASE"][0]
        print(f"{cfg}: c0={c0_cnt}/15 ds={ds_cnt}/15 full_path={fp_cnt}/15 core_req={req_b_cnt}->{req_a_cnt}/15 ctrl={ctrl['feasibility_class']}")


if __name__ == "__main__":
    main()
