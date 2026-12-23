"""Task 03E Offline Acceptance Evaluation Across All 48 Cells (Zero LLM Calls)."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from backend.services.task03e_recovery import (
    TASK03E_VERSION,
    build_canonical_candidate_registry,
    build_task03e_candidates,
    evaluate_task03e_feasibility,
)
from scripts.run_task03_experiment import (
    GATE5_FREEZE_SHA256,
    RUNTIME_CONFIG,
    SYSTEM_PROMPT,
    _sha256_bytes,
    _sha256_file,
    build_ollama_chat_payload,
    build_task03_response_schema,
    build_task03_user_prompt,
)
from scripts.run_task03c_full_benchmark import (
    ALL_16_CASES,
    BENCH_DIR,
    CONFIGS,
    _build_all_48_contexts,
    _check_context_budget_nonfatal,
    _collect_all_hashes,
)

ROOT = Path(r"c:\CT502H\thesis-cti")
REC_DIR = ROOT / "docs/research_refinement/task03e_recovery"


def main() -> None:
    REC_DIR.mkdir(parents=True, exist_ok=True)
    orig_manifest = json.loads((BENCH_DIR / "TASK03C_EXECUTION_MANIFEST.json").read_text(encoding="utf-8"))
    orig_by_key = {f"{c['case_id']}__{c['config']}": c for c in orig_manifest["cells"]}

    contexts = _build_all_48_contexts()
    matrix_rows: List[Dict[str, Any]] = []
    manifest_cells: List[Dict[str, Any]] = []
    seen_req: Dict[str, str] = {}
    new_req_count = 0

    for ctx in contexts:
        cid, cfg = ctx["case_id"], ctx["config"]
        key = f"{cid}__{cfg}"
        orig_c = orig_by_key[key]
        ticket = ctx["ticket"]
        fus = ctx["fus"]

        gb_3e = build_task03e_candidates(
            logsource_category=ticket["logsource_category"],
            detection_objective=ticket["description"],
            observed_records=fus["observed_facts"],
            reference_records=fus["reference_guidance"],
        )
        reg_3e = build_canonical_candidate_registry(gsel_bundle=gb_3e, reference_records=fus["reference_guidance"])
        feas_3e = evaluate_task03e_feasibility(ticket=ticket, gsel_bundle=gb_3e, canonical_registry=reg_3e)

        # Build canonical alias maps over deduplicated canonical candidates for next-benchmark draft
        canon_sorted = sorted(
            reg_3e["canonical_candidates"],
            key=lambda c: (c["observed_source_ref"], c["field"], c["operator"], c["value"], c["canonical_candidate_id"]),
        )
        c_aliases = [f"C{i:02d}" for i in range(1, len(canon_sorted) + 1)]
        g_refs = [r for r in fus["reference_guidance"] if r.get("retrieval_origin") == "GRAPH_DISCOVERED"]
        g_aliases = [f"G{i:02d}" for i in range(1, len(g_refs) + 1)]
        schema_dict = build_task03_response_schema(c_aliases, g_aliases)

        # Construct canonical user prompt using representative candidate IDs
        rep_by_id = {h.candidate_id: h for h in gb_3e.behavioral_hypotheses}
        rep_hyps = [rep_by_id[c["representative_candidate_id"]] for c in canon_sorted]
        gb_for_prompt = gb_3e.model_copy(update={"behavioral_hypotheses": rep_hyps})
        amaps_3e = {
            "candidate_alias_to_id": {f"C{i:02d}": c["representative_candidate_id"] for i, c in enumerate(canon_sorted, 1)},
            "candidate_id_to_alias": {c["representative_candidate_id"]: f"C{i:02d}" for i, c in enumerate(canon_sorted, 1)},
            "graph_alias_to_item": {f"G{i:02d}": {"evidence_id": r["evidence_id"], "record_kind": r["record_kind"]} for i, r in enumerate(g_refs, 1)},
        }
        user_prompt = build_task03_user_prompt(ticket=ticket, s1_out=ctx["s1"], fus=fus, gb=gb_for_prompt, alias_maps=amaps_3e)
        req_payload = build_ollama_chat_payload(user_prompt, schema_dict)
        req_sha = _sha256_bytes((json.dumps(req_payload, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
        budget = _check_context_budget_nonfatal(user_prompt, schema_dict)

        reused_from = seen_req.get(req_sha)
        if reused_from is None:
            seen_req[req_sha] = key
            new_req_count += 1

        reqs_all = sorted({req for c in reg_3e["canonical_candidates"] for req in c["verification_requirements"]})
        graph_cands = [c for c in reg_3e["canonical_candidates"] if c["has_graph_support"]]

        matrix_rows.append({
            "case_id": cid,
            "case_role": ctx["case_role"],
            "config": cfg,
            "logsource_category": ticket["logsource_category"],
            "orig_ref_count": orig_c["total_ref_count"],
            "recovered_ref_count": len(fus["reference_guidance"]),
            "orig_candidate_records": orig_c["candidate_records"],
            "orig_unique_predicates": orig_c["unique_predicates"],
            "recovered_support_records": reg_3e["evidence_support_record_count"],
            "recovered_canonical_candidates": reg_3e["canonical_candidate_count"],
            "recovered_unique_predicates": reg_3e["unique_predicate_count"],
            "recovered_graph_unique_predicates": len(graph_cands),
            "mandatory_constraints": "; ".join(reqs_all),
            "feasibility_class": feas_3e["feasibility_class"],
            "structural_feasible": feas_3e["structural_feasible"],
            "grounding_feasible": feas_3e["grounding_feasible"],
            "objective_compatible": feas_3e["objective_compatible"],
            "complete_c0_feasible": feas_3e["complete_c0_feasible"],
            "search_complete": feas_3e["search_complete"],
            "example_feasible_combo": feas_3e["example_feasible_combo"],
            "remaining_blocker": feas_3e["blocker"] or "NONE",
            "supporting_provenance_refs": "; ".join(sorted({rid for c in reg_3e["canonical_candidates"] for rid in c["supporting_reference_ids"]}))[:220],
        })

        manifest_cells.append({
            "case_id": cid,
            "case_role": ctx["case_role"],
            "config": cfg,
            "request_payload_sha256": req_sha,
            "reuses_identical_input_from": reused_from,
            "canonical_candidates": reg_3e["canonical_candidate_count"],
            "unique_predicates": reg_3e["unique_predicate_count"],
            "feasibility_class": feas_3e["feasibility_class"],
            "budget": budget,
        })

    with (REC_DIR / "TASK03E_OFFLINE_FEASIBILITY_MATRIX.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(matrix_rows[0].keys()))
        w.writeheader()
        w.writerows(matrix_rows)

    draft_manifest = {
        "task": "TASK03E_NEXT_BENCHMARK_MANIFEST_DRAFT",
        "methodology_version": TASK03E_VERSION,
        "status": "DRAFT_AWAITING_RESEARCHER_REVIEW",
        "llm_inference_executed": 0,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "runtime_config": RUNTIME_CONFIG,
        "total_cells": len(manifest_cells),
        "unique_live_requests_required": new_req_count,
        "deduplicated_cells": len(manifest_cells) - new_req_count,
        "gate5_freeze_sha256": GATE5_FREEZE_SHA256,
        "input_hashes": _collect_all_hashes(),
        "task03e_module_sha256": _sha256_file(ROOT / "backend/services/task03e_recovery.py"),
        "cells": manifest_cells,
    }
    (REC_DIR / "TASK03E_NEXT_BENCHMARK_MANIFEST_DRAFT.json").write_bytes((json.dumps(draft_manifest, indent=2) + "\n").encode("utf-8"))

    # Print per-config feasibility summary
    for cfg in CONFIGS:
        pos = [r for r in matrix_rows if r["config"] == cfg and r["case_role"] == "POSITIVE_CASE"]
        c0_ok = sum(1 for r in pos if r["complete_c0_feasible"])
        struct_ok = sum(1 for r in pos if r["structural_feasible"])
        print(f"{cfg}: struct_feasible={struct_ok}/15, complete_c0_feasible={c0_ok}/15 ({100*c0_ok/15:.2f}%)")
    print("UNIQUE_REQUESTS_DRAFT:", new_req_count)


if __name__ == "__main__":
    main()
