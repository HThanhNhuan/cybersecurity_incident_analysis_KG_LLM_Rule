"""Task 03F Full 48-Cell Offline Acceptance Evaluation (Zero LLM Calls)."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2, fuse_v2_research
from backend.services.task02_kg_refinement import enrich_st2_task02, retrieve_with_kg_task02
from backend.services.task03e_recovery import build_canonical_candidate_registry, build_task03e_candidates
from backend.services.task03f_recovery import (
    DEFAULT_INTERNAL_POOL_K,
    TASK03F_VERSION,
    build_task03f_selection_payload,
    evaluate_task03f_six_level_feasibility,
    retrieve_flat_utility_reranked_task03f,
)
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.run_task03_experiment import (
    CASES_DIR,
    CAT_PATH,
    GATE5_FREEZE_SHA256,
    GATE5_FREEZE_ZIP,
    KG_DIR,
    OUT_DIR,
    RUNTIME_CONFIG,
    _sha256_bytes,
    _sha256_file,
    build_ollama_chat_payload,
    build_task03_response_schema,
)
from scripts.run_task03c_full_benchmark import (
    ALL_16_CASES,
    BENCH_DIR,
    CONFIGS,
    CONTROL_CASES,
    _check_context_budget_nonfatal,
    _collect_all_hashes,
)

ROOT = Path(r"c:\CT502H\thesis-cti")
ACC_DIR = OUT_DIR / "task03f_acceptance"
SAMPLE_REQ_DIR = ACC_DIR / "sample_requests"


def main() -> None:
    ACC_DIR.mkdir(parents=True, exist_ok=True)
    SAMPLE_REQ_DIR.mkdir(parents=True, exist_ok=True)

    kg_nodes_by_id: Dict[str, Dict[str, Any]] = {}
    for l in (KG_DIR / "runtime_nodes.jsonl").read_text(encoding="utf-8").splitlines():
        if l.strip():
            n = json.loads(l)
            kg_nodes_by_id[n.get("node_id") or n.get("id")] = n

    retriever = SharedDetectionRetrieverV2(CAT_PATH, KG_DIR / "runtime_edges.jsonl")
    t03c_live = {f"{c['case_id']}__{c['config']}": c for c in json.loads((BENCH_DIR / "TASK03C_LIVE_RESULTS.json").read_text(encoding="utf-8"))["cells"]}
    t03e_rows = {f"{r['case_id']}__{r['config']}": r for r in csv.DictReader((OUT_DIR / "task03e_recovery/TASK03E_OFFLINE_FEASIBILITY_MATRIX.csv").open(encoding="utf-8"))}

    utility_rows: List[Dict[str, Any]] = []
    feas_rows: List[Dict[str, Any]] = []
    witnesses_doc: Dict[str, Any] = {}
    manifest_cells: List[Dict[str, Any]] = []
    seen_req: Dict[str, str] = {}
    unique_req_cnt = 0

    for cid in ALL_16_CASES:
        cdir = CASES_DIR / cid
        ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
        gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
        raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])

        s1 = ingest_st1_v2(ticket_id=cid, title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
        s2 = enrich_st2_task02(s1, canonical_entities_path=ROOT / "outputs/canonical_entities.json", kg_nodes_path=KG_DIR / "runtime_nodes.jsonl", kg_edges_path=KG_DIR / "runtime_edges.jsonl")
        q = f"{ticket['title']} {ticket['description']} " + " ".join(
            f"{o.normalized_fields.get('Image', '')} {o.normalized_fields.get('CommandLine', '')} {o.normalized_fields.get('QueryName', '')} {o.normalized_fields.get('TargetObject', '')} {o.normalized_fields.get('TargetFilename', '')}"
            for o in s1.structured_observations
        )

        rr_12 = retrieve_flat_utility_reranked_task03f(retriever=retriever, query_text=q, st1_out=s1, top_k=12, pool_k=DEFAULT_INTERNAL_POOL_K)
        rr_12_ids = {r["evidence_id"] for r in rr_12["retained"]}
        m3_res = retrieve_with_kg_task02(retriever=retriever, query_text=q, st2_t02=s2, kg_nodes_by_id=kg_nodes_by_id, flat_top_k=12, max_kg_expand=4, require_real_dense=True)
        m3_kg_filtered = [r for r in m3_res["kg_discovered"] if r["evidence_id"] not in rr_12_ids]
        k_kg = len(m3_kg_filtered)
        rr_12_plus_k = retrieve_flat_utility_reranked_task03f(retriever=retriever, query_text=q, st1_out=s1, top_k=12 + k_kg, pool_k=DEFAULT_INTERNAL_POOL_K)

        fus_m2a = fuse_v2_research(st1_out=s1, flat_results=rr_12["retained"], max_reference_guidance=12)
        fus_m3 = fuse_v2_research(st1_out=s1, flat_results=rr_12["retained"], kg_results=m3_kg_filtered, graph_paths=[gp for gp in m3_res["graph_paths"] if gp and gp[-1]["target_id"] not in rr_12_ids], max_reference_guidance=12 + k_kg)
        fus_m2b = fuse_v2_research(st1_out=s1, flat_results=rr_12_plus_k["retained"], max_reference_guidance=12 + k_kg)

        # Preserve exact same 12 flat references between M2_A and M3
        assert [r["evidence_id"] for r in fus_m3["reference_guidance"][:12]] == [r["evidence_id"] for r in fus_m2a["reference_guidance"]]
        assert len(fus_m3["reference_guidance"]) == len(fus_m2b["reference_guidance"]) == 12 + k_kg

        for cfg, fus_obj, rr_obj in (
            ("M2_A", fus_m2a, rr_12),
            ("M3", fus_m3, rr_12),
            ("M2_B", fus_m2b, rr_12_plus_k),
        ):
            key = f"{cid}__{cfg}"
            gb_3f = build_task03e_candidates(
                logsource_category=ticket["logsource_category"],
                detection_objective=ticket["description"],
                observed_records=fus_obj["observed_facts"],
                reference_records=fus_obj["reference_guidance"],
            )
            reg_3f = build_canonical_candidate_registry(gsel_bundle=gb_3f, reference_records=fus_obj["reference_guidance"])
            feas_3f = evaluate_task03f_six_level_feasibility(ticket=ticket, fus=fus_obj, gsel_bundle=gb_3f, canonical_registry=reg_3f, run_downstream_check=True)
            sel_out = build_task03f_selection_payload(ticket=ticket, fus=fus_obj, canonical_registry=reg_3f, feasibility_summary=feas_3f)

            c_aliases = list(sel_out["alias_maps"]["candidate_alias_to_id"].keys())
            g_aliases = list(sel_out["alias_maps"]["graph_alias_to_item"].keys())
            schema_dict = build_task03_response_schema(c_aliases, g_aliases)
            user_prompt_str = json.dumps(sel_out["payload"], indent=2, ensure_ascii=False)
            req_payload = build_ollama_chat_payload(user_prompt_str, schema_dict)
            req_bytes = (json.dumps(req_payload, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
            req_sha = _sha256_bytes(req_bytes)
            budget = _check_context_budget_nonfatal(user_prompt_str, schema_dict)

            reused_from = seen_req.get(req_sha)
            if reused_from is None:
                seen_req[req_sha] = key
                unique_req_cnt += 1

            if key in ("pub_05_splunk_schtasks__M3", "syn_04_lsass_procdump__M2_A", "syn_06_dns_dga_beacon__M2_A", "syn_08_insufficient_evidence_ctrl__M2_A"):
                (SAMPLE_REQ_DIR / f"{key}_request.json").write_bytes(req_bytes)

            promoted = [f"{r['evidence_id']}(orig={r['pre_rerank_rank']}->new={r['rank']})" for r in rr_obj["retained"] if r["pre_rerank_rank"] > len(rr_obj["retained"])]
            utility_rows.append({
                "case_id": cid,
                "config": cfg,
                "pool_k": rr_obj["pool_k"],
                "retained_flat_count": len(rr_obj["retained"]),
                "kg_admitted_count": k_kg if cfg == "M3" else 0,
                "promoted_from_pool_count": len(promoted),
                "promoted_from_pool_refs": "; ".join(promoted),
                "top3_flat_after_rerank": "; ".join(f"{r['evidence_id']}(pre={r['pre_rerank_rank']})" for r in rr_obj["retained"][:3]),
                "exe_stems_used": "; ".join(rr_obj["exe_stems"]),
                "beh_markers_used": "; ".join(rr_obj["beh_markers"][:8]),
            })

            graph_cands = [c for c in reg_3f["canonical_candidates"] if c["has_graph_support"]]
            graph_excl_m2a = [c for c in graph_cands if not c["flat_reference_ids"]]
            feas_rows.append({
                "case_id": cid,
                "case_role": "CONTROL_CASE" if cid in CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg,
                "t03c_live_status": t03c_live[key]["overall_status"],
                "t03e_feasibility_class": t03e_rows[key]["feasibility_class"],
                "t03e_complete_c0": t03e_rows[key]["complete_c0_feasible"],
                "t03f_ref_count": len(fus_obj["reference_guidance"]),
                "t03f_support_records": reg_3f["evidence_support_record_count"],
                "t03f_canonical_candidates": reg_3f["canonical_candidate_count"],
                "t03f_unique_predicates": reg_3f["unique_predicate_count"],
                "t03f_graph_unique": len(graph_cands),
                "t03f_graph_exclusive_vs_m2a": len(graph_excl_m2a) if cfg == "M3" else 0,
                "t03f_feasibility_class": feas_3f["feasibility_class"],
                "structural_feasible": feas_3f["structural_feasible"],
                "grounding_feasible": feas_3f["grounding_feasible"],
                "objective_compatible": feas_3f["objective_compatible"],
                "complete_c0_feasible": feas_3f["complete_c0_feasible"],
                "objective_sufficient": feas_3f["objective_sufficient"],
                "downstream_compilation_eligible": feas_3f["downstream_compilation_eligible"],
                "search_complete": feas_3f["search_complete"],
                "remaining_blocker": feas_3f["blocker"] or "NONE",
            })

            witnesses_doc[key] = {
                "case_id": cid,
                "config": cfg,
                "feasibility_class": feas_3f["feasibility_class"],
                "search_complete": feas_3f["search_complete"],
                "witness": feas_3f["witness"],
            }

            reg_sha = _sha256_bytes(json.dumps(reg_3f, sort_keys=True, default=str).encode("utf-8"))
            alias_sha = _sha256_bytes(json.dumps(sel_out["alias_maps"], sort_keys=True).encode("utf-8"))
            manifest_cells.append({
                "case_id": cid,
                "case_role": "CONTROL_CASE" if cid in CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg,
                "canonical_registry_sha256": reg_sha,
                "alias_map_sha256": alias_sha,
                "request_payload_sha256": req_sha,
                "reuses_identical_input_from": reused_from,
                "historical_response_reusable": False,
                "abstention_preflight_expected": len(c_aliases) == 0,
                "budget": budget,
            })

    for fname, rows in (
        ("TASK03F_RETRIEVAL_UTILITY_ANALYSIS.csv", utility_rows),
        ("TASK03F_OFFLINE_FEASIBILITY_MATRIX.csv", feas_rows),
    ):
        with (ACC_DIR / fname).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    (ACC_DIR / "TASK03F_FEASIBILITY_WITNESSES.json").write_text(json.dumps(witnesses_doc, indent=2, default=str), encoding="utf-8", newline="\n")

    draft_manifest = {
        "task": "TASK03F_NEXT_BENCHMARK_MANIFEST_DRAFT",
        "methodology_version": TASK03F_VERSION,
        "status": "DRAFT_AWAITING_RESEARCHER_REVIEW",
        "llm_inference_executed": 0,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "runtime_config": RUNTIME_CONFIG,
        "dispatch_policy": {"sequential": True, "retries": 0, "fallback": False, "automatic_repair": False, "historical_reuse": "DISABLED_CHANGED_REQUEST_SEMANTICS"},
        "abstention_policy": {"empty_registry_const_abstain": True, "unsupported_semantics_abstain": True},
        "total_cells": len(manifest_cells),
        "unique_live_requests_required": unique_req_cnt,
        "deduplicated_cells": len(manifest_cells) - unique_req_cnt,
        "module_hashes": {
            "task03e_recovery_sha256": _sha256_file(ROOT / "backend/services/task03e_recovery.py"),
            "task03f_recovery_sha256": _sha256_file(ROOT / "backend/services/task03f_recovery.py"),
            "task03_claim_reconciliation_sha256": _sha256_file(ROOT / "backend/detection_spec/task03_claim_reconciliation.py"),
            "offline_eval_runner_sha256": _sha256_file(Path(__file__)),
            "live_benchmark_runner_sha256": _sha256_file(ROOT / "scripts/run_task03c_full_benchmark.py"),
            "tests_task03f_sha256": _sha256_file(ROOT / "tests/unit/test_task03f_recovery.py"),
        },
        "input_hashes": _collect_all_hashes(),
        "cells": manifest_cells,
    }
    (ACC_DIR / "TASK03F_NEXT_BENCHMARK_MANIFEST_DRAFT.json").write_bytes((json.dumps(draft_manifest, indent=2) + "\n").encode("utf-8"))

    integrity = {
        "gate5_freeze_sha256": _sha256_file(GATE5_FREEZE_ZIP),
        "gate5_freeze_expected": GATE5_FREEZE_SHA256,
        "gate5_intact": _sha256_file(GATE5_FREEZE_ZIP) == GATE5_FREEZE_SHA256,
        "task01_closure_sha256": _sha256_file(OUT_DIR / "TASK01_CLOSURE_REPORT.md"),
        "task02_acceptance_sha256": _sha256_file(OUT_DIR / "TASK02_FINAL_ACCEPTANCE_REPORT.md"),
        "task03_live_results_sha256": _sha256_file(OUT_DIR / "TASK03_LIVE_RESULTS.json"),
        "task03c_manifest_sha256": _sha256_file(BENCH_DIR / "TASK03C_EXECUTION_MANIFEST.json"),
        "task03d_audit_sha256": _sha256_file(OUT_DIR / "task03d_audit/TASK03D_ROOT_CAUSE_AUDIT.md"),
        "task03e_report_sha256": _sha256_file(OUT_DIR / "task03e_recovery/TASK03E_IMPLEMENTATION_REPORT.md"),
    }
    (ACC_DIR / "TASK03F_ARTIFACT_INTEGRITY_REPORT.json").write_bytes((json.dumps(integrity, indent=2) + "\n").encode("utf-8"))

    for cfg in CONFIGS:
        pos = [r for r in feas_rows if r["config"] == cfg and r["case_role"] == "POSITIVE_CASE"]
        s_ok = sum(1 for r in pos if r["structural_feasible"])
        g_ok = sum(1 for r in pos if r["grounding_feasible"])
        c0_ok = sum(1 for r in pos if r["complete_c0_feasible"])
        ds_ok = sum(1 for r in pos if r["downstream_compilation_eligible"])
        print(f"{cfg}: struct={s_ok}/15, ground={g_ok}/15, c0={c0_ok}/15 ({100*c0_ok/15:.2f}%), downstream={ds_ok}/15 ({100*ds_ok/15:.2f}%)")
    print("UNIQUE_REQUESTS:", unique_req_cnt)


if __name__ == "__main__":
    main()
