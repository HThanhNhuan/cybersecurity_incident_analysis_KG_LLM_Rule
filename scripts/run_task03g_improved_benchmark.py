"""Task 03G Recovered Benchmark Runner (Preflight, Execute, Resume, Finalize).

Defaults to --mode preflight (zero LLM calls).
Execute and resume require --authorize-live-task03g and --expected-manifest-sha256.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2, fuse_v2_research
from backend.services.task02_kg_refinement import attribute_task02_predicates, enrich_st2_task02, retrieve_with_kg_task02
from backend.services.task03e_recovery import build_canonical_candidate_registry, build_task03e_candidates
from backend.services.task03f_recovery import (
    DEFAULT_INTERNAL_POOL_K,
    build_task03f_selection_payload,
    retrieve_flat_utility_reranked_task03f,
)
from backend.services.task03g_evaluator import (
    TASK03G_VERSION,
    compute_cross_arm_graph_accounting,
    evaluate_task03g_downstream,
    evaluate_task03g_feasibility,
    run_full_path_fixture_check,
)
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.run_task03_experiment import (
    BAL_GT_PATH,
    CASES_DIR,
    CAT_PATH,
    GATE5_FREEZE_SHA256,
    KG_DIR,
    OUT_DIR,
    RUNTIME_CONFIG,
    _call_ollama_once,
    _sha256_bytes,
    _sha256_file,
    build_ollama_chat_payload,
    build_task03_response_schema,
    replay_task03_rule,
    validate_and_resolve_task03_decision,
    verify_ollama_model_digest,
)
from scripts.run_task03c_full_benchmark import (
    ALL_16_CASES,
    CONFIGS,
    CONTROL_CASES,
    _check_context_budget_nonfatal,
    _collect_all_hashes,
)

ROOT = Path(r"c:\CT502H\thesis-cti")
CLOSURE_DIR = OUT_DIR / "task03g_gate1_closure"
PATCH_DIR = CLOSURE_DIR  # Backward-compatible alias for tests/importers
REQ_DIR = CLOSURE_DIR / "requests"
REG_DIR = CLOSURE_DIR / "registries"
ALIAS_DIR = CLOSURE_DIR / "alias_maps"
MANIFEST_PATH = CLOSURE_DIR / "TASK03G_FINAL_EXECUTION_MANIFEST.json"
DISPATCH_PATH = CLOSURE_DIR / "TASK03G_FINAL_DISPATCH_PLAN.json"
TRACES_PATH = CLOSURE_DIR / "TASK03G_UNRESOLVED_CLAIM_TRACES.json"
RUNS_ROOT = OUT_DIR / "task03g_runs"


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.replace(tmp_name, str(path))
    except Exception:
        if Path(tmp_name).exists():
            Path(tmp_name).unlink(missing_ok=True)
        raise


def _collect_task03g_hashes() -> Dict[str, Any]:
    h = _collect_all_hashes()
    h.update({
        "task01_semantic_refinement_sha256": _sha256_file(ROOT / "backend/detection_spec/task01_semantic_refinement.py"),
        "task02_kg_refinement_sha256": _sha256_file(ROOT / "backend/services/task02_kg_refinement.py"),
        "gsel_v2_sha256": _sha256_file(ROOT / "backend/detection_spec/gsel_v2.py"),
        "typed_predicate_grounding_c0_v2_sha256": _sha256_file(ROOT / "backend/detection_spec/typed_predicate_grounding_c0_v2.py"),
        "task03_claim_reconciliation_sha256": _sha256_file(ROOT / "backend/detection_spec/task03_claim_reconciliation.py"),
        "detection_spec_validator_sha256": _sha256_file(ROOT / "backend/detection_spec/detection_spec_validator.py"),
        "task03e_recovery_sha256": _sha256_file(ROOT / "backend/services/task03e_recovery.py"),
        "task03f_recovery_sha256": _sha256_file(ROOT / "backend/services/task03f_recovery.py"),
        "task03g_claim_reconciliation_sha256": _sha256_file(ROOT / "backend/services/task03g_claim_reconciliation.py"),
        "task03g_validator_sha256": _sha256_file(ROOT / "backend/services/task03g_validator.py"),
        "task03g_evaluator_sha256": _sha256_file(ROOT / "backend/services/task03g_evaluator.py"),
        "sigma_compiler_sha256": _sha256_file(ROOT / "backend/rule_generation/sigma_compiler.py"),
        "pysigma_adapter_sha256": _sha256_file(ROOT / "backend/rule_validation/pysigma_adapter.py"),
        "app44d_pipeline_sha256": _sha256_file(ROOT / "backend/rule_execution/app44d_pipeline.py"),
        "task03_experiment_sha256": _sha256_file(ROOT / "scripts/run_task03_experiment.py"),
        "task03c_benchmark_sha256": _sha256_file(ROOT / "scripts/run_task03c_full_benchmark.py"),
        "task03g_runner_sha256": _sha256_file(Path(__file__)),
    })
    return h


def build_all_48_task03g_cells() -> List[Dict[str, Any]]:
    kg_nodes_by_id: Dict[str, Dict[str, Any]] = {}
    for l in (KG_DIR / "runtime_nodes.jsonl").read_text(encoding="utf-8").splitlines():
        if l.strip():
            n = json.loads(l)
            kg_nodes_by_id[n.get("node_id") or n.get("id")] = n

    retriever = SharedDetectionRetrieverV2(CAT_PATH, KG_DIR / "runtime_edges.jsonl")
    cells: List[Dict[str, Any]] = []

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

        if [r["evidence_id"] for r in fus_m3["reference_guidance"][:12]] != [r["evidence_id"] for r in fus_m2a["reference_guidance"]]:
            raise RuntimeError(f"M2_A vs M3 flat base mismatch on {cid}")
        if len(fus_m3["reference_guidance"]) != 12 + k_kg or len(fus_m2b["reference_guidance"]) != 12 + k_kg:
            raise RuntimeError(f"M3 vs M2_B reference count mismatch on {cid}")

        for cfg, fus_obj, gp_list in (
            ("M2_A", fus_m2a, []),
            ("M3", fus_m3, [gp for gp in m3_res["graph_paths"] if gp and gp[-1]["target_id"] not in rr_12_ids]),
            ("M2_B", fus_m2b, []),
        ):
            gb = build_task03e_candidates(
                logsource_category=ticket["logsource_category"],
                detection_objective=ticket["description"],
                observed_records=fus_obj["observed_facts"],
                reference_records=fus_obj["reference_guidance"],
            )
            reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=fus_obj["reference_guidance"])
            feas = evaluate_task03g_feasibility(ticket=ticket, fus=fus_obj, gsel_bundle=gb, canonical_registry=reg)
            sel_out = build_task03f_selection_payload(ticket=ticket, fus=fus_obj, canonical_registry=reg, feasibility_summary=feas)
            attrs = attribute_task02_predicates(gsel_bundle=gb, reference_records=fus_obj["reference_guidance"], graph_paths=gp_list)
            fixture_res = run_full_path_fixture_check(
                ticket=ticket,
                fus=fus_obj,
                gsel_bundle=gb,
                alias_maps=sel_out["alias_maps"],
                feasibility=feas,
                validate_and_resolve_fn=validate_and_resolve_task03_decision,
                attrs=attrs,
            )

            c_aliases = list(sel_out["alias_maps"]["candidate_alias_to_id"].keys())
            g_aliases = list(sel_out["alias_maps"]["graph_alias_to_item"].keys())
            schema_dict = build_task03_response_schema(c_aliases, g_aliases)
            user_prompt_str = json.dumps(sel_out["payload"], indent=2, ensure_ascii=False)
            req_payload = build_ollama_chat_payload(user_prompt_str, schema_dict)
            req_bytes = (json.dumps(req_payload, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
            req_sha = _sha256_bytes(req_bytes)
            budget = _check_context_budget_nonfatal(user_prompt_str, schema_dict)

            cells.append({
                "case_id": cid,
                "case_role": "CONTROL_CASE" if cid in CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg,
                "ticket": ticket,
                "fus": fus_obj,
                "gb": gb,
                "reg": reg,
                "feas": feas,
                "fixture_res": fixture_res,
                "attrs": attrs,
                "alias_maps": sel_out["alias_maps"],
                "request_bytes": req_bytes,
                "request_sha256": req_sha,
                "reg_bytes": (json.dumps(reg, indent=2, sort_keys=True, default=str) + "\n").encode("utf-8"),
                "alias_bytes": (json.dumps(sel_out["alias_maps"], indent=2, sort_keys=True) + "\n").encode("utf-8"),
                "budget": budget,
            })
    return cells


def run_preflight() -> Dict[str, Any]:
    for d in (PATCH_DIR, REQ_DIR, REG_DIR, ALIAS_DIR):
        d.mkdir(parents=True, exist_ok=True)

    cells = build_all_48_task03g_cells()
    feas_rows: List[Dict[str, Any]] = []
    fixture_rows: List[Dict[str, Any]] = []
    dispatch_cells: List[Dict[str, Any]] = []
    manifest_cells: List[Dict[str, Any]] = []
    unresolved_traces: List[Dict[str, Any]] = []

    seen_live_req: Dict[str, str] = {}
    seen_live_alias: Dict[str, str] = {}
    planned_new_live = 0
    planned_reused_batch = 0
    planned_det_abstain = 0

    for c in cells:
        cid, cfg = c["case_id"], c["config"]
        key = f"{cid}__{cfg}"
        (REQ_DIR / f"{key}.json").write_bytes(c["request_bytes"])
        (REG_DIR / f"{key}.json").write_bytes(c["reg_bytes"])
        (ALIAS_DIR / f"{key}.json").write_bytes(c["alias_bytes"])

        reg_sha = _sha256_bytes(c["reg_bytes"])
        alias_sha = _sha256_bytes(c["alias_bytes"])
        rsha = c["request_sha256"]
        feas = c["feas"]
        fres = c["fixture_res"]

        if feas["feasibility_class"] in ("EMPTY_REGISTRY", "UNSUPPORTED_SEMANTICS"):
            dispatch_action = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
            reused_from = None
            planned_det_abstain += 1
        elif rsha in seen_live_req and seen_live_alias.get(rsha) == alias_sha:
            dispatch_action = "REUSED_IDENTICAL_BATCH_RESPONSE"
            reused_from = seen_live_req[rsha]
            planned_reused_batch += 1
        else:
            dispatch_action = "NEW_LIVE_REQUEST"
            reused_from = None
            seen_live_req[rsha] = key
            seen_live_alias[rsha] = alias_sha
            planned_new_live += 1

        feas_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "ref_count": len(c["fus"]["reference_guidance"]),
            "canonical_candidates": c["reg"]["canonical_candidate_count"],
            "unique_predicates": c["reg"]["unique_predicate_count"],
            "feasibility_class": feas["feasibility_class"],
            "structural_feasible": feas["structural_feasible"],
            "grounding_feasible": feas["grounding_feasible"],
            "lexical_objective_compatible": feas["lexical_objective_compatible"],
            "complete_c0_feasible": feas["complete_c0_feasible"],
            "minimum_behavioral_structure_satisfied": feas["minimum_behavioral_structure_satisfied"],
            "semantic_objective_sufficiency": feas["semantic_objective_sufficiency"],
            "downstream_compilation_eligible": feas["downstream_compilation_eligible"],
            "full_path_eligible": feas.get("full_path_eligible", False),
            "full_path_fixture_status": fres["full_path_status"],
            "search_strategy": feas["search_strategy"],
            "max_conjunction_size": feas["max_conjunction_size"],
            "combinations_evaluated": feas["combinations_evaluated"],
            "total_bounded_combinations": feas["total_bounded_combinations"],
            "witness_found": feas["witness_found"],
            "termination_reason": feas["termination_reason"],
            "bounded_search_complete": feas["bounded_search_complete"],
            "global_search_complete": feas["global_search_complete"],
            "blocker": feas["blocker"] or "NONE",
        })

        ds = fres.get("downstream_result") or {}
        fixture_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "fixture_type": fres["fixture_type"],
            "fixture_constructed": fres["fixture_constructed"],
            "full_path_status": fres["full_path_status"],
            "c0_accepted": ds.get("c0_accepted", False),
            "objective_screening_status": ds.get("objective_screening_status", "NOT_RUN"),
            "canonicalization_status": ds.get("canonicalization_status", "NOT_RUN"),
            "validator_status": ds.get("validator_status", "NOT_RUN"),
            "compilation_status": ds.get("compilation_status", "NOT_RUN"),
            "pysigma_status": ds.get("pysigma_status", "NOT_RUN"),
            "errors": "; ".join(str(e) for e in (ds.get("errors") or []))[:200],
        })

        if not feas.get("full_path_eligible", False):
            dw = feas.get("direct_witness") or feas.get("witness") or {}
            ds_errs = list(ds.get("errors") or [])
            unresolved_claims = list(feas.get("full_path_unresolved_claims") or ds_errs)
            if feas["feasibility_class"] in ("EMPTY_REGISTRY", "UNSUPPORTED_SEMANTICS"):
                cat = "REQUIRED_EVIDENCE_GENUINELY_ABSENT"
            elif feas["feasibility_class"] == "STRUCTURALLY_INFEASIBLE":
                cat = "GRAMMAR_OR_LOGSOURCE_UNSUPPORTED"
            elif unresolved_claims:
                cat = "INDICATOR_ABSENT_FROM_GROUNDED_CANDIDATES"
            else:
                cat = "OTHER_DOWNSTREAM_FAILURE"
            unresolved_traces.append({
                "case_id": cid,
                "case_role": c["case_role"],
                "config": cfg,
                "original_incident_objective": c["ticket"]["description"],
                "selected_witness_predicates": list(dw.get("predicates") or []),
                "exact_unresolved_claims": unresolved_claims,
                "available_canonical_candidates": [
                    {
                        "canonical_candidate_id": cc["canonical_candidate_id"],
                        "predicate": f"{cc['field']} {cc['operator']} {cc['value']}",
                        "observed_source_ref": cc.get("observed_source_ref"),
                        "supporting_reference_ids": cc.get("supporting_reference_ids"),
                    }
                    for cc in c["reg"]["canonical_candidates"]
                ],
                "observation_support_witnesses": dw.get("observation_witness"),
                "reference_support_witnesses": dw.get("reference_witnesses"),
                "actual_rejection_reason": feas.get("blocker") or fres.get("full_path_status"),
                "failure_category": cat,
            })

        dispatch_cells.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "dispatch_action": dispatch_action,
            "request_payload_sha256": rsha,
            "alias_map_sha256": alias_sha,
            "reuses_identical_input_from": reused_from,
            "feasibility_class": feas["feasibility_class"],
            "budget": c["budget"],
        })

        manifest_cells.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "dispatch_action": dispatch_action,
            "canonical_registry_sha256": reg_sha,
            "alias_map_sha256": alias_sha,
            "request_payload_sha256": rsha,
            "reuses_identical_input_from": reused_from,
            "budget": c["budget"],
        })

    for fname, rows in (
        ("TASK03G_FINAL_OFFLINE_FEASIBILITY_MATRIX.csv", feas_rows),
        ("TASK03G_FULL_PATH_FIXTURE_RESULTS.csv", fixture_rows),
    ):
        with (PATCH_DIR / fname).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    dispatch_plan = {
        "task": "TASK03G_FINAL_DISPATCH_PLAN",
        "runner": "scripts/run_task03g_improved_benchmark.py",
        "total_cells": len(dispatch_cells),
        "unique_request_hashes": len({c["request_payload_sha256"] for c in dispatch_cells}),
        "planned_new_live_requests": planned_new_live,
        "planned_reused_identical_batch": planned_reused_batch,
        "planned_deterministic_preflight_abstentions": planned_det_abstain,
        "historical_reuse_policy": "DISABLED_CHANGED_REQUEST_SEMANTICS",
        "cells": dispatch_cells,
    }
    _atomic_write_text(DISPATCH_PATH, json.dumps(dispatch_plan, indent=2) + "\n")
    _atomic_write_text(TRACES_PATH, json.dumps({"task": "TASK03G_UNRESOLVED_CLAIM_TRACES", "count": len(unresolved_traces), "traces": unresolved_traces}, indent=2) + "\n")

    manifest = {
        "task": "TASK03G_FINAL_EXECUTION_MANIFEST",
        "methodology_version": TASK03G_VERSION,
        "runner": "scripts/run_task03g_improved_benchmark.py",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "llm_inference_executed": 0,
        "runtime_config": RUNTIME_CONFIG,
        "dispatch_policy": dispatch_plan["historical_reuse_policy"],
        "gate5_freeze_sha256": GATE5_FREEZE_SHA256,
        "planned_new_live_requests": planned_new_live,
        "planned_reused_identical_batch": planned_reused_batch,
        "planned_deterministic_preflight_abstentions": planned_det_abstain,
        "input_hashes": _collect_task03g_hashes(),
        "cells": manifest_cells,
    }
    _atomic_write_text(MANIFEST_PATH, json.dumps(manifest, indent=2) + "\n")
    return manifest


def validate_all_cells_pre_dispatch(
    *,
    manifest_path: Path,
    expected_manifest_sha256: str,
    cells: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Priority D: All-48-cell pre-dispatch integrity barrier (zero assert statements)."""
    if not manifest_path.exists():
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest missing at {manifest_path}")
    actual_sha = _sha256_file(manifest_path)
    if actual_sha != expected_manifest_sha256:
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest SHA-256 mismatch: {actual_sha} != {expected_manifest_sha256}")

    frozen = json.loads(manifest_path.read_text(encoding="utf-8"))
    if frozen.get("runtime_config") != RUNTIME_CONFIG:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Runtime configuration mismatch.")
    if frozen.get("input_hashes") != _collect_task03g_hashes():
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Input/module hashes changed since manifest freeze.")

    m_cells = frozen.get("cells") or []
    if len(cells) != 48 or len(m_cells) != 48:
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Expected 48 cells, got cells={len(cells)}, manifest={len(m_cells)}")

    expected_identity_set = {(cid, cfg) for cid in ALL_16_CASES for cfg in CONFIGS}
    seen_keys = set()
    action_counts = {
        "NEW_LIVE_REQUEST": 0,
        "REUSED_IDENTICAL_BATCH_RESPONSE": 0,
        "DETERMINISTIC_PREFLIGHT_ABSTENTION": 0,
    }
    for idx in range(48):
        c = cells[idx]
        mc = m_cells[idx]
        key = (c["case_id"], c["config"])
        if key in seen_keys:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Duplicate cell identity {key}")
        seen_keys.add(key)
        if (mc["case_id"], mc["config"]) != key:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Ordering/identity mismatch at {idx}: {key} != {(mc['case_id'], mc['config'])}")
        if c["request_sha256"] != mc["request_payload_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Request hash mismatch on {key}")
        if _sha256_bytes(c["reg_bytes"]) != mc["canonical_registry_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Canonical registry hash mismatch on {key}")
        if _sha256_bytes(c["alias_bytes"]) != mc["alias_map_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Alias map hash mismatch on {key}")
        if not c["budget"].get("budget_safe"):
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Context budget exceeded on {key}")
        act = mc.get("dispatch_action")
        if act not in action_counts:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Unknown dispatch_action {act!r} on {key}")
        action_counts[act] += 1
        if act == "REUSED_IDENTICAL_BATCH_RESPONSE":
            src_key = mc.get("reuses_identical_input_from")
            src_mc = next((x for x in m_cells if f"{x['case_id']}__{x['config']}" == src_key), None)
            if not src_mc or src_mc["alias_map_sha256"] != mc["alias_map_sha256"] or src_mc["request_payload_sha256"] != mc["request_payload_sha256"]:
                raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Incompatible alias map or request for reuse on {key}")

    if seen_keys != expected_identity_set:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Incomplete case/config identity set.")
    if (
        action_counts["NEW_LIVE_REQUEST"] != frozen.get("planned_new_live_requests")
        or action_counts["REUSED_IDENTICAL_BATCH_RESPONSE"] != frozen.get("planned_reused_identical_batch")
        or action_counts["DETERMINISTIC_PREFLIGHT_ABSTENTION"] != frozen.get("planned_deterministic_preflight_abstentions")
    ):
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Dispatch count mismatch: {action_counts}")
    return frozen


def _cache_response_path(resp_dir: Path, request_sha256: str, alias_map_sha256: str, manifest_sha256: str) -> Path:
    cache_key = _sha256_bytes(f"{request_sha256}:{alias_map_sha256}:{manifest_sha256}".encode("utf-8"))
    return resp_dir / f"{cache_key}.json"


def _validate_response_record(
    resp_rec: Dict[str, Any],
    *,
    manifest_sha256: str,
    request_sha256: str,
    alias_map_sha256: str,
) -> bool:
    if resp_rec.get("manifest_sha256") != manifest_sha256:
        return False
    if resp_rec.get("request_sha256") != request_sha256:
        return False
    if resp_rec.get("alias_map_sha256") != alias_map_sha256:
        return False
    if resp_rec.get("model_digest") != RUNTIME_CONFIG["pinned_model_digest"]:
        return False
    if resp_rec.get("runtime_config") != RUNTIME_CONFIG:
        return False
    if resp_rec.get("methodology_version") != TASK03G_VERSION:
        return False
    recomputed = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
    if resp_rec.get("response_content_sha256") != recomputed:
        return False
    return True


def _validate_checkpoint(
    ckpt_data: Dict[str, Any],
    *,
    manifest_sha256: str,
    cell: Dict[str, Any],
    mc: Dict[str, Any],
    resp_dir: Path | None = None,
) -> bool:
    """Priority C: Reject corrupt, mismatched, or foreign-run checkpoints and verify response binding."""
    if ckpt_data.get("manifest_sha256") != manifest_sha256:
        return False
    if ckpt_data.get("case_id") != cell["case_id"] or ckpt_data.get("config") != cell["config"]:
        return False
    if ckpt_data.get("request_sha256") != mc["request_payload_sha256"]:
        return False
    if ckpt_data.get("canonical_registry_sha256") != mc["canonical_registry_sha256"]:
        return False
    if ckpt_data.get("alias_map_sha256") != mc["alias_map_sha256"]:
        return False
    if "result" not in ckpt_data or not isinstance(ckpt_data["result"], dict):
        return False
    inf_src = ckpt_data.get("inference_source")
    dispatch_action = mc.get("dispatch_action")
    if dispatch_action == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
        if inf_src != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            return False
    elif dispatch_action == "REUSED_IDENTICAL_BATCH_RESPONSE":
        if inf_src != "REUSED_IDENTICAL_BATCH_RESPONSE":
            return False
    elif dispatch_action == "NEW_LIVE_REQUEST":
        if inf_src not in ("NEW_LIVE_REQUEST", "RESUMED_SAVED_RESPONSE"):
            return False
    if inf_src != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
        rsha_val = str(ckpt_data.get("response_sha256") or "")
        if not rsha_val or rsha_val == "NONE":
            return False
        if resp_dir is not None:
            rfile = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
            if not rfile.exists():
                return False
            rrec = json.loads(rfile.read_text(encoding="utf-8"))
            if not _validate_response_record(
                rrec,
                manifest_sha256=manifest_sha256,
                request_sha256=mc["request_payload_sha256"],
                alias_map_sha256=mc["alias_map_sha256"],
            ):
                return False
            if rrec.get("response_content_sha256") != rsha_val:
                return False
    return True


def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def finalize_run(*, run_dir: Path, manifest_sha256: str, expected_cells: List[Dict[str, Any]], frozen_manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Priority D: Deterministic scientific finalizer consuming validated 48-cell checkpoints (zero LLM calls)."""
    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    validated_ckpts: List[Dict[str, Any]] = []
    resp_by_key: Dict[str, Dict[str, Any]] = {}
    for c, mc in zip(expected_cells, frozen_manifest["cells"]):
        key = f"{c['case_id']}__{c['config']}"
        cf = ckpt_dir / f"{key}.json"
        if not cf.exists():
            raise RuntimeError(f"FINALIZE_BLOCKED: Missing checkpoint for {key}")
        data = json.loads(cf.read_text(encoding="utf-8"))
        if not _validate_checkpoint(data, manifest_sha256=manifest_sha256, cell=c, mc=mc, resp_dir=resp_dir if resp_dir.exists() else None):
            raise RuntimeError(f"FINALIZE_BLOCKED: Corrupt or foreign-run checkpoint for {key}")
        validated_ckpts.append(data)
        rfile = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
        if rfile.exists():
            resp_by_key[key] = json.loads(rfile.read_text(encoding="utf-8"))

    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    total_pos_events = sum(
        sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "ATTACK")
        for c in gt["cases"] if c["case_id"] not in CONTROL_CASES
    )
    total_neg_events = sum(
        sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "BENIGN")
        for c in gt["cases"] if c["case_id"] not in CONTROL_CASES
    )
    total_unknown_events = sum(
        sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "UNKNOWN")
        for c in gt["cases"] if c["case_id"] not in CONTROL_CASES
    )
    total_exact_repeat_events = sum(
        sum(1 for e in c["events"] if str(e.get("final_variant_kind") or "") == "EXACT_REPEAT_POSITIVE")
        for c in gt["cases"] if c["case_id"] not in CONTROL_CASES
    )
    total_unseen_variant_events = sum(
        sum(1 for e in c["events"] if str(e.get("final_variant_kind") or "") == "UNSEEN_POSITIVE_VARIANT")
        for c in gt["cases"] if c["case_id"] not in CONTROL_CASES
    )

    case_rows: List[Dict[str, Any]] = []
    event_rows: List[Dict[str, Any]] = []
    cell_by_key = {f"{c['case_id']}__{c['config']}": c for c in expected_cells}

    for ck in validated_ckpts:
        cid, cfg = ck["case_id"], ck["config"]
        key = f"{cid}__{cfg}"
        res = ck["result"]
        rrec = resp_by_key.get(key) or {}
        replay = res.get("replay") or {}
        sm = replay.get("sied_v1_metrics") or {}
        cm = sm.get("confusion_matrix") or {}
        acct = sm.get("accounting") or {}
        gp = res.get("graph_provenance") or {}
        c_obj = cell_by_key[key]
        kg_avail = sum(1 for cc in ((c_obj.get("reg") or {}).get("canonical_candidates") or []) if cc.get("has_graph_support"))

        case_rows.append({
            "case_id": cid,
            "case_role": "CONTROL_CASE" if cid in CONTROL_CASES else "POSITIVE_CASE",
            "config": cfg,
            "inference_source": ck["inference_source"],
            "overall_status": res.get("overall_status", "UNKNOWN"),
            "failure_category": res.get("failure_category") or "NONE",
            "original_incident_objective": res.get("original_incident_objective") or ((c_obj.get("ticket") or {}).get("description") or ""),
            "generated_objective": res.get("generated_objective") or "",
            "selected_predicates": json.dumps(res.get("selected_predicates") or [], sort_keys=True),
            "c0_accepted": res.get("c0_accepted", False),
            "objective_screening_status": res.get("objective_screening_status", "NOT_RUN"),
            "canonicalization_status": res.get("canonicalization_status", "NOT_RUN"),
            "validator_status": res.get("validator_status", "NOT_RUN"),
            "compilation_status": res.get("compilation_status", "NOT_RUN"),
            "pysigma_status": res.get("pysigma_status", "NOT_RUN"),
            "replay_status": "REPLAYED" if replay else ("NOT_APPLICABLE" if res.get("overall_status") != "SUCCEEDED" else "MISSING"),
            "tp": cm.get("tp", "N/A"),
            "fp": cm.get("fp", "N/A"),
            "tn": cm.get("tn", "N/A"),
            "fn": cm.get("fn", "N/A"),
            "unknown_events": acct.get("unknown_label_events", "N/A"),
            "indeterminate_events": acct.get("indeterminate_events", "N/A"),
            "error_events": acct.get("errored_events", "N/A"),
            "skipped_events": acct.get("skipped_events", "N/A"),
            "exact_repeat_recall": sm.get("exact_repeat_recall", "N/A"),
            "unseen_variant_recall": sm.get("unseen_variant_recall", "N/A"),
            "kg_available_canonical": kg_avail,
            "kg_selected_count": gp.get("graph_supported_selected_count", 0),
            "kg_compiled_count": gp.get("graph_supported_compiled_count", 0),
            "latency_s": rrec.get("latency_s", "N/A"),
            "prompt_tokens": rrec.get("prompt_tokens", "N/A"),
            "eval_tokens": rrec.get("eval_tokens", "N/A"),
        })

        for tr in (replay.get("sied_v1_traces") or []):
            event_rows.append({
                "case_id": cid,
                "config": cfg,
                "event_id": tr.get("event_id", ""),
                "ground_truth": tr.get("ground_truth_label", tr.get("ground_truth", "UNKNOWN")),
                "status": tr.get("status", "UNKNOWN"),
                "outcome": tr.get("outcome", tr.get("status", "UNKNOWN")),
            })

    agg_rows: List[Dict[str, Any]] = []
    gen_rows: List[Dict[str, Any]] = []
    benign_rows: List[Dict[str, Any]] = []

    for cfg in CONFIGS:
        cfg_ckpts = [ck for ck in validated_ckpts if ck["config"] == cfg]
        pos_ckpts = [ck for ck in cfg_ckpts if ck["case_id"] not in CONTROL_CASES]
        ctrl_ckpts = [ck for ck in cfg_ckpts if ck["case_id"] in CONTROL_CASES]
        pos_succ = [ck for ck in pos_ckpts if ck["result"].get("overall_status") == "SUCCEEDED" and ck["result"].get("replay")]

        tp = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["tp"] for ck in pos_succ)
        fp = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["fp"] for ck in pos_succ)
        tn = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["tn"] for ck in pos_succ)
        fn = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["fn"] for ck in pos_succ)

        prec = round(tp / (tp + fp), 4) if (tp + fp) else "N/A"
        rec_c = round(tp / (tp + fn), 4) if (tp + fn) else "N/A"
        f1_s = round(2 * tp / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else "N/A"
        fpr_s = round(fp / (fp + tn), 4) if (fp + tn) else "N/A"

        failure_dist: Dict[str, int] = {}
        for ck in cfg_ckpts:
            st = str(ck["result"].get("overall_status") or "UNKNOWN")
            failure_dist[st] = failure_dist.get(st, 0) + 1

        latencies = [
            float(resp_by_key[f"{ck['case_id']}__{ck['config']}"]["latency_s"])
            for ck in cfg_ckpts
            if f"{ck['case_id']}__{ck['config']}" in resp_by_key and isinstance(resp_by_key[f"{ck['case_id']}__{ck['config']}"].get("latency_s"), (int, float))
        ]
        p_toks = [
            int(resp_by_key[f"{ck['case_id']}__{ck['config']}"]["prompt_tokens"])
            for ck in cfg_ckpts
            if f"{ck['case_id']}__{ck['config']}" in resp_by_key and isinstance(resp_by_key[f"{ck['case_id']}__{ck['config']}"].get("prompt_tokens"), int)
        ]
        e_toks = [
            int(resp_by_key[f"{ck['case_id']}__{ck['config']}"]["eval_tokens"])
            for ck in cfg_ckpts
            if f"{ck['case_id']}__{ck['config']}" in resp_by_key and isinstance(resp_by_key[f"{ck['case_id']}__{ck['config']}"].get("eval_tokens"), int)
        ]
        # Unique executed inference (exclude REUSED_IDENTICAL_BATCH_RESPONSE and DETERMINISTIC_PREFLIGHT_ABSTENTION)
        unique_inf_ckpts = [
            ck for ck in cfg_ckpts
            if ck["inference_source"] in ("NEW_LIVE_REQUEST", "RESUMED_SAVED_RESPONSE")
            and f"{ck['case_id']}__{ck['config']}" in resp_by_key
        ]
        u_lat = [float(resp_by_key[f"{ck['case_id']}__{ck['config']}"]["latency_s"]) for ck in unique_inf_ckpts if isinstance(resp_by_key[f"{ck['case_id']}__{ck['config']}"].get("latency_s"), (int, float))]
        u_ptok = [int(resp_by_key[f"{ck['case_id']}__{ck['config']}"]["prompt_tokens"]) for ck in unique_inf_ckpts if isinstance(resp_by_key[f"{ck['case_id']}__{ck['config']}"].get("prompt_tokens"), int)]
        u_etok = [int(resp_by_key[f"{ck['case_id']}__{ck['config']}"]["eval_tokens"]) for ck in unique_inf_ckpts if isinstance(resp_by_key[f"{ck['case_id']}__{ck['config']}"].get("eval_tokens"), int)]

        kg_avail_tot = sum(sum(1 for cc in ((cell_by_key[f"{ck['case_id']}__{ck['config']}"].get("reg") or {}).get("canonical_candidates") or []) if cc.get("has_graph_support")) for ck in cfg_ckpts)
        kg_sel_tot = sum((ck["result"].get("graph_provenance") or {}).get("graph_supported_selected_count", 0) for ck in cfg_ckpts)
        kg_comp_tot = sum((ck["result"].get("graph_provenance") or {}).get("graph_supported_compiled_count", 0) for ck in cfg_ckpts)

        agg_rows.append({
            "config": cfg,
            "positive_cases_total": len(pos_ckpts),
            "positive_cases_compiled_valid": len(pos_succ),
            "positive_coverage_pct": round(100.0 * len(pos_succ) / len(pos_ckpts), 2) if pos_ckpts else "N/A",
            "control_abstained_count": sum(1 for ck in ctrl_ckpts if ck["result"].get("abstained") or ck["result"].get("overall_status") in ("ABSTAINED", "DETERMINISTIC_PREFLIGHT_ABSTENTION")),
            "deterministic_preflight_abstentions": sum(1 for ck in cfg_ckpts if ck["inference_source"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION"),
            "llm_abstentions": sum(1 for ck in cfg_ckpts if ck["inference_source"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION" and ck["result"].get("overall_status") == "ABSTAINED"),
            "new_live_requests": sum(1 for ck in cfg_ckpts if ck["inference_source"] == "NEW_LIVE_REQUEST"),
            "resumed_saved_responses": sum(1 for ck in cfg_ckpts if ck["inference_source"] == "RESUMED_SAVED_RESPONSE"),
            "reused_identical_batch": sum(1 for ck in cfg_ckpts if ck["inference_source"] == "REUSED_IDENTICAL_BATCH_RESPONSE"),
            "unique_executed_inferences": len(unique_inf_ckpts),
            "cond_tp": tp if pos_succ else "N/A",
            "cond_fp": fp if pos_succ else "N/A",
            "cond_tn": tn if pos_succ else "N/A",
            "cond_fn": fn if pos_succ else "N/A",
            "precision": prec,
            "recall": rec_c,
            "f1_score": f1_s,
            "false_positive_rate": fpr_s,
            "end_to_end_pos_events_total": total_pos_events,
            "end_to_end_neg_events_total": total_neg_events,
            "end_to_end_unknown_events_total": total_unknown_events,
            "end_to_end_tp": tp,
            "end_to_end_pos_recall": round(tp / total_pos_events, 4) if total_pos_events else "N/A",
            "kg_available_canonical": kg_avail_tot,
            "kg_selected_predicates": kg_sel_tot,
            "kg_compiled_predicates": kg_comp_tot,
            "unique_inference_total_latency_s": round(sum(u_lat), 4) if u_lat else "N/A",
            "unique_inference_prompt_tokens": sum(u_ptok) if u_ptok else "N/A",
            "unique_inference_eval_tokens": sum(u_etok) if u_etok else "N/A",
            "attributed_mean_latency_s": round(sum(latencies) / len(latencies), 4) if latencies else "N/A",
            "attributed_total_prompt_tokens": sum(p_toks) if p_toks else "N/A",
            "attributed_total_eval_tokens": sum(e_toks) if e_toks else "N/A",
            "mean_latency_s": round(sum(latencies) / len(latencies), 4) if latencies else "N/A",
            "total_prompt_tokens": sum(p_toks) if p_toks else "N/A",
            "total_eval_tokens": sum(e_toks) if e_toks else "N/A",
            "failure_stage_distribution": json.dumps(failure_dist, sort_keys=True),
        })

        # Exact-repeat vs unseen-variant generalization (conditional & end-to-end denominators)
        ex_hits, ex_tot, un_hits, un_tot = 0, 0, 0, 0
        for ck in pos_succ:
            sm = ck["result"]["replay"]["sied_v1_metrics"]
            for key_name, is_ex in (("exact_repeat_recall", True), ("unseen_variant_recall", False)):
                val = str(sm.get(key_name) or "N/A")
                if "/" in val:
                    h_str, t_str = val.split("/", 1)
                    if is_ex:
                        ex_hits += int(h_str)
                        ex_tot += int(t_str)
                    else:
                        un_hits += int(h_str)
                        un_tot += int(t_str)
        gen_rows.append({
            "config": cfg,
            "exact_repeat_hits": ex_hits if ex_tot else "N/A",
            "exact_repeat_cond_total": ex_tot if ex_tot else "N/A",
            "exact_repeat_cond_recall": round(ex_hits / ex_tot, 4) if ex_tot else "N/A",
            "exact_repeat_e2e_total": total_exact_repeat_events,
            "exact_repeat_e2e_recall": round(ex_hits / total_exact_repeat_events, 4) if total_exact_repeat_events else "N/A",
            "unseen_variant_hits": un_hits if un_tot else "N/A",
            "unseen_variant_cond_total": un_tot if un_tot else "N/A",
            "unseen_variant_cond_recall": round(un_hits / un_tot, 4) if un_tot else "N/A",
            "unseen_variant_e2e_total": total_unseen_variant_events,
            "unseen_variant_e2e_recall": round(un_hits / total_unseen_variant_events, 4) if total_unseen_variant_events else "N/A",
        })

        # Benign robustness
        b_fp, b_tn, b_tot = 0, 0, 0
        for ck in pos_succ:
            bm = ck["result"]["replay"].get("benign_robustness_metrics")
            if isinstance(bm, dict) and isinstance(bm.get("confusion_matrix"), dict):
                bcm = bm["confusion_matrix"]
                b_fp += int(bcm.get("fp", 0))
                b_tn += int(bcm.get("tn", 0))
                b_tot += int(bcm.get("fp", 0)) + int(bcm.get("tn", 0))
        benign_rows.append({
            "config": cfg,
            "benign_events_evaluated": b_tot if b_tot else "N/A",
            "benign_false_positives": b_fp if b_tot else "N/A",
            "benign_true_negatives": b_tn if b_tot else "N/A",
            "benign_fpr": round(b_fp / b_tot, 4) if b_tot else "N/A",
        })

    fin_dir = run_dir / "finalized"
    fin_dir.mkdir(parents=True, exist_ok=True)
    _write_csv(fin_dir / "TASK03G_AGGREGATE_METRICS.csv", agg_rows, list(agg_rows[0].keys()))
    _write_csv(fin_dir / "TASK03G_CASE_LEVEL_RESULTS.csv", case_rows, list(case_rows[0].keys()))
    _write_csv(
        fin_dir / "TASK03G_EVENT_LEVEL_RESULTS.csv",
        event_rows,
        ["case_id", "config", "event_id", "ground_truth", "status", "outcome"],
    )
    _write_csv(fin_dir / "TASK03G_GENERALIZATION_METRICS.csv", gen_rows, list(gen_rows[0].keys()))
    _write_csv(fin_dir / "TASK03G_BENIGN_ROBUSTNESS.csv", benign_rows, list(benign_rows[0].keys()))
    summary = {
        "manifest_sha256": manifest_sha256,
        "aggregate": agg_rows,
        "generalization": gen_rows,
        "benign_robustness": benign_rows,
    }
    _atomic_write_text(fin_dir / "TASK03G_FINALIZED_SUMMARY.json", json.dumps(summary, indent=2) + "\n")
    return summary


def execute_or_resume(mode: str, expected_manifest_sha256: str) -> None:
    cells = build_all_48_task03g_cells()
    frozen = validate_all_cells_pre_dispatch(manifest_path=MANIFEST_PATH, expected_manifest_sha256=expected_manifest_sha256, cells=cells)
    verify_ollama_model_digest(
        tags_endpoint=RUNTIME_CONFIG["tags_endpoint"],
        model=RUNTIME_CONFIG["model"],
        pinned_digest=RUNTIME_CONFIG["pinned_model_digest"],
    )

    run_dir = RUNS_ROOT / expected_manifest_sha256[:12]
    resp_dir = run_dir / "responses"
    ckpt_dir = run_dir / "checkpoints"
    for d in (run_dir, resp_dir, ckpt_dir):
        d.mkdir(parents=True, exist_ok=True)

    lock_path = run_dir / ".run.lock"
    try:
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(lock_fd, "w", encoding="utf-8") as lf:
            lf.write(f"pid={os.getpid()} mode={mode} utc={datetime.now(timezone.utc).isoformat()}\n")
    except FileExistsError as exc:
        raise RuntimeError(f"CONCURRENT_WRITER_BLOCKED: Active lock exists at {lock_path}") from exc

    try:
        # Validate ALL existing run artifacts before issuing any further inference
        cell_mc_by_key = {f"{c['case_id']}__{c['config']}": (c, mc) for c, mc in zip(cells, frozen["cells"])}
        expected_resp_by_cache = {
            _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], expected_manifest_sha256).name: mc
            for mc in frozen["cells"]
            if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION"
        }
        for existing_resp in resp_dir.glob("*.json"):
            if existing_resp.name not in expected_resp_by_cache:
                raise RuntimeError(f"FOREIGN_OR_UNEXPECTED_RESPONSE_ARTIFACT: {existing_resp.name}")
            mc_exp = expected_resp_by_cache[existing_resp.name]
            rrec = json.loads(existing_resp.read_text(encoding="utf-8"))
            if not _validate_response_record(
                rrec,
                manifest_sha256=expected_manifest_sha256,
                request_sha256=mc_exp["request_payload_sha256"],
                alias_map_sha256=mc_exp["alias_map_sha256"],
            ):
                raise RuntimeError(f"CORRUPT_OR_FOREIGN_RESPONSE_ARTIFACT: {existing_resp.name}")
        for existing_ckpt in ckpt_dir.glob("*.json"):
            stem = existing_ckpt.stem
            if stem not in cell_mc_by_key:
                raise RuntimeError(f"FOREIGN_OR_UNEXPECTED_CHECKPOINT: {existing_ckpt.name}")
            c_exp, mc_exp = cell_mc_by_key[stem]
            cdata = json.loads(existing_ckpt.read_text(encoding="utf-8"))
            if not _validate_checkpoint(cdata, manifest_sha256=expected_manifest_sha256, cell=c_exp, mc=mc_exp, resp_dir=resp_dir):
                raise RuntimeError(f"CHECKPOINT_CORRUPT_OR_FOREIGN: {stem}")

        t0 = time.monotonic()
        for idx, (c, mc) in enumerate(zip(cells, frozen["cells"]), start=1):
            key = f"{c['case_id']}__{c['config']}"
            ckpt_file = ckpt_dir / f"{key}.json"
            if ckpt_file.exists() and mode == "resume":
                continue

            action = mc["dispatch_action"]
            rsha = c["request_sha256"]
            resp_file = _cache_response_path(resp_dir, rsha, mc["alias_map_sha256"], expected_manifest_sha256)

            if action == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                out = {"overall_status": "DETERMINISTIC_PREFLIGHT_ABSTENTION", "abstained": True}
                inf_src = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
                resp_sha = "NONE"
            else:
                if resp_file.exists():
                    resp_rec = json.loads(resp_file.read_text(encoding="utf-8"))
                    if not _validate_response_record(
                        resp_rec,
                        manifest_sha256=expected_manifest_sha256,
                        request_sha256=rsha,
                        alias_map_sha256=mc["alias_map_sha256"],
                    ):
                        raise RuntimeError(f"RESPONSE_MANIFEST_OR_HASH_MISMATCH: {resp_file.name}")
                    inf_src = "REUSED_IDENTICAL_BATCH_RESPONSE" if action == "REUSED_IDENTICAL_BATCH_RESPONSE" else "RESUMED_SAVED_RESPONSE"
                elif action == "REUSED_IDENTICAL_BATCH_RESPONSE":
                    raise RuntimeError(f"MISSING_SOURCE_RESPONSE_FOR_REUSE: {key} expected {resp_file.name}")
                else:
                    print(f"[TASK03G {idx}/48] Calling Ollama for {key}...", flush=True)
                    resp_rec = _call_ollama_once(c["request_bytes"])
                    resp_rec["manifest_sha256"] = expected_manifest_sha256
                    resp_rec["methodology_version"] = TASK03G_VERSION
                    resp_rec["runtime_config"] = RUNTIME_CONFIG
                    resp_rec["model_digest"] = RUNTIME_CONFIG["pinned_model_digest"]
                    resp_rec["request_sha256"] = rsha
                    resp_rec["alias_map_sha256"] = mc["alias_map_sha256"]
                    resp_rec["response_content_sha256"] = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
                    _atomic_write_text(resp_file, json.dumps(resp_rec, indent=2, ensure_ascii=False) + "\n")
                    inf_src = "NEW_LIVE_REQUEST"
                resp_sha = resp_rec.get("response_content_sha256", "")

                if resp_rec.get("transport_status") != "OK":
                    out = {"overall_status": resp_rec.get("transport_status", "TRANSPORT_ERROR")}
                else:
                    out = evaluate_task03g_downstream(
                        ticket=c["ticket"],
                        fus=c["fus"],
                        gsel_bundle=c["gb"],
                        alias_maps=c["alias_maps"],
                        decision_content_str=resp_rec["content"],
                        validate_and_resolve_fn=validate_and_resolve_task03_decision,
                        attrs=c["attrs"],
                    )
                    if out["overall_status"] == "SUCCEEDED" and out["final_spec_dict"]:
                        out["replay"] = replay_task03_rule(case_id=c["case_id"], spec_dict=out["final_spec_dict"], include_benign_robustness=True)

            ckpt_payload = {
                "manifest_sha256": expected_manifest_sha256,
                "case_id": c["case_id"],
                "config": c["config"],
                "request_sha256": rsha,
                "canonical_registry_sha256": mc["canonical_registry_sha256"],
                "alias_map_sha256": mc["alias_map_sha256"],
                "response_sha256": resp_sha,
                "inference_source": inf_src,
                "result": out,
            }
            _atomic_write_text(ckpt_file, json.dumps(ckpt_payload, indent=2, default=str) + "\n")
            _atomic_write_text(run_dir / "TASK03G_PROGRESS.json", json.dumps({"completed": idx, "total": 48, "last": key, "elapsed_s": round(time.monotonic() - t0, 1)}, indent=2) + "\n")

        finalize_run(run_dir=run_dir, manifest_sha256=expected_manifest_sha256, expected_cells=cells, frozen_manifest=frozen)
    finally:
        if lock_path.exists():
            lock_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03G Recovered Benchmark Runner")
    parser.add_argument("--mode", choices=["preflight", "execute", "resume", "finalize"], default="preflight")
    parser.add_argument("--authorize-live-task03g", action="store_true")
    parser.add_argument("--expected-manifest-sha256", default="")
    args = parser.parse_args()

    if args.mode in ("execute", "resume"):
        if not args.authorize_live_task03g or not args.expected_manifest_sha256:
            raise SystemExit("LIVE EXECUTION BLOCKED: --authorize-live-task03g and --expected-manifest-sha256 required.")
        execute_or_resume(args.mode, args.expected_manifest_sha256)
        return

    if args.mode == "finalize":
        if not args.expected_manifest_sha256:
            raise SystemExit("FINALIZE BLOCKED: --expected-manifest-sha256 required.")
        cells = build_all_48_task03g_cells()
        frozen = validate_all_cells_pre_dispatch(manifest_path=MANIFEST_PATH, expected_manifest_sha256=args.expected_manifest_sha256, cells=cells)
        finalize_run(run_dir=RUNS_ROOT / args.expected_manifest_sha256[:12], manifest_sha256=args.expected_manifest_sha256, expected_cells=cells, frozen_manifest=frozen)
        return

    manifest = run_preflight()
    print(
        "TASK03G_PATCH_PREFLIGHT_OK",
        "manifest_sha256=" + _sha256_file(MANIFEST_PATH),
        "new_live=" + str(manifest["planned_new_live_requests"]),
        "reused_batch=" + str(manifest["planned_reused_identical_batch"]),
        "det_abstain=" + str(manifest["planned_deterministic_preflight_abstentions"]),
    )


if __name__ == "__main__":
    main()
