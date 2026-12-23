"""Task 03I-C Final Paired Benchmark Runner (Preflight, Execute, Resume, Finalize).

Defaults to --mode preflight (zero LLM calls).
Execute and resume require --authorize-live-task03i and --expected-manifest-sha256.
Preserves all Task 03G, Task 03H, Task 03I-A, and Task 03I-B modules and artifacts.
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

from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2, fuse_v2_research
from backend.services.task02_kg_refinement import attribute_task02_predicates, enrich_st2_task02, retrieve_with_kg_task02
from backend.services.task03e_recovery import build_canonical_candidate_registry, build_task03e_candidates
from backend.services.task03f_recovery import DEFAULT_INTERNAL_POOL_K, retrieve_flat_utility_reranked_task03f
from backend.services.task03g_evaluator import evaluate_task03g_feasibility
from backend.services.task03h_recovery import evaluate_task03h_downstream
from backend.services.task03i_c_methodology import (
    TASK03I_C_VERSION,
    analyze_task03i_c_constraint_closure,
    build_task03i_c_candidates,
    build_task03i_c_selection_payload,
    extract_task03i_c_lexical_requirements,
)
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.finalize_task03g_live_results import parse_variant_fraction
from scripts.run_task03_experiment import (
    BAL_GT_PATH,
    BENIGN_EVENTS_PATH,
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
from scripts.run_task03c_full_benchmark import ALL_16_CASES, CONFIGS, CONTROL_CASES, _check_context_budget_nonfatal
from scripts.run_task03g_improved_benchmark import _cache_response_path, _collect_task03g_hashes

ROOT = Path(r"c:\CT502H\thesis-cti")
RELEASE_DIR = OUT_DIR / "task03i_c_final_release_patch"
REQ_DIR = RELEASE_DIR / "requests"
REG_DIR = RELEASE_DIR / "registries"
ALIAS_DIR = RELEASE_DIR / "alias_maps"
MANIFEST_PATH = RELEASE_DIR / "TASK03I_C_EXECUTION_MANIFEST.json"
DISPATCH_PATH = RELEASE_DIR / "TASK03I_C_DISPATCH_PLAN.json"
BUDGET_PATH = RELEASE_DIR / "TASK03I_C_CONTEXT_BUDGET_REPORT.json"
RUNS_ROOT = OUT_DIR / "task03i_runs"


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        for attempt in range(5):
            try:
                os.replace(tmp_name, str(path))
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.02)
    except Exception:
        if Path(tmp_name).exists():
            Path(tmp_name).unlink(missing_ok=True)
        raise


def _append_journal(journal_path: Path, event: Dict[str, Any]) -> None:
    journal_path.parent.mkdir(parents=True, exist_ok=True)
    with journal_path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(event, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def _collect_task03i_hashes() -> Dict[str, Any]:
    h = _collect_task03g_hashes()
    h.update({
        "task03h_recovery_sha256": _sha256_file(ROOT / "backend/services/task03h_recovery.py"),
        "task03i_c_methodology_sha256": _sha256_file(ROOT / "backend/services/task03i_c_methodology.py"),
        "task03i_final_runner_sha256": _sha256_file(Path(__file__)),
        "bal_gt_sha256": _sha256_file(BAL_GT_PATH),
        "benign_events_sha256": _sha256_file(BENIGN_EVENTS_PATH),
    })
    return h


def build_all_48_task03i_cells() -> List[Dict[str, Any]]:
    """Build all 48 cells identically across M2_A, M3, M2_B using Task 03I-C methodology."""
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
            gb_old = build_task03e_candidates(
                logsource_category=ticket["logsource_category"],
                detection_objective=ticket["description"],
                observed_records=fus_obj["observed_facts"],
                reference_records=fus_obj["reference_guidance"],
            )
            reg_old = build_canonical_candidate_registry(gsel_bundle=gb_old, reference_records=fus_obj["reference_guidance"])

            gb = build_task03i_c_candidates(
                logsource_category=ticket["logsource_category"],
                detection_objective=ticket["description"],
                observed_records=fus_obj["observed_facts"],
                reference_records=fus_obj["reference_guidance"],
            )
            reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=fus_obj["reference_guidance"])
            feas = evaluate_task03g_feasibility(ticket=ticket, fus=fus_obj, gsel_bundle=gb, canonical_registry=reg)
            sel_out = build_task03i_c_selection_payload(
                ticket=ticket,
                fus=fus_obj,
                gsel_bundle=gb,
                canonical_registry=reg,
                feasibility_summary=feas,
            )
            lex_diag = extract_task03i_c_lexical_requirements(ticket=ticket, fus=fus_obj, gsel_bundle=gb)
            attrs = attribute_task02_predicates(gsel_bundle=gb, reference_records=fus_obj["reference_guidance"], graph_paths=gp_list)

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
                "reg_old": reg_old,
                "feas": feas,
                "closure": sel_out["constraint_closure"],
                "lex_diag": lex_diag,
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
    for d in (RELEASE_DIR, REQ_DIR, REG_DIR, ALIAS_DIR):
        d.mkdir(parents=True, exist_ok=True)

    cells = build_all_48_task03i_cells()
    feas_rows: List[Dict[str, Any]] = []
    delta_rows: List[Dict[str, Any]] = []
    dispatch_cells: List[Dict[str, Any]] = []
    manifest_cells: List[Dict[str, Any]] = []
    budget_rows: List[Dict[str, Any]] = []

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
        cl = c["closure"]
        lx = c["lex_diag"]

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

        old_preds = {f"{cc['field']}:{cc['operator']}:{cc['value'].lower()}" for cc in c["reg_old"]["canonical_candidates"]}
        new_preds = {f"{cc['field']}:{cc['operator']}:{cc['value'].lower()}" for cc in c["reg"]["canonical_candidates"]}
        delta_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "candidates_before": c["reg_old"]["canonical_candidate_count"],
            "candidates_after": c["reg"]["canonical_candidate_count"],
            "added_predicates": "; ".join(sorted(new_preds - old_preds)) or "NONE",
            "removed_predicates": "; ".join(sorted(old_preds - new_preds)) or "NONE",
        })

        feas_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "feasibility_class": feas["feasibility_class"],
            "structural_feasibility": cl["structural_feasibility"],
            "requirement_closure": cl["requirement_closure"],
            "complete_c0_feasibility": cl["complete_c0_feasibility"],
            "downstream_compilation_eligible": feas["downstream_compilation_eligible"],
            "full_path_eligible": feas["full_path_eligible"],
            "extracted_lexical_requirement_support": lx["extracted_lexical_requirement_support"],
            "blocker": feas.get("blocker") or "NONE",
        })

        budget_rows.append({"case_id": cid, "config": cfg, "dispatch_action": dispatch_action, **c["budget"]})
        dispatch_cells.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "dispatch_action": dispatch_action,
            "request_payload_sha256": rsha,
            "alias_map_sha256": alias_sha,
            "reuses_identical_input_from": reused_from,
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

    _write_csv(RELEASE_DIR / "TASK03I_C_OFFLINE_FEASIBILITY_MATRIX.csv", feas_rows, list(feas_rows[0].keys()))
    _write_csv(RELEASE_DIR / "TASK03I_C_CANDIDATE_DELTA.csv", delta_rows, list(delta_rows[0].keys()))

    budget_report = {
        "task": "TASK03I_C_CONTEXT_BUDGET_REPORT",
        "num_ctx": RUNTIME_CONFIG["num_ctx"],
        "num_predict": RUNTIME_CONFIG["num_predict"],
        "all_budget_safe": all(b.get("budget_safe") for b in budget_rows),
        "min_buffered_tokens": min(b["buffered_input_tokens_1_15x"] for b in budget_rows),
        "max_buffered_tokens": max(b["buffered_input_tokens_1_15x"] for b in budget_rows),
        "cells": budget_rows,
    }
    _atomic_write_text(BUDGET_PATH, json.dumps(budget_report, indent=2) + "\n")

    dispatch_plan = {
        "task": "TASK03I_C_DISPATCH_PLAN",
        "methodology_version": TASK03I_C_VERSION,
        "total_cells": len(dispatch_cells),
        "unique_request_hashes": len({c["request_payload_sha256"] for c in dispatch_cells}),
        "planned_new_live_requests": planned_new_live,
        "planned_reused_identical_batch": planned_reused_batch,
        "planned_deterministic_preflight_abstentions": planned_det_abstain,
        "cells": dispatch_cells,
    }
    _atomic_write_text(DISPATCH_PATH, json.dumps(dispatch_plan, indent=2) + "\n")

    manifest = {
        "task": "TASK03I_C_EXECUTION_MANIFEST",
        "methodology_version": TASK03I_C_VERSION,
        "runner": "scripts/run_task03i_final_benchmark.py",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "llm_inference_executed": 0,
        "runtime_config": RUNTIME_CONFIG,
        "gate5_freeze_sha256": GATE5_FREEZE_SHA256,
        "planned_new_live_requests": planned_new_live,
        "planned_reused_identical_batch": planned_reused_batch,
        "planned_deterministic_preflight_abstentions": planned_det_abstain,
        "input_hashes": _collect_task03i_hashes(),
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
    if not manifest_path.exists():
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest missing at {manifest_path}")
    actual_sha = _sha256_file(manifest_path)
    if actual_sha != expected_manifest_sha256:
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest SHA-256 mismatch: {actual_sha} != {expected_manifest_sha256}")

    frozen = json.loads(manifest_path.read_text(encoding="utf-8"))
    if frozen.get("runtime_config") != RUNTIME_CONFIG:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Runtime configuration mismatch.")
    if frozen.get("input_hashes") != _collect_task03i_hashes():
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Input/module hashes changed since manifest freeze.")

    m_cells = frozen.get("cells") or []
    if len(cells) != 48 or len(m_cells) != 48:
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Expected 48 cells, got {len(cells)}/{len(m_cells)}")

    if not REQ_DIR.is_dir() or not REG_DIR.is_dir() or not ALIAS_DIR.is_dir():
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Missing frozen requests/, registries/, or alias_maps/ directory.")

    expected_identity_set = {(cid, cfg) for cid in ALL_16_CASES for cfg in CONFIGS}
    expected_file_set = {f"{cid}__{cfg}.json" for cid, cfg in expected_identity_set}
    for dname, dpath in (("requests", REQ_DIR), ("registries", REG_DIR), ("alias_maps", ALIAS_DIR)):
        if {p.name for p in dpath.glob("*.json")} != expected_file_set:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Unexpected or incomplete file set in {dname}/")

    seen_keys = set()
    seen_new_live: Dict[str, tuple[int, str, str]] = {}
    action_counts = {"NEW_LIVE_REQUEST": 0, "REUSED_IDENTICAL_BATCH_RESPONSE": 0, "DETERMINISTIC_PREFLIGHT_ABSTENTION": 0}

    for idx, (c, mc) in enumerate(zip(cells, m_cells)):
        key = (c["case_id"], c["config"])
        key_str = f"{c['case_id']}__{c['config']}"
        if key in seen_keys:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Duplicate cell {key}")
        seen_keys.add(key)
        if (mc["case_id"], mc["config"]) != key:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Identity mismatch at {idx}")
        if c["request_sha256"] != mc["request_payload_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Request hash mismatch on {key}")
        if _sha256_bytes(c["reg_bytes"]) != mc["canonical_registry_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Registry hash mismatch on {key}")
        if _sha256_bytes(c["alias_bytes"]) != mc["alias_map_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Alias map hash mismatch on {key}")
        if not c["budget"].get("budget_safe"):
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Context budget exceeded on {key}")

        rf = REQ_DIR / f"{key_str}.json"
        rgf = REG_DIR / f"{key_str}.json"
        af = ALIAS_DIR / f"{key_str}.json"
        if not rf.exists() or _sha256_file(rf) != mc["request_payload_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen request file missing or hash mismatch on {key}")
        if not rgf.exists() or _sha256_file(rgf) != mc["canonical_registry_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen registry file missing or hash mismatch on {key}")
        if not af.exists() or _sha256_file(af) != mc["alias_map_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen alias_map file missing or hash mismatch on {key}")

        act = mc.get("dispatch_action")
        if act not in action_counts:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Unknown dispatch_action {act!r}")
        if act == "NEW_LIVE_REQUEST":
            seen_new_live[key_str] = (idx, mc["request_payload_sha256"], mc["alias_map_sha256"])
        elif act == "REUSED_IDENTICAL_BATCH_RESPONSE":
            src_key = mc.get("reuses_identical_input_from")
            if not src_key or src_key not in seen_new_live:
                raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Invalid reuse source {src_key!r} for {key}")
            src_idx, src_rsha, src_asha = seen_new_live[src_key]
            if src_idx >= idx or src_rsha != mc["request_payload_sha256"] or src_asha != mc["alias_map_sha256"]:
                raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Reuse source {src_key} order/hash mismatch for {key}")
        action_counts[act] += 1

    if seen_keys != expected_identity_set:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Incomplete 16x3 identity set.")
    if (
        action_counts["NEW_LIVE_REQUEST"] != frozen.get("planned_new_live_requests")
        or action_counts["REUSED_IDENTICAL_BATCH_RESPONSE"] != frozen.get("planned_reused_identical_batch")
        or action_counts["DETERMINISTIC_PREFLIGHT_ABSTENTION"] != frozen.get("planned_deterministic_preflight_abstentions")
    ):
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Dispatch count mismatch: {action_counts}")
    return frozen


def _validate_response_record(resp_rec: Dict[str, Any], *, manifest_sha256: str, request_sha256: str, alias_map_sha256: str) -> bool:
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
    if resp_rec.get("methodology_version") != TASK03I_C_VERSION:
        return False
    recomputed = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
    return resp_rec.get("response_content_sha256") == recomputed


def _validate_checkpoint(ckpt: Dict[str, Any], *, manifest_sha256: str, cell: Dict[str, Any], mc: Dict[str, Any], resp_dir: Path | None = None) -> bool:
    if ckpt.get("manifest_sha256") != manifest_sha256:
        return False
    if (ckpt.get("case_id"), ckpt.get("config")) != (cell["case_id"], cell["config"]):
        return False
    if ckpt.get("request_sha256") != mc["request_payload_sha256"]:
        return False
    if ckpt.get("canonical_registry_sha256") != mc["canonical_registry_sha256"]:
        return False
    if ckpt.get("alias_map_sha256") != mc["alias_map_sha256"]:
        return False
    if "result" not in ckpt or not isinstance(ckpt["result"], dict):
        return False
    inf_src = ckpt.get("inference_source")
    act = mc.get("dispatch_action")
    if act == "DETERMINISTIC_PREFLIGHT_ABSTENTION" and inf_src != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
        return False
    if act == "REUSED_IDENTICAL_BATCH_RESPONSE" and inf_src != "REUSED_IDENTICAL_BATCH_RESPONSE":
        return False
    if act == "NEW_LIVE_REQUEST" and inf_src not in ("NEW_LIVE_REQUEST", "RESUMED_SAVED_RESPONSE"):
        return False
    if inf_src != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
        rsha_val = str(ckpt.get("response_sha256") or "")
        if not rsha_val or rsha_val == "NONE":
            return False
        if resp_dir is not None:
            rfile = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
            if not rfile.exists():
                return False
            rrec = json.loads(rfile.read_text(encoding="utf-8"))
            if not _validate_response_record(rrec, manifest_sha256=manifest_sha256, request_sha256=mc["request_payload_sha256"], alias_map_sha256=mc["alias_map_sha256"]):
                return False
            if rrec.get("response_content_sha256") != rsha_val:
                return False
    return True


def finalize_task03i_run(*, run_dir: Path, manifest_sha256: str, expected_cells: List[Dict[str, Any]], frozen_manifest: Dict[str, Any], _lock_held: bool = False) -> Dict[str, Any]:
    """Zero-inference scientific finalizer for Task 03I-C."""
    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    if not resp_dir.is_dir() or not ckpt_dir.is_dir():
        raise RuntimeError(f"FINALIZE_BLOCKED: Missing responses/ or checkpoints/ in {run_dir}")

    lock_path = run_dir / ".run.lock"
    if not _lock_held:
        try:
            lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            with os.fdopen(lock_fd, "w", encoding="utf-8") as lf:
                lf.write(f"pid={os.getpid()} mode=finalize utc={datetime.now(timezone.utc).isoformat()}\n")
        except FileExistsError as exc:
            raise RuntimeError(f"CONCURRENT_WRITER_BLOCKED: Lock exists at {lock_path}") from exc

    try:
        expected_ckpt_names = {f"{c['case_id']}__{c['config']}.json" for c in expected_cells}
        actual_ckpt_names = {p.name for p in ckpt_dir.glob("*.json")}
        if actual_ckpt_names != expected_ckpt_names:
            raise RuntimeError(f"FINALIZE_BLOCKED: Checkpoint identity set mismatch (extra={sorted(actual_ckpt_names - expected_ckpt_names)}, missing={sorted(expected_ckpt_names - actual_ckpt_names)})")

        expected_resp_by_cache = {
            _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256).name: mc
            for mc in frozen_manifest["cells"] if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION"
        }
        actual_resp_names = {p.name for p in resp_dir.glob("*.json")}
        if actual_resp_names != set(expected_resp_by_cache.keys()):
            raise RuntimeError(f"FINALIZE_BLOCKED: Response artifact set mismatch (extra={sorted(actual_resp_names - set(expected_resp_by_cache.keys()))}, missing={sorted(set(expected_resp_by_cache.keys()) - actual_resp_names)})")

        validated_ckpts: List[Dict[str, Any]] = []
        resp_by_key: Dict[str, Dict[str, Any]] = {}
        for c, mc in zip(expected_cells, frozen_manifest["cells"]):
            key = f"{c['case_id']}__{c['config']}"
            cf = ckpt_dir / f"{key}.json"
            cdata = json.loads(cf.read_text(encoding="utf-8"))
            if not _validate_checkpoint(cdata, manifest_sha256=manifest_sha256, cell=c, mc=mc, resp_dir=resp_dir):
                raise RuntimeError(f"FINALIZE_BLOCKED: Corrupt/foreign checkpoint {key}")
            validated_ckpts.append(cdata)
            if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                rf = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
                resp_by_key[key] = json.loads(rf.read_text(encoding="utf-8"))

        gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
        tot_pos = sum(sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "ATTACK") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_neg = sum(sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "BENIGN") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_unk = sum(sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "UNKNOWN") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_ex_rep = sum(sum(1 for e in c["events"] if str(e.get("final_variant_kind") or "") == "EXACT_REPEAT_POSITIVE") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_unseen = sum(sum(1 for e in c["events"] if str(e.get("final_variant_kind") or "") == "UNSEEN_POSITIVE_VARIANT") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)

        cell_by_key = {f"{c['case_id']}__{c['config']}": c for c in expected_cells}
        cell_rows: List[Dict[str, Any]] = []
        ws_rows: List[Dict[str, Any]] = []
        ledger_rows: List[Dict[str, Any]] = []

        for ck in validated_ckpts:
            cid, cfg = ck["case_id"], ck["config"]
            key = f"{cid}__{cfg}"
            res = ck["result"]
            rrec = resp_by_key.get(key) or {}
            replay = res.get("replay") or {}
            sm = replay.get("sied_v1_metrics") or {}
            cm = sm.get("confusion_matrix") or {}
            c_obj = cell_by_key[key]
            st = res.get("overall_status", "UNKNOWN")
            replay_st = "REPLAYED" if replay else ("NO_RULE_AVAILABLE" if st != "SUCCEEDED" else "MISSING_REPLAY_TRACES")

            cell_rows.append({
                "case_id": cid,
                "case_role": "CONTROL_CASE" if cid in CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg,
                "inference_source": ck["inference_source"],
                "overall_status": st,
                "replay_status": replay_st,
                "tp": cm.get("tp", "N/A"),
                "fp": cm.get("fp", "N/A"),
                "tn": cm.get("tn", "N/A"),
                "fn": cm.get("fn", "N/A"),
                "exact_repeat_recall": sm.get("exact_repeat_recall", "N/A") if parse_variant_fraction(sm.get("exact_repeat_recall"))[0] is not None else "N/A",
                "unseen_variant_recall": sm.get("unseen_variant_recall", "N/A") if parse_variant_fraction(sm.get("unseen_variant_recall"))[0] is not None else "N/A",
                "latency_s": rrec.get("inference_latency_seconds", "N/A"),
                "prompt_tokens": rrec.get("prompt_eval_count", "N/A"),
                "eval_tokens": rrec.get("eval_count", "N/A"),
            })

            if cid not in CONTROL_CASES:
                spec = res.get("final_spec_dict") or {}
                cond = str(spec.get("condition") or "")
                try:
                    branches = _ast_to_dnf(parse_condition(cond)) if cond else []
                except Exception:
                    branches = []
                full_obs = json.dumps(c_obj["fus"]["observed_facts"], ensure_ascii=False)
                ws_rows.append({
                    "case_id": cid,
                    "config": cfg,
                    "overall_status": st,
                    "original_incident_objective": c_obj["ticket"]["description"],
                    "authorized_generation_observations_full": full_obs,
                    "generated_objective": res.get("generated_objective") or "",
                    "final_sigma_yaml": (res.get("sigma_yaml") or "").replace("\n", "\\n"),
                    "typed_predicate_identities": json.dumps(spec.get("selection_conditions") or [], ensure_ascii=False),
                    "parsed_dnf_branches": json.dumps(branches),
                    "evidence_provenance": json.dumps(res.get("graph_provenance") or {}),
                    "behavioral_coverage_limitations": json.dumps(c_obj.get("lex_diag") or {}),
                    "researcher_semantic_acceptance": "PENDING_RESEARCHER_REVIEW",
                })

            gt_case = next((gc for gc in gt["cases"] if gc["case_id"] == cid), None)
            traces = ((replay.get("sied_v1_traces")) or []) if replay else []
            tr_by_uid: Dict[str, Dict[str, Any]] = {}
            for t in traces:
                eid = str(t.get("event_id") or "")
                if eid in tr_by_uid:
                    raise RuntimeError(f"FINALIZE_BLOCKED: Duplicate trace event_id {eid!r} in {key}")
                tr_by_uid[eid] = t
            if gt_case and cid not in CONTROL_CASES:
                for ev in gt_case["events"]:
                    uid = str(ev["event_uid"])
                    lbl = str(ev.get("final_label") or "UNKNOWN").upper()
                    vk = str(ev.get("final_variant_kind") or "UNKNOWN")
                    tr = tr_by_uid.get(uid)
                    if st != "SUCCEEDED":
                        lcat, lst = "NO_RULE_AVAILABLE", st
                    elif not tr:
                        lcat, lst = "MISSING_TRACE", "MISSING_TRACE"
                    else:
                        tr_lbl = str(tr.get("ground_truth_label") or "").upper()
                        if tr_lbl and tr_lbl != lbl:
                            raise RuntimeError(f"FINALIZE_BLOCKED: Trace ground_truth_label mismatch on {key} {uid}: {tr_lbl} != {lbl}")
                        rst = str(tr.get("status") or "UNKNOWN").upper()
                        lst = rst
                        lcat = rst if rst in ("SKIPPED", "INDETERMINATE", "ERROR") else ("UNKNOWN_LABEL" if lbl == "UNKNOWN" else "EVALUATED")
                    ledger_rows.append({"config": cfg, "case_id": cid, "event_uid": uid, "ground_truth_label": lbl, "variant_kind": vk, "ledger_category": lcat, "replay_status": lst})

        agg_rows: List[Dict[str, Any]] = []
        gen_rows: List[Dict[str, Any]] = []
        benign_rows: List[Dict[str, Any]] = []
        kg_rows: List[Dict[str, Any]] = []
        all_uniq_keys: List[str] = []

        for cfg in CONFIGS:
            cfg_cks = [ck for ck in validated_ckpts if ck["config"] == cfg]
            pos_cks = [ck for ck in cfg_cks if ck["case_id"] not in CONTROL_CASES]
            pos_compiled = [ck for ck in pos_cks if ck["result"].get("overall_status") == "SUCCEEDED"]
            pos_replayed = [ck for ck in pos_compiled if ck["result"].get("replay")]
            tp = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["tp"] for ck in pos_replayed)
            fp = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["fp"] for ck in pos_replayed)
            tn = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["tn"] for ck in pos_replayed)
            fn = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["fn"] for ck in pos_replayed)

            cfg_eval_known = sum(
                1 for lr in ledger_rows
                if lr["config"] == cfg and lr["ledger_category"] == "EVALUATED" and lr["ground_truth_label"] in ("ATTACK", "BENIGN")
            )
            if cfg_eval_known != (tp + fp + tn + fn):
                raise RuntimeError(f"FINALIZE_BLOCKED: Event ledger evaluated count {cfg_eval_known} != CM total {tp + fp + tn + fn} for {cfg}")

            uniq_keys = [f"{ck['case_id']}__{ck['config']}" for ck in cfg_cks if ck["inference_source"] in ("NEW_LIVE_REQUEST", "RESUMED_SAVED_RESPONSE") and f"{ck['case_id']}__{ck['config']}" in resp_by_key]
            reused_cnt = sum(1 for ck in cfg_cks if ck["inference_source"] == "REUSED_IDENTICAL_BATCH_RESPONSE")
            all_uniq_keys.extend(uniq_keys)
            u_lat = [resp_by_key[k]["inference_latency_seconds"] for k in uniq_keys if isinstance(resp_by_key[k].get("inference_latency_seconds"), (int, float))]
            u_ptok = [resp_by_key[k]["prompt_eval_count"] for k in uniq_keys if isinstance(resp_by_key[k].get("prompt_eval_count"), int)]
            u_etok = [resp_by_key[k]["eval_count"] for k in uniq_keys if isinstance(resp_by_key[k].get("eval_count"), int)]

            agg_rows.append({
                "config": cfg,
                "positive_cases_total": len(pos_cks),
                "positive_cases_compiled_valid": len(pos_compiled),
                "positive_cases_replayed": len(pos_replayed),
                "positive_coverage_pct": round(100.0 * len(pos_compiled) / len(pos_cks), 2) if pos_cks else "N/A",
                "unique_executed_inferences": len(uniq_keys),
                "reused_identical_batch": reused_cnt,
                "unique_latency_s": round(sum(u_lat), 4) if u_lat else "N/A",
                "unique_prompt_tokens": sum(u_ptok) if u_ptok else "N/A",
                "unique_eval_tokens": sum(u_etok) if u_etok else "N/A",
                "cond_tp": tp if pos_replayed else "N/A",
                "cond_fp": fp if pos_replayed else "N/A",
                "cond_tn": tn if pos_replayed else "N/A",
                "cond_fn": fn if pos_replayed else "N/A",
                "precision": round(tp / (tp + fp), 4) if (tp + fp) else "N/A",
                "recall": round(tp / (tp + fn), 4) if (tp + fn) else "N/A",
                "f1_score": round(2 * tp / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else "N/A",
                "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else "N/A",
                "end_to_end_pos_events_total": tot_pos,
                "end_to_end_neg_events_total": tot_neg,
                "end_to_end_unknown_events_total": tot_unk,
                "end_to_end_tp": tp,
                "end_to_end_pos_recall": round(tp / tot_pos, 4) if tot_pos else "N/A",
            })

            ex_hits, ex_tot, un_hits, un_tot = 0, 0, 0, 0
            for cr in [r for r in cell_rows if r["config"] == cfg and r["case_role"] == "POSITIVE_CASE" and r["replay_status"] == "REPLAYED"]:
                pex, _ = parse_variant_fraction(cr["exact_repeat_recall"])
                if pex is not None:
                    ex_hits += pex[0]
                    ex_tot += pex[1]
                pun, _ = parse_variant_fraction(cr["unseen_variant_recall"])
                if pun is not None:
                    un_hits += pun[0]
                    un_tot += pun[1]
            gen_rows.append({
                "config": cfg,
                "exact_repeat_hits": ex_hits if ex_tot else "N/A",
                "exact_repeat_cond_total": ex_tot if ex_tot else "N/A",
                "exact_repeat_cond_recall": round(ex_hits / ex_tot, 4) if ex_tot else "N/A",
                "exact_repeat_e2e_total": tot_ex_rep,
                "exact_repeat_e2e_recall": round(ex_hits / tot_ex_rep, 4) if tot_ex_rep else "N/A",
                "unseen_variant_hits": un_hits if un_tot else "N/A",
                "unseen_variant_cond_total": un_tot if un_tot else "N/A",
                "unseen_variant_cond_recall": round(un_hits / un_tot, 4) if un_tot else "N/A",
                "unseen_variant_e2e_total": tot_unseen,
                "unseen_variant_e2e_recall": round(un_hits / tot_unseen, 4) if tot_unseen else "N/A",
            })

            b_fp, b_tn, b_tot = 0, 0, 0
            for ck in pos_replayed:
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

            # Derive KG counts directly from representative reference origin, selection_conditions evidence_ids, and attrs
            cfg_pos_objs = [cell_by_key[f"{ck['case_id']}__{cfg}"] for ck in pos_cks]
            g_refs = sum(sum(1 for r in co["fus"]["reference_guidance"] if r.get("retrieval_origin") == "GRAPH_DISCOVERED") for co in cfg_pos_objs)
            g_cited = sum(len(ck["result"].get("llm_cited_graph_evidence_ids") or []) for ck in pos_cks)
            flat_only = sum(1 for co in cfg_pos_objs for a in co["attrs"] if a["attribution_class"] == "FLAT_ONLY")
            both_cnt = sum(1 for co in cfg_pos_objs for a in co["attrs"] if a["attribution_class"] == "BOTH")
            g_only = sum(1 for co in cfg_pos_objs for a in co["attrs"] if a["attribution_class"] == "GRAPH_ONLY")

            rep_g = 0
            for co in cfg_pos_objs:
                origin_by_ref = {str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT") for r in co["fus"]["reference_guidance"]}
                for cc in co["reg"]["canonical_candidates"]:
                    if origin_by_ref.get(str(cc.get("reference_knowledge_id") or ""), "FLAT") == "GRAPH_DISCOVERED":
                        rep_g += 1

            sel_g = sum((ck["result"].get("graph_provenance") or {}).get("graph_supported_selected_count", 0) for ck in pos_cks)
            ver_g = sum((ck["result"].get("graph_provenance") or {}).get("graph_supported_selected_count", 0) for ck in pos_cks if ck["result"].get("c0_accepted"))

            comp_g = 0
            g_excl_comp = 0
            for ck in pos_compiled:
                co = cell_by_key[f"{ck['case_id']}__{cfg}"]
                origin_by_ref = {str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT") for r in co["fus"]["reference_guidance"]}
                attr_by_canon = {a["canonical_predicate_identity"]: a["attribution_class"] for a in co["attrs"]}
                logcat = str(co["ticket"].get("logsource_category") or "")
                for sc in (ck["result"].get("final_spec_dict") or {}).get("selection_conditions") or []:
                    ev_ids = [str(eid) for eid in (sc.get("evidence_ids") or [])]
                    if any(origin_by_ref.get(eid) == "GRAPH_DISCOVERED" for eid in ev_ids):
                        comp_g += 1
                    ckey = f"{logcat}:{sc.get('field')}:{sc.get('operator')}:{str(sc.get('value') or '').lower()}"
                    if attr_by_canon.get(ckey) == "GRAPH_ONLY":
                        g_excl_comp += 1

            kg_rows.append({
                "config": cfg,
                "graph_reference_availability": g_refs,
                "graph_citations": g_cited,
                "attribution_flat_only": flat_only,
                "attribution_both": both_cnt,
                "attribution_graph_only": g_only,
                "representative_graph_origin": rep_g,
                "selected_graph_origin": sel_g,
                "verified_graph_origin": ver_g,
                "compiled_graph_origin": comp_g,
                "graph_exclusive_compiled": g_excl_comp,
                "causal_contribution": "NOT_ESTABLISHED" if g_excl_comp == 0 else "REQUIRES_COUNTERFACTUAL_CHECK",
            })

        hist_rows = [
            {"milestone": "TASK03C_BASELINE", "m2_a_coverage": "N/A", "m3_coverage": "N/A", "m2_b_coverage": "N/A", "m3_cond_f1": "N/A", "m3_e2e_recall": "N/A", "notes": "Historical pre-recovery baseline"},
            {"milestone": "TASK03G_GATE2", "m2_a_coverage": "10/15", "m3_coverage": "11/15", "m2_b_coverage": "10/15", "m3_cond_f1": "N/A", "m3_e2e_recall": "N/A", "notes": "First-pass live empirical coverage"},
            {"milestone": "TASK03H_A_OFFLINE", "m2_a_coverage": "11/15", "m3_coverage": "12/15", "m2_b_coverage": "11/15", "m3_cond_f1": "N/A", "m3_e2e_recall": "N/A", "notes": "Offline structured-claim normalization recovery"},
            {"milestone": "TASK03H_C_REVISION", "m2_a_coverage": "12/15", "m3_coverage": "12/15", "m2_b_coverage": "12/15", "m3_cond_f1": "0.80", "m3_e2e_recall": "0.5882", "notes": "Bounded revision empirical run"},
        ]

        tot_u_lat = [resp_by_key[k]["inference_latency_seconds"] for k in all_uniq_keys if isinstance(resp_by_key[k].get("inference_latency_seconds"), (int, float))]
        tot_u_ptok = [resp_by_key[k]["prompt_eval_count"] for k in all_uniq_keys if isinstance(resp_by_key[k].get("prompt_eval_count"), int)]
        tot_u_etok = [resp_by_key[k]["eval_count"] for k in all_uniq_keys if isinstance(resp_by_key[k].get("eval_count"), int)]
        total_unique_cost = {
            "unique_executed_inferences": len(all_uniq_keys),
            "unique_latency_s": round(sum(tot_u_lat), 4) if tot_u_lat else "N/A",
            "unique_prompt_tokens": sum(tot_u_ptok) if tot_u_ptok else "N/A",
            "unique_eval_tokens": sum(tot_u_etok) if tot_u_etok else "N/A",
        }

        fin_dir = run_dir / "finalized"
        fin_dir.mkdir(parents=True, exist_ok=True)
        _write_csv(fin_dir / "TASK03I_C_48_CELL_RESULTS.csv", cell_rows, list(cell_rows[0].keys()))
        _write_csv(fin_dir / "TASK03I_C_AGGREGATE_METRICS.csv", agg_rows, list(agg_rows[0].keys()))
        _write_csv(fin_dir / "TASK03I_C_GENERALIZATION_METRICS.csv", gen_rows, list(gen_rows[0].keys()))
        _write_csv(fin_dir / "TASK03I_C_BENIGN_ROBUSTNESS.csv", benign_rows, list(benign_rows[0].keys()))
        _write_csv(fin_dir / "TASK03I_C_KG_ATTRIBUTION_RECONCILIATION.csv", kg_rows, list(kg_rows[0].keys()))
        _write_csv(fin_dir / "TASK03I_C_RESEARCHER_REVIEW_WORKSHEET.csv", ws_rows, list(ws_rows[0].keys()))
        _write_csv(fin_dir / "TASK03I_C_COMPLETE_EVENT_LEDGER.csv", ledger_rows, list(ledger_rows[0].keys()))
        _write_csv(fin_dir / "TASK03I_C_HISTORICAL_MILESTONES.csv", hist_rows, list(hist_rows[0].keys()))
        summary = {
            "manifest_sha256": manifest_sha256,
            "aggregate": agg_rows,
            "generalization": gen_rows,
            "benign_robustness": benign_rows,
            "kg_attribution": kg_rows,
            "total_unique_inference_cost": total_unique_cost,
        }
        _atomic_write_text(fin_dir / "TASK03I_C_FINALIZED_SUMMARY.json", json.dumps(summary, indent=2) + "\n")
        return summary
    finally:
        if not _lock_held and lock_path.exists():
            lock_path.unlink(missing_ok=True)


def execute_or_resume(mode: str, expected_manifest_sha256: str) -> None:
    cells = build_all_48_task03i_cells()
    frozen = validate_all_cells_pre_dispatch(manifest_path=MANIFEST_PATH, expected_manifest_sha256=expected_manifest_sha256, cells=cells)
    verify_ollama_model_digest(tags_endpoint=RUNTIME_CONFIG["tags_endpoint"], model=RUNTIME_CONFIG["model"], pinned_digest=RUNTIME_CONFIG["pinned_model_digest"])

    run_dir = RUNS_ROOT / expected_manifest_sha256[:12]
    resp_dir = run_dir / "responses"
    ckpt_dir = run_dir / "checkpoints"
    journal_path = run_dir / "TASK03I_C_DISPATCH_JOURNAL.jsonl"
    for d in (run_dir, resp_dir, ckpt_dir):
        d.mkdir(parents=True, exist_ok=True)

    lock_path = run_dir / ".run.lock"
    try:
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(lock_fd, "w", encoding="utf-8") as lf:
            lf.write(f"pid={os.getpid()} mode={mode} utc={datetime.now(timezone.utc).isoformat()}\n")
    except FileExistsError as exc:
        raise RuntimeError(f"CONCURRENT_WRITER_BLOCKED: Lock exists at {lock_path}") from exc

    try:
        # Check durable dispatch journal for corrupt/foreign/duplicate/uncertain entries before issuing any inference
        expected_new_live_by_key = {
            f"{c['case_id']}__{c['config']}": (
                mc["request_payload_sha256"],
                mc["alias_map_sha256"],
                _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], expected_manifest_sha256).name,
            )
            for c, mc in zip(cells, frozen["cells"])
            if mc["dispatch_action"] == "NEW_LIVE_REQUEST"
        }
        started_keys: Dict[str, str] = {}
        started_cache_files: set[str] = set()
        completed_keys: set[str] = set()
        if journal_path.exists():
            for line in journal_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                ev = json.loads(line)
                jkey = ev.get("key")
                jevt = ev.get("event")
                if jkey not in expected_new_live_by_key:
                    raise RuntimeError(f"CORRUPT_OR_FOREIGN_JOURNAL_ENTRY: unexpected key {jkey!r}")
                exp_rsha, exp_asha, exp_cache = expected_new_live_by_key[jkey]
                if ev.get("cache_file") != exp_cache:
                    raise RuntimeError(f"CORRUPT_OR_FOREIGN_JOURNAL_ENTRY: cache mismatch for {jkey}")
                if jevt == "DISPATCH_STARTED":
                    if ev.get("request_sha256") != exp_rsha:
                        raise RuntimeError(f"CORRUPT_OR_FOREIGN_JOURNAL_ENTRY: request_sha256 mismatch for {jkey}")
                    if jkey in started_keys or exp_cache in started_cache_files:
                        raise RuntimeError(f"DUPLICATE_DISPATCH_STARTED: {jkey}")
                    started_keys[jkey] = exp_cache
                    started_cache_files.add(exp_cache)
                elif jevt == "DISPATCH_COMPLETED":
                    if jkey not in started_keys:
                        raise RuntimeError(f"CORRUPT_OR_FOREIGN_JOURNAL_ENTRY: DISPATCH_COMPLETED without DISPATCH_STARTED for {jkey}")
                    rf_chk = resp_dir / exp_cache
                    if not rf_chk.exists():
                        raise RuntimeError(f"COMPLETED_JOURNAL_MISSING_RESPONSE: {jkey} expected {exp_cache}")
                    rrec_chk = json.loads(rf_chk.read_text(encoding="utf-8"))
                    if not _validate_response_record(rrec_chk, manifest_sha256=expected_manifest_sha256, request_sha256=exp_rsha, alias_map_sha256=exp_asha):
                        raise RuntimeError(f"CORRUPT_OR_FOREIGN_RESPONSE: {exp_cache}")
                    completed_keys.add(jkey)
                else:
                    raise RuntimeError(f"CORRUPT_OR_FOREIGN_JOURNAL_ENTRY: unknown event {jevt!r}")
        for skey, cname in started_keys.items():
            if skey not in completed_keys and not (resp_dir / cname).exists():
                raise RuntimeError(f"UNCERTAIN_INFLIGHT_REQUEST_BLOCKED: {skey} started without completion or saved response.")

        # Validate all existing response and checkpoint artifacts
        cell_mc_by_key = {f"{c['case_id']}__{c['config']}": (c, mc) for c, mc in zip(cells, frozen["cells"])}
        expected_resp_by_cache = {
            _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], expected_manifest_sha256).name: mc
            for mc in frozen["cells"] if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION"
        }
        for existing_resp in resp_dir.glob("*.json"):
            if existing_resp.name not in expected_resp_by_cache:
                raise RuntimeError(f"FOREIGN_OR_UNEXPECTED_RESPONSE: {existing_resp.name}")
            mc_exp = expected_resp_by_cache[existing_resp.name]
            rrec = json.loads(existing_resp.read_text(encoding="utf-8"))
            if not _validate_response_record(rrec, manifest_sha256=expected_manifest_sha256, request_sha256=mc_exp["request_payload_sha256"], alias_map_sha256=mc_exp["alias_map_sha256"]):
                raise RuntimeError(f"CORRUPT_OR_FOREIGN_RESPONSE: {existing_resp.name}")
        for existing_ckpt in ckpt_dir.glob("*.json"):
            if existing_ckpt.stem not in cell_mc_by_key:
                raise RuntimeError(f"FOREIGN_OR_UNEXPECTED_CHECKPOINT: {existing_ckpt.name}")
            c_exp, mc_exp = cell_mc_by_key[existing_ckpt.stem]
            cdata = json.loads(existing_ckpt.read_text(encoding="utf-8"))
            if not _validate_checkpoint(cdata, manifest_sha256=expected_manifest_sha256, cell=c_exp, mc=mc_exp, resp_dir=resp_dir):
                raise RuntimeError(f"CHECKPOINT_CORRUPT_OR_FOREIGN: {existing_ckpt.stem}")

        max_live = int(frozen["planned_new_live_requests"])
        initial_executed = sum(1 for _, _, cname in expected_new_live_by_key.values() if (resp_dir / cname).exists())
        live_calls_made = 0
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
                    if not _validate_response_record(resp_rec, manifest_sha256=expected_manifest_sha256, request_sha256=rsha, alias_map_sha256=mc["alias_map_sha256"]):
                        raise RuntimeError(f"RESPONSE_MANIFEST_OR_HASH_MISMATCH: {resp_file.name}")
                    inf_src = "REUSED_IDENTICAL_BATCH_RESPONSE" if action == "REUSED_IDENTICAL_BATCH_RESPONSE" else "RESUMED_SAVED_RESPONSE"
                elif action == "REUSED_IDENTICAL_BATCH_RESPONSE":
                    raise RuntimeError(f"MISSING_SOURCE_RESPONSE_FOR_REUSE: {key} expected {resp_file.name}")
                else:
                    if initial_executed + live_calls_made >= max_live:
                        raise RuntimeError(f"UNIQUE_INFERENCE_BUDGET_EXCEEDED: {initial_executed + live_calls_made} >= {max_live}")
                    live_calls_made += 1
                    _append_journal(journal_path, {"event": "DISPATCH_STARTED", "key": key, "cache_file": resp_file.name, "request_sha256": rsha, "utc": datetime.now(timezone.utc).isoformat()})
                    print(f"[TASK03I {idx}/48] Calling Ollama for {key}...", flush=True)
                    resp_rec = _call_ollama_once(c["request_bytes"])
                    resp_rec["manifest_sha256"] = expected_manifest_sha256
                    resp_rec["methodology_version"] = TASK03I_C_VERSION
                    resp_rec["runtime_config"] = RUNTIME_CONFIG
                    resp_rec["model_digest"] = RUNTIME_CONFIG["pinned_model_digest"]
                    resp_rec["request_sha256"] = rsha
                    resp_rec["alias_map_sha256"] = mc["alias_map_sha256"]
                    resp_rec["response_content_sha256"] = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
                    _atomic_write_text(resp_file, json.dumps(resp_rec, indent=2, ensure_ascii=False) + "\n")
                    _append_journal(journal_path, {"event": "DISPATCH_COMPLETED", "key": key, "cache_file": resp_file.name, "response_content_sha256": resp_rec["response_content_sha256"], "utc": datetime.now(timezone.utc).isoformat()})
                    inf_src = "NEW_LIVE_REQUEST"
                resp_sha = resp_rec.get("response_content_sha256", "")

                if resp_rec.get("transport_status") != "OK":
                    out = {"overall_status": resp_rec.get("transport_status", "TRANSPORT_ERROR")}
                else:
                    out = evaluate_task03h_downstream(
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
            _atomic_write_text(run_dir / "TASK03I_PROGRESS.json", json.dumps({"completed": idx, "total": 48, "last": key, "elapsed_s": round(time.monotonic() - t0, 1)}, indent=2) + "\n")

        finalize_task03i_run(run_dir=run_dir, manifest_sha256=expected_manifest_sha256, expected_cells=cells, frozen_manifest=frozen, _lock_held=True)
    finally:
        if lock_path.exists():
            lock_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03I-C Final Paired Benchmark Runner")
    parser.add_argument("--mode", choices=["preflight", "execute", "resume", "finalize"], default="preflight")
    parser.add_argument("--authorize-live-task03i", action="store_true")
    parser.add_argument("--expected-manifest-sha256", default="")
    args = parser.parse_args()

    if args.mode in ("execute", "resume"):
        if not args.authorize_live_task03i or not args.expected_manifest_sha256:
            raise SystemExit("LIVE EXECUTION BLOCKED: --authorize-live-task03i and --expected-manifest-sha256 required.")
        execute_or_resume(args.mode, args.expected_manifest_sha256)
        return

    if args.mode == "finalize":
        if not args.expected_manifest_sha256:
            raise SystemExit("FINALIZE BLOCKED: --expected-manifest-sha256 required.")
        cells = build_all_48_task03i_cells()
        frozen = validate_all_cells_pre_dispatch(manifest_path=MANIFEST_PATH, expected_manifest_sha256=args.expected_manifest_sha256, cells=cells)
        finalize_task03i_run(run_dir=RUNS_ROOT / args.expected_manifest_sha256[:12], manifest_sha256=args.expected_manifest_sha256, expected_cells=cells, frozen_manifest=frozen)
        return

    manifest = run_preflight()
    print(
        "TASK03I_FINAL_PREFLIGHT_OK",
        "manifest_sha256=" + _sha256_file(MANIFEST_PATH),
        "new_live=" + str(manifest["planned_new_live_requests"]),
        "reused_batch=" + str(manifest["planned_reused_identical_batch"]),
        "det_abstain=" + str(manifest["planned_deterministic_preflight_abstentions"]),
        "additional_llm=0",
    )


if __name__ == "__main__":
    main()
