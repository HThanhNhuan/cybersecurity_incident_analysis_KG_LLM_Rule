"""Task 03J-E Incremental Batch-Authorized Benchmark Runner.

Replaces single-ticket canary + unrestricted execution with staged, researcher-controlled
batches capped at <= 10 new unique live inference requests per batch.

Zero LLM inference is executed during --mode preflight or --mode finalize.
Preserves all historical Task 03J-C / 03J-D / 03I / 03H / 03G artifacts untouched.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.detection_spec.detection_spec_models import DetectionSpecification
from backend.detection_spec.gsel_v2 import materialize_gsel_v2_candidates
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.task03g_evaluator import (
    _build_val_ctx,
    canonicalize_task03g_spec,
    verify_task03g_c0,
)
from backend.services.task03j_a_brgdg import (
    BrgdgSelectionDecision,
    compute_task03j_a_kg_requirement_attribution,
)
from backend.services.task03j_e_brgdg import (
    BRGDG_REQUIRED_TOP_LEVEL_FIELDS,
    TASK03J_E_BRGDG_SYSTEM_PROMPT,
    TASK03J_E_VERSION,
    assess_task03j_e_feasibility,
    build_brgdg_response_schema,
    build_task03j_e_ollama_chat_payload,
    build_task03j_e_selection_payload,
    extract_behavioral_requirements_v2,
    map_requirements_to_candidates_v2,
    verify_task03j_e_behavioral_completeness,
)
from scripts.run_task03_experiment import (
    BAL_GT_PATH,
    OUT_DIR,
    RUNTIME_CONFIG,
    _call_ollama_once,
    _sha256_bytes,
    _sha256_file,
    replay_task03_rule,
    verify_ollama_model_digest,
)
from scripts.run_task03c_full_benchmark import _estimate_tokens
from scripts.run_task03g_improved_benchmark import _cache_response_path
from scripts.run_task03i_final_benchmark import build_all_48_task03i_cells

RELEASE_DIR = OUT_DIR / "task03j_e_corrective_release"
RUNS_ROOT = OUT_DIR / "task03j_e_runs"
REQ_DIR = RELEASE_DIR / "requests"
REG_DIR = RELEASE_DIR / "canonical_registries"
ALIAS_DIR = RELEASE_DIR / "alias_maps"
REQ_BUNDLE_DIR = RELEASE_DIR / "requirement_bundles"
MANIFEST_PATH = RELEASE_DIR / "TASK03J_E_EXECUTION_MANIFEST.json"
DISPATCH_PATH = RELEASE_DIR / "TASK03J_E_DISPATCH_PLAN.json"
BUDGET_PATH = RELEASE_DIR / "TASK03J_E_CONTEXT_BUDGET_REPORT.json"
RUNTIME_PATH = RELEASE_DIR / "TASK03J_E_RUNTIME_CONFIG.json"
BATCH_01_PLAN_PATH = RELEASE_DIR / "TASK03J_E_BATCH_01_PLAN.json"

MAX_BATCH_LIVE_REQUESTS = 10

# Diverse Batch 1 priority order covering response-contract, multi-obs DNF,
# registry_event parent-path, file_event, CLI switch/process target, unsupported req,
# objective tokenization, and alternative claims across M2_A, M3, M2_B.
DIVERSE_BATCH_01_PRIORITY: List[Tuple[str, str, str]] = [
    ("pub_01_", "M3", "response_contract_and_process_target"),
    ("pub_06_", "M3", "registry_event_parent_path_granularity_p35"),
    ("syn_01_", "M3", "multi_obs_dnf_selection_id_p32_and_alt_claims"),
    ("syn_02_", "M3", "objective_tokenization_p37_and_multi_obs"),
    ("syn_07_", "M3", "file_event_telemetry_role_p36"),
    ("pub_02_", "M2_B", "cli_switch_and_process_target"),
    ("pub_04_", "M3", "alternative_claims_and_unsupported_req"),
    ("syn_03_", "M2_A", "multi_obs_dnf_m2a_coverage"),
    ("pub_06_", "M2_B", "registry_event_cross_config_m2b"),
    ("pub_05_", "M3", "unsupported_req_and_reduced_scope_p34"),
    ("pub_03_", "M3", "additional_core_case_coverage"),
    ("syn_04_", "M3", "additional_synthetic_coverage"),
]


def _check_task03j_context_budget(user_prompt: str, schema_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Conservative token budget check against num_ctx - num_predict."""
    sys_tok = _estimate_tokens(TASK03J_E_BRGDG_SYSTEM_PROMPT)
    usr_tok = _estimate_tokens(user_prompt)
    schema_tok = _estimate_tokens(json.dumps(schema_dict))
    raw_in = sys_tok["tokens"] + usr_tok["tokens"] + schema_tok["tokens"] + 128
    buffered_in = int(raw_in * 1.15)
    num_ctx = int(RUNTIME_CONFIG["num_ctx"])
    num_predict = int(RUNTIME_CONFIG["num_predict"])
    ok = (buffered_in + num_predict) <= num_ctx
    return {
        "tokenizer": usr_tok["tokenizer"],
        "raw_estimated_input_tokens": raw_in,
        "buffered_input_tokens_1_15x": buffered_in,
        "num_ctx": num_ctx,
        "num_predict": num_predict,
        "budget_safe": ok,
        "blocker": None if ok else f"CONTEXT_BUDGET_EXCEEDED: {buffered_in}+{num_predict}>{num_ctx}",
    }


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _append_journal(journal_path: Path, entry: Dict[str, Any]) -> None:
    journal_path.parent.mkdir(parents=True, exist_ok=True)
    with open(journal_path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def _collect_task03j_e_hashes() -> Dict[str, str]:
    files = [
        ROOT / "backend" / "services" / "task03j_e_brgdg.py",
        ROOT / "backend" / "services" / "task03j_a_brgdg.py",
        ROOT / "backend" / "services" / "task03i_c_methodology.py",
        ROOT / "backend" / "services" / "task03g_evaluator.py",
        ROOT / "scripts" / "run_task03j_e_incremental_benchmark.py",
        BAL_GT_PATH,
    ]
    return {str(p.relative_to(ROOT)).replace("\\", "/"): _sha256_file(p) for p in files}


def validate_and_resolve_task03j_e_decision(
    *,
    content_str: str,
    alias_maps: Dict[str, Any],
) -> Dict[str, Any]:
    """Parse BrgdgSelectionDecision with strict 14-field & conditional contract checks."""
    try:
        raw_obj = json.loads(content_str)
    except Exception as exc:
        return {"ok": False, "failure_category": "JSON_PARSE_FAILED", "errors": [str(exc)], "raw_obj": None, "parsed": None}

    if not isinstance(raw_obj, dict):
        return {"ok": False, "failure_category": "SCHEMA_VALIDATION_FAILED", "errors": ["Response must be a JSON object"], "raw_obj": raw_obj, "parsed": None}

    missing_fields = [f for f in BRGDG_REQUIRED_TOP_LEVEL_FIELDS if f not in raw_obj]
    if missing_fields:
        return {
            "ok": False,
            "failure_category": "MISSING_REQUIRED_CONTRACT_FIELDS",
            "errors": [f"Missing required top-level fields: {missing_fields}"],
            "raw_obj": raw_obj,
            "parsed": None,
        }

    try:
        parsed = BrgdgSelectionDecision.model_validate(raw_obj)
    except Exception as exc:
        return {"ok": False, "failure_category": "SCHEMA_VALIDATION_FAILED", "errors": [str(exc)], "raw_obj": raw_obj, "parsed": None}

    if parsed.abstain:
        if not str(parsed.abstention_or_partial_scope_reason or "").strip():
            return {"ok": False, "failure_category": "MISSING_ABSTENTION_REASON", "errors": ["Abstained decision requires non-empty abstention_or_partial_scope_reason"], "raw_obj": raw_obj, "parsed": parsed}
        if parsed.selected_aliases or parsed.predicate_groups:
            return {"ok": False, "failure_category": "ABSTAINED_WITH_PREDICATE_SELECTIONS", "errors": ["Abstained decision must not include selected_aliases or predicate_groups"], "raw_obj": raw_obj, "parsed": parsed}
        return {"ok": True, "parsed": parsed, "raw_obj": raw_obj, "resolved_candidate_ids": [], "serialized_condition": "", "resolved_graph_aliases": []}

    cand_map = alias_maps.get("candidate_alias_to_id") or {}
    graph_map = alias_maps.get("graph_alias_to_item") or {}

    if not str(parsed.detection_objective or "").strip():
        return {"ok": False, "failure_category": "MISSING_DETECTION_OBJECTIVE", "errors": ["Non-abstained decision requires non-empty detection_objective"], "raw_obj": raw_obj, "parsed": parsed}

    if not parsed.predicate_groups:
        return {"ok": False, "failure_category": "EMPTY_PREDICATE_GROUPS", "errors": ["predicate_groups empty"], "raw_obj": raw_obj, "parsed": parsed}

    resolved_cids: List[str] = []
    seen_cids = set()
    pg_aliases_set = set()
    branch_exprs: List[str] = []
    for grp in parsed.predicate_groups:
        if not grp:
            return {"ok": False, "failure_category": "EMPTY_DNF_BRANCH", "errors": ["empty branch in predicate_groups"], "raw_obj": raw_obj, "parsed": parsed}
        b_cids: List[str] = []
        for al in grp:
            if al not in cand_map:
                return {"ok": False, "failure_category": "UNAUTHORIZED_CANDIDATE_ALIAS", "errors": [f"Unknown alias: {al}"], "raw_obj": raw_obj, "parsed": parsed}
            pg_aliases_set.add(al)
            cid = cand_map[al]
            b_cids.append(cid)
            if cid not in seen_cids:
                seen_cids.add(cid)
                resolved_cids.append(cid)
        branch_exprs.append(" and ".join(b_cids) if len(b_cids) == 1 else "(" + " and ".join(b_cids) + ")")

    if any(al not in cand_map for al in parsed.selected_aliases):
        return {"ok": False, "failure_category": "UNAUTHORIZED_CANDIDATE_ALIAS", "errors": ["selected_aliases contains unauthorized alias"], "raw_obj": raw_obj, "parsed": parsed}

    if set(parsed.selected_aliases) != pg_aliases_set:
        return {
            "ok": False,
            "failure_category": "SELECTED_ALIASES_MISMATCH_PREDICATE_GROUPS",
            "errors": [f"selected_aliases {sorted(set(parsed.selected_aliases))} != predicate_groups union {sorted(pg_aliases_set)}"],
            "raw_obj": raw_obj,
            "parsed": parsed,
        }

    cond_str = " or ".join(branch_exprs)
    cited_graph = list(parsed.evidence_utilization_and_graph_citations.graph_evidence_aliases or [])
    for ga in cited_graph:
        if ga not in graph_map:
            return {"ok": False, "failure_category": "UNAUTHORIZED_GRAPH_ALIAS", "errors": [f"Unknown graph alias: {ga}"], "raw_obj": raw_obj, "parsed": parsed}

    return {
        "ok": True,
        "parsed": parsed,
        "raw_obj": raw_obj,
        "resolved_candidate_ids": resolved_cids,
        "serialized_condition": cond_str,
        "resolved_graph_aliases": cited_graph,
    }


def evaluate_task03j_e_downstream(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: Any,
    alias_maps: Dict[str, Any],
    req_bundle: Any,
    req_mapping: Dict[str, Any],
    decision_content_str: str,
    allow_unambiguous_rank_refs: bool = False,
) -> Dict[str, Any]:
    """Schema -> alias resolution -> materialization -> C0 -> P32-P37 verifier -> Sigma compilation & pySigma."""
    res: Dict[str, Any] = {
        "methodology_version": TASK03J_E_VERSION,
        "overall_status": "FAILED",
        "failure_category": None,
        "decision_valid": False,
        "abstained": False,
        "materialization_status": "NOT_RUN",
        "c0_accepted": False,
        "behavioral_verification": None,
        "sigma_yaml": None,
        "final_spec_dict": None,
        "llm_cited_graph_evidence_ids": [],
        "errors": [],
    }
    dec = validate_and_resolve_task03j_e_decision(content_str=decision_content_str, alias_maps=alias_maps)
    if not dec["ok"]:
        res["failure_category"] = dec["failure_category"]
        res["overall_status"] = dec["failure_category"]
        res["errors"] = dec["errors"]
        return res

    res["decision_valid"] = True
    parsed: BrgdgSelectionDecision = dec["parsed"]
    res["generated_objective"] = parsed.detection_objective
    res["llm_cited_graph_evidence_ids"] = dec["resolved_graph_aliases"]

    if parsed.abstain:
        res["abstained"] = True
        res["overall_status"] = "ABSTAINED"
        res["materialization_status"] = "ABSTAINED"
        return res

    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id=f"task03je_{ticket['case_id']}",
        title=ticket["title"],
        detection_objective=parsed.detection_objective,
        logsource_category=ticket["logsource_category"],
        selected_candidate_ids=dec["resolved_candidate_ids"],
        condition=dec["serialized_condition"],
        gsel_bundle=gsel_bundle,
    )
    res["materialization_status"] = mat["status"]
    if mat["status"] != "MATERIALIZED" or not mat.get("spec_dict"):
        res["failure_category"] = "MATERIALIZATION_FAILED"
        res["overall_status"] = "MATERIALIZATION_FAILED"
        res["errors"] = mat.get("errors") or ["Materialization failed."]
        return res

    spec_dict = mat["spec_dict"]
    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    res["c0_accepted"] = bool(c0_res.get("c0_accepted"))
    if not res["c0_accepted"]:
        res["failure_category"] = "C0_REJECTED"
        res["overall_status"] = "C0_REJECTED"
        res["errors"] = [str(v) for v in (c0_res.get("c0_violations") or [])]
        return res

    beh_ver = verify_task03j_e_behavioral_completeness(
        ticket=ticket,
        gsel_bundle=gsel_bundle,
        alias_maps=alias_maps,
        req_bundle=req_bundle,
        req_mapping=req_mapping,
        spec_dict=spec_dict,
        selected_aliases=parsed.selected_aliases,
        declared_global_claims=parsed.global_required_claims,
        declared_branch_local_claims=parsed.branch_local_required_claims,
        declared_alternative_groups=parsed.alternative_claim_groups,
        declared_unsupported_reqs=parsed.unsupported_or_unresolved_requirements,
        generated_objective=parsed.detection_objective,
        declared_requirement_coverage_claims=parsed.requirement_coverage_claims,
        cited_graph_aliases=dec["resolved_graph_aliases"],
        identified_requirements=parsed.identified_requirements,
        requirement_to_candidate_mappings=parsed.requirement_to_candidate_mappings,
        reduced_scope_explicit=parsed.reduced_scope_explicit,
        observed_facts=fus["observed_facts"],
        reference_guidance=fus["reference_guidance"],
        allow_unambiguous_rank_refs=allow_unambiguous_rank_refs,
    )
    res["behavioral_verification"] = beh_ver
    if not beh_ver.get("verified_structural_coverage"):
        res["failure_category"] = "BEHAVIORAL_VERIFICATION_REJECTED"
        res["overall_status"] = "BEHAVIORAL_VERIFICATION_REJECTED"
        res["errors"] = list(beh_ver.get("violations") or [])
        res["final_spec_dict"] = spec_dict
        return res

    val_ctx = _build_val_ctx(ticket, fus, "task03je")
    canon_res = canonicalize_task03g_spec(
        ticket=ticket,
        spec_dict=spec_dict,
        gsel_bundle=gsel_bundle,
        validator_context=val_ctx,
    )
    final_spec_dict = canon_res.get("canonical_spec_dict")
    if not canon_res.get("equivalence_verified") or not canon_res.get("revalidated") or not final_spec_dict:
        res["failure_category"] = "CANONICALIZATION_FAILED"
        res["overall_status"] = "CANONICALIZATION_FAILED"
        res["errors"] = list(canon_res.get("validator_messages") or [canon_res.get("status", "CANONICALIZATION_FAILED")])
        return res

    res["final_spec_dict"] = final_spec_dict
    try:
        spec_model = DetectionSpecification.model_validate(final_spec_dict)
        comp = DeterministicSigmaCompiler().compile(spec_model, val_ctx)
        if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
            res["failure_category"] = "SIGMA_COMPILATION_FAILED"
            res["overall_status"] = "SIGMA_COMPILATION_FAILED"
            res["errors"] = [e.message for e in comp.errors]
            return res
        pys = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
        if len(pys.errors) > 0:
            res["failure_category"] = "PYSIGMA_VALIDATION_FAILED"
            res["overall_status"] = "PYSIGMA_VALIDATION_FAILED"
            res["errors"] = list(pys.errors)
            return res
        res["sigma_yaml"] = comp.yaml_rule
        res["overall_status"] = "SUCCEEDED"
        return res
    except Exception as exc:
        res["failure_category"] = "COMPILATION_EXCEPTION"
        res["overall_status"] = "COMPILATION_EXCEPTION"
        res["errors"] = [str(exc)]
        return res


def build_all_48_task03j_e_cells() -> List[Dict[str, Any]]:
    """Build all 48 (case_id, config) cells deterministically under Task 03J-E."""
    base_cells = build_all_48_task03i_cells()
    schema_dict = build_brgdg_response_schema()
    out_cells: List[Dict[str, Any]] = []
    for c in base_cells:
        req_bundle = extract_behavioral_requirements_v2(ticket=c["ticket"], gsel_bundle=c["gb"], fus=c["fus"])
        req_map = map_requirements_to_candidates_v2(
            req_bundle=req_bundle,
            gsel_bundle=c["gb"],
            canonical_registry=c["reg"],
            alias_maps=c["alias_maps"],
            attrs=c["attrs"],
        )
        feas = assess_task03j_e_feasibility(
            ticket=c["ticket"],
            gsel_bundle=c["gb"],
            canonical_registry=c["reg"],
            alias_maps=c["alias_maps"],
            req_bundle=req_bundle,
            req_mapping=req_map,
        )
        kg_attr = compute_task03j_a_kg_requirement_attribution(
            config=c["config"],
            fus=c["fus"],
            req_mapping=req_map,
            attrs=c["attrs"],
            canonical_registry=c["reg"],
            alias_maps=c["alias_maps"],
        )
        sel_pkg = build_task03j_e_selection_payload(
            ticket=c["ticket"],
            fus=c["fus"],
            gsel_bundle=c["gb"],
            canonical_registry=c["reg"],
            feasibility_summary=c["feas"],
            req_bundle=req_bundle,
            req_mapping=req_map,
        )
        user_prompt_str = json.dumps(sel_pkg["payload"], sort_keys=True, ensure_ascii=False)
        req_payload = build_task03j_e_ollama_chat_payload(user_prompt_str, RUNTIME_CONFIG, schema_dict)
        req_bytes = (json.dumps(req_payload, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        req_sha = _sha256_bytes(req_bytes)
        budget = _check_task03j_context_budget(user_prompt_str, schema_dict)
        req_bundle_bytes = (req_bundle.model_dump_json(indent=2) + "\n").encode("utf-8")

        out_cells.append({
            **c,
            "req_bundle": req_bundle,
            "req_bundle_bytes": req_bundle_bytes,
            "req_map": req_map,
            "feas_3j": feas,
            "kg_attr_3j": kg_attr,
            "alias_maps": sel_pkg["alias_maps"],
            "alias_bytes": (json.dumps(sel_pkg["alias_maps"], sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"),
            "request_bytes": req_bytes,
            "request_sha256": req_sha,
            "budget": budget,
        })
    return out_cells


def _assign_batches(dispatch_cells: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Assign each of the 48 cells to a staged batch with <= 10 NEW_LIVE_REQUESTs per batch."""
    by_key = {f"{d['case_id']}__{d['config']}": d for d in dispatch_cells}
    batch1_keys: List[str] = []
    batch1_reasons: Dict[str, str] = {}

    for cid_prefix, cfg, reason in DIVERSE_BATCH_01_PRIORITY:
        match_keys = [
            k for k, d in by_key.items()
            if d["case_id"].startswith(cid_prefix) and d["config"] == cfg and d["dispatch_action"] == "NEW_LIVE_REQUEST"
        ]
        for k in match_keys:
            if k not in batch1_keys and len(batch1_keys) < MAX_BATCH_LIVE_REQUESTS:
                batch1_keys.append(k)
                batch1_reasons[k] = reason

    other_new_keys = [
        f"{d['case_id']}__{d['config']}"
        for d in dispatch_cells
        if d["dispatch_action"] == "NEW_LIVE_REQUEST" and f"{d['case_id']}__{d['config']}" not in batch1_keys
    ]
    key_to_batch: Dict[str, str] = {k: "batch_01" for k in batch1_keys}
    for idx, k in enumerate(other_new_keys):
        bnum = 2 + (idx // MAX_BATCH_LIVE_REQUESTS)
        key_to_batch[k] = f"batch_{bnum:02d}"

    for d in dispatch_cells:
        k = f"{d['case_id']}__{d['config']}"
        if d["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            d["batch_id"] = "batch_00_preflight"
        elif d["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE":
            src = d["reuses_identical_input_from"]
            d["batch_id"] = key_to_batch.get(src, "batch_02")
        else:
            d["batch_id"] = key_to_batch[k]
        if k in batch1_reasons:
            d["batch_01_selection_reason"] = batch1_reasons[k]

    b1_cells = [d for d in dispatch_cells if d["batch_id"] == "batch_01"]
    return {
        "task": "TASK03J_E_BATCH_01_PLAN",
        "max_new_live_requests_per_batch": MAX_BATCH_LIVE_REQUESTS,
        "batch_01_new_live_requests": sum(1 for d in b1_cells if d["dispatch_action"] == "NEW_LIVE_REQUEST"),
        "batch_01_reused_requests": sum(1 for d in b1_cells if d["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE"),
        "batch_01_cells": b1_cells,
    }


def run_preflight() -> Dict[str, Any]:
    for d in (RELEASE_DIR, REQ_DIR, REG_DIR, ALIAS_DIR, REQ_BUNDLE_DIR):
        d.mkdir(parents=True, exist_ok=True)

    cells = build_all_48_task03j_e_cells()
    seen_live_req: Dict[str, str] = {}
    seen_live_alias: Dict[str, str] = {}
    manifest_cells: List[Dict[str, Any]] = []
    dispatch_cells: List[Dict[str, Any]] = []
    budget_rows: List[Dict[str, Any]] = []

    planned_new = 0
    planned_reused = 0
    planned_abstain = 0

    for c in cells:
        cid, cfg = c["case_id"], c["config"]
        key = f"{cid}__{cfg}"
        (REQ_DIR / f"{key}.json").write_bytes(c["request_bytes"])
        (REG_DIR / f"{key}.json").write_bytes(c["reg_bytes"])
        (ALIAS_DIR / f"{key}.json").write_bytes(c["alias_bytes"])
        (REQ_BUNDLE_DIR / f"{key}.json").write_bytes(c["req_bundle_bytes"])

        rsha = c["request_sha256"]
        reg_sha = _sha256_bytes(c["reg_bytes"])
        alias_sha = _sha256_bytes(c["alias_bytes"])
        rb_sha = _sha256_bytes(c["req_bundle_bytes"])
        fst = c["feas_3j"]["feasibility_status"]

        if fst in ("INSUFFICIENT_EVIDENCE", "UNSUPPORTED_DETECTION_SEMANTICS", "NO_SUPPORTED_CANDIDATE_MAPPING"):
            act = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
            reused_from = None
            planned_abstain += 1
        elif rsha in seen_live_req and seen_live_alias.get(rsha) == alias_sha:
            act = "REUSED_IDENTICAL_BATCH_RESPONSE"
            reused_from = seen_live_req[rsha]
            planned_reused += 1
        else:
            act = "NEW_LIVE_REQUEST"
            reused_from = None
            seen_live_req[rsha] = key
            seen_live_alias[rsha] = alias_sha
            planned_new += 1

        budget_rows.append({"case_id": cid, "config": cfg, "dispatch_action": act, **c["budget"]})
        dispatch_cells.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "dispatch_action": act,
            "request_payload_sha256": rsha,
            "alias_map_sha256": alias_sha,
            "reuses_identical_input_from": reused_from,
            "budget": c["budget"],
        })
        manifest_cells.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "dispatch_action": act,
            "canonical_registry_sha256": reg_sha,
            "alias_map_sha256": alias_sha,
            "requirement_bundle_sha256": rb_sha,
            "request_payload_sha256": rsha,
            "reuses_identical_input_from": reused_from,
            "budget": c["budget"],
        })

    batch_01_plan = _assign_batches(dispatch_cells)
    for mc, dc in zip(manifest_cells, dispatch_cells):
        mc["batch_id"] = dc["batch_id"]

    _atomic_write_text(RUNTIME_PATH, json.dumps(RUNTIME_CONFIG, indent=2) + "\n")
    _atomic_write_text(
        BUDGET_PATH,
        json.dumps(
            {
                "task": "TASK03J_E_CONTEXT_BUDGET_REPORT",
                "num_ctx": RUNTIME_CONFIG["num_ctx"],
                "num_predict": RUNTIME_CONFIG["num_predict"],
                "all_budget_safe": all(b["budget_safe"] for b in budget_rows),
                "min_buffered_tokens": min(b["buffered_input_tokens_1_15x"] for b in budget_rows),
                "max_buffered_tokens": max(b["buffered_input_tokens_1_15x"] for b in budget_rows),
                "cells": budget_rows,
            },
            indent=2,
        )
        + "\n",
    )
    _atomic_write_text(
        DISPATCH_PATH,
        json.dumps(
            {
                "task": "TASK03J_E_DISPATCH_PLAN",
                "total_cells": 48,
                "planned_new_live_requests": planned_new,
                "planned_reused_identical_batch": planned_reused,
                "planned_deterministic_preflight_abstentions": planned_abstain,
                "max_new_live_requests_per_batch": MAX_BATCH_LIVE_REQUESTS,
                "cells": dispatch_cells,
            },
            indent=2,
        )
        + "\n",
    )
    _atomic_write_text(BATCH_01_PLAN_PATH, json.dumps(batch_01_plan, indent=2) + "\n")

    manifest = {
        "task": "TASK03J_E_EXECUTION_MANIFEST",
        "methodology_version": TASK03J_E_VERSION,
        "runtime_config": RUNTIME_CONFIG,
        "planned_new_live_requests": planned_new,
        "planned_reused_identical_batch": planned_reused,
        "planned_deterministic_preflight_abstentions": planned_abstain,
        "max_new_live_requests_per_batch": MAX_BATCH_LIVE_REQUESTS,
        "input_hashes": _collect_task03j_e_hashes(),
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
    current_hashes = _collect_task03j_e_hashes()
    if frozen.get("input_hashes") != current_hashes:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Input/code hashes changed since manifest freeze")
    if len(frozen.get("cells") or []) != len(cells):
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Cell count mismatch")
    for c, mc in zip(cells, frozen["cells"]):
        if c["case_id"] != mc["case_id"] or c["config"] != mc["config"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Cell order mismatch at {c['case_id']}__{c['config']}")
        if c["request_sha256"] != mc["request_payload_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Request hash drift at {c['case_id']}__{c['config']}")
        if not mc["budget"]["budget_safe"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Budget unsafe at {c['case_id']}__{c['config']}")
    return frozen


def _validate_response_record(resp_rec: Dict[str, Any], *, manifest_sha256: str, request_sha256: str, alias_map_sha256: str) -> bool:
    return (
        isinstance(resp_rec, dict)
        and resp_rec.get("manifest_sha256") == manifest_sha256
        and resp_rec.get("request_sha256") == request_sha256
        and resp_rec.get("alias_map_sha256") == alias_map_sha256
        and isinstance(resp_rec.get("content"), str)
    )


def _validate_checkpoint(cdata: Dict[str, Any], *, manifest_sha256: str, cell: Dict[str, Any], mc: Dict[str, Any], resp_dir: Path) -> bool:
    if not isinstance(cdata, dict) or cdata.get("manifest_sha256") != manifest_sha256:
        return False
    if cdata.get("case_id") != cell["case_id"] or cdata.get("config") != cell["config"]:
        return False
    if cdata.get("request_sha256") != mc["request_payload_sha256"]:
        return False
    if mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
        return cdata.get("inference_source") == "DETERMINISTIC_PREFLIGHT_ABSTENTION"
    resp_file = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
    return resp_file.exists()


def execute_or_resume(
    mode: str,
    expected_manifest_sha256: str,
    batch_id: str = "batch_01",
    max_new_live_requests: int = MAX_BATCH_LIVE_REQUESTS,
) -> Dict[str, Any]:
    """Execute or resume a researcher-authorized batch (strictly <= 10 new live requests)."""
    if max_new_live_requests < 1 or max_new_live_requests > MAX_BATCH_LIVE_REQUESTS:
        raise ValueError(f"max_new_live_requests must be in [1, {MAX_BATCH_LIVE_REQUESTS}], got {max_new_live_requests}")

    cells = build_all_48_task03j_e_cells()
    frozen = validate_all_cells_pre_dispatch(
        manifest_path=MANIFEST_PATH,
        expected_manifest_sha256=expected_manifest_sha256,
        cells=cells,
    )
    if mode in ("execute", "resume"):
        verify_ollama_model_digest(
            tags_endpoint=RUNTIME_CONFIG["tags_endpoint"],
            model=RUNTIME_CONFIG["model"],
            pinned_digest=RUNTIME_CONFIG["pinned_model_digest"],
        )

    run_dir = RUNS_ROOT / expected_manifest_sha256[:12]
    resp_dir = run_dir / "responses"
    ckpt_dir = run_dir / "checkpoints"
    journal_path = run_dir / "TASK03J_E_DISPATCH_JOURNAL.jsonl"
    for d in (run_dir, resp_dir, ckpt_dir):
        d.mkdir(parents=True, exist_ok=True)

    lock_path = run_dir / ".run.lock"
    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(fd, "w", encoding="utf-8") as lf:
            lf.write(f"pid={os.getpid()} mode={mode} batch_id={batch_id} utc={datetime.now(timezone.utc).isoformat()}\n")
    except FileExistsError as exc:
        raise RuntimeError(f"CONCURRENT_WRITER_BLOCKED: Lock exists at {lock_path}") from exc

    try:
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
        completed_keys: set[str] = set()
        if journal_path.exists():
            for line in journal_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                ev = json.loads(line)
                jkey = ev.get("key")
                if jkey not in expected_new_live_by_key:
                    raise RuntimeError(f"CORRUPT_OR_FOREIGN_JOURNAL_ENTRY: {jkey!r}")
                _, _, exp_cache = expected_new_live_by_key[jkey]
                if ev.get("event") == "DISPATCH_STARTED":
                    if jkey in started_keys:
                        raise RuntimeError(f"DUPLICATE_DISPATCH_STARTED: {jkey}")
                    started_keys[jkey] = exp_cache
                elif ev.get("event") == "DISPATCH_COMPLETED":
                    if jkey not in started_keys or not (resp_dir / exp_cache).exists():
                        raise RuntimeError(f"COMPLETED_JOURNAL_MISSING_RESPONSE: {jkey}")
                    completed_keys.add(jkey)
        for skey, cname in started_keys.items():
            if skey not in completed_keys and not (resp_dir / cname).exists():
                raise RuntimeError(f"UNCERTAIN_INFLIGHT_REQUEST_BLOCKED: {skey}")

        cell_mc_by_key = {f"{c['case_id']}__{c['config']}": (c, mc) for c, mc in zip(cells, frozen["cells"])}
        for existing_ckpt in ckpt_dir.glob("*.json"):
            if existing_ckpt.stem not in cell_mc_by_key:
                raise RuntimeError(f"FOREIGN_OR_UNEXPECTED_CHECKPOINT: {existing_ckpt.name}")
            c_exp, mc_exp = cell_mc_by_key[existing_ckpt.stem]
            cdata = json.loads(existing_ckpt.read_text(encoding="utf-8"))
            if not _validate_checkpoint(cdata, manifest_sha256=expected_manifest_sha256, cell=c_exp, mc=mc_exp, resp_dir=resp_dir):
                raise RuntimeError(f"CHECKPOINT_CORRUPT_OR_FOREIGN: {existing_ckpt.stem}")

        live_calls_made = 0
        processed_keys: List[str] = []
        stopped_due_to_cap = False

        if mode in ("execute", "resume"):
            for c, mc in zip(cells, frozen["cells"]):
                key = f"{c['case_id']}__{c['config']}"
                if batch_id != "all" and mc.get("batch_id") != batch_id and mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                    continue
                ckpt_file = ckpt_dir / f"{key}.json"
                if ckpt_file.exists() and mode == "resume":
                    continue

                action = mc["dispatch_action"]
                rsha = c["request_sha256"]
                resp_file = _cache_response_path(resp_dir, rsha, mc["alias_map_sha256"], expected_manifest_sha256)
                resp_rec: Dict[str, Any] = {}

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
                            raise RuntimeError(f"INVALID_CACHED_RESPONSE: {resp_file.name}")
                        inf_src = "REUSED_IDENTICAL_BATCH"
                    else:
                        if live_calls_made >= max_new_live_requests:
                            stopped_due_to_cap = True
                            break
                        _append_journal(
                            journal_path,
                            {
                                "event": "DISPATCH_STARTED",
                                "key": key,
                                "batch_id": batch_id,
                                "request_sha256": rsha,
                                "utc": datetime.now(timezone.utc).isoformat(),
                            },
                        )
                        t0 = time.monotonic()
                        content_str, raw_meta = _call_ollama_once(
                            json.loads(c["request_bytes"].decode("utf-8"))
                        )
                        lat = round(time.monotonic() - t0, 3)
                        resp_rec = {
                            "manifest_sha256": expected_manifest_sha256,
                            "request_sha256": rsha,
                            "alias_map_sha256": mc["alias_map_sha256"],
                            "origin_key": key,
                            "batch_id": batch_id,
                            "latency_s": lat,
                            "content": content_str,
                            "meta": raw_meta,
                        }
                        _atomic_write_text(resp_file, json.dumps(resp_rec, indent=2) + "\n")
                        _append_journal(
                            journal_path,
                            {
                                "event": "DISPATCH_COMPLETED",
                                "key": key,
                                "batch_id": batch_id,
                                "request_sha256": rsha,
                                "latency_s": lat,
                                "utc": datetime.now(timezone.utc).isoformat(),
                            },
                        )
                        live_calls_made += 1
                        inf_src = "NEW_LIVE_INFERENCE"
                    resp_sha = _sha256_bytes(resp_rec["content"].encode("utf-8"))
                    out = evaluate_task03j_e_downstream(
                        ticket=c["ticket"],
                        fus=c["fus"],
                        gsel_bundle=c["gb"],
                        alias_maps=c["alias_maps"],
                        req_bundle=c["req_bundle"],
                        req_mapping=c["req_map"],
                        decision_content_str=resp_rec["content"],
                    )
                    if out.get("overall_status") == "SUCCEEDED" and out.get("final_spec_dict"):
                        out["replay"] = replay_task03_rule(
                            case_id=c["case_id"],
                            spec_dict=out["final_spec_dict"],
                        )

                ckpt_data = {
                    "manifest_sha256": expected_manifest_sha256,
                    "case_id": c["case_id"],
                    "config": c["config"],
                    "batch_id": mc.get("batch_id"),
                    "request_sha256": rsha,
                    "response_sha256": resp_sha,
                    "inference_source": inf_src,
                    "result": out,
                }
                _atomic_write_text(ckpt_file, json.dumps(ckpt_data, indent=2) + "\n")
                processed_keys.append(key)

        summary = {
            "mode": mode,
            "batch_id": batch_id,
            "manifest_sha256": expected_manifest_sha256,
            "live_calls_made": live_calls_made,
            "max_new_live_requests": max_new_live_requests,
            "stopped_due_to_cap": stopped_due_to_cap,
            "processed_keys": processed_keys,
            "total_checkpoints_present": len(list(ckpt_dir.glob("*.json"))),
        }
        _atomic_write_text(run_dir / f"TASK03J_E_BATCH_REPORT_{batch_id}.json", json.dumps(summary, indent=2) + "\n")
        return summary
    finally:
        if lock_path.exists():
            lock_path.unlink()


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03J-E Incremental Batch-Authorized Benchmark Runner")
    parser.add_argument("--mode", required=True, choices=["preflight", "execute", "resume", "finalize"])
    parser.add_argument("--expected-manifest-sha256", default="")
    parser.add_argument("--batch-id", default="batch_01")
    parser.add_argument("--max-new-live-requests", type=int, default=MAX_BATCH_LIVE_REQUESTS)
    args = parser.parse_args()

    if args.mode == "preflight":
        manifest = run_preflight()
        msha = _sha256_file(MANIFEST_PATH)
        print(json.dumps({
            "mode": "preflight",
            "manifest_path": str(MANIFEST_PATH),
            "manifest_sha256": msha,
            "planned_new_live_requests": manifest["planned_new_live_requests"],
            "planned_reused_identical_batch": manifest["planned_reused_identical_batch"],
            "planned_deterministic_preflight_abstentions": manifest["planned_deterministic_preflight_abstentions"],
        }, indent=2))
        return

    if not args.expected_manifest_sha256:
        raise SystemExit("--expected-manifest-sha256 is required for execute/resume/finalize")

    summary = execute_or_resume(
        mode=args.mode,
        expected_manifest_sha256=args.expected_manifest_sha256,
        batch_id=args.batch_id,
        max_new_live_requests=args.max_new_live_requests,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
