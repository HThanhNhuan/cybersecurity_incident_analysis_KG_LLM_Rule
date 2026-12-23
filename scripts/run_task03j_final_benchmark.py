"""Task 03J-B Final Paired Benchmark Runner (Preflight, Execute, Resume, Finalize).

Defaults to --mode preflight (zero LLM calls).
Execute and resume require --authorize-live-task03j and --expected-manifest-sha256.
Preserves all Task 03G, Task 03H, Task 03I, and Task 03J-A offline artifacts.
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

from backend.detection_spec.detection_spec_models import DetectionSpecification
from backend.detection_spec.gsel_v2 import materialize_gsel_v2_candidates
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.task03g_evaluator import _build_val_ctx, canonicalize_task03g_spec, verify_task03g_c0
from backend.services.task03j_a_brgdg import (
    BRGDG_REQUIRED_TOP_LEVEL_FIELDS,
    TASK03J_A_VERSION,
    TASK03J_BRGDG_SYSTEM_PROMPT,
    BrgdgSelectionDecision,
    assess_task03j_a_feasibility,
    build_brgdg_response_schema,
    build_task03j_a_selection_payload,
    build_task03j_ollama_chat_payload,
    compute_task03j_a_kg_requirement_attribution,
    extract_behavioral_requirements,
    map_requirements_to_candidates,
    verify_task03j_a_behavioral_completeness,
)
from scripts.finalize_task03g_live_results import parse_variant_fraction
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
from scripts.run_task03c_full_benchmark import ALL_16_CASES, CONFIGS, CONTROL_CASES, _estimate_tokens
from scripts.run_task03g_improved_benchmark import _cache_response_path
from scripts.run_task03i_final_benchmark import _collect_task03i_hashes, build_all_48_task03i_cells

ROOT = Path(r"c:\CT502H\thesis-cti")
RELEASE_DIR = OUT_DIR / "task03j_c_canary_release"
REQ_DIR = RELEASE_DIR / "requests"
REG_DIR = RELEASE_DIR / "registries"
ALIAS_DIR = RELEASE_DIR / "alias_maps"
REQ_BUNDLE_DIR = RELEASE_DIR / "requirements"
MANIFEST_PATH = RELEASE_DIR / "TASK03J_EXECUTION_MANIFEST.json"
DISPATCH_PATH = RELEASE_DIR / "TASK03J_DISPATCH_PLAN.json"
BUDGET_PATH = RELEASE_DIR / "TASK03J_CONTEXT_BUDGET_REPORT.json"
RUNTIME_PATH = RELEASE_DIR / "TASK03J_RUNTIME_CONFIG.json"
RUNS_ROOT = OUT_DIR / "task03j_runs"


def _check_task03j_context_budget(user_prompt: str, schema_dict: Dict[str, Any]) -> Dict[str, Any]:
    sys_tok = _estimate_tokens(TASK03J_BRGDG_SYSTEM_PROMPT)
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
                time.sleep(0.05 * (attempt + 1))
    finally:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass


def _append_journal(journal_path: Path, entry: Dict[str, Any]) -> None:
    journal_path.parent.mkdir(parents=True, exist_ok=True)
    with journal_path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def _write_csv(path: Path, rows: List[Dict[str, Any]], cols: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def _collect_task03j_hashes() -> Dict[str, str]:
    hashes = _collect_task03i_hashes()
    for p_str in ("backend/services/task03j_a_brgdg.py", "scripts/run_task03j_final_benchmark.py"):
        p = ROOT / p_str
        if p.exists():
            hashes[p_str] = _sha256_file(p)
    return hashes


def validate_and_resolve_task03j_decision(*, content_str: str, alias_maps: Dict[str, Any]) -> Dict[str, Any]:
    """Parse BrgdgSelectionDecision with strict required-field & conditional contract checks."""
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


def evaluate_task03j_downstream(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: Any,
    alias_maps: Dict[str, Any],
    req_bundle: Any,
    req_mapping: Dict[str, Any],
    decision_content_str: str,
) -> Dict[str, Any]:
    """Schema -> alias resolution -> materialization -> C0 -> P28/P29 behavioral verifier -> Sigma compilation."""
    res: Dict[str, Any] = {
        "methodology_version": TASK03J_A_VERSION,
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
    dec = validate_and_resolve_task03j_decision(content_str=decision_content_str, alias_maps=alias_maps)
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
        evidence_bundle_id=f"task03j_{ticket['case_id']}",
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

    beh_ver = verify_task03j_a_behavioral_completeness(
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
    )
    res["behavioral_verification"] = beh_ver
    if not beh_ver["verified_structural_coverage"]:
        res["failure_category"] = "BEHAVIORAL_VERIFICATION_REJECTED"
        res["overall_status"] = "BEHAVIORAL_VERIFICATION_REJECTED"
        res["errors"] = beh_ver["violations"]
        return res

    val_ctx = _build_val_ctx(ticket, fus, "task03j")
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

    spec_obj = DetectionSpecification.model_validate(final_spec_dict)
    comp_res = DeterministicSigmaCompiler().compile(spec_obj, val_ctx)
    if comp_res.status != SigmaCompilationStatus.COMPILED or not comp_res.yaml_rule:
        res["failure_category"] = "SIGMA_COMPILATION_FAILED"
        res["overall_status"] = "SIGMA_COMPILATION_FAILED"
        res["errors"] = [e.message for e in comp_res.errors]
        return res

    pysig = PySigmaAdapter().analyze_yaml(comp_res.yaml_rule)
    if len(pysig.errors) > 0:
        res["failure_category"] = "PYSIGMA_VALIDATION_FAILED"
        res["overall_status"] = "PYSIGMA_VALIDATION_FAILED"
        res["errors"] = list(pysig.errors)
        return res

    res["sigma_yaml"] = comp_res.yaml_rule
    res["final_spec_dict"] = final_spec_dict
    res["overall_status"] = "SUCCEEDED"
    return res


def build_all_48_task03j_cells() -> List[Dict[str, Any]]:
    base_cells = build_all_48_task03i_cells()
    schema_dict = build_brgdg_response_schema()
    out_cells: List[Dict[str, Any]] = []
    for c in base_cells:
        req_bundle = extract_behavioral_requirements(ticket=c["ticket"], fus=c["fus"])
        req_map = map_requirements_to_candidates(
            req_bundle=req_bundle,
            gsel_bundle=c["gb"],
            canonical_registry=c["reg"],
            alias_maps=c["alias_maps"],
            attrs=c["attrs"],
        )
        feas = assess_task03j_a_feasibility(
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
        sel_pkg = build_task03j_a_selection_payload(
            ticket=c["ticket"],
            fus=c["fus"],
            gsel_bundle=c["gb"],
            canonical_registry=c["reg"],
            feasibility_summary=c["feas"],
            req_bundle=req_bundle,
            req_mapping=req_map,
        )
        user_prompt_str = json.dumps(sel_pkg["payload"], sort_keys=True, ensure_ascii=False)
        req_payload = build_task03j_ollama_chat_payload(user_prompt_str, RUNTIME_CONFIG, schema_dict)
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


def run_preflight() -> Dict[str, Any]:
    for d in (RELEASE_DIR, REQ_DIR, REG_DIR, ALIAS_DIR, REQ_BUNDLE_DIR):
        d.mkdir(parents=True, exist_ok=True)

    cells = build_all_48_task03j_cells()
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
            "case_id": cid, "case_role": c["case_role"], "config": cfg,
            "dispatch_action": act, "request_payload_sha256": rsha,
            "alias_map_sha256": alias_sha, "reuses_identical_input_from": reused_from,
            "budget": c["budget"],
        })
        manifest_cells.append({
            "case_id": cid, "case_role": c["case_role"], "config": cfg,
            "dispatch_action": act, "canonical_registry_sha256": reg_sha,
            "alias_map_sha256": alias_sha, "requirement_bundle_sha256": rb_sha,
            "request_payload_sha256": rsha, "reuses_identical_input_from": reused_from,
            "budget": c["budget"],
        })

    _atomic_write_text(RUNTIME_PATH, json.dumps(RUNTIME_CONFIG, indent=2) + "\n")
    _atomic_write_text(BUDGET_PATH, json.dumps({
        "task": "TASK03J_CONTEXT_BUDGET_REPORT",
        "num_ctx": RUNTIME_CONFIG["num_ctx"],
        "num_predict": RUNTIME_CONFIG["num_predict"],
        "all_budget_safe": all(b["budget_safe"] for b in budget_rows),
        "min_buffered_tokens": min(b["buffered_input_tokens_1_15x"] for b in budget_rows),
        "max_buffered_tokens": max(b["buffered_input_tokens_1_15x"] for b in budget_rows),
        "cells": budget_rows,
    }, indent=2) + "\n")
    _atomic_write_text(DISPATCH_PATH, json.dumps({
        "task": "TASK03J_DISPATCH_PLAN",
        "total_cells": 48,
        "planned_new_live_requests": planned_new,
        "planned_reused_identical_batch": planned_reused,
        "planned_deterministic_preflight_abstentions": planned_abstain,
        "cells": dispatch_cells,
    }, indent=2) + "\n")
    manifest = {
        "task": "TASK03J_EXECUTION_MANIFEST",
        "methodology_version": TASK03J_A_VERSION,
        "runtime_config": RUNTIME_CONFIG,
        "planned_new_live_requests": planned_new,
        "planned_reused_identical_batch": planned_reused,
        "planned_deterministic_preflight_abstentions": planned_abstain,
        "input_hashes": _collect_task03j_hashes(),
        "cells": manifest_cells,
    }
    _atomic_write_text(MANIFEST_PATH, json.dumps(manifest, indent=2) + "\n")
    return manifest


def validate_all_cells_pre_dispatch(*, manifest_path: Path, expected_manifest_sha256: str, cells: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not manifest_path.exists():
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest missing at {manifest_path}")
    actual_sha = _sha256_file(manifest_path)
    if actual_sha != expected_manifest_sha256:
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest SHA-256 mismatch: {actual_sha} != {expected_manifest_sha256}")

    frozen = json.loads(manifest_path.read_text(encoding="utf-8"))
    if frozen.get("runtime_config") != RUNTIME_CONFIG:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Runtime configuration mismatch.")
    if frozen.get("input_hashes") != _collect_task03j_hashes():
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Input/module hashes changed since manifest freeze.")

    for dname, dpath in (("requests", REQ_DIR), ("registries", REG_DIR), ("alias_maps", ALIAS_DIR), ("requirements", REQ_BUNDLE_DIR)):
        if not dpath.is_dir():
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Missing frozen {dname}/ directory.")

    expected_identity_set = {(cid, cfg) for cid in ALL_16_CASES for cfg in CONFIGS}
    expected_file_set = {f"{cid}__{cfg}.json" for cid, cfg in expected_identity_set}
    for dname, dpath in (("requests", REQ_DIR), ("registries", REG_DIR), ("alias_maps", ALIAS_DIR), ("requirements", REQ_BUNDLE_DIR)):
        if {p.name for p in dpath.glob("*.json")} != expected_file_set:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Incomplete or unexpected file set in {dname}/")

    m_cells = frozen.get("cells") or []
    if len(cells) != 48 or len(m_cells) != 48:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Expected 48 cells.")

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
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Rebuilt registry hash mismatch on {key}")
        if _sha256_bytes(c["alias_bytes"]) != mc["alias_map_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Rebuilt alias_map hash mismatch on {key}")
        if _sha256_bytes(c["req_bundle_bytes"]) != mc["requirement_bundle_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Rebuilt requirement bundle hash mismatch on {key}")
        if _sha256_file(REQ_DIR / f"{key_str}.json") != mc["request_payload_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen request file hash mismatch on {key}")
        if _sha256_file(REG_DIR / f"{key_str}.json") != mc["canonical_registry_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen registry file hash mismatch on {key}")
        if _sha256_file(ALIAS_DIR / f"{key_str}.json") != mc["alias_map_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen alias_map file hash mismatch on {key}")
        if _sha256_file(REQ_BUNDLE_DIR / f"{key_str}.json") != mc["requirement_bundle_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen requirement bundle hash mismatch on {key}")
        if not c["budget"].get("budget_safe"):
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Context budget exceeded on {key}")
        act = mc.get("dispatch_action")
        if act not in action_counts:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Unknown dispatch_action {act!r}")
        if act == "NEW_LIVE_REQUEST":
            seen_new_live[key_str] = (idx, mc["request_payload_sha256"], mc["alias_map_sha256"])
        elif act == "REUSED_IDENTICAL_BATCH_RESPONSE":
            src = mc.get("reuses_identical_input_from")
            if not src or src not in seen_new_live:
                raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Invalid reuse source {src!r} for {key}")
            sidx, srsha, sasha = seen_new_live[src]
            if sidx >= idx or srsha != mc["request_payload_sha256"] or sasha != mc["alias_map_sha256"]:
                raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Reuse order/hash mismatch for {key}")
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
    if not (
        resp_rec.get("manifest_sha256") == manifest_sha256
        and resp_rec.get("request_sha256") == request_sha256
        and resp_rec.get("alias_map_sha256") == alias_map_sha256
        and resp_rec.get("model_digest") == RUNTIME_CONFIG["pinned_model_digest"]
        and resp_rec.get("runtime_config") == RUNTIME_CONFIG
    ):
        return False
    expected_csha = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
    return resp_rec.get("response_content_sha256") == expected_csha


def _validate_checkpoint(cdata: Dict[str, Any], *, manifest_sha256: str, cell: Dict[str, Any], mc: Dict[str, Any], resp_dir: Path) -> bool:
    if cdata.get("manifest_sha256") != manifest_sha256:
        return False
    if cdata.get("case_id") != cell["case_id"] or cdata.get("config") != cell["config"]:
        return False
    if cdata.get("request_sha256") != mc["request_payload_sha256"]:
        return False
    if cdata.get("canonical_registry_sha256") != mc["canonical_registry_sha256"]:
        return False
    if cdata.get("alias_map_sha256") != mc["alias_map_sha256"]:
        return False
    if cdata.get("requirement_bundle_sha256") != mc["requirement_bundle_sha256"]:
        return False
    inf_src = cdata.get("inference_source")
    if mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
        return inf_src == "DETERMINISTIC_PREFLIGHT_ABSTENTION"
    if inf_src not in ("NEW_LIVE_REQUEST", "RESUMED_SAVED_RESPONSE", "REUSED_IDENTICAL_BATCH_RESPONSE"):
        return False
    rf = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
    if not rf.exists():
        return False
    rrec = json.loads(rf.read_text(encoding="utf-8"))
    if not _validate_response_record(rrec, manifest_sha256=manifest_sha256, request_sha256=mc["request_payload_sha256"], alias_map_sha256=mc["alias_map_sha256"]):
        return False
    return cdata.get("response_sha256") == rrec.get("response_content_sha256")


def finalize_task03j_run(*, run_dir: Path, manifest_sha256: str, expected_cells: List[Dict[str, Any]], frozen_manifest: Dict[str, Any], _lock_held: bool = False) -> Dict[str, Any]:
    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    if not resp_dir.is_dir() or not ckpt_dir.is_dir():
        raise RuntimeError(f"FINALIZE_BLOCKED: Missing responses/ or checkpoints/ in {run_dir}")

    lock_path = run_dir / ".run.lock"
    if not _lock_held:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            with os.fdopen(fd, "w", encoding="utf-8") as lf:
                lf.write(f"pid={os.getpid()} mode=finalize utc={datetime.now(timezone.utc).isoformat()}\n")
        except FileExistsError as exc:
            raise RuntimeError(f"CONCURRENT_WRITER_BLOCKED: Lock exists at {lock_path}") from exc

    try:
        expected_ckpt = {f"{c['case_id']}__{c['config']}.json" for c in expected_cells}
        if {p.name for p in ckpt_dir.glob("*.json")} != expected_ckpt:
            raise RuntimeError("FINALIZE_BLOCKED: Checkpoint identity set mismatch")
        expected_resp = {
            _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256).name: mc
            for mc in frozen_manifest["cells"] if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION"
        }
        if {p.name for p in resp_dir.glob("*.json")} != set(expected_resp.keys()):
            raise RuntimeError("FINALIZE_BLOCKED: Response artifact set mismatch")

        gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
        tot_pos = sum(sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "ATTACK") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_neg = sum(sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "BENIGN") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_unk = sum(sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "UNKNOWN") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_ex_rep = sum(sum(1 for e in c["events"] if str(e.get("final_variant_kind") or "") == "EXACT_REPEAT_POSITIVE") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_unseen = sum(sum(1 for e in c["events"] if str(e.get("final_variant_kind") or "") == "UNSEEN_POSITIVE_VARIANT") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)

        cell_rows: List[Dict[str, Any]] = []
        ledger_rows: List[Dict[str, Any]] = []
        ws_rows: List[Dict[str, Any]] = []
        agg_rows: List[Dict[str, Any]] = []
        gen_rows: List[Dict[str, Any]] = []
        benign_rows: List[Dict[str, Any]] = []
        kg_rows: List[Dict[str, Any]] = []

        ckpts: Dict[str, Dict[str, Any]] = {}
        resp_by_key: Dict[str, Dict[str, Any]] = {}
        cell_by_key = {f"{c['case_id']}__{c['config']}": c for c in expected_cells}
        for c, mc in zip(expected_cells, frozen_manifest["cells"]):
            key = f"{c['case_id']}__{c['config']}"
            cdata = json.loads((ckpt_dir / f"{key}.json").read_text(encoding="utf-8"))
            if not _validate_checkpoint(cdata, manifest_sha256=manifest_sha256, cell=c, mc=mc, resp_dir=resp_dir):
                raise RuntimeError(f"FINALIZE_BLOCKED: Corrupt/foreign checkpoint {key}")
            ckpts[key] = cdata
            if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                rf = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
                resp_by_key[key] = json.loads(rf.read_text(encoding="utf-8"))

        for c in expected_cells:
            cid, cfg = c["case_id"], c["config"]
            key = f"{cid}__{cfg}"
            ck = ckpts[key]
            res = ck["result"]
            rrec = resp_by_key.get(key) or {}
            st = res.get("overall_status")
            replay = res.get("replay") or {}
            sm = replay.get("sied_v1_metrics") or {}
            cm = sm.get("confusion_matrix") or {}
            replay_st = "REPLAYED" if replay else ("NO_RULE_AVAILABLE" if st != "SUCCEEDED" else "MISSING_REPLAY_TRACES")
            cell_rows.append({
                "case_id": cid, "case_role": c["case_role"], "config": cfg,
                "inference_source": ck["inference_source"], "overall_status": st, "replay_status": replay_st,
                "tp": cm.get("tp", "N/A"), "fp": cm.get("fp", "N/A"), "tn": cm.get("tn", "N/A"), "fn": cm.get("fn", "N/A"),
                "exact_repeat_recall": sm.get("exact_repeat_recall", "N/A") if parse_variant_fraction(sm.get("exact_repeat_recall"))[0] is not None else "N/A",
                "unseen_variant_recall": sm.get("unseen_variant_recall", "N/A") if parse_variant_fraction(sm.get("unseen_variant_recall"))[0] is not None else "N/A",
                "latency_s": rrec.get("inference_latency_seconds", "N/A"),
                "prompt_tokens": rrec.get("prompt_eval_count", "N/A"),
                "eval_tokens": rrec.get("eval_count", "N/A"),
            })
            if cid not in CONTROL_CASES:
                spec = res.get("final_spec_dict") or {}
                cond = str(spec.get("condition") or "")
                branches = _ast_to_dnf(parse_condition(cond)) if cond else []
                ws_rows.append({
                    "case_id": cid, "config": cfg, "overall_status": st,
                    "original_incident_objective": c["ticket"]["description"],
                    "authorized_generation_observations_full": json.dumps(c["fus"]["observed_facts"], ensure_ascii=False),
                    "generated_objective": res.get("generated_objective") or "",
                    "final_sigma_yaml": (res.get("sigma_yaml") or "").replace("\n", "\\n"),
                    "typed_predicate_identities": json.dumps(spec.get("selection_conditions") or [], ensure_ascii=False),
                    "parsed_dnf_branches": json.dumps(branches),
                    "behavioral_verification": json.dumps(res.get("behavioral_verification") or {}, ensure_ascii=False),
                    "researcher_semantic_acceptance": "PENDING_RESEARCHER_REVIEW",
                })
            gt_case = next(gc for gc in gt["cases"] if gc["case_id"] == cid)
            traces = (replay.get("sied_v1_traces") or []) if replay else []
            tr_by_uid: Dict[str, Dict[str, Any]] = {}
            for t in traces:
                eid = str(t.get("event_id") or "")
                if eid in tr_by_uid:
                    raise RuntimeError(f"FINALIZE_BLOCKED: Duplicate trace event_id {eid!r} in {key}")
                tr_by_uid[eid] = t
            for ev in gt_case["events"]:
                uid = str(ev["event_uid"])
                lbl = str(ev.get("final_label") or "UNKNOWN").upper()
                vk = str(ev.get("final_variant_kind") or "UNKNOWN")
                tr = tr_by_uid.get(uid)
                if cid in CONTROL_CASES:
                    lcat, lst = "CONTROL_ABSTAINED", st
                elif st != "SUCCEEDED":
                    lcat, lst = "NO_RULE_AVAILABLE", st
                elif not tr:
                    lcat, lst = "MISSING_TRACE", "MISSING_TRACE"
                else:
                    tr_lbl = str(tr.get("ground_truth_label") or "").upper()
                    if tr_lbl and tr_lbl != lbl:
                        raise RuntimeError(f"FINALIZE_BLOCKED: Trace label mismatch on {key} {uid}: {tr_lbl} != {lbl}")
                    rst = str(tr.get("status") or "UNKNOWN").upper()
                    lst = rst
                    lcat = rst if rst in ("SKIPPED", "INDETERMINATE", "ERROR") else ("UNKNOWN_LABEL" if lbl == "UNKNOWN" else "EVALUATED")
                ledger_rows.append({"config": cfg, "case_id": cid, "case_role": c["case_role"], "event_uid": uid, "ground_truth_label": lbl, "variant_kind": vk, "ledger_category": lcat, "replay_status": lst})

        all_uniq_keys: List[str] = []
        for cfg in CONFIGS:
            cfg_cks = [ckpts[f"{c['case_id']}__{cfg}"] for c in expected_cells if c["config"] == cfg]
            pos_cks = [ck for ck in cfg_cks if ck["case_id"] not in CONTROL_CASES]
            pos_compiled = [ck for ck in pos_cks if ck["result"].get("overall_status") == "SUCCEEDED"]
            pos_replayed = [ck for ck in pos_compiled if ck["result"].get("replay")]

            # Independently compute TP, FP, TN, FN from ledger_rows + replay traces
            tp = sum(1 for lr in ledger_rows if lr["config"] == cfg and lr["case_role"] == "POSITIVE_CASE" and lr["ledger_category"] == "EVALUATED" and lr["ground_truth_label"] == "ATTACK" and lr["replay_status"] == "MATCH")
            fn = sum(1 for lr in ledger_rows if lr["config"] == cfg and lr["case_role"] == "POSITIVE_CASE" and lr["ledger_category"] == "EVALUATED" and lr["ground_truth_label"] == "ATTACK" and lr["replay_status"] == "NO_MATCH")
            tn = sum(1 for lr in ledger_rows if lr["config"] == cfg and lr["case_role"] == "POSITIVE_CASE" and lr["ledger_category"] == "EVALUATED" and lr["ground_truth_label"] == "BENIGN" and lr["replay_status"] == "NO_MATCH")
            fp = sum(1 for lr in ledger_rows if lr["config"] == cfg and lr["case_role"] == "POSITIVE_CASE" and lr["ledger_category"] == "EVALUATED" and lr["ground_truth_label"] == "BENIGN" and lr["replay_status"] == "MATCH")

            uniq_keys = [f"{ck['case_id']}__{ck['config']}" for ck in cfg_cks if ck["inference_source"] in ("NEW_LIVE_REQUEST", "RESUMED_SAVED_RESPONSE") and f"{ck['case_id']}__{ck['config']}" in resp_by_key]
            reused_cnt = sum(1 for ck in cfg_cks if ck["inference_source"] == "REUSED_IDENTICAL_BATCH_RESPONSE")
            all_uniq_keys.extend(uniq_keys)
            u_lat = [resp_by_key[k]["inference_latency_seconds"] for k in uniq_keys if isinstance(resp_by_key[k].get("inference_latency_seconds"), (int, float))]
            u_ptok = [resp_by_key[k]["prompt_eval_count"] for k in uniq_keys if isinstance(resp_by_key[k].get("prompt_eval_count"), int)]
            u_etok = [resp_by_key[k]["eval_count"] for k in uniq_keys if isinstance(resp_by_key[k].get("eval_count"), int)]

            agg_rows.append({
                "config": cfg, "positive_cases_total": len(pos_cks),
                "positive_cases_compiled_valid": len(pos_compiled), "positive_cases_replayed": len(pos_replayed),
                "positive_coverage_pct": round(100.0 * len(pos_compiled) / len(pos_cks), 2) if pos_cks else "N/A",
                "unique_executed_inferences": len(uniq_keys), "reused_identical_batch": reused_cnt,
                "unique_latency_s": round(sum(u_lat), 4) if u_lat else "N/A",
                "unique_prompt_tokens": sum(u_ptok) if u_ptok else "N/A",
                "unique_eval_tokens": sum(u_etok) if u_etok else "N/A",
                "cond_tp": tp if pos_replayed else "N/A", "cond_fp": fp if pos_replayed else "N/A",
                "cond_tn": tn if pos_replayed else "N/A", "cond_fn": fn if pos_replayed else "N/A",
                "precision": round(tp / (tp + fp), 4) if (tp + fp) else "N/A",
                "recall": round(tp / (tp + fn), 4) if (tp + fn) else "N/A",
                "f1_score": round(2 * tp / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else "N/A",
                "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else "N/A",
                "end_to_end_pos_events_total": tot_pos, "end_to_end_neg_events_total": tot_neg, "end_to_end_unknown_events_total": tot_unk,
                "end_to_end_tp": tp, "end_to_end_pos_recall": round(tp / tot_pos, 4) if tot_pos else "N/A",
            })

            ex_hits, ex_tot, un_hits, un_tot = 0, 0, 0, 0
            for cr in [r for r in cell_rows if r["config"] == cfg and r["case_role"] == "POSITIVE_CASE" and r["replay_status"] == "REPLAYED"]:
                pex, _ = parse_variant_fraction(cr["exact_repeat_recall"])
                if pex is not None:
                    ex_hits += pex[0]; ex_tot += pex[1]
                pun, _ = parse_variant_fraction(cr["unseen_variant_recall"])
                if pun is not None:
                    un_hits += pun[0]; un_tot += pun[1]
            gen_rows.append({
                "config": cfg, "exact_repeat_hits": ex_hits if ex_tot else "N/A", "exact_repeat_cond_total": ex_tot if ex_tot else "N/A",
                "exact_repeat_cond_recall": round(ex_hits / ex_tot, 4) if ex_tot else "N/A", "exact_repeat_e2e_total": tot_ex_rep,
                "exact_repeat_e2e_recall": round(ex_hits / tot_ex_rep, 4) if tot_ex_rep else "N/A",
                "unseen_variant_hits": un_hits if un_tot else "N/A", "unseen_variant_cond_total": un_tot if un_tot else "N/A",
                "unseen_variant_cond_recall": round(un_hits / un_tot, 4) if un_tot else "N/A", "unseen_variant_e2e_total": tot_unseen,
                "unseen_variant_e2e_recall": round(un_hits / tot_unseen, 4) if tot_unseen else "N/A",
            })

            b_fp, b_tn, b_tot = 0, 0, 0
            for ck in pos_replayed:
                bm = ck["result"]["replay"].get("benign_robustness_metrics")
                if isinstance(bm, dict) and isinstance(bm.get("confusion_matrix"), dict):
                    bcm = bm["confusion_matrix"]
                    b_fp += int(bcm.get("fp", 0)); b_tn += int(bcm.get("tn", 0)); b_tot += int(bcm.get("fp", 0)) + int(bcm.get("tn", 0))
            benign_rows.append({
                "config": cfg, "benign_events_evaluated": b_tot if b_tot else "N/A",
                "benign_false_positives": b_fp if b_tot else "N/A", "benign_true_negatives": b_tn if b_tot else "N/A",
                "benign_fpr": round(b_fp / b_tot, 4) if b_tot else "N/A",
            })

            cfg_pos_objs = [cell_by_key[f"{ck['case_id']}__{cfg}"] for ck in pos_cks]
            g_refs = sum(sum(1 for r in co["fus"]["reference_guidance"] if r.get("retrieval_origin") == "GRAPH_DISCOVERED") for co in cfg_pos_objs)
            raw_g_cite_occ = sum(len(ck["result"].get("llm_cited_graph_evidence_ids") or []) for ck in pos_cks)
            rep_g = sum(
                1 for co in cfg_pos_objs
                for cc in co["reg"]["canonical_candidates"]
                if {str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT") for r in co["fus"]["reference_guidance"]}.get(str(cc.get("reference_knowledge_id") or ""), "FLAT") == "GRAPH_DISCOVERED"
            )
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
                "config": cfg, "graph_reference_availability": g_refs, "raw_graph_citation_occurrences": raw_g_cite_occ,
                "attribution_flat_only": sum(1 for co in cfg_pos_objs for a in co["attrs"] if a["attribution_class"] == "FLAT_ONLY"),
                "attribution_both": sum(1 for co in cfg_pos_objs for a in co["attrs"] if a["attribution_class"] == "BOTH"),
                "attribution_graph_only": sum(1 for co in cfg_pos_objs for a in co["attrs"] if a["attribution_class"] == "GRAPH_ONLY"),
                "representative_graph_origin": rep_g, "compiled_graph_origin": comp_g, "graph_exclusive_compiled": g_excl_comp,
                "causal_contribution": "NOT_ESTABLISHED" if g_excl_comp == 0 else "REQUIRES_COUNTERFACTUAL_CHECK",
            })

        hist_rows = [
            {"milestone": "TASK03G_GATE2_FROZEN", "m2_a_coverage": "10/15", "m3_coverage": "11/15", "m2_b_coverage": "10/15", "m3_cond_f1": "0.7619", "m3_e2e_recall": "0.4706", "notes": "First-pass empirical"},
            {"milestone": "TASK03H_C_REVISION_FROZEN", "m2_a_coverage": "12/15", "m3_coverage": "12/15", "m2_b_coverage": "12/15", "m3_cond_f1": "0.8", "m3_e2e_recall": "0.5882", "notes": "Bounded revision empirical"},
            {"milestone": "TASK03I_FIRST_PASS_FROZEN", "m2_a_coverage": "12/15", "m3_coverage": "11/15", "m2_b_coverage": "10/15", "m3_cond_f1": "0.8148", "m3_e2e_recall": "0.6471", "notes": "First-pass empirical"},
            {"milestone": "TASK03I_D_OFFLINE_RECONCILIATION", "m2_a_coverage": "12/15", "m3_coverage": "12/15", "m2_b_coverage": "11/15", "m3_cond_f1": "0.8148", "m3_e2e_recall": "0.6471", "notes": "Separate offline reconciliation"},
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
        _write_csv(fin_dir / "TASK03J_48_CELL_RESULTS.csv", cell_rows, list(cell_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_AGGREGATE_METRICS.csv", agg_rows, list(agg_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_GENERALIZATION_METRICS.csv", gen_rows, list(gen_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_BENIGN_ROBUSTNESS.csv", benign_rows, list(benign_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_KG_ATTRIBUTION_RECONCILIATION.csv", kg_rows, list(kg_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_COMPLETE_EVENT_LEDGER.csv", ledger_rows, list(ledger_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_RESEARCHER_REVIEW_WORKSHEET.csv", ws_rows, list(ws_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_HISTORICAL_MILESTONES.csv", hist_rows, list(hist_rows[0].keys()))
        summary = {"manifest_sha256": manifest_sha256, "aggregate": agg_rows, "generalization": gen_rows, "benign_robustness": benign_rows, "kg_attribution": kg_rows, "total_unique_inference_cost": total_unique_cost, "ledger_rows": len(ledger_rows)}
        _atomic_write_text(fin_dir / "TASK03J_FINALIZED_SUMMARY.json", json.dumps(summary, indent=2) + "\n")
        return summary
    finally:
        if not _lock_held and lock_path.exists():
            lock_path.unlink(missing_ok=True)


def _build_canary_cell_report(*, case_id: str, config: str, resp_rec: Dict[str, Any], out: Dict[str, Any], alias_maps: Dict[str, Any]) -> Dict[str, Any]:
    transport_status = str(resp_rec.get("transport_status") or "UNKNOWN")
    content_str = str(resp_rec.get("content") or "")
    json_parse_ok = False
    raw_obj: Any = None
    try:
        raw_obj = json.loads(content_str)
        json_parse_ok = isinstance(raw_obj, dict)
    except Exception:
        json_parse_ok = False

    missing_req = [f for f in BRGDG_REQUIRED_TOP_LEVEL_FIELDS if not isinstance(raw_obj, dict) or f not in raw_obj]
    pg = raw_obj.get("predicate_groups") or [] if isinstance(raw_obj, dict) else []
    sa = raw_obj.get("selected_aliases") or [] if isinstance(raw_obj, dict) else []
    pg_set = {a for grp in pg if isinstance(grp, list) for a in grp}
    sa_consistent = (set(sa) == pg_set) if (isinstance(raw_obj, dict) and not raw_obj.get("abstain")) else (not sa and not pg)
    gen_obj_present = bool(isinstance(raw_obj, dict) and str(raw_obj.get("detection_objective") or "").strip())
    id_req_cnt = len(raw_obj.get("identified_requirements") or []) if isinstance(raw_obj, dict) else 0

    st = str(out.get("overall_status") or "UNKNOWN")
    beh = out.get("behavioral_verification") or {}
    if st in ("JSON_PARSE_FAILED", "SCHEMA_VALIDATION_FAILED", "MISSING_REQUIRED_CONTRACT_FIELDS", "MISSING_DETECTION_OBJECTIVE", "EMPTY_PREDICATE_GROUPS", "EMPTY_DNF_BRANCH", "SELECTED_ALIASES_MISMATCH_PREDICATE_GROUPS", "MISSING_ABSTENTION_REASON", "ABSTAINED_WITH_PREDICATE_SELECTIONS"):
        outcome_class = "CONTRACT_FAILURE"
    elif st in ("ABSTAINED", "DETERMINISTIC_PREFLIGHT_ABSTENTION"):
        outcome_class = "ABSTENTION"
    elif st == "SUCCEEDED":
        outcome_class = "COMPILED_SUCCEEDED"
    else:
        outcome_class = "GROUNDING_OR_BEHAVIORAL_REJECTION"

    return {
        "case_id": case_id,
        "config": config,
        "transport_status": transport_status,
        "json_parse_ok": json_parse_ok,
        "missing_required_fields": missing_req,
        "contract_validation_ok": bool(out.get("decision_valid")),
        "generated_objective_present": gen_obj_present,
        "identified_requirement_count": id_req_cnt,
        "selected_aliases_consistent": sa_consistent,
        "materialization_status": out.get("materialization_status", "NOT_RUN"),
        "c0_accepted": bool(out.get("c0_accepted")),
        "behavioral_status": beh.get("behavioral_status", "NOT_RUN"),
        "compilation_status": "COMPILED" if st == "SUCCEEDED" else st,
        "failure_category": out.get("failure_category"),
        "errors": out.get("errors") or [],
        "outcome_class": outcome_class,
    }


def execute_or_resume(mode: str, expected_manifest_sha256: str, max_new_live_requests: int | None = None) -> None:
    cells = build_all_48_task03j_cells()
    frozen = validate_all_cells_pre_dispatch(manifest_path=MANIFEST_PATH, expected_manifest_sha256=expected_manifest_sha256, cells=cells)
    verify_ollama_model_digest(tags_endpoint=RUNTIME_CONFIG["tags_endpoint"], model=RUNTIME_CONFIG["model"], pinned_digest=RUNTIME_CONFIG["pinned_model_digest"])

    run_dir = RUNS_ROOT / expected_manifest_sha256[:12]
    resp_dir = run_dir / "responses"
    ckpt_dir = run_dir / "checkpoints"
    journal_path = run_dir / "TASK03J_DISPATCH_JOURNAL.jsonl"
    for d in (run_dir, resp_dir, ckpt_dir):
        d.mkdir(parents=True, exist_ok=True)

    lock_path = run_dir / ".run.lock"
    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(fd, "w", encoding="utf-8") as lf:
            lf.write(f"pid={os.getpid()} mode={mode} utc={datetime.now(timezone.utc).isoformat()}\n")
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
                exp_rsha, exp_asha, exp_cache = expected_new_live_by_key[jkey]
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

        for existing_resp in resp_dir.glob("*.json"):
            expected_resp_names = {v[2]: (k, v[0], v[1]) for k, v in expected_new_live_by_key.items()}
            if existing_resp.name not in expected_resp_names:
                raise RuntimeError(f"FOREIGN_OR_UNEXPECTED_RESPONSE: {existing_resp.name}")
            _, exp_rsha, exp_asha = expected_resp_names[existing_resp.name]
            rrec = json.loads(existing_resp.read_text(encoding="utf-8"))
            if not _validate_response_record(rrec, manifest_sha256=expected_manifest_sha256, request_sha256=exp_rsha, alias_map_sha256=exp_asha):
                raise RuntimeError(f"CORRUPT_OR_FOREIGN_RESPONSE: {existing_resp.name}")
        cell_mc_by_key = {f"{c['case_id']}__{c['config']}": (c, mc) for c, mc in zip(cells, frozen["cells"])}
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
        canary_reports: List[Dict[str, Any]] = []
        stopped_early = False

        for idx, (c, mc) in enumerate(zip(cells, frozen["cells"]), start=1):
            key = f"{c['case_id']}__{c['config']}"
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
                    if not _validate_response_record(resp_rec, manifest_sha256=expected_manifest_sha256, request_sha256=rsha, alias_map_sha256=mc["alias_map_sha256"]):
                        raise RuntimeError(f"RESPONSE_MANIFEST_OR_HASH_MISMATCH: {resp_file.name}")
                    inf_src = "REUSED_IDENTICAL_BATCH_RESPONSE" if action == "REUSED_IDENTICAL_BATCH_RESPONSE" else "RESUMED_SAVED_RESPONSE"
                elif action == "REUSED_IDENTICAL_BATCH_RESPONSE":
                    raise RuntimeError(f"MISSING_SOURCE_RESPONSE_FOR_REUSE: {key}")
                else:
                    if max_new_live_requests is not None and live_calls_made >= max_new_live_requests:
                        stopped_early = True
                        break
                    if initial_executed + live_calls_made >= max_live:
                        raise RuntimeError(f"UNIQUE_INFERENCE_BUDGET_EXCEEDED: {initial_executed + live_calls_made} >= {max_live}")
                    live_calls_made += 1
                    _append_journal(journal_path, {"event": "DISPATCH_STARTED", "key": key, "cache_file": resp_file.name, "request_sha256": rsha})
                    resp_rec = _call_ollama_once(c["request_bytes"])
                    resp_rec["manifest_sha256"] = expected_manifest_sha256
                    resp_rec["methodology_version"] = TASK03J_A_VERSION
                    resp_rec["runtime_config"] = RUNTIME_CONFIG
                    resp_rec["model_digest"] = RUNTIME_CONFIG["pinned_model_digest"]
                    resp_rec["request_sha256"] = rsha
                    resp_rec["alias_map_sha256"] = mc["alias_map_sha256"]
                    resp_rec["response_content_sha256"] = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
                    _atomic_write_text(resp_file, json.dumps(resp_rec, indent=2, ensure_ascii=False) + "\n")
                    _append_journal(journal_path, {"event": "DISPATCH_COMPLETED", "key": key, "cache_file": resp_file.name})
                    inf_src = "NEW_LIVE_REQUEST"
                resp_sha = resp_rec.get("response_content_sha256", "")

                if resp_rec.get("transport_status") != "OK":
                    out = {"overall_status": resp_rec.get("transport_status", "TRANSPORT_ERROR")}
                else:
                    out = evaluate_task03j_downstream(
                        ticket=c["ticket"],
                        fus=c["fus"],
                        gsel_bundle=c["gb"],
                        alias_maps=c["alias_maps"],
                        req_bundle=c["req_bundle"],
                        req_mapping=c["req_map"],
                        decision_content_str=resp_rec["content"],
                    )
                    if out["overall_status"] == "SUCCEEDED" and out["final_spec_dict"]:
                        out["replay"] = replay_task03_rule(case_id=c["case_id"], spec_dict=out["final_spec_dict"], include_benign_robustness=True)

            _atomic_write_text(ckpt_file, json.dumps({
                "manifest_sha256": expected_manifest_sha256,
                "case_id": c["case_id"],
                "config": c["config"],
                "request_sha256": rsha,
                "canonical_registry_sha256": mc["canonical_registry_sha256"],
                "alias_map_sha256": mc["alias_map_sha256"],
                "requirement_bundle_sha256": mc["requirement_bundle_sha256"],
                "response_sha256": resp_sha,
                "inference_source": inf_src,
                "result": out,
            }, indent=2, default=str) + "\n")

            if inf_src == "NEW_LIVE_REQUEST":
                canary_reports.append(_build_canary_cell_report(case_id=c["case_id"], config=c["config"], resp_rec=resp_rec, out=out, alias_maps=c["alias_maps"]))
                if max_new_live_requests is not None and live_calls_made >= max_new_live_requests:
                    stopped_early = True
                    break

        cum_unique = sum(1 for _, _, cname in expected_new_live_by_key.values() if (resp_dir / cname).exists())
        completed_ckpts = len(list(ckpt_dir.glob("*.json")))
        if stopped_early or completed_ckpts < 48:
            canary_summary = {
                "task": "TASK03J_CANARY_REPORT",
                "manifest_sha256": expected_manifest_sha256,
                "completed_cells_total": completed_ckpts,
                "new_live_requests_this_invocation": live_calls_made,
                "cumulative_unique_requests": cum_unique,
                "remaining_inference_budget": max_live - cum_unique,
                "canary_cells": canary_reports,
            }
            _atomic_write_text(run_dir / "TASK03J_CANARY_REPORT.json", json.dumps(canary_summary, indent=2) + "\n")
            print(f"TASK03J_BOUNDED_STOP completed_cells={completed_ckpts}/48 new_live={live_calls_made} cumulative_unique={cum_unique}/{max_live} remaining_budget={max_live - cum_unique}", flush=True)
            return

        finalize_task03j_run(run_dir=run_dir, manifest_sha256=expected_manifest_sha256, expected_cells=cells, frozen_manifest=frozen, _lock_held=True)
    finally:
        if lock_path.exists():
            lock_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03J-B Final Paired Benchmark Runner")
    parser.add_argument("--mode", choices=["preflight", "execute", "resume", "finalize"], default="preflight")
    parser.add_argument("--authorize-live-task03j", action="store_true")
    parser.add_argument("--expected-manifest-sha256", default="")
    parser.add_argument("--max-new-live-requests", type=int, default=None)
    args = parser.parse_args()

    if args.max_new_live_requests is not None and args.max_new_live_requests <= 0:
        raise SystemExit("INVALID_ARGUMENT: --max-new-live-requests must be a positive integer.")

    if args.mode in ("execute", "resume"):
        if not args.authorize_live_task03j or not args.expected_manifest_sha256:
            raise SystemExit("LIVE EXECUTION BLOCKED: --authorize-live-task03j and --expected-manifest-sha256 required.")
        execute_or_resume(args.mode, args.expected_manifest_sha256, max_new_live_requests=args.max_new_live_requests)
        return

    if args.mode == "finalize":
        if not args.expected_manifest_sha256:
            raise SystemExit("FINALIZE BLOCKED: --expected-manifest-sha256 required.")
        cells = build_all_48_task03j_cells()
        frozen = validate_all_cells_pre_dispatch(manifest_path=MANIFEST_PATH, expected_manifest_sha256=args.expected_manifest_sha256, cells=cells)
        finalize_task03j_run(run_dir=RUNS_ROOT / args.expected_manifest_sha256[:12], manifest_sha256=args.expected_manifest_sha256, expected_cells=cells, frozen_manifest=frozen)
        return

    manifest = run_preflight()
    print(
        "TASK03J_PREFLIGHT_OK",
        "manifest_sha256=" + _sha256_file(MANIFEST_PATH),
        "new_live=" + str(manifest["planned_new_live_requests"]),
        "reused_batch=" + str(manifest["planned_reused_identical_batch"]),
        "det_abstain=" + str(manifest["planned_deterministic_preflight_abstentions"]),
        "additional_llm=0",
    )


if __name__ == "__main__":
    main()
