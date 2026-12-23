"""Task 03J-E1 Execution-Integrity, Batch-Authorized, and Complete Finalization Runner.

Addresses P38-P42 without modifying any frozen historical releases or Task 03J-E.
- P38: Uses exact `_call_ollama_once(c["request_bytes"])` transport contract.
- P39: Full pre-dispatch, response, checkpoint, and journal integrity verification.
- P40: Complete 48-cell / 171-row event-ledger scientific finalization.
- P41: Explicit per-batch authorization (<=10 new unique requests, no batch_id='all',
       prior batch acceptance gate bound to manifest/checkpoint/response hashes).
- P42: Per-cell terminal outcome taxonomy + fail-fast on transport/contract/impl errors.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.detection_spec.detection_spec_models import DetectionSpecification
from backend.detection_spec.gsel_v2 import materialize_gsel_v2_candidates
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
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
    assess_task03j_e_feasibility,
    build_brgdg_response_schema,
    extract_behavioral_requirements_v2,
    map_requirements_to_candidates_v2,
)
from backend.services.task03j_e1_brgdg import (
    TASK03J_E1_VERSION,
    build_task03j_e1_ollama_chat_payload,
    build_task03j_e1_selection_payload,
    verify_task03j_e1_behavioral_completeness,
)
from scripts.finalize_task03g_live_results import parse_variant_fraction
from scripts.run_task03_experiment import (
    BAL_GT_PATH,
    BENIGN_EVENTS_PATH,
    CASES_DIR,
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
from scripts.run_task03i_final_benchmark import build_all_48_task03i_cells

RELEASE_DIR = OUT_DIR / "task03j_e1_execution_closure"
RUNS_ROOT = OUT_DIR / "task03j_e1_runs"
REQ_DIR = RELEASE_DIR / "requests"
REG_DIR = RELEASE_DIR / "registries"
ALIAS_DIR = RELEASE_DIR / "alias_maps"
REQ_BUNDLE_DIR = RELEASE_DIR / "requirements"
MANIFEST_PATH = RELEASE_DIR / "TASK03J_E1_EXECUTION_MANIFEST.json"
BATCH_PLAN_PATH = RELEASE_DIR / "TASK03J_E1_FROZEN_BATCH_PLAN.json"

MAX_BATCH_LIVE_REQUESTS = 10

DIVERSE_BATCH_01_PRIORITY: List[Tuple[str, str, str]] = [
    ("pub_01_", "M3", "response_contract_and_process_target"),
    ("pub_06_", "M3", "registry_event_parent_path_granularity_p35"),
    ("syn_01_", "M3", "multi_obs_dnf_selection_id_p32_and_alt_claims"),
    ("syn_02_", "M3", "objective_tokenization_p37_and_multi_obs"),
    ("syn_07_", "M3", "file_event_telemetry_role_p36"),
    ("pub_02_", "M2_B", "cli_switch_and_process_target"),
    ("pub_05_", "M3", "unsupported_req_and_reduced_scope_p34"),
    ("syn_03_", "M2_A", "multi_obs_dnf_m2a_coverage"),
    ("pub_06_", "M2_B", "registry_event_cross_config_m2b"),
    ("pub_03_", "M3", "reference_alias_and_core_case_coverage"),
]


def _check_context_budget(user_prompt: str, schema_dict: Dict[str, Any]) -> Dict[str, Any]:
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


def _write_csv(path: Path, rows: List[Dict[str, Any]], cols: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({k: r.get(k, "") for k in cols})
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _collect_task03j_e1_hashes() -> Dict[str, str]:
    files = [
        ROOT / "backend" / "services" / "task03j_e1_brgdg.py",
        ROOT / "backend" / "services" / "task03j_e_brgdg.py",
        ROOT / "backend" / "services" / "task03j_a_brgdg.py",
        ROOT / "backend" / "services" / "task03i_c_methodology.py",
        ROOT / "backend" / "services" / "task03g_evaluator.py",
        ROOT / "scripts" / "run_task03j_e1_benchmark.py",
        ROOT / "scripts" / "run_task03_experiment.py",
        BAL_GT_PATH,
        BENIGN_EVENTS_PATH,
    ]
    hashes = {str(p.relative_to(ROOT)).replace("\\", "/"): _sha256_file(p) for p in files}
    for cid in ALL_16_CASES:
        ev_p = CASES_DIR / cid / "evaluation_events.jsonl"
        if ev_p.exists():
            hashes[str(ev_p.relative_to(ROOT)).replace("\\", "/")] = _sha256_file(ev_p)
    return hashes


def validate_and_resolve_task03j_e1_decision(
    *,
    content_str: str,
    alias_maps: Dict[str, Any],
) -> Dict[str, Any]:
    """Parse BrgdgSelectionDecision with strict 14-field & conditional contract checks."""
    if not str(content_str or "").strip():
        return {"ok": False, "failure_category": "EMPTY_RESPONSE_CONTENT", "errors": ["Empty response content"], "raw_obj": None, "parsed": None}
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


def classify_terminal_outcome(res: Dict[str, Any]) -> str:
    """P42: Map downstream result to strict Task 03J-E1 terminal outcome taxonomy."""
    st = str(res.get("overall_status") or "")
    if st in ("TRANSPORT_TIMEOUT", "TRANSPORT_ERROR", "TRANSPORT_FAILURE"):
        return "TRANSPORT_FAILURE"
    if st in (
        "EMPTY_RESPONSE_CONTENT",
        "JSON_PARSE_FAILED",
        "SCHEMA_VALIDATION_FAILED",
        "MISSING_REQUIRED_CONTRACT_FIELDS",
        "MISSING_ABSTENTION_REASON",
        "ABSTAINED_WITH_PREDICATE_SELECTIONS",
        "MISSING_DETECTION_OBJECTIVE",
        "EMPTY_PREDICATE_GROUPS",
        "EMPTY_DNF_BRANCH",
        "UNAUTHORIZED_CANDIDATE_ALIAS",
        "SELECTED_ALIASES_MISMATCH_PREDICATE_GROUPS",
        "UNAUTHORIZED_GRAPH_ALIAS",
    ):
        return "RESPONSE_CONTRACT_FAILURE"
    if st in ("ABSTAINED", "DETERMINISTIC_PREFLIGHT_ABSTENTION"):
        return "VALID_ABSTENTION"
    if st in ("MATERIALIZATION_FAILED", "C0_REJECTED"):
        return "GENUINE_GROUNDING_REJECTION"
    if st == "BEHAVIORAL_VERIFICATION_REJECTED":
        return "BEHAVIORAL_REJECTION"
    if st == "SUCCEEDED":
        beh = res.get("behavioral_verification") or {}
        if beh.get("original_incident_coverage") == "EXTRACTED_HINTS_STRUCTURALLY_COVERED":
            return "COMPILED_STRUCTURALLY_COVERED"
        return "COMPILED_PARTIAL_SCOPE"
    return "IMPLEMENTATION_FAILURE"


def evaluate_task03j_e1_downstream(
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
    """Schema -> alias resolution -> materialization -> C0 -> Task 03J-E1 verifier -> Sigma -> pySigma."""
    res: Dict[str, Any] = {
        "methodology_version": TASK03J_E1_VERSION,
        "overall_status": "FAILED",
        "terminal_outcome": "IMPLEMENTATION_FAILURE",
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
    dec = validate_and_resolve_task03j_e1_decision(content_str=decision_content_str, alias_maps=alias_maps)
    if not dec["ok"]:
        res["failure_category"] = dec["failure_category"]
        res["overall_status"] = dec["failure_category"]
        res["errors"] = dec["errors"]
        res["terminal_outcome"] = classify_terminal_outcome(res)
        return res

    res["decision_valid"] = True
    parsed: BrgdgSelectionDecision = dec["parsed"]
    res["generated_objective"] = parsed.detection_objective
    res["llm_cited_graph_evidence_ids"] = dec["resolved_graph_aliases"]

    if parsed.abstain:
        res["abstained"] = True
        res["overall_status"] = "ABSTAINED"
        res["materialization_status"] = "ABSTAINED"
        res["terminal_outcome"] = classify_terminal_outcome(res)
        return res

    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id=f"task03je1_{ticket['case_id']}",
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
        res["terminal_outcome"] = classify_terminal_outcome(res)
        return res

    spec_dict = mat["spec_dict"]
    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    res["c0_accepted"] = bool(c0_res.get("c0_accepted"))
    if not res["c0_accepted"]:
        res["failure_category"] = "C0_REJECTED"
        res["overall_status"] = "C0_REJECTED"
        res["errors"] = [str(v) for v in (c0_res.get("c0_violations") or [])]
        res["terminal_outcome"] = classify_terminal_outcome(res)
        return res

    beh_ver = verify_task03j_e1_behavioral_completeness(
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
        abstention_or_partial_scope_reason=parsed.abstention_or_partial_scope_reason,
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
        res["terminal_outcome"] = classify_terminal_outcome(res)
        return res

    val_ctx = _build_val_ctx(ticket, fus, "task03je1")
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
        res["terminal_outcome"] = classify_terminal_outcome(res)
        return res

    res["final_spec_dict"] = final_spec_dict
    try:
        spec_model = DetectionSpecification.model_validate(final_spec_dict)
        comp = DeterministicSigmaCompiler().compile(spec_model, val_ctx)
        if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
            res["failure_category"] = "SIGMA_COMPILATION_FAILED"
            res["overall_status"] = "SIGMA_COMPILATION_FAILED"
            res["errors"] = [e.message for e in comp.errors]
            res["terminal_outcome"] = classify_terminal_outcome(res)
            return res
        pys = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
        if len(pys.errors) > 0:
            res["failure_category"] = "PYSIGMA_VALIDATION_FAILED"
            res["overall_status"] = "PYSIGMA_VALIDATION_FAILED"
            res["errors"] = list(pys.errors)
            res["terminal_outcome"] = classify_terminal_outcome(res)
            return res
        res["sigma_yaml"] = comp.yaml_rule
        res["overall_status"] = "SUCCEEDED"
        res["terminal_outcome"] = classify_terminal_outcome(res)
        return res
    except Exception as exc:
        res["failure_category"] = "COMPILATION_EXCEPTION"
        res["overall_status"] = "COMPILATION_EXCEPTION"
        res["errors"] = [str(exc)]
        res["terminal_outcome"] = classify_terminal_outcome(res)
        return res


def build_all_48_task03j_e1_cells() -> List[Dict[str, Any]]:
    """Build all 48 (case_id, config) cells deterministically under Task 03J-E1."""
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
        sel_pkg = build_task03j_e1_selection_payload(
            ticket=c["ticket"],
            fus=c["fus"],
            gsel_bundle=c["gb"],
            canonical_registry=c["reg"],
            feasibility_summary=c["feas"],
            req_bundle=req_bundle,
            req_mapping=req_map,
        )
        user_prompt_str = json.dumps(sel_pkg["payload"], sort_keys=True, ensure_ascii=False)
        req_payload = build_task03j_e1_ollama_chat_payload(user_prompt_str, RUNTIME_CONFIG, schema_dict)
        req_bytes = (json.dumps(req_payload, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        req_sha = _sha256_bytes(req_bytes)
        budget = _check_context_budget(user_prompt_str, schema_dict)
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
    """Freeze complete staged batch plan across all 48 cells (<=10 new unique live requests/batch)."""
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

    batches_summary: Dict[str, Dict[str, Any]] = {}
    for d in dispatch_cells:
        bid = d["batch_id"]
        ent = batches_summary.setdefault(bid, {"batch_id": bid, "new_live_requests": 0, "reused_requests": 0, "preflight_abstentions": 0, "cell_keys": []})
        ent["cell_keys"].append(f"{d['case_id']}__{d['config']}")
        if d["dispatch_action"] == "NEW_LIVE_REQUEST":
            ent["new_live_requests"] += 1
        elif d["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE":
            ent["reused_requests"] += 1
        else:
            ent["preflight_abstentions"] += 1

    ordered_batches = sorted(batches_summary.keys())
    return {
        "task": "TASK03J_E1_FROZEN_BATCH_PLAN",
        "methodology_version": TASK03J_E1_VERSION,
        "max_new_live_requests_per_batch": MAX_BATCH_LIVE_REQUESTS,
        "ordered_live_batches": [b for b in ordered_batches if b not in ("batch_00_preflight",)],
        "batches": batches_summary,
        "cells": dispatch_cells,
    }


def run_preflight() -> Dict[str, Any]:
    for d in (RELEASE_DIR, REQ_DIR, REG_DIR, ALIAS_DIR, REQ_BUNDLE_DIR):
        d.mkdir(parents=True, exist_ok=True)

    cells = build_all_48_task03j_e1_cells()
    seen_live_req: Dict[str, str] = {}
    seen_live_alias: Dict[str, str] = {}
    manifest_cells: List[Dict[str, Any]] = []
    dispatch_cells: List[Dict[str, Any]] = []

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

        dispatch_cells.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "logsource_category": c["ticket"]["logsource_category"],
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

    batch_plan = _assign_batches(dispatch_cells)
    for mc, dc in zip(manifest_cells, dispatch_cells):
        mc["batch_id"] = dc["batch_id"]

    _atomic_write_text(BATCH_PLAN_PATH, json.dumps(batch_plan, indent=2) + "\n")

    manifest = {
        "task": "TASK03J_E1_EXECUTION_MANIFEST",
        "methodology_version": TASK03J_E1_VERSION,
        "runtime_config": RUNTIME_CONFIG,
        "planned_new_live_requests": planned_new,
        "planned_reused_identical_batch": planned_reused,
        "planned_deterministic_preflight_abstentions": planned_abstain,
        "max_new_live_requests_per_batch": MAX_BATCH_LIVE_REQUESTS,
        "ordered_live_batches": batch_plan["ordered_live_batches"],
        "input_hashes": _collect_task03j_e1_hashes(),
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
    """P39: Complete Task 03J-C-baseline + reference/batch integrity validation."""
    if not manifest_path.exists():
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest missing at {manifest_path}")
    actual_sha = _sha256_file(manifest_path)
    if actual_sha != expected_manifest_sha256:
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest SHA-256 mismatch: {actual_sha} != {expected_manifest_sha256}")

    frozen = json.loads(manifest_path.read_text(encoding="utf-8"))
    if frozen.get("methodology_version") != TASK03J_E1_VERSION:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Methodology version mismatch.")
    if frozen.get("runtime_config") != RUNTIME_CONFIG:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Runtime configuration mismatch.")
    if frozen.get("input_hashes") != _collect_task03j_e1_hashes():
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Input/module/dataset hashes changed since manifest freeze.")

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
    batch_new_counts: Dict[str, int] = {}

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

        # Reference alias map integrity against canonical fus["reference_guidance"]
        fus_ref_ids = [str(r.get("evidence_id") or "") for r in c["fus"].get("reference_guidance") or []]
        ref_alias_map = c["alias_maps"].get("reference_alias_to_id") or {}
        if list(ref_alias_map.values()) != fus_ref_ids:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Reference alias map mismatch on {key}")

        if not c["budget"].get("budget_safe"):
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Context budget exceeded on {key}")

        act = mc.get("dispatch_action")
        if act not in action_counts:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Unknown dispatch_action {act!r}")
        if act == "NEW_LIVE_REQUEST":
            seen_new_live[key_str] = (idx, mc["request_payload_sha256"], mc["alias_map_sha256"])
            bid = mc.get("batch_id") or ""
            batch_new_counts[bid] = batch_new_counts.get(bid, 0) + 1
            if batch_new_counts[bid] > MAX_BATCH_LIVE_REQUESTS:
                raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Batch {bid} exceeds {MAX_BATCH_LIVE_REQUESTS} live requests")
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
        isinstance(resp_rec, dict)
        and resp_rec.get("manifest_sha256") == manifest_sha256
        and resp_rec.get("request_sha256") == request_sha256
        and resp_rec.get("alias_map_sha256") == alias_map_sha256
        and resp_rec.get("model_digest") == RUNTIME_CONFIG["pinned_model_digest"]
        and resp_rec.get("runtime_config") == RUNTIME_CONFIG
        and resp_rec.get("transport_status") == "OK"
    ):
        return False
    expected_csha = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
    return resp_rec.get("response_content_sha256") == expected_csha


def _validate_checkpoint(cdata: Dict[str, Any], *, manifest_sha256: str, cell: Dict[str, Any], mc: Dict[str, Any], resp_dir: Path) -> bool:
    if not isinstance(cdata, dict) or cdata.get("manifest_sha256") != manifest_sha256:
        return False
    if cdata.get("methodology_version") != TASK03J_E1_VERSION:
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


def record_batch_acceptance(
    *,
    run_dir: Path,
    manifest_sha256: str,
    batch_id: str,
    frozen_manifest: Dict[str, Any],
    accepted_by: str = "researcher",
) -> Path:
    """Bind explicit researcher batch acceptance to manifest, checkpoint, and response hashes."""
    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    batch_cells = [
        mc for mc in frozen_manifest["cells"]
        if mc.get("batch_id") == batch_id or (batch_id == "batch_01" and mc.get("batch_id") == "batch_00_preflight")
    ]
    ckpt_hashes: Dict[str, str] = {}
    resp_hashes: Dict[str, str] = {}
    for mc in batch_cells:
        key = f"{mc['case_id']}__{mc['config']}"
        cf = ckpt_dir / f"{key}.json"
        if not cf.exists():
            raise RuntimeError(f"BATCH_ACCEPTANCE_BLOCKED: Missing checkpoint {key} for {batch_id}")
        ckpt_hashes[key] = _sha256_file(cf)
        if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            rf = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
            if not rf.exists():
                raise RuntimeError(f"BATCH_ACCEPTANCE_BLOCKED: Missing response for {key}")
            resp_hashes[key] = _sha256_file(rf)

    acc_path = run_dir / "batch_acceptances" / f"{batch_id}_ACCEPTED.json"
    _atomic_write_text(
        acc_path,
        json.dumps(
            {
                "manifest_sha256": manifest_sha256,
                "methodology_version": TASK03J_E1_VERSION,
                "batch_id": batch_id,
                "accepted_by": accepted_by,
                "accepted_utc": datetime.now(timezone.utc).isoformat(),
                "checkpoint_hashes": ckpt_hashes,
                "response_hashes": resp_hashes,
            },
            indent=2,
        )
        + "\n",
    )
    return acc_path


def _verify_prior_batch_accepted(
    *,
    run_dir: Path,
    manifest_sha256: str,
    batch_id: str,
    frozen_manifest: Dict[str, Any],
) -> None:
    """P41: Require prior batch acceptance bound to manifest, checkpoint, and response hashes."""
    ordered = list(frozen_manifest.get("ordered_live_batches") or [])
    if batch_id not in ordered:
        raise RuntimeError(f"BATCH_AUTH_BLOCKED: Unknown batch_id {batch_id!r}; expected one of {ordered}")
    b_idx = ordered.index(batch_id)
    if b_idx == 0:
        return
    prev_bid = ordered[b_idx - 1]
    acc_path = run_dir / "batch_acceptances" / f"{prev_bid}_ACCEPTED.json"
    if not acc_path.exists():
        raise RuntimeError(f"BATCH_AUTH_BLOCKED: Prior batch {prev_bid} has not been accepted yet ({acc_path} missing)")
    acc = json.loads(acc_path.read_text(encoding="utf-8"))
    if acc.get("manifest_sha256") != manifest_sha256 or acc.get("batch_id") != prev_bid or acc.get("methodology_version") != TASK03J_E1_VERSION:
        raise RuntimeError(f"BATCH_AUTH_BLOCKED: Acceptance record manifest/batch/version mismatch for {prev_bid}")
    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    for key, exp_sha in (acc.get("checkpoint_hashes") or {}).items():
        cf = ckpt_dir / f"{key}.json"
        if not cf.exists() or _sha256_file(cf) != exp_sha:
            raise RuntimeError(f"BATCH_AUTH_BLOCKED: Checkpoint {key} tampered since {prev_bid} acceptance")
    for key, exp_rsha in (acc.get("response_hashes") or {}).items():
        cid, cfg = key.split("__", 1)
        mc = next(m for m in frozen_manifest["cells"] if m["case_id"] == cid and m["config"] == cfg)
        rf = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
        if not rf.exists() or _sha256_file(rf) != exp_rsha:
            raise RuntimeError(f"BATCH_AUTH_BLOCKED: Response {key} tampered since {prev_bid} acceptance")


def finalize_task03j_e1_run(
    *,
    run_dir: Path,
    manifest_sha256: str,
    expected_cells: List[Dict[str, Any]],
    frozen_manifest: Dict[str, Any],
    _lock_held: bool = False,
) -> Dict[str, Any]:
    """P40: Complete 48-cell / 171-row event-ledger scientific finalization."""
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
            raise RuntimeError("FINALIZE_BLOCKED: Checkpoint identity set mismatch (48 validated checkpoints required)")
        expected_resp = {
            _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256).name: mc
            for mc in frozen_manifest["cells"] if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION"
        }
        if {p.name for p in resp_dir.glob("*.json")} != set(expected_resp.keys()):
            raise RuntimeError("FINALIZE_BLOCKED: Unique response artifact set mismatch")

        gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
        tot_pos = sum(sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "ATTACK") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_neg = sum(sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "BENIGN") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_unk = sum(sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "UNKNOWN") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_ex_rep = sum(sum(1 for e in c["events"] if str(e.get("final_variant_kind") or "") == "EXACT_REPEAT_POSITIVE") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)
        tot_unseen = sum(sum(1 for e in c["events"] if str(e.get("final_variant_kind") or "") == "UNSEEN_POSITIVE_VARIANT") for c in gt["cases"] if c["case_id"] not in CONTROL_CASES)

        ckpts: Dict[str, Dict[str, Any]] = {}
        resp_by_key: Dict[str, Dict[str, Any]] = {}
        for c, mc in zip(expected_cells, frozen_manifest["cells"]):
            key = f"{c['case_id']}__{c['config']}"
            cdata = json.loads((ckpt_dir / f"{key}.json").read_text(encoding="utf-8"))
            if not _validate_checkpoint(cdata, manifest_sha256=manifest_sha256, cell=c, mc=mc, resp_dir=resp_dir):
                raise RuntimeError(f"FINALIZE_BLOCKED: Corrupt or foreign checkpoint {key}")
            ckpts[key] = cdata
            if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                rf = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
                resp_by_key[key] = json.loads(rf.read_text(encoding="utf-8"))

        cell_rows: List[Dict[str, Any]] = []
        ledger_rows: List[Dict[str, Any]] = []
        ws_rows: List[Dict[str, Any]] = []
        agg_rows: List[Dict[str, Any]] = []
        gen_rows: List[Dict[str, Any]] = []
        benign_rows: List[Dict[str, Any]] = []
        kg_rows: List[Dict[str, Any]] = []

        for c in expected_cells:
            cid, cfg = c["case_id"], c["config"]
            key = f"{cid}__{cfg}"
            ck = ckpts[key]
            res = ck["result"]
            rrec = resp_by_key.get(key) or {}
            st = res.get("overall_status")
            t_out = res.get("terminal_outcome") or classify_terminal_outcome(res)
            replay = res.get("replay") or {}
            sm = replay.get("sied_v1_metrics") or {}
            cm = sm.get("confusion_matrix") or {}
            replay_st = "REPLAYED" if replay else ("NO_RULE_AVAILABLE" if st != "SUCCEEDED" else "MISSING_REPLAY_TRACES")

            cell_rows.append({
                "case_id": cid, "case_role": c["case_role"], "config": cfg,
                "batch_id": ck.get("batch_id", ""),
                "inference_source": ck["inference_source"],
                "overall_status": st,
                "terminal_outcome": t_out,
                "replay_status": replay_st,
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
                    "case_id": cid, "config": cfg, "overall_status": st, "terminal_outcome": t_out,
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
                    rst = str(tr.get("status") or "UNKNOWN").upper()
                    lst = rst
                    if rst in ("SKIPPED", "INDETERMINATE", "ERROR"):
                        lcat = rst
                    elif lbl == "UNKNOWN":
                        lcat = "UNKNOWN_LABEL"
                    else:
                        lcat = "EVALUATED"
                ledger_rows.append({
                    "config": cfg, "case_id": cid, "case_role": c["case_role"],
                    "event_uid": uid, "ground_truth_label": lbl, "variant_kind": vk,
                    "ledger_category": lcat, "replay_status": lst,
                })

        all_uniq_keys: List[str] = []
        for cfg in CONFIGS:
            cfg_cks = [ckpts[f"{c['case_id']}__{cfg}"] for c in expected_cells if c["config"] == cfg]
            pos_cks = [ck for ck in cfg_cks if ck["case_id"] not in CONTROL_CASES]
            pos_compiled = [ck for ck in pos_cks if ck["result"].get("overall_status") == "SUCCEEDED"]
            pos_replayed = [ck for ck in pos_compiled if ck["result"].get("replay")]
            pos_full_scope = [ck for ck in pos_compiled if ck["result"].get("terminal_outcome") == "COMPILED_STRUCTURALLY_COVERED"]
            pos_partial_scope = [ck for ck in pos_compiled if ck["result"].get("terminal_outcome") == "COMPILED_PARTIAL_SCOPE"]

            # Independently recompute confusion matrix from ledger_rows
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
                "config": cfg,
                "positive_cases_total": len(pos_cks),
                "positive_cases_compiled_valid": len(pos_compiled),
                "positive_cases_replayed": len(pos_replayed),
                "positive_cases_full_structural_scope": len(pos_full_scope),
                "positive_cases_partial_scope": len(pos_partial_scope),
                "researcher_approved_count": 0,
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
                    ex_hits += pex[0]; ex_tot += pex[1]
                pun, _ = parse_variant_fraction(cr["unseen_variant_recall"])
                if pun is not None:
                    un_hits += pun[0]; un_tot += pun[1]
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
                    b_fp += int(bcm.get("fp", 0)); b_tn += int(bcm.get("tn", 0)); b_tot += int(bcm.get("fp", 0)) + int(bcm.get("tn", 0))
            benign_rows.append({
                "config": cfg,
                "benign_events_evaluated": b_tot if b_tot else "N/A",
                "benign_fp": b_fp if b_tot else "N/A",
                "benign_tn": b_tn if b_tot else "N/A",
                "benign_fpr": round(b_fp / b_tot, 4) if b_tot else "N/A",
            })

            # KG attribution summary across config cells
            kg_cells = [c["kg_attr_3j"] for c in expected_cells if c["config"] == cfg]
            kg_rows.append({
                "config": cfg,
                "cells_count": len(kg_cells),
                "total_graph_only_requirements": sum(int(k.get("graph_only_count") or 0) for k in kg_cells),
                "total_both_requirements": sum(int(k.get("both_count") or 0) for k in kg_cells),
                "total_flat_only_requirements": sum(int(k.get("flat_only_count") or 0) for k in kg_cells),
            })

        milestone_rows = [
            {"milestone": "Task_03I_M3", "positive_compiled": 11, "cond_f1_pct": 81.48, "e2e_attack_recall_pct": 64.71},
            {"milestone": "Task_03J_C_M3", "positive_compiled": 6, "cond_f1_pct": 100.0, "e2e_attack_recall_pct": 11.76},
            *[
                {
                    "milestone": f"Task_03J_E1_{r['config']}",
                    "positive_compiled": r["positive_cases_compiled_valid"],
                    "cond_f1_pct": round(100.0 * r["f1_score"], 2) if isinstance(r["f1_score"], float) else "N/A",
                    "e2e_attack_recall_pct": round(100.0 * r["end_to_end_pos_recall"], 2) if isinstance(r["end_to_end_pos_recall"], float) else "N/A",
                }
                for r in agg_rows
            ],
        ]

        fin_dir = run_dir / "finalized"
        fin_dir.mkdir(parents=True, exist_ok=True)
        _write_csv(fin_dir / "TASK03J_E1_CELL_RESULTS.csv", cell_rows, list(cell_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_E1_AGGREGATE_METRICS.csv", agg_rows, list(agg_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_E1_GENERALIZATION_METRICS.csv", gen_rows, list(gen_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_E1_BENIGN_ROBUSTNESS.csv", benign_rows, list(benign_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_E1_KG_ATTRIBUTION_RECONCILIATION.csv", kg_rows, list(kg_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_E1_EVENT_LEDGER.csv", ledger_rows, list(ledger_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_E1_SEMANTIC_REVIEW_WORKSHEET.csv", ws_rows, list(ws_rows[0].keys()))
        _write_csv(fin_dir / "TASK03J_E1_HISTORICAL_MILESTONE_COMPARISON.csv", milestone_rows, list(milestone_rows[0].keys()))

        summary = {
            "task": "TASK03J_E1_FINALIZED_SUMMARY",
            "methodology_version": TASK03J_E1_VERSION,
            "manifest_sha256": manifest_sha256,
            "total_cells": len(cell_rows),
            "event_ledger_rows": len(ledger_rows),
            "unique_responses_executed": len(set(all_uniq_keys)),
            "terminal_outcome_counts": {
                k: sum(1 for r in cell_rows if r["terminal_outcome"] == k)
                for k in sorted({r["terminal_outcome"] for r in cell_rows})
            },
            "aggregate_metrics": agg_rows,
            "benign_robustness": benign_rows,
            "generalization_metrics": gen_rows,
        }
        _atomic_write_text(fin_dir / "TASK03J_E1_FINALIZED_SUMMARY.json", json.dumps(summary, indent=2) + "\n")
        return summary
    finally:
        if not _lock_held and lock_path.exists():
            lock_path.unlink()


def execute_or_resume(
    mode: str,
    expected_manifest_sha256: str,
    batch_id: str,
    authorize_live_batch: bool = False,
    max_new_live_requests: int = MAX_BATCH_LIVE_REQUESTS,
) -> Dict[str, Any]:
    """P38-P42: Execute, resume, or finalize with strict batch authorization and fail-fast."""
    if mode in ("execute", "resume"):
        if not authorize_live_batch:
            raise RuntimeError("BATCH_AUTH_BLOCKED: Explicit --authorize-live-batch is required for execute/resume")
        if batch_id == "all":
            raise ValueError("BATCH_AUTH_BLOCKED: Unrestricted batch_id='all' is forbidden")
        if max_new_live_requests < 1 or max_new_live_requests > MAX_BATCH_LIVE_REQUESTS:
            raise ValueError(f"max_new_live_requests must be in [1, {MAX_BATCH_LIVE_REQUESTS}], got {max_new_live_requests}")

    cells = build_all_48_task03j_e1_cells()
    frozen = validate_all_cells_pre_dispatch(
        manifest_path=MANIFEST_PATH,
        expected_manifest_sha256=expected_manifest_sha256,
        cells=cells,
    )

    run_dir = RUNS_ROOT / expected_manifest_sha256[:12]
    resp_dir = run_dir / "responses"
    ckpt_dir = run_dir / "checkpoints"
    journal_path = run_dir / "TASK03J_E1_DISPATCH_JOURNAL.jsonl"
    for d in (run_dir, resp_dir, ckpt_dir):
        d.mkdir(parents=True, exist_ok=True)

    if mode == "finalize":
        return finalize_task03j_e1_run(
            run_dir=run_dir,
            manifest_sha256=expected_manifest_sha256,
            expected_cells=cells,
            frozen_manifest=frozen,
        )

    # P41: Verify batch_id is known and prior batch was accepted
    _verify_prior_batch_accepted(
        run_dir=run_dir,
        manifest_sha256=expected_manifest_sha256,
        batch_id=batch_id,
        frozen_manifest=frozen,
    )
    verify_ollama_model_digest(
        tags_endpoint=RUNTIME_CONFIG["tags_endpoint"],
        model=RUNTIME_CONFIG["model"],
        pinned_digest=RUNTIME_CONFIG["pinned_model_digest"],
    )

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
                exp_rsha, _, exp_cache = expected_new_live_by_key[jkey]
                if ev.get("request_sha256") != exp_rsha or ev.get("cache_filename") != exp_cache:
                    raise RuntimeError(f"JOURNAL_HASH_OR_CACHE_MISMATCH: {jkey!r}")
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
        per_cell_diagnostics: List[Dict[str, Any]] = []
        fail_fast_triggered = False
        fail_fast_reason: Optional[str] = None
        stopped_due_to_cap = False

        for c, mc in zip(cells, frozen["cells"]):
            key = f"{c['case_id']}__{c['config']}"
            # Include deterministic preflight abstentions during batch_01 so all non-live baseline cells checkpoint cleanly
            in_scope = mc.get("batch_id") == batch_id or (batch_id == "batch_01" and mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION")
            if not in_scope:
                continue

            ckpt_file = ckpt_dir / f"{key}.json"
            if ckpt_file.exists() and mode == "resume":
                continue

            action = mc["dispatch_action"]
            rsha = c["request_sha256"]
            resp_file = _cache_response_path(resp_dir, rsha, mc["alias_map_sha256"], expected_manifest_sha256)
            resp_rec: Dict[str, Any] = {}

            if action == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                out = {"overall_status": "DETERMINISTIC_PREFLIGHT_ABSTENTION", "abstained": True, "terminal_outcome": "VALID_ABSTENTION"}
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
                    inf_src = "REUSED_IDENTICAL_BATCH_RESPONSE" if action == "REUSED_IDENTICAL_BATCH_RESPONSE" else "RESUMED_SAVED_RESPONSE"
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
                            "cache_filename": resp_file.name,
                            "utc": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                    # P38: Exact frozen request-byte dispatch to _call_ollama_once
                    raw_call = _call_ollama_once(c["request_bytes"])
                    t_status = str(raw_call.get("transport_status") or "TRANSPORT_ERROR")
                    content_str = str(raw_call.get("content") or "")
                    content_sha = _sha256_bytes(content_str.encode("utf-8"))
                    resp_rec = {
                        "manifest_sha256": expected_manifest_sha256,
                        "methodology_version": TASK03J_E1_VERSION,
                        "request_sha256": rsha,
                        "alias_map_sha256": mc["alias_map_sha256"],
                        "origin_key": key,
                        "batch_id": batch_id,
                        "model_digest": RUNTIME_CONFIG["pinned_model_digest"],
                        "runtime_config": RUNTIME_CONFIG,
                        "transport_status": t_status,
                        "inference_latency_seconds": raw_call.get("inference_latency_seconds"),
                        "prompt_eval_count": raw_call.get("prompt_eval_count"),
                        "eval_count": raw_call.get("eval_count"),
                        "done_reason": raw_call.get("done_reason"),
                        "error": raw_call.get("error"),
                        "content": content_str,
                        "response_content_sha256": content_sha,
                        "raw_response": raw_call.get("raw_response"),
                    }
                    _atomic_write_text(resp_file, json.dumps(resp_rec, indent=2) + "\n")
                    _append_journal(
                        journal_path,
                        {
                            "event": "DISPATCH_COMPLETED",
                            "key": key,
                            "batch_id": batch_id,
                            "request_sha256": rsha,
                            "cache_filename": resp_file.name,
                            "transport_status": t_status,
                            "latency_s": raw_call.get("inference_latency_seconds"),
                            "utc": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                    live_calls_made += 1
                    inf_src = "NEW_LIVE_REQUEST"

                    # P42: Fail-fast on transport error/timeout
                    if t_status != "OK":
                        fail_fast_triggered = True
                        fail_fast_reason = f"TRANSPORT_FAILURE:{key}:{t_status}:{raw_call.get('error')}"
                        per_cell_diagnostics.append({"key": key, "terminal_outcome": "TRANSPORT_FAILURE", "error": raw_call.get("error")})
                        break

                resp_sha = resp_rec["response_content_sha256"]
                out = evaluate_task03j_e1_downstream(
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

            t_out = out.get("terminal_outcome") or classify_terminal_outcome(out)
            ckpt_data = {
                "manifest_sha256": expected_manifest_sha256,
                "methodology_version": TASK03J_E1_VERSION,
                "case_id": c["case_id"],
                "config": c["config"],
                "batch_id": mc.get("batch_id"),
                "request_sha256": rsha,
                "canonical_registry_sha256": mc["canonical_registry_sha256"],
                "alias_map_sha256": mc["alias_map_sha256"],
                "requirement_bundle_sha256": mc["requirement_bundle_sha256"],
                "response_sha256": resp_sha,
                "inference_source": inf_src,
                "terminal_outcome": t_out,
                "result": out,
            }
            _atomic_write_text(ckpt_file, json.dumps(ckpt_data, indent=2) + "\n")
            processed_keys.append(key)
            per_cell_diagnostics.append({
                "key": key,
                "inference_source": inf_src,
                "overall_status": out.get("overall_status"),
                "terminal_outcome": t_out,
                "errors": out.get("errors") or [],
            })

            # P42: Fail-fast on response-contract or implementation failure
            if t_out in ("RESPONSE_CONTRACT_FAILURE", "IMPLEMENTATION_FAILURE"):
                fail_fast_triggered = True
                fail_fast_reason = f"{t_out}:{key}:{out.get('overall_status')}"
                break

        cum_unique = len(list(resp_dir.glob("*.json")))
        total_planned_unique = int(frozen["planned_new_live_requests"])
        summary = {
            "mode": mode,
            "batch_id": batch_id,
            "manifest_sha256": expected_manifest_sha256,
            "live_calls_made_this_invocation": live_calls_made,
            "max_new_live_requests": max_new_live_requests,
            "cumulative_unique_inferences": cum_unique,
            "remaining_unique_budget": max(0, total_planned_unique - cum_unique),
            "stopped_due_to_cap": stopped_due_to_cap,
            "fail_fast_triggered": fail_fast_triggered,
            "fail_fast_reason": fail_fast_reason,
            "processed_keys": processed_keys,
            "per_cell_diagnostics": per_cell_diagnostics,
            "total_checkpoints_present": len(list(ckpt_dir.glob("*.json"))),
        }
        _atomic_write_text(run_dir / f"TASK03J_E1_BATCH_REPORT_{batch_id}.json", json.dumps(summary, indent=2) + "\n")
        return summary
    finally:
        if lock_path.exists():
            lock_path.unlink()


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03J-E1 Incremental Batch-Authorized Benchmark Runner")
    parser.add_argument("--mode", required=True, choices=["preflight", "execute", "resume", "finalize"])
    parser.add_argument("--expected-manifest-sha256", default="")
    parser.add_argument("--batch-id", default="batch_01")
    parser.add_argument("--authorize-live-batch", action="store_true")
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
            "ordered_live_batches": manifest["ordered_live_batches"],
        }, indent=2))
        return

    if not args.expected_manifest_sha256:
        raise SystemExit("--expected-manifest-sha256 is required for execute/resume/finalize")

    summary = execute_or_resume(
        mode=args.mode,
        expected_manifest_sha256=args.expected_manifest_sha256,
        batch_id=args.batch_id,
        authorize_live_batch=args.authorize_live_batch,
        max_new_live_requests=args.max_new_live_requests,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
