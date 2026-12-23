"""Task 03J-E2 Verifier-Corrected Incremental Benchmark Runner.

Preserves all Task 03J-E1 and historical artifacts untouched.
Uses identical E1 generation inputs (requests, registries, alias_maps, requirements)
and upgrades downstream behavioral verification to `task03j_e2_brgdg_v1` (P43-P46),
closing Section 11 batch-acceptance and resume safeguards.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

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
from backend.services.task03j_a_brgdg import BrgdgSelectionDecision
from backend.services.task03j_e2_brgdg import (
    TASK03J_E2_VERSION,
    verify_task03j_e2_behavioral_completeness,
)
import scripts.run_task03j_e1_benchmark as e1_runner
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
from scripts.run_task03c_full_benchmark import ALL_16_CASES, CONFIGS
from scripts.run_task03g_improved_benchmark import _cache_response_path

RELEASE_DIR = OUT_DIR / "task03j_e2_targeted_correction"
RUNS_ROOT = OUT_DIR / "task03j_e2_runs"
REQ_DIR = RELEASE_DIR / "requests"
REG_DIR = RELEASE_DIR / "registries"
ALIAS_DIR = RELEASE_DIR / "alias_maps"
REQ_BUNDLE_DIR = RELEASE_DIR / "requirements"
MANIFEST_PATH = RELEASE_DIR / "TASK03J_E2_EXECUTION_MANIFEST.json"
BATCH_PLAN_PATH = RELEASE_DIR / "TASK03J_E2_FROZEN_BATCH_PLAN.json"

MAX_BATCH_LIVE_REQUESTS = 10


def _collect_task03j_e2_hashes() -> Dict[str, str]:
    files = [
        ROOT / "backend" / "services" / "task03j_e2_brgdg.py",
        ROOT / "backend" / "services" / "task03j_e1_brgdg.py",
        ROOT / "backend" / "services" / "task03j_e_brgdg.py",
        ROOT / "backend" / "services" / "task03j_a_brgdg.py",
        ROOT / "backend" / "services" / "task03i_c_methodology.py",
        ROOT / "backend" / "services" / "task03g_evaluator.py",
        ROOT / "scripts" / "run_task03j_e2_benchmark.py",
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


def evaluate_task03j_e2_downstream(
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
    """Schema -> alias resolution -> materialization -> C0 -> Task 03J-E2 verifier -> Sigma -> pySigma."""
    res: Dict[str, Any] = {
        "methodology_version": TASK03J_E2_VERSION,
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
    dec = e1_runner.validate_and_resolve_task03j_e1_decision(content_str=decision_content_str, alias_maps=alias_maps)
    if not dec["ok"]:
        res["failure_category"] = dec["failure_category"]
        res["overall_status"] = dec["failure_category"]
        res["errors"] = dec["errors"]
        res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
        return res

    res["decision_valid"] = True
    parsed: BrgdgSelectionDecision = dec["parsed"]
    res["generated_objective"] = parsed.detection_objective
    res["llm_cited_graph_evidence_ids"] = dec["resolved_graph_aliases"]

    if parsed.abstain:
        res["abstained"] = True
        res["overall_status"] = "ABSTAINED"
        res["materialization_status"] = "ABSTAINED"
        res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
        return res

    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id=f"task03je2_{ticket['case_id']}",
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
        res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
        return res

    spec_dict = mat["spec_dict"]
    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    res["c0_accepted"] = bool(c0_res.get("c0_accepted"))
    if not res["c0_accepted"]:
        res["failure_category"] = "C0_REJECTED"
        res["overall_status"] = "C0_REJECTED"
        res["errors"] = [str(v) for v in (c0_res.get("c0_violations") or [])]
        res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
        return res

    beh_ver = verify_task03j_e2_behavioral_completeness(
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
        res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
        return res

    val_ctx = _build_val_ctx(ticket, fus, "task03je2")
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
        res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
        return res

    res["final_spec_dict"] = final_spec_dict
    try:
        spec_model = DetectionSpecification.model_validate(final_spec_dict)
        comp = DeterministicSigmaCompiler().compile(spec_model, val_ctx)
        if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
            res["failure_category"] = "SIGMA_COMPILATION_FAILED"
            res["overall_status"] = "SIGMA_COMPILATION_FAILED"
            res["errors"] = [e.message for e in comp.errors]
            res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
            return res
        pys = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
        if len(pys.errors) > 0:
            res["failure_category"] = "PYSIGMA_VALIDATION_FAILED"
            res["overall_status"] = "PYSIGMA_VALIDATION_FAILED"
            res["errors"] = list(pys.errors)
            res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
            return res
        res["sigma_yaml"] = comp.yaml_rule
        res["overall_status"] = "SUCCEEDED"
        res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
        return res
    except Exception as exc:
        res["failure_category"] = "COMPILATION_EXCEPTION"
        res["overall_status"] = "COMPILATION_EXCEPTION"
        res["errors"] = [str(exc)]
        res["terminal_outcome"] = e1_runner.classify_terminal_outcome(res)
        return res


def run_preflight() -> Dict[str, Any]:
    for d in (RELEASE_DIR, REQ_DIR, REG_DIR, ALIAS_DIR, REQ_BUNDLE_DIR):
        d.mkdir(parents=True, exist_ok=True)

    cells = e1_runner.build_all_48_task03j_e1_cells()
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
            "case_id": cid, "case_role": c["case_role"], "config": cfg,
            "logsource_category": c["ticket"]["logsource_category"],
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

    batch_plan = e1_runner._assign_batches(dispatch_cells)
    batch_plan["task"] = "TASK03J_E2_FROZEN_BATCH_PLAN"
    batch_plan["methodology_version"] = TASK03J_E2_VERSION
    for mc, dc in zip(manifest_cells, dispatch_cells):
        mc["batch_id"] = dc["batch_id"]

    e1_runner._atomic_write_text(BATCH_PLAN_PATH, json.dumps(batch_plan, indent=2) + "\n")
    manifest = {
        "task": "TASK03J_E2_EXECUTION_MANIFEST",
        "methodology_version": TASK03J_E2_VERSION,
        "runtime_config": RUNTIME_CONFIG,
        "planned_new_live_requests": planned_new,
        "planned_reused_identical_batch": planned_reused,
        "planned_deterministic_preflight_abstentions": planned_abstain,
        "max_new_live_requests_per_batch": MAX_BATCH_LIVE_REQUESTS,
        "ordered_live_batches": batch_plan["ordered_live_batches"],
        "input_hashes": _collect_task03j_e2_hashes(),
        "cells": manifest_cells,
    }
    e1_runner._atomic_write_text(MANIFEST_PATH, json.dumps(manifest, indent=2) + "\n")
    return manifest


def verify_prior_batch_accepted_strict(
    *,
    run_dir: Path,
    manifest_sha256: str,
    batch_id: str,
    frozen_manifest: Dict[str, Any],
) -> None:
    """Section 11: Require complete expected checkpoint AND response hash sets in acceptance records."""
    ordered = list(frozen_manifest.get("ordered_live_batches") or [])
    if batch_id not in ordered:
        raise RuntimeError(f"BATCH_AUTH_BLOCKED: Unknown batch_id {batch_id!r}; expected one of {ordered}")
    b_idx = ordered.index(batch_id)
    if b_idx == 0:
        return
    prev_bid = ordered[b_idx - 1]
    acc_path = run_dir / "batch_acceptances" / f"{prev_bid}_ACCEPTED.json"
    if not acc_path.exists():
        raise RuntimeError(f"BATCH_AUTH_BLOCKED: Prior batch {prev_bid} acceptance record missing")
    acc = json.loads(acc_path.read_text(encoding="utf-8"))
    if acc.get("manifest_sha256") != manifest_sha256 or acc.get("batch_id") != prev_bid or acc.get("methodology_version") != TASK03J_E2_VERSION:
        raise RuntimeError(f"BATCH_AUTH_BLOCKED: Acceptance metadata mismatch for {prev_bid}")

    expected_batch_cells = [
        mc for mc in frozen_manifest["cells"]
        if mc.get("batch_id") == prev_bid or (prev_bid == "batch_01" and mc.get("batch_id") == "batch_00_preflight")
    ]
    expected_ckpt_keys = {f"{mc['case_id']}__{mc['config']}" for mc in expected_batch_cells}
    expected_resp_keys = {f"{mc['case_id']}__{mc['config']}" for mc in expected_batch_cells if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION"}

    ckpt_hashes = acc.get("checkpoint_hashes") or {}
    resp_hashes = acc.get("response_hashes") or {}
    if set(ckpt_hashes.keys()) != expected_ckpt_keys:
        raise RuntimeError(f"BATCH_AUTH_BLOCKED: Incomplete checkpoint_hashes set in {prev_bid} acceptance")
    if set(resp_hashes.keys()) != expected_resp_keys:
        raise RuntimeError(f"BATCH_AUTH_BLOCKED: Incomplete response_hashes set in {prev_bid} acceptance")

    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    for key, exp_sha in ckpt_hashes.items():
        cf = ckpt_dir / f"{key}.json"
        if not cf.exists() or _sha256_file(cf) != exp_sha:
            raise RuntimeError(f"BATCH_AUTH_BLOCKED: Checkpoint {key} hash mismatch")
    for key, exp_rsha in resp_hashes.items():
        cid, cfg = key.split("__", 1)
        mc = next(m for m in frozen_manifest["cells"] if m["case_id"] == cid and m["config"] == cfg)
        rf = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
        if not rf.exists() or _sha256_file(rf) != exp_rsha:
            raise RuntimeError(f"BATCH_AUTH_BLOCKED: Response {key} hash mismatch")


def should_resume_skip_checkpoint(ckpt_path: Path) -> bool:
    """Section 11: Never silently skip unresolved technical failure checkpoints during resume."""
    if not ckpt_path.exists():
        return False
    cdata = json.loads(ckpt_path.read_text(encoding="utf-8"))
    t_out = str(cdata.get("terminal_outcome") or "")
    if t_out in ("IMPLEMENTATION_FAILURE", "TRANSPORT_FAILURE", "RESPONSE_CONTRACT_FAILURE", ""):
        return False
    return True


def execute_or_resume_e2(
    *,
    mode: str,
    expected_manifest_sha256: str,
    batch_id: str,
    authorize_live_batch: bool = False,
    max_new_live_requests: int = MAX_BATCH_LIVE_REQUESTS,
) -> Dict[str, Any]:
    """Execute, resume, or finalize under Task 03J-E2 with Section 11 safeguards."""
    orig_release = e1_runner.RELEASE_DIR
    orig_runs = e1_runner.RUNS_ROOT
    orig_manifest = e1_runner.MANIFEST_PATH
    orig_req = e1_runner.REQ_DIR
    orig_reg = e1_runner.REG_DIR
    orig_alias = e1_runner.ALIAS_DIR
    orig_rb = e1_runner.REQ_BUNDLE_DIR
    orig_eval = e1_runner.evaluate_task03j_e1_downstream
    orig_prior = e1_runner._verify_prior_batch_accepted
    orig_ver = e1_runner.TASK03J_E1_VERSION

    try:
        e1_runner.RELEASE_DIR = RELEASE_DIR
        e1_runner.RUNS_ROOT = RUNS_ROOT
        e1_runner.MANIFEST_PATH = MANIFEST_PATH
        e1_runner.REQ_DIR = REQ_DIR
        e1_runner.REG_DIR = REG_DIR
        e1_runner.ALIAS_DIR = ALIAS_DIR
        e1_runner.REQ_BUNDLE_DIR = REQ_BUNDLE_DIR
        e1_runner.evaluate_task03j_e1_downstream = evaluate_task03j_e2_downstream
        e1_runner._verify_prior_batch_accepted = verify_prior_batch_accepted_strict
        e1_runner.TASK03J_E1_VERSION = TASK03J_E2_VERSION
        return e1_runner.execute_or_resume(
            mode=mode,
            expected_manifest_sha256=expected_manifest_sha256,
            batch_id=batch_id,
            authorize_live_batch=authorize_live_batch,
            max_new_live_requests=max_new_live_requests,
        )
    finally:
        e1_runner.RELEASE_DIR = orig_release
        e1_runner.RUNS_ROOT = orig_runs
        e1_runner.MANIFEST_PATH = orig_manifest
        e1_runner.REQ_DIR = orig_req
        e1_runner.REG_DIR = orig_reg
        e1_runner.ALIAS_DIR = orig_alias
        e1_runner.REQ_BUNDLE_DIR = orig_rb
        e1_runner.evaluate_task03j_e1_downstream = orig_eval
        e1_runner._verify_prior_batch_accepted = orig_prior
        e1_runner.TASK03J_E1_VERSION = orig_ver


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03J-E2 Verifier-Corrected Benchmark Runner")
    parser.add_argument("--mode", required=True, choices=["preflight", "execute", "resume", "finalize"])
    parser.add_argument("--expected-manifest-sha256", default="")
    parser.add_argument("--batch-id", default="batch_01")
    parser.add_argument("--authorize-live-batch", action="store_true")
    parser.add_argument("--max-new-live-requests", type=int, default=MAX_BATCH_LIVE_REQUESTS)
    args = parser.parse_args()
    if args.mode == "preflight":
        manifest = run_preflight()
        print(json.dumps({
            "mode": "preflight",
            "manifest_path": str(MANIFEST_PATH),
            "manifest_sha256": _sha256_file(MANIFEST_PATH),
            "planned_new_live_requests": manifest["planned_new_live_requests"],
            "planned_reused_identical_batch": manifest["planned_reused_identical_batch"],
            "planned_deterministic_preflight_abstentions": manifest["planned_deterministic_preflight_abstentions"],
            "ordered_live_batches": manifest["ordered_live_batches"],
        }, indent=2))
        return
    if not args.expected_manifest_sha256:
        raise SystemExit("--expected-manifest-sha256 is required for execute/resume/finalize")
    print(json.dumps(
        execute_or_resume_e2(
            mode=args.mode,
            expected_manifest_sha256=args.expected_manifest_sha256,
            batch_id=args.batch_id,
            authorize_live_batch=args.authorize_live_batch,
            max_new_live_requests=args.max_new_live_requests,
        ),
        indent=2,
    ))


if __name__ == "__main__":
    main()
