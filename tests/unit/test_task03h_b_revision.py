"""Comprehensive regression tests for Task 03H-B (P11, P12, P13, P14, and Revision Runner)."""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from backend.detection_spec.gsel_v2 import BehavioralHypothesisCandidate, GselV2GroundingBundle
from backend.services.task03h_recovery import (
    build_task03h_verification_feedback,
    evaluate_task03h_downstream,
    normalize_structured_claim_value,
    reconcile_task03h_claims,
)
from scripts import run_task03h_revision_benchmark as rev_runner
from scripts.run_task03_experiment import validate_and_resolve_task03_decision

ROOT = Path(r"c:\CT502H\thesis-cti")


def _cand(cid: str, field: str, op: str, val: str, obs: str = "obs-1", reqs=None):
    return BehavioralHypothesisCandidate(
        candidate_id=cid,
        logsource_category="process_creation",
        field=field,
        operator=op,
        value=val,
        observed_source_ref=obs,
        observed_source_span=f"{field}={val}",
        reference_knowledge_id="ref-1",
        support_strength="DIRECT_MATCH",
        semantic_justification="test",
        scope_and_limitations="test",
        verification_requirements=list(reqs or []),
    )


def test_p11_normalization_edge_cases():
    # Outer delimiters, inner quotes, Windows paths, UNC paths, regex preservation
    assert normalize_structured_claim_value("'Shadowcopy Delete'") == ("Shadowcopy Delete", True)
    assert normalize_structured_claim_value("foo'bar") == ("foo'bar", False)
    assert normalize_structured_claim_value('"C:\\\\Windows\\\\System32\\\\cmd.exe"') == ("C:\\Windows\\System32\\cmd.exe", True)
    assert normalize_structured_claim_value("\\\\server\\share\\a.dll") == ("\\\\server\\share\\a.dll", False)
    # Quoted unambiguous UNC (4 leading backslashes -> 2), ambiguous mixed-backslash UNC (preserved), literal outer quotes (exact-match-first)
    assert normalize_structured_claim_value("'\\\\\\\\server\\\\share\\\\a.dll'") == ("\\\\server\\share\\a.dll", True)
    assert normalize_structured_claim_value("'\\\\server\\share\\a.dll'") == ("\\\\server\\share\\a.dll", True)
    assert normalize_structured_claim_value("'^foo\\\\d+$'", operator="re") == ("^foo\\\\d+$", True)

    h_lit_q = _cand("b4", "CommandLine", "contains", "'literal_quoted'")
    bundle_lq = GselV2GroundingBundle(
        logsource_category="process_creation",
        observed_facts=[{"evidence_id": "obs-1", "normalized_fields": {}}],
        reference_guidance=[{"evidence_id": "ref-1", "record_kind": "attack_procedure"}],
        behavioral_hypotheses=[h_lit_q],
    )
    sels_lq = [{"selection_id": "b4", "field": "CommandLine", "operator": "contains", "value": "'literal_quoted'", "evidence_ids": ["obs-1", "ref-1"]}]
    res_lq = reconcile_task03h_claims(
        detection_objective="Detect literal",
        required_detection_claims=["CommandLine contains 'literal_quoted'"],
        contextual_notes=[],
        alias_maps={},
        gsel_bundle=bundle_lq,
        selection_conditions=sels_lq,
        condition="b4",
        logsource_category="process_creation",
    )
    assert res_lq["status"] == "CONSISTENT"
    assert res_lq["normalization_events"] == []  # Exact-match-first!

    h_unc = _cand("b1", "TargetFilename", "startswith", "\\\\server\\share\\")
    h_re = _cand("b2", "CommandLine", "re", "^foo\\\\d+$")
    h_img = _cand("b3", "Image", "endswith", "\\cmd.exe")
    bundle = GselV2GroundingBundle(
        logsource_category="process_creation",
        observed_facts=[{"evidence_id": "obs-1", "normalized_fields": {}}],
        reference_guidance=[{"evidence_id": "ref-1", "record_kind": "attack_procedure"}],
        behavioral_hypotheses=[h_unc, h_re, h_img],
    )
    sels = [
        {"selection_id": "b1", "field": "TargetFilename", "operator": "startswith", "value": "\\\\server\\share\\", "evidence_ids": ["obs-1", "ref-1"]},
        {"selection_id": "b2", "field": "CommandLine", "operator": "re", "value": "^foo\\\\d+$", "evidence_ids": ["obs-1", "ref-1"]},
        {"selection_id": "b3", "field": "Image", "operator": "endswith", "value": "\\cmd.exe", "evidence_ids": ["obs-1", "ref-1"]},
    ]
    # Exact-match UNC + regex with preserved \\ + case-sensitive regex match
    ok = reconcile_task03h_claims(
        detection_objective="Detect cmd.exe",
        required_detection_claims=["TargetFilename startswith \\\\server\\share\\", "CommandLine re '^foo\\\\d+$'", "Image endswith '\\\\cmd.exe'"],
        contextual_notes=[],
        alias_maps={},
        gsel_bundle=bundle,
        selection_conditions=sels,
        condition="b1 and b2 and b3",
        logsource_category="process_creation",
    )
    assert ok["status"] == "CONSISTENT"

    # Case-sensitive regex mismatch -> PENDING_REVIEW
    bad_case = reconcile_task03h_claims(
        detection_objective="Detect cmd.exe",
        required_detection_claims=["CommandLine re '^FOO\\\\d+$'"],
        contextual_notes=[],
        alias_maps={},
        gsel_bundle=bundle,
        selection_conditions=sels,
        condition="b1 and b2 and b3",
        logsource_category="process_creation",
    )
    assert bad_case["status"] == "PENDING_REVIEW"

    # Field / operator mismatch -> PENDING_REVIEW
    bad_op = reconcile_task03h_claims(
        detection_objective="Detect cmd.exe",
        required_detection_claims=["CommandLine equals '^foo\\\\d+$'"],
        contextual_notes=[],
        alias_maps={},
        gsel_bundle=bundle,
        selection_conditions=sels,
        condition="b1 and b2 and b3",
        logsource_category="process_creation",
    )
    assert bad_op["status"] == "PENDING_REVIEW"


def test_p12_branch_feedback_excludes_unrelated_observation_companions():
    h_tgt_obs1 = _cand("b1", "TargetFilename", "contains", "\\Startup\\", obs="obs-1", reqs=["MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"])
    h_img_obs2 = _cand("b2", "Image", "endswith", "\\powershell.exe", obs="obs-2")
    bundle = GselV2GroundingBundle(
        logsource_category="file_event",
        observed_facts=[
            {"evidence_id": "obs-1", "normalized_fields": {"TargetFilename": "C:\\Startup\\a.bat"}},
            {"evidence_id": "obs-2", "normalized_fields": {"Image": "C:\\powershell.exe"}},
        ],
        reference_guidance=[{"evidence_id": "ref-1", "record_kind": "attack_procedure"}],
        behavioral_hypotheses=[h_tgt_obs1, h_img_obs2],
    )
    alias_maps = {
        "candidate_id_to_alias": {"b1": "C01", "b2": "C02"},
        "candidate_alias_to_id": {"C01": "b1", "C02": "b2"},
    }
    fb = build_task03h_verification_feedback(
        case_id="syn_test",
        config="M3",
        ticket={"description": "Startup folder drop"},
        gsel_bundle=bundle,
        alias_maps=alias_maps,
        feasibility={"downstream_compilation_eligible": True},
        downstream_result={
            "overall_status": "C0_REJECTED",
            "selected_predicates": [{"candidate_id": "b1", "observation_id": "obs-1"}],
            "c0_result": {"c0_violations": [{"code": "EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED", "branch_index": 0, "unsatisfied_requirements": ["MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"]}]},
        },
        raw_decision={"predicate_groups": [["C01"]]},
    )
    assert fb["revision_eligible"] is True
    assert fb["invalid_branches"][0]["relevant_observation_id"] == "obs-1"
    assert fb["invalid_branches"][0]["branch_companion_status"] == "NO_COMPATIBLE_COMPANION_IN_OBSERVATION"
    assert "abstain" in fb["invalid_branches"][0]["branch_guidance"].lower()
    # C02 from obs-2 MUST NOT be proposed as a companion for obs-1, and C01 itself is not a companion!
    assert fb["compatible_grounded_options"] == []

    # Objective review feedback must NOT claim same_observation_verified=True
    fb_obj = build_task03h_verification_feedback(
        case_id="syn_test",
        config="M3",
        ticket={"description": "Startup folder drop"},
        gsel_bundle=bundle,
        alias_maps=alias_maps,
        feasibility={"downstream_compilation_eligible": True},
        downstream_result={"overall_status": "OBJECTIVE_CONSISTENCY_PENDING_REVIEW", "errors": ["foo"]},
    )
    assert all(opt["compatibility_trace"]["same_observation_verified"] is False for opt in fb_obj["compatible_grounded_options"])


def test_unknown_alias_rejected_and_unauthorized_execution_blocked(monkeypatch):
    bundle = GselV2GroundingBundle(
        logsource_category="process_creation",
        observed_facts=[{"evidence_id": "obs-1", "normalized_fields": {"Image": "cmd.exe"}}],
        reference_guidance=[{"evidence_id": "ref-1", "record_kind": "attack_procedure"}],
        behavioral_hypotheses=[_cand("b1", "Image", "endswith", "\\cmd.exe")],
    )
    res = evaluate_task03h_downstream(
        ticket={"case_id": "t1", "title": "t1", "description": "cmd.exe", "logsource_category": "process_creation"},
        fus={"observed_facts": bundle.observed_facts, "reference_guidance": bundle.reference_guidance},
        gsel_bundle=bundle,
        alias_maps={"candidate_alias_to_id": {"C01": "b1"}, "candidate_id_to_alias": {"b1": "C01"}, "graph_alias_to_item": {}},
        decision_content_str=json.dumps({
            "incident_analysis_summary": "x", "detection_objective": "cmd.exe", "required_detection_claims": ["C99"],
            "contextual_notes": [], "predicate_groups": [["C99"]], "reference_knowledge_utilization": "x",
            "graph_evidence_used": False, "graph_evidence_aliases": [], "graph_evidence_utilization": "None",
            "rationale": "x", "limitations_or_abstention": "None", "abstain": False,
        }),
        validate_and_resolve_fn=validate_and_resolve_task03_decision,
    )
    assert res["overall_status"] != "SUCCEEDED"

    monkeypatch.setattr(sys, "argv", ["run_task03h_revision_benchmark.py", "--mode", "execute"])
    with pytest.raises(SystemExit, match="LIVE EXECUTION BLOCKED"):
        rev_runner.main()


def test_preflight_artifacts_gt_isolation_budget_and_mocked_execute_resume_finalize(tmp_path: Path):
    # Verify frozen preflight artifacts on disk: 5 requests, budget safe, zero GT leakage
    dp = json.loads((rev_runner.PREFLIGHT_DIR / "TASK03H_REVISION_DISPATCH_PLAN.json").read_text(encoding="utf-8"))
    assert dp["planned_revision_live_requests"] == 5
    br = json.loads((rev_runner.PREFLIGHT_DIR / "TASK03H_CONTEXT_BUDGET_REPORT.json").read_text(encoding="utf-8"))
    assert br["all_budget_safe"] is True
    for rfile in (rev_runner.PREFLIGHT_DIR / "revision_requests").glob("*.json"):
        txt = rfile.read_text(encoding="utf-8")
        assert "final_variant_kind" not in txt
        assert "evaluation_events" not in txt

    # Build a synthetic 48-cell plan for mocked execute -> resume -> finalize + tamper checks
    plan_cells = []
    budget_entries = []
    for idx in range(48):
        cid = f"case_{idx // 3:02d}"
        cfg = ["M2_A", "M3", "M2_B"][idx % 3]
        act = "BOUNDED_REVISION_LIVE_REQUEST" if idx < 5 else ("OFFLINE_NORMALIZATION_RECOVERY" if idx < 8 else "PRESERVE_ORIGINAL_FIRST_PASS_SUCCESS")
        req_b = json.dumps({"idx": idx}).encode("utf-8") if act == "BOUNDED_REVISION_LIVE_REQUEST" else None
        req_sha = hashlib.sha256(req_b).hexdigest() if req_b else "NONE"
        plan_cells.append({
            "case_id": cid,
            "case_role": "POSITIVE_CASE",
            "config": cfg,
            "task03h_action": act,
            "original_3g_status": "C0_REJECTED" if act == "BOUNDED_REVISION_LIVE_REQUEST" else "SUCCEEDED",
            "reprocessed_3ha_status": "C0_REJECTED" if act == "BOUNDED_REVISION_LIVE_REQUEST" else "SUCCEEDED",
            "original_response_sha256": "orig_sha",
            "canonical_registry_sha256": "reg_sha",
            "alias_map_sha256": "al_sha",
            "feedback_sha256": "fb_sha",
            "revision_request_bytes": req_b,
            "revision_request_sha256": req_sha,
            "orig_ckpt": {"result": {"overall_status": "SUCCEEDED"}},
            "reproc_res": {"overall_status": "SUCCEEDED"},
            "cell": {"ticket": {"case_id": cid, "title": cid, "description": cid, "logsource_category": "process_creation"}, "fus": {"observed_facts": [], "reference_guidance": []}, "gb": None, "alias_maps": {}, "attrs": []},
        })
        if req_b:
            budget_entries.append({"case_id": cid, "config": cfg, "budget_safe": True})

    fake_plan = {"plan_cells": plan_cells, "budget_entries": budget_entries}
    mcells = [{
        "case_id": pc["case_id"], "case_role": pc["case_role"], "config": pc["config"],
        "task03h_action": pc["task03h_action"], "original_3g_manifest_sha256": rev_runner.FROZEN_TASK03G_MANIFEST_SHA256,
        "original_response_sha256": pc["original_response_sha256"], "canonical_registry_sha256": pc["canonical_registry_sha256"],
        "alias_map_sha256": pc["alias_map_sha256"], "feedback_sha256": pc["feedback_sha256"], "revision_request_sha256": pc["revision_request_sha256"],
    } for pc in plan_cells]
    mpath = tmp_path / "REV_MANIFEST.json"
    mpath.write_text(json.dumps({
        "max_revision_attempts": 1,
        "planned_revision_live_requests": 5,
        "runtime_config": rev_runner.RUNTIME_CONFIG,
        "original_3g_manifest_sha256": rev_runner.FROZEN_TASK03G_MANIFEST_SHA256,
        "input_hashes": rev_runner._collect_task03h_hashes(),
        "cells": mcells,
    }, indent=2), encoding="utf-8")
    msha = hashlib.sha256(mpath.read_bytes()).hexdigest()

    # Manifest tampering rejected
    with pytest.raises(RuntimeError, match="Manifest SHA-256 mismatch"):
        rev_runner.validate_task03h_pre_dispatch(manifest_path=mpath, expected_manifest_sha256="bad_sha", plan=fake_plan)

    with (
        patch.object(rev_runner, "REV_MANIFEST_PATH", mpath),
        patch.object(rev_runner, "REV_REQ_DIR", tmp_path / "reqs"),
        patch.object(rev_runner, "TASK03H_RUNS_ROOT", tmp_path / "runs"),
        patch.object(rev_runner, "build_all_48_task03h_plan", return_value=fake_plan),
        patch.object(rev_runner, "verify_ollama_model_digest", return_value="ok"),
        patch.object(rev_runner, "_call_ollama_once", return_value={"transport_status": "OK", "content": "{}", "inference_latency_seconds": 1.0, "prompt_eval_count": 10, "eval_count": 5}) as mock_call,
        patch.object(rev_runner, "evaluate_task03h_downstream", return_value={"overall_status": "C0_REJECTED"}),
    ):
        rev_runner.execute_or_resume("execute", msha)
        assert mock_call.call_count == 5  # 5-request budget enforced!

        # Resume executes 0 additional LLM calls
        mock_call.reset_mock()
        rev_runner.execute_or_resume("resume", msha)
        assert mock_call.call_count == 0

        # Finalize without inference succeeds; missing response raises FINALIZE_BLOCKED
        rdir = (tmp_path / "runs") / msha[:12]
        assert (rdir / "finalized" / "TASK03H_COMBINED_48_CELL_RESULTS.csv").exists()
        first_resp = sorted((rdir / "responses").glob("*.json"))[0]
        first_resp.unlink()
        with pytest.raises(RuntimeError, match="FINALIZE_BLOCKED"):
            rev_runner.finalize_task03h_run(run_dir=rdir, manifest_sha256=msha, plan=fake_plan, frozen_manifest=json.loads(mpath.read_text(encoding="utf-8")))
