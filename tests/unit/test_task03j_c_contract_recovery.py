"""Zero-inference contract tests for Task 03J-C response contract recovery."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from backend.services.task03e_recovery import build_canonical_candidate_registry
from backend.services.task03f_recovery import build_task03f_selection_payload
from backend.services.task03i_c_methodology import build_task03i_c_candidates
from backend.services.task03j_a_brgdg import (
    BRGDG_REQUIRED_TOP_LEVEL_FIELDS,
    TASK03J_BRGDG_SYSTEM_PROMPT,
    BrgdgSelectionDecision,
    build_brgdg_response_schema,
    build_task03j_ollama_chat_payload,
    extract_behavioral_requirements,
    map_requirements_to_candidates,
)
from scripts import run_task03j_final_benchmark as runner3j

ROOT = Path(r"c:\CT502H\thesis-cti")


def _base_valid_decision_dict(*, img_al: str = "C01", stg_al: str = "C02", abstain: bool = False) -> dict:
    if abstain:
        return {
            "abstain": True,
            "identified_requirements": [],
            "requirement_to_candidate_mappings": [],
            "selected_aliases": [],
            "predicate_groups": [],
            "global_required_claims": [],
            "branch_local_required_claims": [],
            "alternative_claim_groups": [],
            "requirement_coverage_claims": [],
            "unsupported_or_unresolved_requirements": [],
            "reduced_scope_explicit": False,
            "detection_objective": "",
            "evidence_utilization_and_graph_citations": {"graph_evidence_aliases": [], "reference_utilization_summary": "", "graph_evidence_used": False},
            "abstention_or_partial_scope_reason": "Insufficient grounded telemetry to form a single-event detector.",
        }
    return {
        "abstain": False,
        "identified_requirements": [],
        "requirement_to_candidate_mappings": [],
        "selected_aliases": [img_al, stg_al],
        "predicate_groups": [[img_al, stg_al]],
        "global_required_claims": [img_al, stg_al],
        "branch_local_required_claims": [],
        "alternative_claim_groups": [],
        "requirement_coverage_claims": [],
        "unsupported_or_unresolved_requirements": [],
        "reduced_scope_explicit": False,
        "detection_objective": "Detect runner_tool.exe using -stage.",
        "evidence_utilization_and_graph_citations": {"graph_evidence_aliases": [], "reference_utilization_summary": "ref-1", "graph_evidence_used": False},
        "abstention_or_partial_scope_reason": "",
    }


def test_prompt_schema_consistency_and_absence_of_legacy_instructions():
    schema = build_brgdg_response_schema()
    assert set(schema.get("required") or []) == set(BRGDG_REQUIRED_TOP_LEVEL_FIELDS)
    assert set(schema.get("properties", {}).keys()) == set(BRGDG_REQUIRED_TOP_LEVEL_FIELDS)

    payload = build_task03j_ollama_chat_payload("{\"ticket\": {}}", runner3j.RUNTIME_CONFIG, schema)
    sys_msg = payload["messages"][0]["content"]
    assert payload["format"]["required"] == list(BRGDG_REQUIRED_TOP_LEVEL_FIELDS)
    for fld in BRGDG_REQUIRED_TOP_LEVEL_FIELDS:
        assert f'"{fld}"' in sys_msg

    # Legacy Task 03/03I prompt fields must be absent
    for legacy in (
        "incident_analysis_summary",
        "required_detection_claims",
        "contextual_notes",
        "reference_knowledge_utilization",
        "graph_evidence_utilization",
        "limitations_or_abstention",
        "\"rationale\"",
    ):
        assert legacy not in sys_msg


def test_conditional_response_validity_rejects_missing_fields_objective_and_inconsistent_aliases():
    am = {"candidate_alias_to_id": {"C01": "beh_1", "C02": "beh_2"}, "graph_alias_to_item": {}}

    # 1. Missing required top-level field
    d_miss = _base_valid_decision_dict()
    del d_miss["detection_objective"]
    r_miss = runner3j.validate_and_resolve_task03j_decision(content_str=json.dumps(d_miss), alias_maps=am)
    assert not r_miss["ok"] and r_miss["failure_category"] == "MISSING_REQUIRED_CONTRACT_FIELDS"

    # 2. Empty detection_objective for non-abstained
    d_no_obj = _base_valid_decision_dict()
    d_no_obj["detection_objective"] = "   "
    r_no_obj = runner3j.validate_and_resolve_task03j_decision(content_str=json.dumps(d_no_obj), alias_maps=am)
    assert not r_no_obj["ok"] and r_no_obj["failure_category"] == "MISSING_DETECTION_OBJECTIVE"

    # 3. Empty predicate_groups for non-abstained
    d_empty_pg = _base_valid_decision_dict()
    d_empty_pg["predicate_groups"] = []
    r_empty_pg = runner3j.validate_and_resolve_task03j_decision(content_str=json.dumps(d_empty_pg), alias_maps=am)
    assert not r_empty_pg["ok"] and r_empty_pg["failure_category"] == "EMPTY_PREDICATE_GROUPS"

    # 4. selected_aliases mismatch with predicate_groups
    d_mismatch = _base_valid_decision_dict()
    d_mismatch["selected_aliases"] = ["C01"]
    r_mismatch = runner3j.validate_and_resolve_task03j_decision(content_str=json.dumps(d_mismatch), alias_maps=am)
    assert not r_mismatch["ok"] and r_mismatch["failure_category"] == "SELECTED_ALIASES_MISMATCH_PREDICATE_GROUPS"

    # 5. Unauthorized alias
    d_unauth = _base_valid_decision_dict(img_al="C01", stg_al="C99")
    r_unauth = runner3j.validate_and_resolve_task03j_decision(content_str=json.dumps(d_unauth), alias_maps=am)
    assert not r_unauth["ok"] and r_unauth["failure_category"] == "UNAUTHORIZED_CANDIDATE_ALIAS"

    # 6. Explicit abstention valid vs abstention without reason or with selections
    d_abs_ok = _base_valid_decision_dict(abstain=True)
    r_abs_ok = runner3j.validate_and_resolve_task03j_decision(content_str=json.dumps(d_abs_ok), alias_maps=am)
    assert r_abs_ok["ok"] and r_abs_ok["parsed"].abstain is True

    d_abs_noreason = _base_valid_decision_dict(abstain=True)
    d_abs_noreason["abstention_or_partial_scope_reason"] = ""
    r_abs_nr = runner3j.validate_and_resolve_task03j_decision(content_str=json.dumps(d_abs_noreason), alias_maps=am)
    assert not r_abs_nr["ok"] and r_abs_nr["failure_category"] == "MISSING_ABSTENTION_REASON"

    d_abs_sel = _base_valid_decision_dict(abstain=True)
    d_abs_sel["selected_aliases"] = ["C01"]
    r_abs_sel = runner3j.validate_and_resolve_task03j_decision(content_str=json.dumps(d_abs_sel), alias_maps=am)
    assert not r_abs_sel["ok"] and r_abs_sel["failure_category"] == "ABSTAINED_WITH_PREDICATE_SELECTIONS"


def test_all_37_historical_task03j_b_responses_audited_strictly():
    run_resp_dir = ROOT / "docs/research_refinement/task03j_runs/f5994a1d005b/responses"
    rel_alias_dir = ROOT / "docs/research_refinement/task03j_final_execution_release/alias_maps"
    manifest = json.loads((ROOT / "docs/research_refinement/task03j_final_execution_release/TASK03J_EXECUTION_MANIFEST.json").read_text(encoding="utf-8"))
    m_sha = "f5994a1d005baff8aa977c6e41b5faf999b7e937d162d9f5f011d165cce4ce79"
    checked = 0
    seen = set()
    for mc in manifest["cells"]:
        if mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            continue
        rf = runner3j._cache_response_path(run_resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], m_sha)
        if rf.name in seen:
            continue
        seen.add(rf.name)
        rrec = json.loads(rf.read_text(encoding="utf-8"))
        am = json.loads((rel_alias_dir / f"{mc['case_id']}__{mc['config']}.json").read_text(encoding="utf-8"))
        dec = runner3j.validate_and_resolve_task03j_decision(content_str=rrec["content"], alias_maps=am)
        # Under strict contract, none of the 37 mismatched responses silently reach C0 as valid
        assert dec["ok"] is False
        assert dec["failure_category"] in (
            "MISSING_DETECTION_OBJECTIVE",
            "EMPTY_PREDICATE_GROUPS",
            "SELECTED_ALIASES_MISMATCH_PREDICATE_GROUPS",
            "MISSING_REQUIRED_CONTRACT_FIELDS",
        )
        checked += 1
    assert checked == 37


def test_valid_mocked_decision_reaches_sigma_and_historical_artifacts_untouched():
    t3 = {
        "case_id": "indep_03jc_e2e",
        "title": "Utility Runner Staging",
        "description": "Detect runner_tool.exe using -stage.",
        "platform": "windows",
        "logsource_category": "process_creation",
    }
    obs3 = [{"evidence_id": "obs-03jc", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\Tools\\runner_tool.exe", "CommandLine": "runner_tool.exe -stage"}}]
    refs3 = [{"evidence_id": "ref-03jc", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "runner_tool.exe -stage"}]
    fus3 = {"observed_facts": obs3, "reference_guidance": refs3}
    gb = build_task03i_c_candidates(logsource_category="process_creation", detection_objective=t3["description"], observed_records=obs3, reference_records=refs3)
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=refs3)
    am = build_task03f_selection_payload(ticket=t3, fus=fus3, canonical_registry=reg, feasibility_summary={"feasibility_class": "FEASIBLE", "structural_feasible": True, "grounding_feasible": True, "objective_compatible": True})["alias_maps"]
    rb = extract_behavioral_requirements(ticket=t3, fus=fus3)
    rm = map_requirements_to_candidates(req_bundle=rb, gsel_bundle=gb, canonical_registry=reg, alias_maps=am, attrs=[])
    a2c = am["candidate_alias_to_id"]
    cbi = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    img_al = next(a for a, cid in a2c.items() if cbi[cid].field == "Image")
    stg_al = next(a for a, cid in a2c.items() if "-stage" in cbi[cid].value.lower())

    dec = _base_valid_decision_dict(img_al=img_al, stg_al=stg_al, abstain=False)
    out = runner3j.evaluate_task03j_downstream(
        ticket=t3, fus=fus3, gsel_bundle=gb, alias_maps=am, req_bundle=rb, req_mapping=rm,
        decision_content_str=json.dumps(dec),
    )
    assert out["overall_status"] == "SUCCEEDED"
    assert out["c0_accepted"] is True
    assert out["sigma_yaml"] is not None

    # Historical manifests remain untouched
    assert hashlib.sha256((ROOT / "docs/research_refinement/task03j_final_execution_release/TASK03J_EXECUTION_MANIFEST.json").read_bytes()).hexdigest() == "f5994a1d005baff8aa977c6e41b5faf999b7e937d162d9f5f011d165cce4ce79"
    assert hashlib.sha256((ROOT / "docs/research_refinement/task03i_c_final_release_patch/TASK03I_C_EXECUTION_MANIFEST.json").read_bytes()).hexdigest() == "372838bbf4437d1975347ad9f59b395e126c7fd40be1edab058aea1150dcd54d"
    assert hashlib.sha256((ROOT / "docs/research_refinement/task03h_c_release/TASK03H_REVISION_EXECUTION_MANIFEST.json").read_bytes()).hexdigest() == "0ab1cf1e54923ef200153a0164b784d162475fd4b68ed33067ae36db8b55375f"
    assert hashlib.sha256((ROOT / "docs/research_refinement/task03j_c_contract_failure_recovery/corrected_preflight_release/TASK03J_EXECUTION_MANIFEST.json").read_bytes()).hexdigest() == "40e8763ba75cbca78e38223032af21e21fbc33827039a112b2acaedc893750a0"


def test_canary_bounded_3_requests_resume_budget_lock_and_no_premature_finalize(tmp_path: Path):
    cells = []
    m_cells = []
    req_dir = tmp_path / "reqs"
    reg_dir = tmp_path / "regs"
    alias_dir = tmp_path / "aliases"
    rb_dir = tmp_path / "req_bundles"
    for d in (req_dir, reg_dir, alias_dir, rb_dir):
        d.mkdir()

    non_ctrl = [c for c in runner3j.ALL_16_CASES if c not in runner3j.CONTROL_CASES]
    abs_cases = set(runner3j.CONTROL_CASES) | {non_ctrl[-1], non_ctrl[-2]}
    reused_targets = {(non_ctrl[0], "M2_B"): (non_ctrl[0], "M2_A"), (non_ctrl[1], "M2_B"): (non_ctrl[1], "M2_A")}
    first_live = {}
    for cid in runner3j.ALL_16_CASES:
        for cfg in runner3j.CONFIGS:
            if cid in abs_cases:
                act = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
                req_b = json.dumps({"cid": cid, "cfg": cfg}).encode("utf-8")
                al_b = json.dumps({"candidate_alias_to_id": {}, "graph_alias_to_item": {}}).encode("utf-8")
                reused_from = None
            elif (cid, cfg) in reused_targets:
                act = "REUSED_IDENTICAL_BATCH_RESPONSE"
                sp = reused_targets[(cid, cfg)]
                req_b = first_live[sp]["req_b"]
                al_b = first_live[sp]["al_b"]
                reused_from = f"{sp[0]}__{sp[1]}"
            else:
                act = "NEW_LIVE_REQUEST"
                req_b = json.dumps({"cid": cid, "cfg": cfg}).encode("utf-8")
                al_b = json.dumps({"candidate_alias_to_id": {}, "graph_alias_to_item": {}}).encode("utf-8")
                first_live[(cid, cfg)] = {"req_b": req_b, "al_b": al_b}
                reused_from = None
            reg_b = json.dumps({"canonical_candidates": []}).encode("utf-8")
            rb_b = json.dumps({"requirements": []}).encode("utf-8")
            (req_dir / f"{cid}__{cfg}.json").write_bytes(req_b)
            (reg_dir / f"{cid}__{cfg}.json").write_bytes(reg_b)
            (alias_dir / f"{cid}__{cfg}.json").write_bytes(al_b)
            (rb_dir / f"{cid}__{cfg}.json").write_bytes(rb_b)
            cells.append({
                "case_id": cid, "case_role": "CONTROL_CASE" if cid in runner3j.CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg, "ticket": {"case_id": cid, "title": cid, "description": cid, "logsource_category": "process_creation"},
                "fus": {"observed_facts": [], "reference_guidance": []}, "gb": None, "reg": {"canonical_candidates": []},
                "attrs": [], "alias_maps": {}, "req_bundle": None, "req_map": {}, "request_bytes": req_b,
                "request_sha256": hashlib.sha256(req_b).hexdigest(), "reg_bytes": reg_b, "alias_bytes": al_b,
                "req_bundle_bytes": rb_b, "budget": {"budget_safe": True},
            })
            m_cells.append({
                "case_id": cid, "case_role": "CONTROL_CASE" if cid in runner3j.CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg, "dispatch_action": act,
                "canonical_registry_sha256": hashlib.sha256(reg_b).hexdigest(),
                "alias_map_sha256": hashlib.sha256(al_b).hexdigest(),
                "requirement_bundle_sha256": hashlib.sha256(rb_b).hexdigest(),
                "request_payload_sha256": hashlib.sha256(req_b).hexdigest(),
                "reuses_identical_input_from": reused_from, "budget": {"budget_safe": True},
            })

    mpath = tmp_path / "MANIFEST.json"
    mpath.write_text(json.dumps({
        "runtime_config": runner3j.RUNTIME_CONFIG,
        "planned_new_live_requests": 37,
        "planned_reused_identical_batch": 2,
        "planned_deterministic_preflight_abstentions": 9,
        "input_hashes": runner3j._collect_task03j_hashes(),
        "cells": m_cells,
    }, indent=2), encoding="utf-8")
    msha = hashlib.sha256(mpath.read_bytes()).hexdigest()

    valid_abs = json.dumps(_base_valid_decision_dict(abstain=True))
    with (
        patch.object(runner3j, "MANIFEST_PATH", mpath),
        patch.object(runner3j, "REQ_DIR", req_dir),
        patch.object(runner3j, "REG_DIR", reg_dir),
        patch.object(runner3j, "ALIAS_DIR", alias_dir),
        patch.object(runner3j, "REQ_BUNDLE_DIR", rb_dir),
        patch.object(runner3j, "RUNS_ROOT", tmp_path / "runs"),
        patch.object(runner3j, "build_all_48_task03j_cells", return_value=cells),
        patch.object(runner3j, "verify_ollama_model_digest", return_value="ok"),
        patch.object(runner3j, "_call_ollama_once", return_value={"transport_status": "OK", "content": valid_abs, "inference_latency_seconds": 1.0, "prompt_eval_count": 10, "eval_count": 5}) as mock_call,
    ):
        # 1. Canary bounded execution: exactly 3 new live requests
        runner3j.execute_or_resume("execute", msha, max_new_live_requests=3)
        assert mock_call.call_count == 3

        rdir = (tmp_path / "runs") / msha[:12]
        assert not (rdir / ".run.lock").exists()
        assert not (rdir / "finalized").exists()
        assert len(list((rdir / "responses").glob("*.json"))) == 3
        canary_rep = json.loads((rdir / "TASK03J_CANARY_REPORT.json").read_text(encoding="utf-8"))
        assert canary_rep["new_live_requests_this_invocation"] == 3
        assert canary_rep["cumulative_unique_requests"] == 3
        assert canary_rep["remaining_inference_budget"] == 34
        assert len(canary_rep["canary_cells"]) == 3
        assert all(c["contract_validation_ok"] is True and c["outcome_class"] == "ABSTENTION" for c in canary_rep["canary_cells"])

        # 2. Resume completes remaining 34 requests and finalizes at 37 total unique inferences
        mock_call.reset_mock()
        runner3j.execute_or_resume("resume", msha)
        assert mock_call.call_count == 34
        assert not (rdir / ".run.lock").exists()
        assert len(list((rdir / "checkpoints").glob("*.json"))) == 48
        assert len(list((rdir / "responses").glob("*.json"))) == 37
        summary = json.loads((rdir / "finalized" / "TASK03J_FINALIZED_SUMMARY.json").read_text(encoding="utf-8"))
        assert summary["ledger_rows"] == 171
        assert summary["total_unique_inference_cost"]["unique_executed_inferences"] == 37
