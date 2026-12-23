"""Task 04A Controlled Deterministic No-LLM Baseline Regression Tests (Section 9)."""

from __future__ import annotations

import inspect
import json
from typing import Any, Dict, List

import pytest

from backend.detection_spec.gsel_v2 import BehavioralHypothesisCandidate, GselV2GroundingBundle
from backend.services.task03i_c_methodology import analyze_task03i_c_constraint_closure
from backend.services.task03j_e_brgdg import (
    assess_task03j_e_feasibility,
    extract_behavioral_requirements_v2,
    map_requirements_to_candidates_v2,
)
import backend.services.task04a_deterministic_selector as det_mod
from backend.services.task04a_deterministic_selector import select_deterministic_baseline_decision
from scripts.run_task03j_e2_benchmark import evaluate_task03j_e2_downstream


def _cand(cid: str, field: str, operator: str, value: str, obs_ref: str, logcat: str = "process_creation", strength: str = "LITERAL_REFERENCE_SUPPORT") -> BehavioralHypothesisCandidate:
    vreqs = ["MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE"] if field == "Image" else []
    return BehavioralHypothesisCandidate(
        candidate_id=cid, logsource_category=logcat, field=field, operator=operator, value=value,
        observed_source_ref=obs_ref, observed_source_span=value, reference_knowledge_id="ref_test",
        support_strength=strength, verification_status="ELIGIBLE",
        semantic_justification="test fixture", verification_requirements=vreqs, scope_and_limitations="test",
    )


def _run_det(ticket: Dict[str, Any], obs: List[Dict[str, Any]], hyps: List[BehavioralHypothesisCandidate]) -> Dict[str, Any]:
    ticket = dict(ticket)
    ticket.setdefault("platform", "windows")
    logcat = ticket["logsource_category"]
    refs = [{"rank": 1, "evidence_id": "ref_test", "canonical_text": "process command execution test ref", "record_kind": "procedure", "retrieval_origin": "FLAT"}]
    norm_obs: Dict[str, Dict[str, Any]] = {}
    for o in obs:
        eid = str(o.get("evidence_id") or "OBS_01")
        ent = norm_obs.setdefault(eid, {"evidence_id": eid, "logsource_category": logcat, "evidence_type": "behavior", "canonical_text": "process command execution", "normalized_fields": {}})
        if o.get("field"):
            ent["normalized_fields"][str(o["field"])] = o.get("value")
            ent["canonical_text"] += f" {o['field']} {o['value']}"
    gb = GselV2GroundingBundle(logsource_category=logcat, observed_facts=list(norm_obs.values()), reference_guidance=refs, behavioral_hypotheses=hyps)
    cr = {
        "canonical_candidates": [
            {
                "canonical_candidate_id": h.candidate_id, "candidate_alias": f"C{i:02d}",
                "representative_candidate_id": h.candidate_id, "field": h.field, "operator": h.operator,
                "value": h.value, "observed_source_ref": h.observed_source_ref,
                "supporting_observation_ids": [h.observed_source_ref], "reference_knowledge_id": h.reference_knowledge_id,
                "verification_requirements": list(h.verification_requirements), "support_strength": h.support_strength,
                "support_strengths": [h.support_strength], "supporting_reference_ids": [h.reference_knowledge_id],
                "has_graph_support": False, "logsource_category": logcat, "scope_and_limitations": "test",
            }
            for i, h in enumerate(hyps, start=1)
        ]
    }
    am = {
        "candidate_alias_to_id": {cc["candidate_alias"]: cc["representative_candidate_id"] for cc in cr["canonical_candidates"]},
        "candidate_id_to_alias": {cc["representative_candidate_id"]: cc["candidate_alias"] for cc in cr["canonical_candidates"]},
        "graph_alias_to_item": {},
        "reference_alias_to_id": {"R01": "ref_test"},
        "reference_id_to_alias": {"ref_test": "R01"},
        "reference_rank_to_id": {"1": "ref_test"},
    }
    rb = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    rm = map_requirements_to_candidates_v2(req_bundle=rb, gsel_bundle=gb, canonical_registry=cr, alias_maps=am, attrs=[])
    feas = assess_task03j_e_feasibility(ticket=ticket, gsel_bundle=gb, canonical_registry=cr, alias_maps=am, req_bundle=rb, req_mapping=rm)
    sel = select_deterministic_baseline_decision(ticket=ticket, gsel_bundle=gb, alias_maps=am, req_bundle=rb, req_mapping=rm, feasibility=feas)
    ev = evaluate_task03j_e2_downstream(
        ticket=ticket, fus={"observed_facts": gb.observed_facts, "reference_guidance": refs},
        gsel_bundle=gb, alias_maps=am, req_bundle=rb, req_mapping=rm, decision_content_str=sel["decision_json"],
    )
    return {"sel": sel, "ev": ev, "am": am}


def test_global_conjunction_and_repeatability():
    ticket = {"case_id": "t_conj", "title": "Certutil", "description": "Detect certutil.exe -decode execution.", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\certutil.exe"}, {"evidence_id": "OBS_01", "field": "CommandLine", "value": "certutil.exe -decode a b"}]
    hyps = [_cand("c1", "Image", "endswith", "\\certutil.exe", "OBS_01"), _cand("c2", "CommandLine", "contains", "-decode", "OBS_01")]
    r1 = _run_det(ticket, obs, hyps)
    r2 = _run_det(ticket, obs, hyps)
    assert r1["sel"]["decision_json"] == r2["sel"]["decision_json"]
    assert r1["ev"]["overall_status"] == "SUCCEEDED"
    assert r1["sel"]["decision"].predicate_groups == [["C01", "C02"]]


def test_alternative_claims_and_mixed_and_or_not_collapsed_to_single_and():
    ticket = {"case_id": "t_alt", "title": "Certutil", "description": "Detect certutil.exe using -decode or -encode.", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\certutil.exe"}, {"evidence_id": "OBS_01", "field": "CommandLine", "value": "certutil.exe -decode -encode"}]
    hyps = [_cand("c1", "Image", "endswith", "\\certutil.exe", "OBS_01"), _cand("c2", "CommandLine", "contains", "-decode", "OBS_01"), _cand("c3", "CommandLine", "contains", "-encode", "OBS_01")]
    res = _run_det(ticket, obs, hyps)
    assert res["ev"]["overall_status"] == "SUCCEEDED", res["ev"].get("errors")
    assert len(res["sel"]["decision"].predicate_groups) == 2


def test_multi_observation_and_duplicate_predicates():
    ticket = {"case_id": "t_multi", "title": "Rundll32", "description": "Detect rundll32.exe execution with Control_RunDLL or ShellExec_RunDLL.", "logsource_category": "process_creation"}
    obs = [
        {"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\rundll32.exe"},
        {"evidence_id": "OBS_01", "field": "CommandLine", "value": "rundll32.exe Control_RunDLL"},
        {"evidence_id": "OBS_02", "field": "Image", "value": "C:\\Windows\\System32\\rundll32.exe"},
        {"evidence_id": "OBS_02", "field": "CommandLine", "value": "rundll32.exe ShellExec_RunDLL"},
    ]
    hyps = [
        _cand("c1", "Image", "endswith", "\\rundll32.exe", "OBS_01"),
        _cand("c2", "CommandLine", "contains", "Control_RunDLL", "OBS_01"),
        _cand("c3", "Image", "endswith", "\\rundll32.exe", "OBS_02"),
        _cand("c4", "CommandLine", "contains", "ShellExec_RunDLL", "OBS_02"),
    ]
    res = _run_det(ticket, obs, hyps)
    assert res["ev"]["overall_status"] == "SUCCEEDED", res["ev"].get("errors")
    assert len(res["sel"]["decision"].predicate_groups) == 2


def test_registry_parent_path_and_file_telemetry():
    # Registry parent-path partial scope
    t_reg = {"case_id": "t_reg", "title": "Run", "description": "Detect powershell.exe setting HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater.", "logsource_category": "registry_event"}
    o_reg = [{"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}, {"evidence_id": "OBS_01", "field": "TargetObject", "value": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"}]
    h_reg = [_cand("c1", "Image", "endswith", "\\powershell.exe", "OBS_01", "registry_event"), _cand("c2", "TargetObject", "contains", "\\CurrentVersion\\Run", "OBS_01", "registry_event")]
    r_reg = _run_det(t_reg, o_reg, h_reg)
    assert r_reg["sel"]["decision"].reduced_scope_explicit is True
    assert r_reg["ev"]["overall_status"] == "SUCCEEDED", r_reg["ev"].get("errors")

    # File event telemetry
    t_file = {"case_id": "t_file", "title": "Startup", "description": "Detect file drop in Windows startup folder.", "logsource_category": "file_event"}
    o_file = [{"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\cmd.exe"}, {"evidence_id": "OBS_01", "field": "TargetFilename", "value": "C:\\Users\\u\\Start Menu\\Programs\\Startup\\a.lnk"}]
    h_file = [_cand("c1", "Image", "endswith", "\\cmd.exe", "OBS_01", "file_event"), _cand("c2", "TargetFilename", "contains", "\\Startup\\", "OBS_01", "file_event")]
    r_file = _run_det(t_file, o_file, h_file)
    assert r_file["ev"]["overall_status"] == "SUCCEEDED", r_file["ev"].get("errors")


def test_unsupported_mandatory_and_negative_control_abstain():
    t_unsup = {"case_id": "t_unsup", "title": "Missing", "description": "Detect certutil.exe -decode execution.", "logsource_category": "process_creation"}
    o_unsup = [{"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\certutil.exe"}]
    h_unsup = [_cand("c1", "Image", "endswith", "\\certutil.exe", "OBS_01")]
    r_unsup = _run_det(t_unsup, o_unsup, h_unsup)
    assert r_unsup["sel"]["decision"].abstain is True
    assert r_unsup["ev"]["overall_status"] == "ABSTAINED"

    # Negative control: empty hypotheses
    r_neg = _run_det({"case_id": "t_neg", "title": "Neg", "description": "Insufficient.", "logsource_category": "process_creation"}, [], [])
    assert r_neg["sel"]["decision"].abstain is True


def test_no_llm_or_evaluation_label_access_in_selector_source():
    src = inspect.getsource(det_mod)
    assert "BAL_GT_PATH" not in src
    assert "evaluation_events" not in src
    assert "replay_task03_rule" not in src
    assert "_call_ollama_once" not in src
