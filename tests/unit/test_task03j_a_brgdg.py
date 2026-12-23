"""Strengthened independent positive/negative regression and mocked pipeline tests for Task 03J-A corrective patch."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from backend.detection_spec.gsel_v2 import materialize_gsel_v2_candidates
from backend.services.task03e_recovery import build_canonical_candidate_registry
from backend.services.task03f_recovery import build_task03f_selection_payload
from backend.services.task03i_c_methodology import build_task03i_c_candidates
from backend.services.task03j_a_brgdg import (
    BrgdgSelectionDecision,
    assess_task03j_a_feasibility,
    build_task03j_a_selection_payload,
    compute_task03j_a_kg_requirement_attribution,
    extract_behavioral_requirements,
    map_requirements_to_candidates,
    verify_task03j_a_behavioral_completeness,
)
from scripts import run_task03j_final_benchmark as runner3j

ROOT = Path(r"c:\CT502H\thesis-cti")


def _make_independent_proc_fixture():
    ticket = {
        "case_id": "indep_fx_01",
        "title": "Utility Runner Staging",
        "description": "Detect runner_tool.exe invoked by explorer.exe using -stage to write staging.dll via helper_bin.exe.",
        "logsource_category": "process_creation",
    }
    obs = [
        {
            "evidence_id": "obs-fx-01",
            "logsource_category": "process_creation",
            "normalized_fields": {
                "ParentImage": "C:\\Windows\\explorer.exe",
                "Image": "C:\\Tools\\runner_tool.exe",
                "CommandLine": "runner_tool.exe -stage helper_bin.exe C:\\Temp\\staging.dll",
            },
        }
    ]
    refs = [
        {"evidence_id": "ref-flat-01", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "runner_tool.exe -stage helper_bin.exe staging.dll"},
        {"evidence_id": "ref-graph-01", "record_kind": "attack_analytic", "retrieval_origin": "GRAPH_DISCOVERED", "canonical_text": "runner_tool.exe staging.dll execution"},
    ]
    fus = {"observed_facts": obs, "reference_guidance": refs}
    gb = build_task03i_c_candidates(logsource_category="process_creation", detection_objective=ticket["description"], observed_records=obs, reference_records=refs)
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=refs)
    base_sel = build_task03f_selection_payload(
        ticket=ticket, fus=fus, canonical_registry=reg,
        feasibility_summary={"feasibility_class": "FEASIBLE", "structural_feasible": True, "grounding_feasible": True, "objective_compatible": True},
    )
    return ticket, fus, gb, reg, base_sel["alias_maps"]


def test_actor_only_missing_action_and_unmatched_clause_retained_unresolved():
    ticket = {
        "case_id": "indep_actor_only",
        "title": "Actor Only",
        "description": "Detect custom_loader.exe performing covert memory injection into a remote thread.",
        "logsource_category": "process_creation",
    }
    obs = [{"evidence_id": "obs-ao", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\custom_loader.exe", "CommandLine": "custom_loader.exe"}}]
    refs = [{"evidence_id": "ref-ao", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "custom_loader.exe"}]
    fus = {"observed_facts": obs, "reference_guidance": refs}
    b = extract_behavioral_requirements(ticket=ticket, fus=fus)
    assert b.extraction_completeness_status == "PARTIAL_OR_UNCERTAIN"
    assert any(r.modality == "UNRESOLVED" for r in b.requirements)

    gb = build_task03i_c_candidates(logsource_category="process_creation", detection_objective=ticket["description"], observed_records=obs, reference_records=refs)
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=refs)
    rm = map_requirements_to_candidates(req_bundle=b, gsel_bundle=gb, canonical_registry=reg, alias_maps={"candidate_id_to_alias": {}}, attrs=[])
    feas = assess_task03j_a_feasibility(ticket=ticket, gsel_bundle=gb, canonical_registry=reg, alias_maps={"candidate_id_to_alias": {}}, req_bundle=b, req_mapping=rm)
    assert feas["required_dimensions_representable"] is False


def test_explicit_and_vs_or_and_no_download_transfer_special_case():
    # Without explicit 'or', download + transfer must NOT form an AlternativeGroup
    t_and = {"case_id": "indep_and", "title": "Transfer", "description": "Detect fetch_util.exe performing download and transfer of payloads.", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "obs-and", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\fetch_util.exe", "CommandLine": "fetch_util.exe /transfer j1 /download x"}}]
    b_and = extract_behavioral_requirements(ticket=t_and, fus={"observed_facts": obs, "reference_guidance": []})
    assert b_and.alternative_groups == []

    # Same-field non-interchangeable flags (-stage and -verify) must NOT form AlternativeGroup
    t_flags = {"case_id": "indep_fl", "title": "Flags", "description": "Detect runner_tool.exe using -stage and -verify.", "logsource_category": "process_creation"}
    obs_fl = [{"evidence_id": "obs-fl", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\runner_tool.exe", "CommandLine": "runner_tool.exe -stage -verify"}}]
    b_fl = extract_behavioral_requirements(ticket=t_flags, fus={"observed_facts": obs_fl, "reference_guidance": []})
    assert b_fl.alternative_groups == []

    # Explicit 'or' in same clause joining same-role spans DOES form AlternativeGroup
    t_or = {"case_id": "indep_or", "title": "Or Flags", "description": "Detect runner_tool.exe using -stage or -verify.", "logsource_category": "process_creation"}
    b_or = extract_behavioral_requirements(ticket=t_or, fus={"observed_facts": obs_fl, "reference_guidance": []})
    assert len(b_or.alternative_groups) == 1


def test_substring_vs_token_semantics_and_canonical_provenance():
    # Substring 'cat' inside 'application' must NOT satisfy token-boundary mapping
    ticket = {"case_id": "indep_sub", "title": "Tool", "description": "Detect app_tool.exe using -cat.", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "obs-sub", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\app_tool.exe", "CommandLine": "app_tool.exe -category"}}]
    b = extract_behavioral_requirements(ticket=ticket, fus={"observed_facts": obs, "reference_guidance": []})
    assert not any(r.source_text_span == "-cat" and r.observed_evidence_refs for r in b.requirements)

    # Canonical deduplicated provenance preserved via supporting_observation_ids
    ticket2, fus2, gb2, reg2, alias_maps2 = _make_independent_proc_fixture()
    b2 = extract_behavioral_requirements(ticket=ticket2, fus=fus2)
    rm2 = map_requirements_to_candidates(req_bundle=b2, gsel_bundle=gb2, canonical_registry=reg2, alias_maps=alias_maps2, attrs=[])
    assert any(mc["supporting_observation_ids"] == ["obs-fx-01"] for m in rm2["mappings"] for mc in m["matched_candidates"])


def test_verifier_unconditional_materialization_wrong_branch_invalid_claims_and_partial_scope():
    ticket, fus, gb, reg, alias_maps = _make_independent_proc_fixture()
    req_bundle = extract_behavioral_requirements(ticket=ticket, fus=fus)
    attrs = [{"canonical_predicate_identity": f"process_creation:{h.field}:{h.operator}:{h.value.lower()}", "attribution_class": "FLAT_ONLY"} for h in gb.behavioral_hypotheses]
    req_map = map_requirements_to_candidates(req_bundle=req_bundle, gsel_bundle=gb, canonical_registry=reg, alias_maps=alias_maps, attrs=attrs)

    alias_to_cid = alias_maps["candidate_alias_to_id"]
    cand_by_id = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    img_al = next(a for a, cid in alias_to_cid.items() if cand_by_id[cid].field == "Image")
    stg_al = next(a for a, cid in alias_to_cid.items() if "-stage" in cand_by_id[cid].value.lower())
    dll_al = next(a for a, cid in alias_to_cid.items() if ".dll" in cand_by_id[cid].value.lower())

    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id="fx_mat",
        title=ticket["title"],
        detection_objective="Detect runner_tool.exe with -stage and -nop flag.",
        logsource_category="process_creation",
        selected_candidate_ids=[alias_to_cid[img_al], alias_to_cid[stg_al], alias_to_cid[dll_al]],
        condition=f"({alias_to_cid[img_al]} and {alias_to_cid[stg_al]}) or ({alias_to_cid[img_al]} and {alias_to_cid[dll_al]})",
        gsel_bundle=gb,
    )
    assert mat["status"] == "MATERIALIZED"
    spec_dict = mat["spec_dict"]
    assert spec_dict is not None

    v_res = verify_task03j_a_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=spec_dict, selected_aliases=[img_al, stg_al, dll_al],
        declared_global_claims=[img_al],
        declared_branch_local_claims=[{"alias": stg_al, "branch_index": 1}],  # Wrong branch (stg_al is in branch 0!)
        declared_alternative_groups=[],
        declared_unsupported_reqs=["REQ_99"],
        generated_objective="Detect runner_tool.exe with -stage and -nop flag.",
        declared_requirement_coverage_claims=[{"requirement_id": "NONEXISTENT", "candidate_aliases": [img_al]}],
        cited_graph_aliases=["G99"],  # Unauthorized graph alias
    )
    assert v_res["verified_structural_coverage"] is False
    assert v_res["original_incident_coverage"] == "EXPLICIT_PARTIAL_SCOPE_DETECTOR"
    assert any("BRANCH_LOCAL_CLAIM_WRONG_BRANCH" in v for v in v_res["violations"])
    assert any("OBJECTIVE_OVERCLAIM" in v for v in v_res["violations"])
    assert any("INVALID_REQUIREMENT_COVERAGE_ID" in v for v in v_res["violations"])
    assert any("UNAUTHORIZED_GRAPH_ALIASES" in v for v in v_res["violations"])


def test_individually_supported_but_jointly_incompatible_and_bounded_search():
    ticket = {"case_id": "indep_joint_incompat", "title": "Split Obs", "description": "Detect alpha.exe with -run.", "logsource_category": "process_creation"}
    obs = [
        {"evidence_id": "obs-a", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\alpha.exe", "CommandLine": "alpha.exe"}},
        {"evidence_id": "obs-b", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\beta.exe", "CommandLine": "beta.exe -run"}},
    ]
    refs = [{"evidence_id": "ref-1", "record_kind": "attack_procedure", "canonical_text": "alpha.exe -run"}]
    gb = build_task03i_c_candidates(logsource_category="process_creation", detection_objective=ticket["description"], observed_records=obs, reference_records=refs)
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=refs)
    base_sel = build_task03f_selection_payload(
        ticket=ticket, fus={"observed_facts": obs, "reference_guidance": refs}, canonical_registry=reg,
        feasibility_summary={"feasibility_class": "FEASIBLE", "structural_feasible": True, "grounding_feasible": True, "objective_compatible": True},
    )
    req_b = extract_behavioral_requirements(ticket=ticket, fus={"observed_facts": obs, "reference_guidance": refs})
    rm = map_requirements_to_candidates(req_bundle=req_b, gsel_bundle=gb, canonical_registry=reg, alias_maps=base_sel["alias_maps"], attrs=[])
    feas = assess_task03j_a_feasibility(ticket=ticket, gsel_bundle=gb, canonical_registry=reg, alias_maps=base_sel["alias_maps"], req_bundle=req_b, req_mapping=rm)
    # Neither observation has both alpha.exe and -run together
    assert feas["extracted_requirement_joint_feasible"] is False

    # Bounded search on single-obs proc fixture evaluates >=1 actual combination
    t1, fus1, gb1, reg1, am1 = _make_independent_proc_fixture()
    rb1 = extract_behavioral_requirements(ticket=t1, fus=fus1)
    rm1 = map_requirements_to_candidates(req_bundle=rb1, gsel_bundle=gb1, canonical_registry=reg1, alias_maps=am1, attrs=[])
    feas1 = assess_task03j_a_feasibility(ticket=t1, gsel_bundle=gb1, canonical_registry=reg1, alias_maps=am1, req_bundle=rb1, req_mapping=rm1)
    assert feas1["evaluated_combinations"] >= 1
    assert feas1["search_completion_status"] in ("WITNESS_FOUND", "SEARCH_EXHAUSTED_WITHIN_SPECIFIED_GRAMMAR")


def test_frozen_48_payloads_no_leakage_and_mocked_schema_to_verifier_pipeline(tmp_path: Path):
    # Verify all 48 frozen Task 03J payloads have zero GT/witness leakage
    for rf in (runner3j.REQ_DIR).glob("*.json"):
        txt = rf.read_text(encoding="utf-8")
        for forbidden in ("final_variant_kind", "evaluation_events", "GROUND_TRUTH", "WITNESS"):
            assert forbidden not in txt

    # Validate schema -> parser -> materialization -> C0 -> P28 verifier -> Sigma YAML on independent 3-predicate fixture
    t3 = {
        "case_id": "indep_fx_e2e",
        "title": "Utility Runner Staging",
        "description": "Detect runner_tool.exe using -stage.",
        "platform": "windows",
        "logsource_category": "process_creation",
    }
    obs3 = [{
        "evidence_id": "obs-fx-03",
        "logsource_category": "process_creation",
        "normalized_fields": {"Image": "C:\\Tools\\runner_tool.exe", "CommandLine": "runner_tool.exe -stage"},
    }]
    refs3 = [
        {"evidence_id": "ref-flat-03", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "runner_tool.exe -stage"},
        {"evidence_id": "ref-graph-03", "record_kind": "attack_analytic", "retrieval_origin": "GRAPH_DISCOVERED", "canonical_text": "runner_tool.exe -stage"},
    ]
    fus3 = {"observed_facts": obs3, "reference_guidance": refs3}
    gb = build_task03i_c_candidates(logsource_category="process_creation", detection_objective=t3["description"], observed_records=obs3, reference_records=refs3)
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=refs3)
    alias_maps = build_task03f_selection_payload(
        ticket=t3, fus=fus3, canonical_registry=reg,
        feasibility_summary={"feasibility_class": "FEASIBLE", "structural_feasible": True, "grounding_feasible": True, "objective_compatible": True},
    )["alias_maps"]
    req_b = extract_behavioral_requirements(ticket=t3, fus=fus3)
    rm = map_requirements_to_candidates(req_bundle=req_b, gsel_bundle=gb, canonical_registry=reg, alias_maps=alias_maps, attrs=[])
    a2c = alias_maps["candidate_alias_to_id"]
    cbi = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    img_al = next(a for a, cid in a2c.items() if cbi[cid].field == "Image" and "runner_tool" in cbi[cid].value.lower())
    stg_al = next(a for a, cid in a2c.items() if "-stage" in cbi[cid].value.lower())

    dec_obj = BrgdgSelectionDecision(
        abstain=False,
        selected_aliases=[img_al, stg_al],
        predicate_groups=[[img_al, stg_al]],
        global_required_claims=[img_al, stg_al],
        detection_objective="Detect runner_tool.exe using -stage.",
        evidence_utilization_and_graph_citations={"graph_evidence_aliases": ["G01"]},
    )
    out = runner3j.evaluate_task03j_downstream(
        ticket=t3, fus=fus3, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_b, req_mapping=rm,
        decision_content_str=dec_obj.model_dump_json(),
    )
    assert out["overall_status"] == "SUCCEEDED"
    assert out["c0_accepted"] is True
    assert out["sigma_yaml"] is not None

    # Frozen Task 03I & Task 03H-C manifests remain untouched
    assert hashlib.sha256((ROOT / "docs/research_refinement/task03i_c_final_release_patch/TASK03I_C_EXECUTION_MANIFEST.json").read_bytes()).hexdigest() == "372838bbf4437d1975347ad9f59b395e126c7fd40be1edab058aea1150dcd54d"
    assert hashlib.sha256((ROOT / "docs/research_refinement/task03h_c_release/TASK03H_REVISION_EXECUTION_MANIFEST.json").read_bytes()).hexdigest() == "0ab1cf1e54923ef200153a0164b784d162475fd4b68ed33067ae36db8b55375f"


def test_model_identified_requirements_mappings_reduced_scope_and_alt_group_member_separation():
    ticket, fus, gb, reg, alias_maps = _make_independent_proc_fixture()
    req_b = extract_behavioral_requirements(ticket=ticket, fus=fus)
    rm = map_requirements_to_candidates(req_bundle=req_b, gsel_bundle=gb, canonical_registry=reg, alias_maps=alias_maps, attrs=[])
    a2c = alias_maps["candidate_alias_to_id"]
    cbi = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    img_al = next(a for a, cid in a2c.items() if cbi[cid].field == "Image" and "runner_tool" in cbi[cid].value.lower())
    stg_al = next(a for a, cid in a2c.items() if "-stage" in cbi[cid].value.lower())
    hlp_al = next(a for a, cid in a2c.items() if cbi[cid].field == "CommandLine" and cbi[cid].value.lower() == "helper_bin.exe")
    dll_al = next(a for a, cid in a2c.items() if cbi[cid].value.lower() == ".dll")

    # 1. Invalid source_span, invalid obs_id, invalid ref_id, and semantic mismatch in model mappings are caught
    bad_dec = BrgdgSelectionDecision(
        abstain=False,
        identified_requirements=[
            {"requirement_id": "MREQ_01", "role": "ACTION", "source_span": "nonexistent_span_xyz", "observed_refs": ["obs-fx-01"], "modality": "GLOBAL_REQUIRED"},
            {"requirement_id": "MREQ_02", "role": "ACTION", "source_span": "-stage", "observed_refs": ["obs-bad"], "modality": "GLOBAL_REQUIRED"},
            {"requirement_id": "MREQ_03", "role": "ACTION", "source_span": "-stage", "observed_refs": ["obs-fx-01"], "reference_ids": ["ref-bad"], "modality": "GLOBAL_REQUIRED"},
        ],
        requirement_to_candidate_mappings=[
            {"requirement_id": "REQ_04", "candidate_aliases": [img_al]},  # wrong role/value for -stage
        ],
        selected_aliases=[img_al, stg_al],
        predicate_groups=[[img_al, stg_al]],
        global_required_claims=[img_al, stg_al],
        requirement_coverage_claims=[{"requirement_id": "REQ_04", "candidate_aliases": [stg_al, img_al]}],  # partial subset fails strict subset check
        reduced_scope_explicit=True,
        detection_objective="Detect runner_tool.exe using -stage.",
    )
    out_bad = runner3j.evaluate_task03j_downstream(
        ticket=ticket, fus=fus, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_b, req_mapping=rm,
        decision_content_str=bad_dec.model_dump_json(),
    )
    assert out_bad["overall_status"] == "BEHAVIORAL_VERIFICATION_REJECTED"
    assert any("INVALID_MODEL_REQUIREMENT_SOURCE_SPAN" in e for e in out_bad["errors"])
    assert any("INVALID_MODEL_OBSERVATION_ID" in e for e in out_bad["errors"])
    assert any("INVALID_MODEL_REFERENCE_ID" in e for e in out_bad["errors"])
    assert any("REQUIREMENT_COVERAGE_SEMANTIC_MISMATCH" in e for e in out_bad["errors"])

    # 2. Valid reduced_scope_explicit stays EXPLICIT_PARTIAL_SCOPE_DETECTOR (never COMPLETE)
    t_part = {
        "case_id": "indep_part",
        "title": "Runner Or",
        "description": "Detect runner_tool.exe using -stage or -verify.",
        "platform": "windows",
        "logsource_category": "process_creation",
    }
    obs_part = [{"evidence_id": "obs-p", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\Tools\\runner_tool.exe", "CommandLine": "runner_tool.exe -stage -verify"}}]
    refs_part = [{"evidence_id": "ref-p", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "runner_tool.exe -stage -verify"}]
    fus_part = {"observed_facts": obs_part, "reference_guidance": refs_part}
    gb_p = build_task03i_c_candidates(logsource_category="process_creation", detection_objective=t_part["description"], observed_records=obs_part, reference_records=refs_part)
    reg_p = build_canonical_candidate_registry(gsel_bundle=gb_p, reference_records=refs_part)
    am_p = build_task03f_selection_payload(ticket=t_part, fus=fus_part, canonical_registry=reg_p, feasibility_summary={"feasibility_class": "FEASIBLE", "structural_feasible": True, "grounding_feasible": True, "objective_compatible": True})["alias_maps"]
    rb_p = extract_behavioral_requirements(ticket=t_part, fus=fus_part)
    rm_p = map_requirements_to_candidates(req_bundle=rb_p, gsel_bundle=gb_p, canonical_registry=reg_p, alias_maps=am_p, attrs=[])
    a2c_p = am_p["candidate_alias_to_id"]
    cbi_p = {h.candidate_id: h for h in gb_p.behavioral_hypotheses}
    img_p = next(a for a, cid in a2c_p.items() if cbi_p[cid].field == "Image")
    stg_p = next(a for a, cid in a2c_p.items() if "-stage" in cbi_p[cid].value.lower())

    # Select only -stage (1 of 2 alternative members) -> ALT_GRP_01 is satisfied, but ONLY -stage member is covered!
    dec_alt = BrgdgSelectionDecision(
        abstain=False,
        identified_requirements=[{"requirement_id": "M1", "role": "ACTION", "source_span": "-stage", "observed_refs": ["obs-p"], "modality": "ALTERNATIVE_GROUP_MEMBER"}],
        requirement_to_candidate_mappings=[{"requirement_id": "M1", "candidate_aliases": [stg_p]}],
        selected_aliases=[img_p, stg_p],
        predicate_groups=[[img_p, stg_p]],
        global_required_claims=[img_p],
        reduced_scope_explicit=True,
        detection_objective="Detect runner_tool.exe using -stage.",
    )
    out_alt = runner3j.evaluate_task03j_downstream(
        ticket=t_part, fus=fus_part, gsel_bundle=gb_p, alias_maps=am_p, req_bundle=rb_p, req_mapping=rm_p,
        decision_content_str=dec_alt.model_dump_json(),
    )
    assert out_alt["overall_status"] == "SUCCEEDED"
    bv = out_alt["behavioral_verification"]
    assert bv["original_incident_coverage"] == "EXPLICIT_PARTIAL_SCOPE_DETECTOR"
    assert bv["satisfied_alternative_group_ids"] == ["ALT_GRP_01"]
    ver_req_id = next(r.requirement_id for r in rb_p.requirements if r.source_text_span == "-verify")
    assert ver_req_id not in bv["covered_requirement_ids"]


def test_mocked_3j_execute_resume_corrupt_rejection_and_171_ledger(tmp_path: Path):
    # Build minimal 48-cell manifest matching 37 new / 2 reused / 9 abstain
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
        "planned_new_live_requests": sum(1 for m in m_cells if m["dispatch_action"] == "NEW_LIVE_REQUEST"),
        "planned_reused_identical_batch": sum(1 for m in m_cells if m["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE"),
        "planned_deterministic_preflight_abstentions": sum(1 for m in m_cells if m["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION"),
        "input_hashes": runner3j._collect_task03j_hashes(),
        "cells": m_cells,
    }, indent=2), encoding="utf-8")
    msha = hashlib.sha256(mpath.read_bytes()).hexdigest()
    assert sum(1 for m in m_cells if m["dispatch_action"] == "NEW_LIVE_REQUEST") == 37
    assert sum(1 for m in m_cells if m["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE") == 2
    assert sum(1 for m in m_cells if m["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION") == 9

    with (
        patch.object(runner3j, "MANIFEST_PATH", mpath),
        patch.object(runner3j, "REQ_DIR", req_dir),
        patch.object(runner3j, "REG_DIR", reg_dir),
        patch.object(runner3j, "ALIAS_DIR", alias_dir),
        patch.object(runner3j, "REQ_BUNDLE_DIR", rb_dir),
        patch.object(runner3j, "RUNS_ROOT", tmp_path / "runs"),
        patch.object(runner3j, "build_all_48_task03j_cells", return_value=cells),
        patch.object(runner3j, "verify_ollama_model_digest", return_value="ok"),
        patch.object(runner3j, "_call_ollama_once", return_value={"transport_status": "OK", "content": "{}", "inference_latency_seconds": 1.0, "prompt_eval_count": 10, "eval_count": 5}) as mock_call,
        patch.object(runner3j, "evaluate_task03j_downstream", return_value={"overall_status": "ABSTAINED", "abstained": True}),
    ):
        runner3j.execute_or_resume("execute", msha)
        assert mock_call.call_count == 37
        mock_call.reset_mock()
        runner3j.execute_or_resume("resume", msha)
        assert mock_call.call_count == 0

        rdir = (tmp_path / "runs") / msha[:12]
        summary = json.loads((rdir / "finalized" / "TASK03J_FINALIZED_SUMMARY.json").read_text(encoding="utf-8"))
        assert summary["ledger_rows"] == 171
        assert summary["total_unique_inference_cost"]["unique_executed_inferences"] == 37

        # Corrupted response content is blocked
        first_live_resp = next((rdir / "responses").glob("*.json"))
        rrec = json.loads(first_live_resp.read_text(encoding="utf-8"))
        rrec["content"] = "{\"tampered\": true}"
        first_live_resp.write_text(json.dumps(rrec), encoding="utf-8")
        with pytest.raises(RuntimeError, match="CORRUPT_OR_FOREIGN_RESPONSE"):
            runner3j.execute_or_resume("resume", msha)
