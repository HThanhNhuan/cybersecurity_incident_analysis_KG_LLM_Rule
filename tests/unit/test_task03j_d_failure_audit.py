"""Independent unit tests for Task 03J-D offline diagnostic verifier."""

from __future__ import annotations

import json

from backend.services.task03e_recovery import build_canonical_candidate_registry
from backend.services.task03f_recovery import build_task03f_selection_payload
from backend.services.task03i_c_methodology import build_task03i_c_candidates
from backend.services.task03j_a_brgdg import extract_behavioral_requirements, map_requirements_to_candidates
from backend.services.task03j_d_failure_audit import diagnostic_reverify_task03j_cell


def test_multi_observation_same_predicate_does_not_collide_and_allows_rank_and_empty_unsup():
    ticket = {
        "case_id": "indep_03jd_multiobs",
        "title": "Dual Obs Runner",
        "description": "Detect runner_tool.exe using -stage.",
        "platform": "windows",
        "logsource_category": "process_creation",
    }
    obs = [
        {"evidence_id": "obs-1", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\Tools\\runner_tool.exe", "CommandLine": "runner_tool.exe -stage"}},
        {"evidence_id": "obs-2", "logsource_category": "process_creation", "normalized_fields": {"Image": "D:\\Alt\\runner_tool.exe", "CommandLine": "runner_tool.exe -stage"}},
    ]
    refs = [{"evidence_id": "ref-real-1", "rank": 1, "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "runner_tool.exe -stage"}]
    fus = {"observed_facts": obs, "reference_guidance": refs}
    gb = build_task03i_c_candidates(logsource_category="process_creation", detection_objective=ticket["description"], observed_records=obs, reference_records=refs)
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=refs)
    am = build_task03f_selection_payload(ticket=ticket, fus=fus, canonical_registry=reg, feasibility_summary={"feasibility_class": "FEASIBLE", "structural_feasible": True, "grounding_feasible": True, "objective_compatible": True})["alias_maps"]
    rb = extract_behavioral_requirements(ticket=ticket, fus=fus)
    rm = map_requirements_to_candidates(req_bundle=rb, gsel_bundle=gb, canonical_registry=reg, alias_maps=am, attrs=[])

    a2c = am["candidate_alias_to_id"]
    cbi = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    obs1_img = next(a for a, cid in a2c.items() if cbi[cid].observed_source_ref == "obs-1" and cbi[cid].field == "Image")
    obs1_stg = next(a for a, cid in a2c.items() if cbi[cid].observed_source_ref == "obs-1" and "-stage" in cbi[cid].value.lower())
    obs2_img = next(a for a, cid in a2c.items() if cbi[cid].observed_source_ref == "obs-2" and cbi[cid].field == "Image")
    obs2_stg = next(a for a, cid in a2c.items() if cbi[cid].observed_source_ref == "obs-2" and "-stage" in cbi[cid].value.lower())

    dec = {
        "abstain": False,
        "identified_requirements": [
            {"requirement_id": "REQ_01", "role": "ACTOR", "source_span": "runner_tool.exe", "observed_refs": ["obs-1", "obs-2"], "reference_ids": ["1"], "modality": "GLOBAL_REQUIRED"},
        ],
        "requirement_to_candidate_mappings": [
            {"requirement_id": "REQ_01", "candidate_aliases": [obs1_img, obs2_img], "mapping_rationale": "actor"},
        ],
        "selected_aliases": [obs1_img, obs1_stg, obs2_img, obs2_stg],
        "predicate_groups": [[obs1_img, obs1_stg], [obs2_img, obs2_stg]],
        "global_required_claims": [],
        "branch_local_required_claims": [{"alias": obs1_img, "branch_index": 0}, {"alias": obs2_img, "branch_index": 1}],
        "alternative_claim_groups": [],
        "requirement_coverage_claims": [{"requirement_id": "REQ_01", "candidate_aliases": [obs1_img, obs2_img]}],
        "unsupported_or_unresolved_requirements": [],
        "reduced_scope_explicit": False,
        "detection_objective": "Detect runner_tool.exe using -stage.",
        "evidence_utilization_and_graph_citations": {"graph_evidence_aliases": [], "reference_utilization_summary": "1", "graph_evidence_used": False},
        "abstention_or_partial_scope_reason": "",
    }
    res = diagnostic_reverify_task03j_cell(
        ticket=ticket, fus=fus, gsel_bundle=gb, alias_maps=am, req_bundle=rb, req_mapping=rm,
        decision_content_str=json.dumps(dec),
    )
    assert res["recoverable"] is True
    assert res["status"] == "OFFLINE_DIAGNOSTIC_RECOVERABLE"
    assert res["sigma_yaml"] is not None


def test_negative_missing_global_still_rejected_in_diagnostic():
    ticket = {
        "case_id": "indep_03jd_neg",
        "title": "Neg",
        "description": "Detect runner_tool.exe using -stage and .dll.",
        "platform": "windows",
        "logsource_category": "process_creation",
    }
    obs = [{"evidence_id": "obs-n", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\Tools\\runner_tool.exe", "CommandLine": "runner_tool.exe -stage staging.dll"}}]
    refs = [{"evidence_id": "ref-n", "rank": 1, "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "runner_tool.exe -stage staging.dll"}]
    fus = {"observed_facts": obs, "reference_guidance": refs}
    gb = build_task03i_c_candidates(logsource_category="process_creation", detection_objective=ticket["description"], observed_records=obs, reference_records=refs)
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=refs)
    am = build_task03f_selection_payload(ticket=ticket, fus=fus, canonical_registry=reg, feasibility_summary={"feasibility_class": "FEASIBLE", "structural_feasible": True, "grounding_feasible": True, "objective_compatible": True})["alias_maps"]
    rb = extract_behavioral_requirements(ticket=ticket, fus=fus)
    rm = map_requirements_to_candidates(req_bundle=rb, gsel_bundle=gb, canonical_registry=reg, alias_maps=am, attrs=[])
    a2c = am["candidate_alias_to_id"]
    cbi = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    img_al = next(a for a, cid in a2c.items() if cbi[cid].field == "Image")
    dll_al = next(a for a, cid in a2c.items() if cbi[cid].value.lower() == ".dll")
    # Omit -stage (only select Image + .dll -> C0 passes, but diagnostic_reverify rejects MISSING_GLOBAL_REQUIREMENT:-stage)
    dec = {
        "abstain": False, "identified_requirements": [], "requirement_to_candidate_mappings": [],
        "selected_aliases": [img_al, dll_al], "predicate_groups": [[img_al, dll_al]],
        "global_required_claims": [img_al, dll_al], "branch_local_required_claims": [], "alternative_claim_groups": [],
        "requirement_coverage_claims": [], "unsupported_or_unresolved_requirements": [], "reduced_scope_explicit": False,
        "detection_objective": "Detect runner_tool.exe with .dll.", "evidence_utilization_and_graph_citations": {"graph_evidence_aliases": [], "reference_utilization_summary": "", "graph_evidence_used": False},
        "abstention_or_partial_scope_reason": "",
    }
    res = diagnostic_reverify_task03j_cell(
        ticket=ticket, fus=fus, gsel_bundle=gb, alias_maps=am, req_bundle=rb, req_mapping=rm,
        decision_content_str=json.dumps(dec),
    )
    assert res["recoverable"] is False
    assert any("MISSING_GLOBAL_REQUIREMENT" in v for v in res["violations"])
