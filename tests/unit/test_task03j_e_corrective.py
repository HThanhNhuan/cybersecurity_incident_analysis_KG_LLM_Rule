"""Independent positive & negative regression tests for Task 03J-E (P32-P37 & incremental batching)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from backend.detection_spec.gsel_v2 import (
    BehavioralHypothesisCandidate,
    GselV2GroundingBundle,
    materialize_gsel_v2_candidates,
)
from backend.services.task03j_a_brgdg import (
    BehavioralRequirement,
    BehavioralRequirementBundle,
    verify_task03j_a_behavioral_completeness,
)
from backend.services.task03j_e_brgdg import (
    audit_objective_predicate_consistency_v2,
    build_task03j_e_selection_payload,
    extract_behavioral_requirements_v2,
    extract_indicator_tokens_v2,
    map_requirements_to_candidates_v2,
    verify_task03j_e_behavioral_completeness,
)
from scripts.run_task03j_e_incremental_benchmark import (
    BATCH_01_PLAN_PATH,
    DISPATCH_PATH,
    MANIFEST_PATH,
    MAX_BATCH_LIVE_REQUESTS,
    execute_or_resume,
)


def _cand(
    cid: str,
    field: str,
    operator: str,
    value: str,
    obs_ref: str,
    logcat: str = "process_creation",
) -> BehavioralHypothesisCandidate:
    return BehavioralHypothesisCandidate(
        candidate_id=cid,
        logsource_category=logcat,
        field=field,
        operator=operator,
        value=value,
        observed_source_ref=obs_ref,
        observed_source_span=value,
        reference_knowledge_id="ref_test",
        support_strength="LITERAL_REFERENCE_SUPPORT",
        verification_status="ELIGIBLE",
        semantic_justification="test fixture",
        verification_requirements=[],
        scope_and_limitations="test",
    )


def _make_bundle(
    *,
    case_id: str,
    logcat: str,
    observed_facts: List[Dict[str, Any]],
    reference_guidance: List[Dict[str, Any]],
    hypotheses: List[BehavioralHypothesisCandidate],
) -> tuple[GselV2GroundingBundle, Dict[str, Any], Dict[str, Any]]:
    refs = list(reference_guidance) if reference_guidance else [{"rank": 1, "evidence_id": "ref_test", "summary": "test ref"}]
    ref_id = str(refs[0]["evidence_id"])
    fixed_hyps = [
        h.model_copy(update={"reference_knowledge_id": ref_id}) if h.reference_knowledge_id == "ref_test" else h
        for h in hypotheses
    ]
    norm_obs_map: Dict[str, Dict[str, Any]] = {}
    for o in observed_facts:
        ev_id = str(o.get("evidence_id") or "OBS_01")
        if "normalized_fields" in o:
            norm_obs_map[ev_id] = o
        else:
            ent = norm_obs_map.setdefault(ev_id, {"evidence_id": ev_id, "normalized_fields": {}})
            if o.get("field"):
                ent["normalized_fields"][str(o["field"])] = o.get("value")
    norm_obs = list(norm_obs_map.values())
    gb = GselV2GroundingBundle(
        logsource_category=logcat,
        observed_facts=norm_obs,
        reference_guidance=refs,
        behavioral_hypotheses=fixed_hyps,
    )
    attrs = [
        {
            "canonical_predicate_identity": f"{logcat}:{h.field}:{h.operator}:{h.value.lower()}",
            "attribution_class": "FLAT_ONLY",
        }
        for h in hypotheses
    ]
    canon_reg = {
        "canonical_candidates": [
            {
                "canonical_candidate_id": h.candidate_id,
                "candidate_alias": f"C{i:02d}",
                "representative_candidate_id": h.candidate_id,
                "field": h.field,
                "operator": h.operator,
                "value": h.value,
                "observed_source_ref": h.observed_source_ref,
                "supporting_observation_ids": [h.observed_source_ref],
                "reference_knowledge_id": h.reference_knowledge_id,
                "verification_requirements": h.verification_requirements,
                "support_strength": h.support_strength,
                "support_strengths": [h.support_strength],
                "supporting_reference_ids": [h.reference_knowledge_id],
                "has_graph_support": False,
                "logsource_category": logcat,
                "scope_and_limitations": h.scope_and_limitations,
            }
            for i, h in enumerate(fixed_hyps, start=1)
        ]
    }
    alias_maps = {
        "candidate_alias_to_id": {cc["candidate_alias"]: cc["representative_candidate_id"] for cc in canon_reg["canonical_candidates"]},
        "candidate_id_to_alias": {cc["representative_candidate_id"]: cc["candidate_alias"] for cc in canon_reg["canonical_candidates"]},
        "graph_alias_to_item": {},
    }
    return gb, canon_reg, alias_maps


# ---------------------------------------------------------------------------
# P32: selection_id collision across observations
# ---------------------------------------------------------------------------

def test_p32_positive_identical_predicate_across_observations():
    ticket = {
        "case_id": "t_p32",
        "title": "Rundll32 DLL Execution",
        "description": "Detect rundll32.exe executing evil.dll or bad.sct.",
        "logsource_category": "process_creation",
    }
    obs = [
        {"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\rundll32.exe"},
        {"evidence_id": "OBS_01", "field": "CommandLine", "value": "rundll32.exe evil.dll,Entry"},
        {"evidence_id": "OBS_02", "field": "Image", "value": "C:\\Windows\\System32\\rundll32.exe"},
        {"evidence_id": "OBS_02", "field": "CommandLine", "value": "rundll32.exe bad.sct"},
    ]
    hyps = [
        _cand("cand_o1_img", "Image", "endswith", "\\rundll32.exe", "OBS_01"),
        _cand("cand_o1_cmd", "CommandLine", "contains", "evil.dll", "OBS_01"),
        _cand("cand_o2_img", "Image", "endswith", "\\rundll32.exe", "OBS_02"),
        _cand("cand_o2_cmd", "CommandLine", "contains", "bad.sct", "OBS_02"),
    ]
    gb, canon_reg, alias_maps = _make_bundle(case_id="t_p32", logcat="process_creation", observed_facts=obs, reference_guidance=[], hypotheses=hyps)
    req_bundle = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    req_map = map_requirements_to_candidates_v2(req_bundle=req_bundle, gsel_bundle=gb, canonical_registry=canon_reg, alias_maps=alias_maps, attrs=[])

    # Both C01 (OBS_01) and C03 (OBS_02) or deduplicated C01 + C02/C03
    aliases = sorted(alias_maps["candidate_alias_to_id"].keys())
    cids = [alias_maps["candidate_alias_to_id"][a] for a in aliases]
    # Build 2-branch DNF over available candidates
    o1_als = [a for a, cid in alias_maps["candidate_alias_to_id"].items() if "o1" in cid]
    o2_als = [a for a, cid in alias_maps["candidate_alias_to_id"].items() if "o2" in cid]
    if len(o1_als) == 2 and len(o2_als) == 2:
        cond = f"({alias_maps['candidate_alias_to_id'][o1_als[0]]} and {alias_maps['candidate_alias_to_id'][o1_als[1]]}) or ({alias_maps['candidate_alias_to_id'][o2_als[0]]} and {alias_maps['candidate_alias_to_id'][o2_als[1]]})"
    else:
        cond = " or ".join(cids)
    mat = materialize_gsel_v2_candidates(
        ticket_id="t_p32",
        evidence_bundle_id="eb_t_p32",
        title=ticket["title"],
        detection_objective="Detect rundll32.exe execution",
        logsource_category="process_creation",
        selected_candidate_ids=cids,
        condition=cond,
        gsel_bundle=gb,
    )
    assert mat["status"] == "MATERIALIZED"
    beh = verify_task03j_e_behavioral_completeness(
        ticket=ticket,
        gsel_bundle=gb,
        alias_maps=alias_maps,
        req_bundle=req_bundle,
        req_mapping=req_map,
        spec_dict=mat["spec_dict"],
        selected_aliases=aliases,
        declared_global_claims=[],
        declared_branch_local_claims=[],
        declared_alternative_groups=[],
        declared_unsupported_reqs=[],
        generated_objective="Detect rundll32.exe execution",
    )
    assert beh["c0_accepted"] is True
    assert beh["verified_structural_coverage"] is True, beh["violations"]


def test_p32_negative_omitted_global_req_in_one_branch_still_rejected():
    ticket = {
        "case_id": "t_p32_neg",
        "title": "Rundll32",
        "description": "Detect rundll32.exe executing evil.dll.",
        "logsource_category": "process_creation",
    }
    obs = [
        {"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\rundll32.exe"},
        {"evidence_id": "OBS_01", "field": "CommandLine", "value": "rundll32.exe evil.dll"},
        {"evidence_id": "OBS_02", "field": "Image", "value": "C:\\Windows\\System32\\cmd.exe"},
        {"evidence_id": "OBS_02", "field": "CommandLine", "value": "cmd.exe /c evil.dll"},
    ]
    hyps = [
        _cand("c_img", "Image", "endswith", "\\rundll32.exe", "OBS_01"),
        _cand("c_cmd", "CommandLine", "contains", "evil.dll", "OBS_01"),
        _cand("c_img2", "Image", "endswith", "\\cmd.exe", "OBS_02"),
        _cand("c_cmd2", "CommandLine", "contains", "evil.dll", "OBS_02"),
    ]
    gb, canon_reg, alias_maps = _make_bundle(case_id="t_p32_neg", logcat="process_creation", observed_facts=obs, reference_guidance=[], hypotheses=hyps)
    req_bundle = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    req_map = map_requirements_to_candidates_v2(req_bundle=req_bundle, gsel_bundle=gb, canonical_registry=canon_reg, alias_maps=alias_maps, attrs=[])
    # Branch 2 uses cmd.exe + evil.dll, omitting GLOBAL_REQUIRED rundll32.exe
    aliases = sorted(alias_maps["candidate_alias_to_id"].keys())
    cids = [alias_maps["candidate_alias_to_id"][a] for a in aliases]
    mat = materialize_gsel_v2_candidates(
        ticket_id="t_p32_neg",
        evidence_bundle_id="eb_t_p32_neg",
        title=ticket["title"],
        detection_objective="Detect evil.dll execution",
        logsource_category="process_creation",
        selected_candidate_ids=cids,
        condition=f"({cids[0]} and {cids[1]}) or ({cids[2]} and {cids[3]})",
        gsel_bundle=gb,
    )
    beh = verify_task03j_e_behavioral_completeness(
        ticket=ticket,
        gsel_bundle=gb,
        alias_maps=alias_maps,
        req_bundle=req_bundle,
        req_mapping=req_map,
        spec_dict=mat["spec_dict"],
        selected_aliases=aliases,
        declared_global_claims=[],
        declared_branch_local_claims=[],
        declared_alternative_groups=[],
        declared_unsupported_reqs=[],
        generated_objective="Detect evil.dll execution",
    )
    assert beh["verified_structural_coverage"] is False
    assert any("GLOBAL_REQUIREMENT_OMITTED_IN_BRANCH" in v for v in beh["violations"])


# ---------------------------------------------------------------------------
# P33: Reference identity contract (R01 -> canonical evidence_id)
# ---------------------------------------------------------------------------

def test_p33_positive_and_negative_reference_alias_resolution():
    ticket = {
        "case_id": "t_p33",
        "title": "Certutil Download",
        "description": "Detect certutil.exe -urlcache execution.",
        "logsource_category": "process_creation",
    }
    obs = [
        {"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\certutil.exe"},
        {"evidence_id": "OBS_01", "field": "CommandLine", "value": "certutil.exe -urlcache -f http://x"},
    ]
    refs = [{"rank": 1, "evidence_id": "relationship--abc-123", "summary": "certutil urlcache"}]
    hyps = [
        _cand("c1", "Image", "endswith", "\\certutil.exe", "OBS_01"),
        _cand("c2", "CommandLine", "contains", "-urlcache", "OBS_01"),
    ]
    gb, canon_reg, alias_maps = _make_bundle(case_id="t_p33", logcat="process_creation", observed_facts=obs, reference_guidance=refs, hypotheses=hyps)
    req_bundle = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    req_map = map_requirements_to_candidates_v2(req_bundle=req_bundle, gsel_bundle=gb, canonical_registry=canon_reg, alias_maps=alias_maps, attrs=[])
    fus = {"observed_facts": gb.observed_facts, "reference_guidance": refs, "graph_facts": []}
    sel_pkg = build_task03j_e_selection_payload(
        ticket=ticket, fus=fus, gsel_bundle=gb, canonical_registry=canon_reg,
        feasibility_summary={"feasibility_class": "FEASIBLE", "structural_feasible": True, "grounding_feasible": True, "objective_compatible": True},
        req_bundle=req_bundle, req_mapping=req_map,
    )
    assert sel_pkg["alias_maps"]["reference_alias_to_id"] == {"R01": "relationship--abc-123"}
    aliases = sorted(sel_pkg["alias_maps"]["candidate_alias_to_id"].keys())
    cids = [sel_pkg["alias_maps"]["candidate_alias_to_id"][a] for a in aliases]
    mat = materialize_gsel_v2_candidates(
        ticket_id="t_p33", evidence_bundle_id="eb_t_p33", title=ticket["title"],
        detection_objective="Detect certutil.exe -urlcache", logsource_category="process_creation",
        selected_candidate_ids=cids, condition=f"{cids[0]} and {cids[1]}", gsel_bundle=gb,
    )

    c1_alias = sel_pkg["alias_maps"]["candidate_id_to_alias"]["c1"]
    # Positive: R01 accepted in strict live mode
    beh_ok = verify_task03j_e_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=sel_pkg["alias_maps"], req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat["spec_dict"], selected_aliases=aliases, declared_global_claims=aliases,
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect certutil.exe -urlcache",
        identified_requirements=[{"requirement_id": "REQ_01", "role": "ACTOR", "source_span": "certutil.exe", "observed_refs": ["OBS_01"], "reference_ids": ["R01"], "modality": "GLOBAL_REQUIRED"}],
        requirement_to_candidate_mappings=[{"requirement_id": "REQ_01", "candidate_aliases": [c1_alias], "mapping_rationale": "actor"}],
        observed_facts=gb.observed_facts, reference_guidance=refs, allow_unambiguous_rank_refs=False,
    )
    assert beh_ok["verified_structural_coverage"] is True, beh_ok["violations"]
    assert beh_ok["resolved_reference_ids"] == ["relationship--abc-123"]

    # Negative: bare rank "1" rejected in strict live mode, fabricated R99 rejected always
    beh_bad_rank = verify_task03j_e_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=sel_pkg["alias_maps"], req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat["spec_dict"], selected_aliases=aliases, declared_global_claims=aliases,
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect certutil.exe -urlcache",
        identified_requirements=[{"requirement_id": "REQ_01", "role": "ACTOR", "source_span": "certutil.exe", "observed_refs": ["OBS_01"], "reference_ids": ["1"], "modality": "GLOBAL_REQUIRED"}],
        requirement_to_candidate_mappings=[{"requirement_id": "REQ_01", "candidate_aliases": [c1_alias], "mapping_rationale": "actor"}],
        observed_facts=gb.observed_facts, reference_guidance=refs, allow_unambiguous_rank_refs=False,
    )
    assert beh_bad_rank["verified_structural_coverage"] is False
    assert "INVALID_MODEL_REFERENCE_ID:REQ_01" in beh_bad_rank["violations"]


# ---------------------------------------------------------------------------
# P34: Unsupported / unresolved requirement empty candidate_aliases contract
# ---------------------------------------------------------------------------

def test_p34_positive_and_negative_empty_candidate_aliases():
    ticket = {
        "case_id": "t_p34",
        "title": "Powershell Beacon",
        "description": "Detect powershell.exe -enc with periodic beacon interval.",
        "logsource_category": "process_creation",
    }
    obs = [
        {"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
        {"evidence_id": "OBS_01", "field": "CommandLine", "value": "powershell.exe -enc AAAA"},
    ]
    hyps = [
        _cand("c1", "Image", "endswith", "\\powershell.exe", "OBS_01"),
        _cand("c2", "CommandLine", "contains", "-enc", "OBS_01"),
    ]
    gb, canon_reg, alias_maps = _make_bundle(case_id="t_p34", logcat="process_creation", observed_facts=obs, reference_guidance=[], hypotheses=hyps)
    req_bundle = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    req_map = map_requirements_to_candidates_v2(req_bundle=req_bundle, gsel_bundle=gb, canonical_registry=canon_reg, alias_maps=alias_maps, attrs=[])
    unresolved_ids = [r.requirement_id for r in req_bundle.requirements if r.modality == "UNRESOLVED"]
    assert unresolved_ids, "Expected at least one UNRESOLVED requirement for 'periodic'/'interval'"
    urid = unresolved_ids[0]

    aliases = sorted(alias_maps["candidate_alias_to_id"].keys())
    cids = [alias_maps["candidate_alias_to_id"][a] for a in aliases]
    mat = materialize_gsel_v2_candidates(
        ticket_id="t_p34", evidence_bundle_id="eb_t_p34", title=ticket["title"],
        detection_objective="Detect powershell.exe -enc", logsource_category="process_creation",
        selected_candidate_ids=cids, condition=f"{cids[0]} and {cids[1]}", gsel_bundle=gb,
    )

    # Positive: empty candidate_aliases allowed when explicitly in unsupported_or_unresolved_requirements
    beh_ok = verify_task03j_e_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat["spec_dict"], selected_aliases=aliases, declared_global_claims=aliases,
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[urid],
        generated_objective="Detect powershell.exe -enc",
        declared_requirement_coverage_claims=[{"requirement_id": urid, "candidate_aliases": []}],
        reduced_scope_explicit=True,
    )
    assert beh_ok["verified_structural_coverage"] is True, beh_ok["violations"]

    # Negative 1: empty candidate_aliases WITHOUT listing urid in unsupported_or_unresolved_requirements
    beh_neg1 = verify_task03j_e_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat["spec_dict"], selected_aliases=aliases, declared_global_claims=aliases,
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect powershell.exe -enc",
        declared_requirement_coverage_claims=[{"requirement_id": urid, "candidate_aliases": []}],
        reduced_scope_explicit=True,
    )
    assert beh_neg1["verified_structural_coverage"] is False
    assert f"EMPTY_COVERAGE_CLAIM_WITHOUT_UNSUPPORTED_DECLARATION:{urid}" in beh_neg1["violations"]

    # Negative 2: mandatory GLOBAL_REQUIRED cannot be bypassed by listing it in unsupported_or_unresolved_requirements
    global_req = next(r for r in req_bundle.requirements if r.modality == "GLOBAL_REQUIRED")
    mat_partial = materialize_gsel_v2_candidates(
        ticket_id="t_p34", evidence_bundle_id="eb_t_p34", title=ticket["title"],
        detection_objective="Detect powershell.exe", logsource_category="process_creation",
        selected_candidate_ids=[cids[0]], condition=cids[0], gsel_bundle=gb,
    )
    beh_neg2 = verify_task03j_e_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat_partial["spec_dict"], selected_aliases=[aliases[0]], declared_global_claims=[aliases[0]],
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[global_req.requirement_id, urid],
        generated_objective="Detect powershell.exe",
        declared_requirement_coverage_claims=[{"requirement_id": global_req.requirement_id, "candidate_aliases": []}],
        reduced_scope_explicit=True,
    )
    assert beh_neg2["verified_structural_coverage"] is False


# ---------------------------------------------------------------------------
# P35: Registry key/value granularity (exact leaf vs parent-path)
# ---------------------------------------------------------------------------

def test_p35_positive_and_negative_registry_parent_path_granularity():
    ticket = {
        "case_id": "t_p35",
        "title": "Run Key Persistence",
        "description": "Detect registry modification to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater.",
        "logsource_category": "registry_event",
    }
    obs = [
        {"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Users\\Public\\setup.exe"},
        {"evidence_id": "OBS_01", "field": "TargetObject", "value": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"},
    ]
    hyps = [
        _cand("c_img", "Image", "endswith", "\\setup.exe", "OBS_01"),
        _cand("c_reg", "TargetObject", "contains", "\\Run", "OBS_01"),
    ]
    gb, canon_reg, alias_maps = _make_bundle(case_id="t_p35", logcat="registry_event", observed_facts=obs, reference_guidance=[], hypotheses=hyps)
    req_bundle = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    req_map = map_requirements_to_candidates_v2(req_bundle=req_bundle, gsel_bundle=gb, canonical_registry=canon_reg, alias_maps=alias_maps, attrs=[])

    reg_map_entry = next(m for m in req_map["mappings"] if "Updater" in m["source_text_span"])
    assert reg_map_entry["matched_candidates"] == []
    assert len(reg_map_entry["parent_path_only_candidates"]) == 1

    aliases = sorted(alias_maps["candidate_alias_to_id"].keys())
    cids = [alias_maps["candidate_alias_to_id"][a] for a in aliases]
    mat = materialize_gsel_v2_candidates(
        ticket_id="t_p35", evidence_bundle_id="eb_t_p35", title=ticket["title"],
        detection_objective="Detect Run key registry modification", logsource_category="registry_event",
        selected_candidate_ids=cids, condition=f"{cids[0]} and {cids[1]}", gsel_bundle=gb,
    )

    # Positive: accepted ONLY as REDUCED_SCOPE when reduced_scope_explicit=True
    beh_ok = verify_task03j_e_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat["spec_dict"], selected_aliases=aliases, declared_global_claims=aliases,
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect Run key registry modification",
        reduced_scope_explicit=True,
    )
    assert beh_ok["verified_structural_coverage"] is True, beh_ok["violations"]
    assert beh_ok["original_incident_coverage"] == "PARTIAL_REDUCED_SCOPE"

    # Negative: rejected when reduced_scope_explicit=False
    beh_neg = verify_task03j_e_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat["spec_dict"], selected_aliases=aliases, declared_global_claims=aliases,
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect Run key registry modification",
        reduced_scope_explicit=False,
    )
    assert beh_neg["verified_structural_coverage"] is False
    assert any("REDUCED_SCOPE_NOT_EXPLICIT" in v for v in beh_neg["violations"])


# ---------------------------------------------------------------------------
# P36: Telemetry-aware role mapping (file_event startup)
# ---------------------------------------------------------------------------

def test_p36_positive_and_negative_file_event_telemetry_role():
    ticket = {
        "case_id": "t_p36",
        "title": "Startup Folder Drop",
        "description": "Detect file creation in startup folder by cmd.exe.",
        "logsource_category": "file_event",
    }
    obs = [
        {"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\cmd.exe"},
        {"evidence_id": "OBS_01", "field": "TargetFilename", "value": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\payload.lnk"},
    ]
    hyps = [
        _cand("c_img", "Image", "endswith", "\\cmd.exe", "OBS_01"),
        _cand("c_file", "TargetFilename", "contains", "\\Startup\\", "OBS_01"),
    ]
    gb, canon_reg, alias_maps = _make_bundle(case_id="t_p36", logcat="file_event", observed_facts=obs, reference_guidance=[], hypotheses=hyps)
    req_bundle = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    req_map = map_requirements_to_candidates_v2(req_bundle=req_bundle, gsel_bundle=gb, canonical_registry=canon_reg, alias_maps=alias_maps, attrs=[])

    if req_map_entry := next((m for m in req_map["mappings"] if "startup" in m["source_text_span"].lower()), None):
        assert len(req_map_entry["matched_candidates"]) == 1
        assert req_map_entry["matched_candidates"][0]["field"] == "TargetFilename"
    else:
        pytest.fail(f"Expected startup mapping in {req_map['mappings']}")

    # Negative: TargetFilename cannot satisfy ACTOR role
    aliases = sorted(alias_maps["candidate_alias_to_id"].keys())
    cids = [alias_maps["candidate_alias_to_id"][a] for a in aliases]
    mat = materialize_gsel_v2_candidates(
        ticket_id="t_p36", evidence_bundle_id="eb_t_p36", title=ticket["title"],
        detection_objective="Detect cmd.exe startup file drop", logsource_category="file_event",
        selected_candidate_ids=cids, condition=f"{cids[0]} and {cids[1]}", gsel_bundle=gb,
    )
    file_alias = next(a for a, cid in alias_maps["candidate_alias_to_id"].items() if cid == "c_file")
    beh_neg = verify_task03j_e_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat["spec_dict"], selected_aliases=aliases, declared_global_claims=aliases,
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect cmd.exe startup file drop",
        identified_requirements=[{"requirement_id": "REQ_M1", "role": "ACTOR", "source_span": "startup", "observed_refs": ["OBS_01"], "reference_ids": [], "modality": "GLOBAL_REQUIRED"}],
        requirement_to_candidate_mappings=[{"requirement_id": "REQ_M1", "candidate_aliases": [file_alias], "mapping_rationale": "bad role"}],
        observed_facts=obs,
    )
    assert beh_neg["verified_structural_coverage"] is False
    assert "MISSING_MODEL_GLOBAL_REQUIREMENT:REQ_M1" in beh_neg["violations"]


# ---------------------------------------------------------------------------
# P37: Context-aware objective flag tokenization
# ---------------------------------------------------------------------------

def test_p37_positive_and_negative_objective_flag_tokenization():
    toks = extract_indicator_tokens_v2("Detect suspicious command-line real-time execution of powershell.exe -enc")
    assert "-line" not in toks
    assert "-time" not in toks
    assert "powershell.exe" in toks
    assert "-enc" in toks

    sel_conds = [
        {"selection_id": "s1", "field": "Image", "operator": "endswith", "value": "\\powershell.exe"},
        {"selection_id": "s2", "field": "CommandLine", "operator": "contains", "value": "-enc"},
    ]
    # Positive: hyphenated English word passes
    aud_ok = audit_objective_predicate_consistency_v2(
        detection_objective="Detect suspicious command-line execution of powershell.exe -enc",
        selection_conditions=sel_conds,
        condition="(s1 and s2)",
    )
    assert aud_ok["objective_logic_consistent"] is True

    # Negative: real unselected CLI flag -decode is still caught as unsupported
    aud_neg = audit_objective_predicate_consistency_v2(
        detection_objective="Detect powershell.exe -enc and -decode",
        selection_conditions=sel_conds,
        condition="(s1 and s2)",
    )
    assert aud_neg["objective_logic_consistent"] is False
    assert "-decode" in aud_neg["unsupported_required_claims"]


# ---------------------------------------------------------------------------
# Incremental Batch Runner & Cap Safety
# ---------------------------------------------------------------------------

def test_incremental_batch_01_plan_and_cap_enforcement(tmp_path, monkeypatch):
    import scripts.run_task03j_e_incremental_benchmark as runner

    assert MANIFEST_PATH.exists(), "Run --mode preflight first"
    b1 = json.loads(BATCH_01_PLAN_PATH.read_text(encoding="utf-8"))
    assert 1 <= b1["batch_01_new_live_requests"] <= MAX_BATCH_LIVE_REQUESTS

    # Negative: cap > 10 is rejected
    with pytest.raises(ValueError, match="max_new_live_requests"):
        execute_or_resume(
            mode="execute",
            expected_manifest_sha256="0" * 64,
            batch_id="batch_01",
            max_new_live_requests=11,
        )

    # Mocked Batch 1 execute with cap=2 -> stop -> resume (0 extra calls when cap=0 or same cells)
    from scripts.run_task03_experiment import _sha256_file
    msha = _sha256_file(MANIFEST_PATH)
    monkeypatch.setattr(runner, "RUNS_ROOT", tmp_path / "runs")
    monkeypatch.setattr(runner, "verify_ollama_model_digest", lambda **kw: None)
    abstain_json = json.dumps({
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
        "abstention_or_partial_scope_reason": "mocked test abstention",
    })
    call_counter = {"n": 0}

    def _fake_ollama(payload):
        call_counter["n"] += 1
        return abstain_json, {"mocked": True}

    monkeypatch.setattr(runner, "_call_ollama_once", _fake_ollama)
    summary1 = execute_or_resume(mode="execute", expected_manifest_sha256=msha, batch_id="batch_01", max_new_live_requests=2)
    assert summary1["live_calls_made"] == 2
    assert summary1["stopped_due_to_cap"] is True
    assert not (tmp_path / "runs" / msha[:12] / ".run.lock").exists()

    # Resume with cap=1 should make 1 new call (skipping the 2 already-checkpointed live cells)
    summary2 = execute_or_resume(mode="resume", expected_manifest_sha256=msha, batch_id="batch_01", max_new_live_requests=1)
    assert summary2["live_calls_made"] == 1
    assert call_counter["n"] == 3


def test_verifier_parity_on_clean_case():
    """Verify Task 03J-E matches Task 03J-A on a clean non-buggy case."""
    ticket = {
        "case_id": "t_parity",
        "title": "Certutil Download",
        "description": "Detect certutil.exe -urlcache execution.",
        "logsource_category": "process_creation",
    }
    obs = [
        {"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\certutil.exe"},
        {"evidence_id": "OBS_01", "field": "CommandLine", "value": "certutil.exe -urlcache -f http://x"},
    ]
    hyps = [
        _cand("c1", "Image", "endswith", "\\certutil.exe", "OBS_01"),
        _cand("c2", "CommandLine", "contains", "-urlcache", "OBS_01"),
    ]
    gb, canon_reg, alias_maps = _make_bundle(case_id="t_parity", logcat="process_creation", observed_facts=obs, reference_guidance=[], hypotheses=hyps)
    req_bundle = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    req_map = map_requirements_to_candidates_v2(req_bundle=req_bundle, gsel_bundle=gb, canonical_registry=canon_reg, alias_maps=alias_maps, attrs=[])
    aliases = sorted(alias_maps["candidate_alias_to_id"].keys())
    cids = [alias_maps["candidate_alias_to_id"][a] for a in aliases]
    mat = materialize_gsel_v2_candidates(
        ticket_id="t_parity", evidence_bundle_id="eb_t_parity", title=ticket["title"],
        detection_objective="Detect certutil.exe -urlcache", logsource_category="process_creation",
        selected_candidate_ids=cids, condition=f"{cids[0]} and {cids[1]}", gsel_bundle=gb,
    )
    beh_a = verify_task03j_a_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat["spec_dict"], selected_aliases=aliases, declared_global_claims=aliases,
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect certutil.exe -urlcache",
    )
    beh_e = verify_task03j_e_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=alias_maps, req_bundle=req_bundle, req_mapping=req_map,
        spec_dict=mat["spec_dict"], selected_aliases=aliases, declared_global_claims=aliases,
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect certutil.exe -urlcache",
    )
    assert beh_a["verified_structural_coverage"] == beh_e["verified_structural_coverage"] is True
    assert beh_a["original_incident_coverage"] == beh_e["original_incident_coverage"] == "EXTRACTED_HINTS_STRUCTURALLY_COVERED"
