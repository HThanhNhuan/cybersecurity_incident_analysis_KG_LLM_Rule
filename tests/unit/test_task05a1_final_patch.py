"""Task 05A.1 Final Correctness Patch (P70-P74) Regression Tests (18 Cases).

Zero LLM calls. Neutral fixtures only. Unmocked compiler & pySigma.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from backend.services.task05a1_bpegdg import (
    AlternativeGroupV31,
    BehavioralRepresentationV31,
    CandidateV31,
    TypedClaimMappingV31,
    TypedClaimV31,
    admit_evidence_grounded_candidates_v31,
    extract_typed_behavioral_claims_v31,
    map_claims_to_predicates_v31,
)
from backend.services.task05a1_final_bpegdg import (
    assess_task05a1_feasibility_v32,
    reconcile_spec_and_yaml_v32,
    run_task05a1_final_verified_generation,
    verify_task05_c0_v41,
    verify_task05_final_behavioral_v32,
)

ROOT = Path(__file__).resolve().parents[2]


def _setup_basic():
    t = {"case_id": "n_p70", "title": "App", "description": "runner.exe -go", "logsource_category": "process_creation", "platform": "windows"}
    obs = [{"evidence_id": "o1", "normalized_fields": {"Image": "C:\\Tools\\runner.exe", "CommandLine": "runner.exe -go"}}]
    rep = extract_typed_behavioral_claims_v31(ticket=t, observed_facts=obs)
    cands = admit_evidence_grounded_candidates_v31(ticket=t, rep=rep, observed_facts=obs, reference_records=[])
    admitted = [c for c in cands if c.admitted]
    spec = {
        "log_source": {"category": "process_creation"},
        "selection_conditions": [
            {"selection_id": c.candidate_id, "field": c.field, "operator": c.operator, "value": c.value, "evidence_ids": [c.observed_source_ref]}
            for c in admitted
        ],
        "condition": " and ".join(c.candidate_id for c in admitted),
    }
    return t, obs, rep, admitted, spec


def test_01_02_03_04_05_06_07_p70_c0_v41_negative_assertions():
    t, obs, rep, cands, spec = _setup_basic()
    assert verify_task05_c0_v41(ticket=t, spec_dict=spec, rep=rep, candidates=cands, observed_facts=obs, reference_records=[])["c0_v41_accepted"] is True

    # 1. Spec value altered while candidate unchanged
    s1 = {**spec, "selection_conditions": [{**spec["selection_conditions"][0], "value": "\\other.exe"}, spec["selection_conditions"][1]]}
    r1 = verify_task05_c0_v41(ticket=t, spec_dict=s1, rep=rep, candidates=cands, observed_facts=obs, reference_records=[])
    assert r1["c0_v41_accepted"] is False and any("SPEC_CANDIDATE_MISMATCH" in v for v in r1["violations"])

    # 2. Spec field or operator altered
    s2 = {**spec, "selection_conditions": [{**spec["selection_conditions"][0], "operator": "equals"}, spec["selection_conditions"][1]]}
    r2 = verify_task05_c0_v41(ticket=t, spec_dict=s2, rep=rep, candidates=cands, observed_facts=obs, reference_records=[])
    assert r2["c0_v41_accepted"] is False and any("SPEC_CANDIDATE_MISMATCH" in v for v in r2["violations"])

    # 3. Fabricated spec evidence ID
    s3 = {**spec, "selection_conditions": [{**spec["selection_conditions"][0], "evidence_ids": ["FAKE_EID"]}, spec["selection_conditions"][1]]}
    r3 = verify_task05_c0_v41(ticket=t, spec_dict=s3, rep=rep, candidates=cands, observed_facts=obs, reference_records=[])
    assert r3["c0_v41_accepted"] is False and any("FABRICATED_SPEC_EVIDENCE_ID" in v for v in r3["violations"])

    # 4. Existing but unrelated behavioral claim binding
    bad_cands = [CandidateV31(**{**cands[0].model_dump(), "claim_ids": ["CLM_02"]}), cands[1]]
    r4 = verify_task05_c0_v41(ticket=t, spec_dict=spec, rep=rep, candidates=bad_cands, observed_facts=obs, reference_records=[])
    assert r4["c0_v41_accepted"] is False and any("UNRELATED_OR_MISSING_CLAIM_BINDING" in v for v in r4["violations"])

    # 5 & 6. Unknown condition selection ref (even if candidate exists in candidates!)
    s5 = {**spec, "selection_conditions": [spec["selection_conditions"][0]], "condition": f"{cands[0].candidate_id} and {cands[1].candidate_id}"}
    r5 = verify_task05_c0_v41(ticket=t, spec_dict=s5, rep=rep, candidates=cands, observed_facts=obs, reference_records=[])
    assert r5["c0_v41_accepted"] is False and any("UNKNOWN_CONDITION_SELECTION_REF" in v for v in r5["violations"])

    # 7. Duplicate selection or candidate identities
    s7 = {**spec, "selection_conditions": [spec["selection_conditions"][0], spec["selection_conditions"][0]]}
    r7 = verify_task05_c0_v41(ticket=t, spec_dict=s7, rep=rep, candidates=cands + [cands[0]], observed_facts=obs, reference_records=[])
    assert r7["c0_v41_accepted"] is False
    assert any("DUPLICATE_SELECTION_ID" in v for v in r7["violations"]) and any("DUPLICATE_CANDIDATE_ID" in v for v in r7["violations"])


def test_08_09_12_corrected_observation_consistent_branches():
    # 8, 9 & corrected test 12: Obs 1 supports A+X, Obs 2 supports B+Y -> exact branches (A&X) and (B&Y), NEVER (A&Y) or (B&X)!
    t = {"case_id": "n_p71", "title": "Multi", "description": "binA.exe or binB.exe execution", "logsource_category": "process_creation", "platform": "windows"}
    obs = [
        {"evidence_id": "o1", "normalized_fields": {"Image": "C:\\binA.exe", "CommandLine": "binA.exe -m1"}},
        {"evidence_id": "o2", "normalized_fields": {"Image": "C:\\binB.exe", "CommandLine": "binB.exe -m2"}},
    ]
    res = run_task05a1_final_verified_generation(
        ticket=t,
        observed_facts=obs,
        reference_records=[],
        branch_local_specs=[
            {"evidence_id": "o1", "field": "CommandLine", "source_span": "-m1", "requirement_type": "OBSERVABLE_ACTION"},
            {"evidence_id": "o2", "field": "CommandLine", "source_span": "-m2", "requirement_type": "OBSERVABLE_ACTION"},
        ],
    )
    assert res["overall_status"] == "SUCCEEDED_FULL_REPRESENTED"
    dnf = res["normalized_dnf"]
    branches = [b.strip() for b in dnf.split(" OR ")]
    assert len(branches) == 2
    assert any("\\bina.exe" in b and "-m1" in b and "\\binb.exe" not in b and "-m2" not in b for b in branches)
    assert any("\\binb.exe" in b and "-m2" in b and "\\bina.exe" not in b and "-m1" not in b for b in branches)


def test_10_11_12_p72_surviving_branch_coverage_and_limits():
    # 10. Required alt member lost after satisfiability filtering -> PARTIAL (not FULL!)
    rep = BehavioralRepresentationV31(
        logsource_category="process_creation",
        claims=[
            TypedClaimV31(claim_id="C1", source_id="n", source_span="a.exe", normalized_field="Image", authorized_evidence_id="o1", logsource_category="process_creation", requirement_type="ALTERNATIVE_BRANCH", boolean_modality="ALTERNATIVE_MEMBER", alternative_group_id="ALT1", evidence_support_status="OBSERVED_ENTAILED"),
            TypedClaimV31(claim_id="C2", source_id="n", source_span="b.exe", normalized_field="Image", authorized_evidence_id="o2", logsource_category="process_creation", requirement_type="ALTERNATIVE_BRANCH", boolean_modality="ALTERNATIVE_MEMBER", alternative_group_id="ALT1", evidence_support_status="OBSERVED_ENTAILED"),
            TypedClaimV31(claim_id="C3", source_id="n", source_span="-bad", normalized_field="CommandLine", authorized_evidence_id="o2", logsource_category="process_creation", requirement_type="BEHAVIORAL_CONTEXT", boolean_modality="BRANCH_LOCAL_REQUIRED", evidence_support_status="OBSERVED_ENTAILED"),
            TypedClaimV31(claim_id="C4", source_id="n", source_span="-good", normalized_field="CommandLine", authorized_evidence_id="o2", logsource_category="process_creation", requirement_type="BEHAVIORAL_CONTEXT", boolean_modality="BRANCH_LOCAL_REQUIRED", evidence_support_status="OBSERVED_ENTAILED"),
        ],
        alternative_groups={"ALT1": AlternativeGroupV31(group_id="ALT1", member_claim_ids=["C1", "C2"], coverage_policy="ALL_MEMBERS_REQUIRED")},
    )
    cands = [
        CandidateV31(candidate_id="k1", canonical_predicate_id="p1", logsource_category="process_creation", field="Image", operator="endswith", value="\\a.exe", observed_source_ref="o1", provenance_class="OBSERVED_SUPPORTED", claim_ids=["C1"], admitted=True),
        CandidateV31(candidate_id="k2", canonical_predicate_id="p2", logsource_category="process_creation", field="Image", operator="endswith", value="\\b.exe", observed_source_ref="o2", provenance_class="OBSERVED_SUPPORTED", claim_ids=["C2"], admitted=True),
        CandidateV31(candidate_id="k3", canonical_predicate_id="p3", logsource_category="process_creation", field="CommandLine", operator="equals", value="-bad", observed_source_ref="o2", provenance_class="OBSERVED_SUPPORTED", claim_ids=["C3"], admitted=True),
        CandidateV31(candidate_id="k4", canonical_predicate_id="p4", logsource_category="process_creation", field="CommandLine", operator="equals", value="-good", observed_source_ref="o2", provenance_class="OBSERVED_SUPPORTED", claim_ids=["C4"], admitted=True),
    ]
    maps = [
        TypedClaimMappingV31(claim_id="C1", requirement_type="ALTERNATIVE_BRANCH", evidence_id="o1", candidate_ids=["k1"], canonical_predicate_ids=["p1"], required_boolean_relationship="ALTERNATIVE_MEMBER", support_classification="EXACT_SUPPORT"),
        TypedClaimMappingV31(claim_id="C2", requirement_type="ALTERNATIVE_BRANCH", evidence_id="o2", candidate_ids=["k2"], canonical_predicate_ids=["p2"], required_boolean_relationship="ALTERNATIVE_MEMBER", support_classification="EXACT_SUPPORT"),
        TypedClaimMappingV31(claim_id="C3", requirement_type="BEHAVIORAL_CONTEXT", evidence_id="o2", candidate_ids=["k3"], canonical_predicate_ids=["p3"], required_boolean_relationship="BRANCH_LOCAL_REQUIRED", support_classification="EXACT_SUPPORT"),
        TypedClaimMappingV31(claim_id="C4", requirement_type="BEHAVIORAL_CONTEXT", evidence_id="o2", candidate_ids=["k4"], canonical_predicate_ids=["p4"], required_boolean_relationship="BRANCH_LOCAL_REQUIRED", support_classification="EXACT_SUPPORT"),
    ]
    f10 = assess_task05a1_feasibility_v32(
        rep=rep, candidates=cands, mappings=maps,
        observed_facts=[{"evidence_id": "o1"}, {"evidence_id": "o2"}],
    )
    # Branch o2 fails P66 contradictory equals -> surviving branch o1 lacks C2 -> PARTIAL!
    assert f10["feasibility_status"] == "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE"
    assert "C2" in f10["missing_alt_members"]

    # 11. Missing/invalid mapping candidate ID rejected (UNRESOLVED)
    bad_maps = [TypedClaimMappingV31(claim_id="C1", requirement_type="ALTERNATIVE_BRANCH", candidate_ids=["NON_EXISTENT"], canonical_predicate_ids=[], required_boolean_relationship="ALTERNATIVE_MEMBER", support_classification="EXACT_SUPPORT")]
    f11 = assess_task05a1_feasibility_v32(rep=rep, candidates=cands, mappings=bad_maps, observed_facts=[{"evidence_id": "o1"}])
    assert f11["feasibility_status"] == "UNRESOLVED"

    # 12. Search limit exceeded through branch-local / multi-obs expansion
    f12 = assess_task05a1_feasibility_v32(rep=rep, candidates=cands, mappings=maps, observed_facts=[{"evidence_id": "o1"}, {"evidence_id": "o2"}], max_search_branches=1)
    assert f12["feasibility_status"] == "SEARCH_LIMIT_REACHED"


def test_13_14_15_16_17_final_verification_yaml_reconciliation_and_e2e():
    # 13. Unresolved essential claim cannot be FULL
    t13 = {"case_id": "n13_u", "title": "Unres", "description": "tool.exe -present -missing", "logsource_category": "process_creation", "platform": "windows"}
    o13 = [{"evidence_id": "o1", "normalized_fields": {"Image": "C:\\tool.exe", "CommandLine": "tool.exe -present"}}]
    r13 = run_task05a1_final_verified_generation(ticket=t13, observed_facts=o13, reference_records=[])
    assert r13["final_behavioral_status"] == "PARTIAL_REPRESENTED_CLAIM_COVERAGE"
    assert r13["overall_status"] == "SUCCEEDED_PARTIAL_REPRESENTED"

    # 14. Legacy v2 requirement silently omitted -> BEHAVIORAL_VERIFICATION_REJECTED
    t, obs, rep, cands, spec = _setup_basic()
    spec_omitting_flag = {**spec, "selection_conditions": [spec["selection_conditions"][0]], "condition": cands[0].candidate_id}
    v14 = verify_task05_final_behavioral_v32(ticket=t, spec_dict=spec_omitting_flag, rep=rep, candidates=cands, observed_facts=obs)
    assert v14["final_behavioral_status"] == "BEHAVIORAL_VERIFICATION_REJECTED" and v14["omitted_v2_requirements"]

    # 15. Spec-to-YAML Boolean mismatch caught
    bad_yaml = "title: x\nlogsource:\n  category: process_creation\ndetection:\n  other:\n    Image|endswith: '\\x.exe'\n  condition: other\n"
    ok15, errs15 = reconcile_spec_and_yaml_v32(spec_dict=spec, sigma_yaml=bad_yaml)
    assert ok15 is False and errs15

    # 16. Neutral supported E2E generation (unmocked compiler + pySigma + YAML reconciliation)
    t16 = {"case_id": "n16_ok", "title": "Utility", "description": "Observed helperapp.exe -sync https://cdn.example.invalid/a.bin.", "logsource_category": "process_creation", "platform": "windows"}
    o16 = [{"evidence_id": "o16", "normalized_fields": {"Image": "C:\\Tools\\helperapp.exe", "CommandLine": "helperapp.exe -sync https://cdn.example.invalid/a.bin"}}]
    r16 = run_task05a1_final_verified_generation(ticket=t16, observed_facts=o16, reference_records=[])
    assert r16["overall_status"] == "SUCCEEDED_FULL_REPRESENTED"
    assert r16["c0_v41_accepted"] is True and r16["yaml_reconciled"] is True and r16["sigma_yaml"]
    assert r16["legacy_c0_compatible"] == "NOT_EVALUATED"

    # 17. Neutral unsupported E2E abstention
    r17 = run_task05a1_final_verified_generation(
        ticket={"case_id": "n17_neg", "title": "Neg", "description": "Slow workstation.", "logsource_category": "unknown"},
        observed_facts=[], reference_records=[],
    )
    assert r17["overall_status"] == "ABSTAINED" and r17["sigma_yaml"] is None


def test_18_yaml_reconciliation_rejects_five_counterexamples_and_unused_selection():
    import yaml as _yaml

    t = {"case_id": "n18_ce", "title": "Utility", "description": "Observed helperapp.exe -sync https://cdn.example.invalid/a.bin.", "logsource_category": "process_creation", "platform": "windows"}
    o = [{"evidence_id": "o18", "normalized_fields": {"Image": "C:\\Tools\\helperapp.exe", "CommandLine": "helperapp.exe -sync https://cdn.example.invalid/a.bin"}}]
    r = run_task05a1_final_verified_generation(ticket=t, observed_facts=o, reference_records=[])
    assert r["overall_status"] == "SUCCEEDED_FULL_REPRESENTED"
    spec = r["final_spec_dict"]
    base_doc = _yaml.safe_load(r["sigma_yaml"])

    # Baseline passes
    ok_base, errs_base = reconcile_spec_and_yaml_v32(spec_dict=spec, sigma_yaml=_yaml.safe_dump(base_doc, sort_keys=False))
    assert ok_base is True and not errs_base

    # CE1: Changed predicate value
    d1 = _yaml.safe_load(_yaml.safe_dump(base_doc, sort_keys=False))
    for k, sel in d1["detection"].items():
        if k != "condition" and isinstance(sel, dict):
            fk = next(iter(sel))
            sel[fk] = "tampered_value"
            break
    ok1, errs1 = reconcile_spec_and_yaml_v32(spec_dict=spec, sigma_yaml=_yaml.safe_dump(d1, sort_keys=False))
    assert ok1 is False and errs1

    # CE2: Changed predicate operator
    d2 = _yaml.safe_load(_yaml.safe_dump(base_doc, sort_keys=False))
    for k, sel in d2["detection"].items():
        if k != "condition" and isinstance(sel, dict):
            fk = next(iter(sel))
            val = sel.pop(fk)
            field_base = fk.split("|")[0]
            new_op = "startswith" if "endswith" in fk or "contains" in fk else "endswith"
            sel[f"{field_base}|{new_op}"] = val
            break
    ok2, errs2 = reconcile_spec_and_yaml_v32(spec_dict=spec, sigma_yaml=_yaml.safe_dump(d2, sort_keys=False))
    assert ok2 is False and errs2

    # CE3: Dropped mandatory conjunction
    d3 = _yaml.safe_load(_yaml.safe_dump(base_doc, sort_keys=False))
    sel_keys = [k for k in d3["detection"] if k != "condition"]
    assert len(sel_keys) >= 2
    d3["detection"]["condition"] = sel_keys[0]
    ok3, errs3 = reconcile_spec_and_yaml_v32(spec_dict=spec, sigma_yaml=_yaml.safe_dump(d3, sort_keys=False))
    assert ok3 is False and errs3

    # CE4: Changed logsource
    d4 = _yaml.safe_load(_yaml.safe_dump(base_doc, sort_keys=False))
    d4["logsource"]["category"] = "network_connection"
    ok4, errs4 = reconcile_spec_and_yaml_v32(spec_dict=spec, sigma_yaml=_yaml.safe_dump(d4, sort_keys=False))
    assert ok4 is False and errs4

    # CE5: Changed Image field to ParentImage
    d5 = _yaml.safe_load(_yaml.safe_dump(base_doc, sort_keys=False))
    changed_img = False
    for k, sel in d5["detection"].items():
        if k != "condition" and isinstance(sel, dict):
            for fk in list(sel.keys()):
                if fk.split("|")[0] == "Image":
                    val = sel.pop(fk)
                    suffix = fk[len("Image"):]
                    sel[f"ParentImage{suffix}"] = val
                    changed_img = True
                    break
    assert changed_img is True
    ok5, errs5 = reconcile_spec_and_yaml_v32(spec_dict=spec, sigma_yaml=_yaml.safe_dump(d5, sort_keys=False))
    assert ok5 is False and errs5

    # Unused selection in selection_conditions must NOT count toward claim coverage
    t_b, obs_b, rep_b, cands_b, spec_b = _setup_basic()
    used_only_first = {
        **spec_b,
        "condition": cands_b[0].candidate_id,
    }
    v_unused = verify_task05_final_behavioral_v32(
        ticket=t_b, spec_dict=used_only_first, rep=rep_b, candidates=cands_b, observed_facts=obs_b,
    )
    assert v_unused["final_behavioral_status"] == "BEHAVIORAL_VERIFICATION_REJECTED"
    assert v_unused["missing_essential_claims"]
    assert v_unused["omitted_v2_requirements"]
    assert v_unused["extraction_completeness_established"] is False
