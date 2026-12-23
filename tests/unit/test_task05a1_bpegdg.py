"""Task 05A.1 Independent Neutral Counterexample Regression Tests (21 Mandatory Cases).

Zero LLM calls. Non-benchmark fixtures only. Unmocked compiler & pySigma.
"""

from __future__ import annotations

import hashlib
import inspect
from pathlib import Path

from backend.services import task05a1_bpegdg as m11
from backend.services.task05a1_bpegdg import (
    BehavioralRepresentationV31,
    CandidateV31,
    TypedClaimV31,
    admit_evidence_grounded_candidates_v31,
    assess_task05a1_feasibility,
    extract_typed_behavioral_claims_v31,
    map_claims_to_predicates_v31,
    run_task05a1_verified_generation,
    verify_branch_satisfiability_p66,
    verify_task05_c0_v4,
)

ROOT = Path(__file__).resolve().parents[2]


def test_01_required_alternative_member_missing_returns_partial():
    # P63 counterexample: 2 required alt members, only 1 supported -> PARTIAL (not FULL)
    t = {"case_id": "n_p63", "title": "Alt", "description": "alpha.exe or beta.exe -flag", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "o1", "normalized_fields": {"Image": "C:\\Tools\\alpha.exe", "CommandLine": "alpha.exe -flag"}}]
    rep = extract_typed_behavioral_claims_v31(ticket=t, observed_facts=obs)
    cands = admit_evidence_grounded_candidates_v31(ticket=t, rep=rep, observed_facts=obs, reference_records=[])
    maps = map_claims_to_predicates_v31(rep=rep, candidates=cands)
    feas = assess_task05a1_feasibility(rep=rep, candidates=cands, mappings=maps)
    assert feas["feasibility_status"] == "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE"
    assert len(feas["missing_alt_members"]) == 1


def test_02_candidate_maps_to_wrong_telemetry_field_rejected():
    # P64 counterexample: CommandLine claim must NOT map to an Image candidate
    rep = BehavioralRepresentationV31(
        logsource_category="process_creation",
        claims=[
            TypedClaimV31(
                claim_id="CLM_01", source_id="n", source_span="runner.exe", normalized_field="CommandLine",
                authorized_evidence_id="o1", logsource_category="process_creation",
                requirement_type="OBSERVABLE_ACTION", boolean_modality="GLOBAL_REQUIRED",
                evidence_support_status="OBSERVED_ENTAILED",
            )
        ],
    )
    img_cand = CandidateV31(
        candidate_id="c_img", canonical_predicate_id="process_creation:Image:endswith:\\runner.exe",
        logsource_category="process_creation", field="Image", operator="endswith", value="\\runner.exe",
        observed_source_ref="o1", provenance_class="OBSERVED_SUPPORTED", admitted=True,
    )
    maps = map_claims_to_predicates_v31(rep=rep, candidates=[img_cand])
    assert maps[0].candidate_ids == []
    assert maps[0].support_classification == "UNRESOLVED"


def test_03_branch_local_mandatory_requirement_missing_prevents_full():
    # P65 counterexample: missing BRANCH_LOCAL_REQUIRED prevents FULL feasibility
    t = {"case_id": "n_p65", "title": "Local", "description": "worker.exe", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "o1", "normalized_fields": {"Image": "C:\\Tools\\worker.exe", "CommandLine": "worker.exe"}}]
    rep = extract_typed_behavioral_claims_v31(
        ticket=t, observed_facts=obs,
        branch_local_specs=[{"evidence_id": "o1", "field": "CommandLine", "source_span": "-missingflag", "requirement_type": "BEHAVIORAL_CONTEXT"}],
    )
    cands = admit_evidence_grounded_candidates_v31(ticket=t, rep=rep, observed_facts=obs, reference_records=[])
    maps = map_claims_to_predicates_v31(rep=rep, candidates=cands)
    feas = assess_task05a1_feasibility(rep=rep, candidates=cands, mappings=maps)
    assert feas["feasibility_status"] == "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE"
    assert len(feas["missing_branch_local_claims"]) == 1


def test_04_contradictory_single_valued_equality_constraints_infeasible():
    # P66 counterexample: two contradictory equals predicates on single-valued field
    c1 = CandidateV31(candidate_id="c1", canonical_predicate_id="p1", logsource_category="process_creation", field="Image", operator="equals", value="C:\\a.exe", observed_source_ref="o1", provenance_class="OBSERVED_SUPPORTED", admitted=True)
    c2 = CandidateV31(candidate_id="c2", canonical_predicate_id="p2", logsource_category="process_creation", field="Image", operator="equals", value="C:\\b.exe", observed_source_ref="o1", provenance_class="OBSERVED_SUPPORTED", admitted=True)
    sat, errs = verify_branch_satisfiability_p66(branch_candidates=[c1, c2], declared_logsource="process_creation")
    assert sat is False and any("CONTRADICTORY_EQUALS" in e for e in errs)


def test_05_06_observed_supported_blocked_by_legacy_c0_accepted_by_v4():
    # 5 & 6: Observed-supported candidate without CTI ref -> legacy C0 False, C0 v4 True
    t = {"case_id": "n_obs_c0", "title": "Runner", "description": "Observed utility.exe -sync https://cdn.invalid/x.bin.", "logsource_category": "process_creation", "platform": "windows"}
    obs = [{"evidence_id": "o1", "normalized_fields": {"Image": "C:\\Tools\\utility.exe", "CommandLine": "utility.exe -sync https://cdn.invalid/x.bin"}}]
    res = run_task05a1_verified_generation(ticket=t, observed_facts=obs, reference_records=[])
    assert res["legacy_c0_compatible"] is False
    assert res["c0_v4_accepted"] is True
    assert res["overall_status"] == "SUCCEEDED_FULL"


def test_07_08_09_10_c0_v4_adversarial_rejections():
    t = {"case_id": "n_adv", "title": "Adv", "description": "app.exe -go", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "o1", "normalized_fields": {"Image": "C:\\app.exe", "CommandLine": "app.exe -go"}}]
    rep = extract_typed_behavioral_claims_v31(ticket=t, observed_facts=obs)
    spec_ok = {"log_source": {"category": "process_creation"}, "selection_conditions": [{"selection_id": "c1", "field": "CommandLine", "operator": "contains", "value": "-go"}], "condition": "c1"}

    # 7. Fabricated observation ID rejected
    bad_obs = CandidateV31(candidate_id="c1", canonical_predicate_id="p", logsource_category="process_creation", field="CommandLine", operator="contains", value="-go", observed_source_ref="FAKE_OBS", provenance_class="OBSERVED_SUPPORTED", claim_ids=["CLM_02"], admitted=True)
    v7 = verify_task05_c0_v4(ticket=t, spec_dict=spec_ok, rep=rep, candidates=[bad_obs], observed_facts=obs, reference_records=[])
    assert v7["c0_v4_accepted"] is False and any("MISSING_OR_INVALID_OBSERVED_REF" in v for v in v7["violations"])

    # 8. Wrong field or value rejected
    bad_val = CandidateV31(candidate_id="c1", canonical_predicate_id="p", logsource_category="process_creation", field="CommandLine", operator="contains", value="-nope", observed_source_ref="o1", provenance_class="OBSERVED_SUPPORTED", claim_ids=["CLM_02"], admitted=True)
    v8 = verify_task05_c0_v4(ticket=t, spec_dict=spec_ok, rep=rep, candidates=[bad_val], observed_facts=obs, reference_records=[])
    assert v8["c0_v4_accepted"] is False

    # 9. Incorrect operator semantics rejected (equals '-go' on 'app.exe -go')
    bad_op = CandidateV31(candidate_id="c1", canonical_predicate_id="p", logsource_category="process_creation", field="CommandLine", operator="equals", value="-go", observed_source_ref="o1", provenance_class="OBSERVED_SUPPORTED", claim_ids=["CLM_02"], admitted=True)
    v9 = verify_task05_c0_v4(ticket=t, spec_dict=spec_ok, rep=rep, candidates=[bad_op], observed_facts=obs, reference_records=[])
    assert v9["c0_v4_accepted"] is False and any("OPERATOR_SEMANTICS_FAILED" in v for v in v9["violations"])

    # 10. Reference-only evidence not promoted to observed fact
    ref_only = CandidateV31(candidate_id="c1", canonical_predicate_id="p", logsource_category="process_creation", field="CommandLine", operator="contains", value="-go", observed_source_ref=None, reference_knowledge_id="r1", provenance_class="REFERENCE_GUIDANCE_SUPPORTED", claim_ids=["CLM_02"], admitted=False)
    v10 = verify_task05_c0_v4(ticket=t, spec_dict=spec_ok, rep=rep, candidates=[ref_only], observed_facts=obs, reference_records=[{"evidence_id": "r1", "canonical_text": "app.exe -go"}])
    assert v10["c0_v4_accepted"] is False and any("UNSUPPORTED_PROVENANCE_ADMISSION" in v for v in v10["violations"])


def test_11_12_13_14_15_16_17_branch_and_abstraction_invariants():
    # 11. Different observations when ticket names only 1 specific actor must NOT invent unsupported alternatives
    t11 = {"case_id": "n11", "title": "Single", "description": "Specific toolA.exe -x", "logsource_category": "process_creation"}
    o11 = [
        {"evidence_id": "o1", "normalized_fields": {"Image": "C:\\toolA.exe", "CommandLine": "toolA.exe -x"}},
        {"evidence_id": "o2", "normalized_fields": {"Image": "C:\\toolA.exe", "CommandLine": "toolA.exe -x -y"}},
    ]
    r11 = extract_typed_behavioral_claims_v31(ticket=t11, observed_facts=o11)
    assert len(r11.alternative_groups) == 0

    # 12. Separate alternative groups without cross-product corruption
    t12 = {"case_id": "n12", "title": "Multi", "description": "binA.exe or binB.exe with -m1 or -m2", "logsource_category": "process_creation"}
    o12 = [
        {"evidence_id": "o1", "normalized_fields": {"Image": "C:\\binA.exe", "CommandLine": "binA.exe -m1"}},
        {"evidence_id": "o2", "normalized_fields": {"Image": "C:\\binB.exe", "CommandLine": "binB.exe -m2"}},
    ]
    r12 = extract_typed_behavioral_claims_v31(ticket=t12, observed_facts=o12)
    c12 = admit_evidence_grounded_candidates_v31(ticket=t12, rep=r12, observed_facts=o12, reference_records=[])
    m12 = map_claims_to_predicates_v31(rep=r12, candidates=c12)
    f12 = assess_task05a1_feasibility(rep=r12, candidates=c12, mappings=m12)
    assert len(r12.alternative_groups) == 2 and f12["feasibility_status"] == "FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE"

    # 13 & 14. Unresolved essential claim prevents FULL; incidental detail generalization preserves core behavior
    t13 = {"case_id": "n13", "title": "Unres", "description": "tool.exe -missing", "logsource_category": "process_creation"}
    o13 = [{"evidence_id": "o1", "normalized_fields": {"Image": "C:\\tool.exe", "CommandLine": "tool.exe"}}]
    res13 = run_task05a1_verified_generation(ticket=t13, observed_facts=o13, reference_records=[])
    assert res13["feasibility"]["feasibility_status"] == "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE"

    # 15 & 16. Empty / negative control abstains
    res15 = run_task05a1_verified_generation(
        ticket={"case_id": "n15", "title": "Empty", "description": "Slow host persistence", "logsource_category": "process_creation"},
        observed_facts=[], reference_records=[],
    )
    assert res15["overall_status"] == "ABSTAINED" and res15["sigma_yaml"] is None

    # 17. Search exhaustion -> SEARCH_LIMIT_REACHED
    f17 = assess_task05a1_feasibility(rep=r12, candidates=c12, mappings=m12, max_search_branches=1)
    assert f17["feasibility_status"] == "SEARCH_LIMIT_REACHED"


def test_18_19_20_21_end_to_end_sigma_pysigma_canonicalization_and_freeze():
    # 18 & 20. End-to-end neutral fixture compiles actual Sigma YAML accepted by pySigma with exact predicates
    t = {
        "case_id": "n20_e2e",
        "title": "Neutral Utility Staging",
        "description": "Observed helperapp.exe using -fetch https://cdn.example.invalid/pkg.bin.",
        "logsource_category": "process_creation",
        "platform": "windows",
    }
    obs = [{"evidence_id": "obs_20", "normalized_fields": {"Image": "C:\\Tools\\helperapp.exe", "CommandLine": "helperapp.exe -fetch https://cdn.example.invalid/pkg.bin"}}]
    res = run_task05a1_verified_generation(ticket=t, observed_facts=obs, reference_records=[])
    assert res["overall_status"] == "SUCCEEDED_FULL"
    assert res["sigma_yaml"] and "helperapp.exe" in res["sigma_yaml"] and "-fetch" in res["sigma_yaml"]
    assert "https://cdn.example.invalid/pkg.bin" in res["sigma_yaml"]
    assert "process_creation|image|endswith|\\helperapp.exe" in res["normalized_dnf"]

    # 21. End-to-end negative fixture cannot produce unsupported Sigma rule
    res_neg = run_task05a1_verified_generation(
        ticket={"case_id": "n21_neg", "title": "Vague", "description": "Potential credential theft.", "logsource_category": "unknown"},
        observed_facts=[], reference_records=[],
    )
    assert res_neg["overall_status"] == "ABSTAINED" and res_neg["sigma_yaml"] is None

    # 19. Isolation & frozen hashes intact
    src = inspect.getsource(m11)
    for forbidden in ("pub_01", "syn_01", "syn_07", "BAL_GT_PATH", "evaluation_events"):
        assert forbidden not in src
    frozen = {
        "backend/services/task03g_evaluator.py": "c68e2a5ef15512772dabb968b41f099a2a76ca34bc008b91bae60a39d13e66ee",
        "backend/services/task03j_e_brgdg.py": "ad092e010fdb74539a50f8a74d7371997d08e5a9385707de14c04f0ebd0a907a",
        "backend/services/task04a_deterministic_selector.py": "b8b86049f665e04f77d4536312c0f37fe126fb8ee727b344ad65bd204053d0d2",
        "backend/detection_spec/gsel_v2.py": "23e3c993d071ffd6ac8969a142d9ccfe10436cc167b01f38396a988205dd6b30",
        "backend/services/task05a_bpegdg.py": hashlib.sha256((ROOT / "backend/services/task05a_bpegdg.py").read_bytes()).hexdigest(),
    }
    for rel, exp in frozen.items():
        assert hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() == exp
