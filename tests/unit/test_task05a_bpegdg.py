"""Task 05A Neutral Regression Fixtures & Acceptance Gate Tests (0 LLM calls).

Non-benchmark fixtures only (never reproduces benchmark cases or expected outputs).
"""

from __future__ import annotations

import hashlib
import inspect
from pathlib import Path

from backend.services import task05a_bpegdg as m05a
from backend.services.task05a_bpegdg import (
    admit_evidence_grounded_candidates_v3,
    assess_task05a_feasibility,
    evaluate_operator_semantics_p60,
    extract_typed_behavioral_claims_v3,
    map_claims_to_predicates_v3,
)

ROOT = Path(__file__).resolve().parents[2]


def test_actor_action_url_directory_and_observed_supported_without_cti():
    ticket = {
        "case_id": "neutral_01",
        "title": "Utility Staging",
        "description": "Observed helpertool.exe using -fetch https://cdn.example.invalid/stage.bin into C:\\Staging\\Drop\\.",
        "logsource_category": "process_creation",
    }
    obs = [{
        "evidence_id": "obs_n01",
        "normalized_fields": {
            "Image": "C:\\ProgramData\\helpertool.exe",
            "CommandLine": "helpertool.exe -fetch https://cdn.example.invalid/stage.bin C:\\Staging\\Drop\\a.bin",
        },
    }]
    # Empty reference guidance -> OBSERVED_SUPPORTED without C0 bypass
    rep = extract_typed_behavioral_claims_v3(ticket=ticket, observed_facts=obs)
    spans = {c.source_span.lower(): c for c in rep.claims}
    assert "helpertool.exe" in spans and spans["helpertool.exe"].requirement_type == "ACTOR"
    assert "-fetch" in spans and spans["-fetch"].requirement_type == "OBSERVABLE_ACTION"
    assert any(c.requirement_type == "MANDATORY_QUALIFIER" and "https://" in c.source_span.lower() for c in rep.claims)
    assert any(c.requirement_type == "BEHAVIORAL_CONTEXT" and "staging\\drop\\" in c.source_span.lower() for c in rep.claims)

    cands = admit_evidence_grounded_candidates_v3(ticket=ticket, rep=rep, observed_facts=obs, reference_records=[])
    assert all(c.provenance_class == "OBSERVED_SUPPORTED" and c.c0_v3g_compatible is False for c in cands if c.admitted)

    maps = map_claims_to_predicates_v3(rep=rep, candidates=cands)
    feas = assess_task05a_feasibility(rep=rep, candidates=cands, mappings=maps)
    assert feas["feasibility_status"] == "FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE"


def test_cooccurrence_not_alternative_vs_true_multi_obs_alternatives():
    # Co-occurring flags in 1 observation -> conjunction, NOT alternative
    t_conj = {"case_id": "neutral_conj", "title": "Archive", "description": "archiver.exe -pack -crypt", "logsource_category": "process_creation"}
    o_conj = [{"evidence_id": "obs_c1", "normalized_fields": {"Image": "C:\\Tools\\archiver.exe", "CommandLine": "archiver.exe -pack -crypt out.zip"}}]
    r_conj = extract_typed_behavioral_claims_v3(ticket=t_conj, observed_facts=o_conj)
    assert len(r_conj.alternative_groups) == 0

    # Multiple observations with distinct actors -> ALTERNATIVE_BRANCH
    t_alt = {"case_id": "neutral_alt", "title": "Multi Runner", "description": "Script runner -silent execution.", "logsource_category": "process_creation"}
    o_alt = [
        {"evidence_id": "obs_a1", "normalized_fields": {"Image": "C:\\Windows\\System32\\runnerA.exe", "CommandLine": "runnerA.exe -silent"}},
        {"evidence_id": "obs_a2", "normalized_fields": {"Image": "C:\\Windows\\System32\\runnerB.exe", "CommandLine": "runnerB.exe -silent"}},
    ]
    r_alt = extract_typed_behavioral_claims_v3(ticket=t_alt, observed_facts=o_alt)
    assert len(r_alt.alternative_groups) == 1
    c_alt = admit_evidence_grounded_candidates_v3(ticket=t_alt, rep=r_alt, observed_facts=o_alt, reference_records=[])
    m_alt = map_claims_to_predicates_v3(rep=r_alt, candidates=c_alt)
    f_alt = assess_task05a_feasibility(rep=r_alt, candidates=c_alt, mappings=m_alt)
    assert f_alt["feasibility_status"] == "FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE"
    assert len(f_alt["witness_branches"]) == 2


def test_reference_only_rejected_and_missing_qualifier_partial_and_search_limit():
    t = {"case_id": "neutral_ref", "title": "Loader", "description": "loader.exe -run", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "obs_1", "normalized_fields": {"Image": "C:\\Temp\\loader.exe", "CommandLine": "loader.exe"}}]  # -run missing from obs!
    refs = [{"evidence_id": "ref_1", "canonical_text": "adversaries use evilhelper.exe and loader.exe -run"}]
    rep = extract_typed_behavioral_claims_v3(ticket=t, observed_facts=obs)
    cands = admit_evidence_grounded_candidates_v3(ticket=t, rep=rep, observed_facts=obs, reference_records=refs)

    # Reference-only evilhelper.exe must NOT be admitted as observed fact
    ref_only = [c for c in cands if "evilhelper.exe" in c.value.lower()]
    assert ref_only and ref_only[0].admitted is False and ref_only[0].provenance_class == "REFERENCE_GUIDANCE_SUPPORTED"

    # Missing -run -> PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE (not FULL!)
    maps = map_claims_to_predicates_v3(rep=rep, candidates=cands)
    feas = assess_task05a_feasibility(rep=rep, candidates=cands, mappings=maps)
    assert feas["feasibility_status"] == "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE"

    # Search limit exhaustion -> SEARCH_LIMIT_REACHED
    t_lim = {"case_id": "neutral_lim", "title": "OrTest", "description": "toolA.exe or toolB.exe", "logsource_category": "process_creation"}
    o_lim = [
        {"evidence_id": "o1", "normalized_fields": {"Image": "C:\\toolA.exe"}},
        {"evidence_id": "o2", "normalized_fields": {"Image": "C:\\toolB.exe"}},
    ]
    rep_l = extract_typed_behavioral_claims_v3(ticket=t_lim, observed_facts=o_lim)
    c_l = admit_evidence_grounded_candidates_v3(ticket=t_lim, rep=rep_l, observed_facts=o_lim, reference_records=[])
    m_l = map_claims_to_predicates_v3(rep=rep_l, candidates=c_l)
    f_l = assess_task05a_feasibility(rep=rep_l, candidates=c_l, mappings=m_l, max_search_branches=1)
    assert f_l["feasibility_status"] == "SEARCH_LIMIT_REACHED"


def test_p60_operators_incompatible_logsource_unobservable_intent_and_negative_control():
    # P60 exact operator semantics without stripping path boundaries
    assert evaluate_operator_semantics_p60(observed_value="C:\\Tools\\app.exe", operator="endswith", expected_value="\\app.exe") is True
    assert evaluate_operator_semantics_p60(observed_value="C:\\Tools\\app.exe", operator="startswith", expected_value="\\app.exe") is False
    assert evaluate_operator_semantics_p60(observed_value="C:\\Tools\\app.exe", operator="equals", expected_value="\\app.exe") is False

    # Incompatible logsource
    rep_bad_ls = extract_typed_behavioral_claims_v3(
        ticket={"case_id": "neg_ls", "title": "Bad", "description": "x.exe", "logsource_category": "unknown"},
        observed_facts=[],
    )
    assert assess_task05a_feasibility(rep=rep_bad_ls, candidates=[], mappings=[])["feasibility_status"] == "UNSUPPORTED_TELEMETRY"

    # Unobservable intent + empty obs negative control -> INSUFFICIENT_EVIDENCE
    rep_neg = extract_typed_behavioral_claims_v3(
        ticket={"case_id": "neg_ctrl", "title": "Slow", "description": "Suspected malicious intent and persistence.", "logsource_category": "process_creation"},
        observed_facts=[],
    )
    assert any(c.requirement_type == "UNOBSERVABLE_INTENT" for c in rep_neg.claims)
    assert assess_task05a_feasibility(rep=rep_neg, candidates=[], mappings=[])["feasibility_status"] == "INSUFFICIENT_EVIDENCE"


def test_isolation_no_benchmark_shortcuts_and_frozen_hashes_intact():
    src = inspect.getsource(m05a)
    for forbidden in ("pub_01", "syn_01", "syn_07", "BAL_GT_PATH", "evaluation_events", "replay_task03_rule"):
        assert forbidden not in src

    expected_frozen = {
        "backend/services/task03g_evaluator.py": "c68e2a5ef15512772dabb968b41f099a2a76ca34bc008b91bae60a39d13e66ee",
        "backend/services/task03i_c_methodology.py": "c8a72ef5a372685b413377582634c7a2900c3eed493f4c2769f14ab96aeac982",
        "backend/services/task03j_e_brgdg.py": "ad092e010fdb74539a50f8a74d7371997d08e5a9385707de14c04f0ebd0a907a",
        "backend/services/task03j_e2_brgdg.py": "9f2049ed79a2e0bda69bba20311569f1133c6315f6dced0fbe6417e5f75dfd83",
        "backend/services/task04a_deterministic_selector.py": "b8b86049f665e04f77d4536312c0f37fe126fb8ee727b344ad65bd204053d0d2",
        "backend/detection_spec/gsel_v2.py": "23e3c993d071ffd6ac8969a142d9ccfe10436cc167b01f38396a988205dd6b30",
    }
    for rel, exp in expected_frozen.items():
        actual = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
        assert actual == exp, f"Frozen file modified: {rel}"
