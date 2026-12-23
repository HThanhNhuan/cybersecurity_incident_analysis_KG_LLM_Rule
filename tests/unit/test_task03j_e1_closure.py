"""Task 03J-E1 Comprehensive Regression & Execution Integrity Tests (Zero Live LLM Calls)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from backend.detection_spec.gsel_v2 import BehavioralHypothesisCandidate, GselV2GroundingBundle, materialize_gsel_v2_candidates
from backend.services.task03j_e_brgdg import extract_behavioral_requirements_v2, map_requirements_to_candidates_v2
from backend.services.task03j_e1_brgdg import (
    _build_alias_to_selection_map_v2,
    audit_objective_predicate_consistency_v3,
    build_task03j_e1_selection_payload,
    extract_indicator_tokens_v3,
    verify_task03j_e1_behavioral_completeness,
)
import scripts.run_task03j_e1_benchmark as runner
from scripts.run_task03_experiment import RUNTIME_CONFIG, _sha256_file


def _cand(cid: str, field: str, operator: str, value: str, obs_ref: str, logcat: str = "process_creation") -> BehavioralHypothesisCandidate:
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
    logcat: str,
    observed_facts: List[Dict[str, Any]],
    reference_guidance: List[Dict[str, Any]],
    hypotheses: List[BehavioralHypothesisCandidate],
) -> tuple[GselV2GroundingBundle, Dict[str, Any], Dict[str, Any]]:
    refs = list(reference_guidance) if reference_guidance else [{"rank": 1, "evidence_id": "ref_test", "canonical_text": "test ref", "record_kind": "attack_procedure", "retrieval_origin": "FLAT_SHARED_BM25_DENSE_RRF"}]
    ref_id = str(refs[0]["evidence_id"])
    fixed_hyps = [h.model_copy(update={"reference_knowledge_id": ref_id}) if h.reference_knowledge_id == "ref_test" else h for h in hypotheses]
    norm_obs_map: Dict[str, Dict[str, Any]] = {}
    for o in observed_facts:
        ev_id = str(o.get("evidence_id") or "OBS_01")
        if "normalized_fields" in o:
            norm_obs_map[ev_id] = o
        else:
            ent = norm_obs_map.setdefault(ev_id, {"evidence_id": ev_id, "normalized_fields": {}})
            if o.get("field"):
                ent["normalized_fields"][str(o["field"])] = o.get("value")
    gb = GselV2GroundingBundle(
        logsource_category=logcat,
        observed_facts=list(norm_obs_map.values()),
        reference_guidance=refs,
        behavioral_hypotheses=fixed_hyps,
    )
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
# P32-P37 & Verifier Closure Tests
# ---------------------------------------------------------------------------

def test_p32_rejects_missing_observation_provenance():
    h1 = _cand("c1", "Image", "endswith", "\\certutil.exe", "OBS_01")
    h_no_obs = h1.model_copy(update={"candidate_id": "c_no_obs", "observed_source_ref": ""})
    # 1. Missing source_observation_ids on selection_condition must be rejected
    _, errs_sc = _build_alias_to_selection_map_v2(
        selected_aliases=["C01"],
        sel_conds=[{"selection_id": "sel_renamed", "field": "Image", "operator": "endswith", "value": "\\certutil.exe"}],
        cand_by_id={"c1": h1},
        alias_to_cid={"C01": "c1"},
    )
    assert any("MISSING_SELECTION_OBSERVATION_PROVENANCE:C01" in e for e in errs_sc)

    # 2. Missing observed_source_ref on hypothesis must be rejected
    _, errs_h = _build_alias_to_selection_map_v2(
        selected_aliases=["C01"],
        sel_conds=[{"selection_id": "sel_renamed", "field": "Image", "operator": "endswith", "value": "\\certutil.exe", "source_observation_ids": ["OBS_01"]}],
        cand_by_id={"c_no_obs": h_no_obs},
        alias_to_cid={"C01": "c_no_obs"},
    )
    assert any("MISSING_HYPOTHESIS_OBSERVATION_PROVENANCE:C01" in e for e in errs_h)

    # 3. Ambiguous multi-selection match must be rejected
    _, errs_amb = _build_alias_to_selection_map_v2(
        selected_aliases=["C01"],
        sel_conds=[
            {"selection_id": "sel_a", "field": "Image", "operator": "endswith", "value": "\\certutil.exe", "source_observation_ids": ["OBS_01"]},
            {"selection_id": "sel_b", "field": "Image", "operator": "endswith", "value": "\\certutil.exe", "source_observation_ids": ["OBS_01"]},
        ],
        cand_by_id={"c1": h1},
        alias_to_cid={"C01": "c1"},
    )
    assert any("AMBIGUOUS_SELECTION_MAPPING:C01" in e for e in errs_amb)


def test_p33_reordered_refs_duplicated_ranks_and_foreign_ids():
    ticket = {"case_id": "t_p33_e1", "title": "Certutil", "description": "Detect certutil.exe -urlcache.", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\certutil.exe"}, {"evidence_id": "OBS_01", "field": "CommandLine", "value": "certutil.exe -urlcache"}]
    refs = [
        {"rank": 1, "evidence_id": "ref--first", "canonical_text": "span A", "record_kind": "attack_procedure", "retrieval_origin": "FLAT"},
        {"rank": 1, "evidence_id": "ref--dup-rank", "canonical_text": "span B", "record_kind": "attack_procedure", "retrieval_origin": "GRAPH"},
    ]
    hyps = [_cand("c1", "Image", "endswith", "\\certutil.exe", "OBS_01"), _cand("c2", "CommandLine", "contains", "-urlcache", "OBS_01")]
    gb, cr, am = _make_bundle(logcat="process_creation", observed_facts=obs, reference_guidance=refs, hypotheses=hyps)
    rb = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    rm = map_requirements_to_candidates_v2(req_bundle=rb, gsel_bundle=gb, canonical_registry=cr, alias_maps=am, attrs=[])
    sel_pkg = build_task03j_e1_selection_payload(
        ticket=ticket, fus={"observed_facts": gb.observed_facts, "reference_guidance": refs, "graph_facts": []},
        gsel_bundle=gb, canonical_registry=cr,
        feasibility_summary={"feasibility_class": "FEASIBLE", "structural_feasible": True, "grounding_feasible": True, "objective_compatible": True},
        req_bundle=rb, req_mapping=rm,
    )
    assert sel_pkg["alias_maps"]["reference_alias_to_id"] == {"R01": "ref--first", "R02": "ref--dup-rank"}
    assert "1" in sel_pkg["alias_maps"]["ambiguous_reference_ranks"]

    mat = materialize_gsel_v2_candidates(ticket_id="t_p33_e1", evidence_bundle_id="eb", title="t", detection_objective="Detect certutil.exe -urlcache", logsource_category="process_creation", selected_candidate_ids=["c1", "c2"], condition="c1 and c2", gsel_bundle=gb)
    # Duplicated rank "1" rejected even with allow_unambiguous_rank_refs=True
    beh_dup = verify_task03j_e1_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=sel_pkg["alias_maps"], req_bundle=rb, req_mapping=rm,
        spec_dict=mat["spec_dict"], selected_aliases=["C01", "C02"], declared_global_claims=["C01", "C02"],
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect certutil.exe -urlcache",
        identified_requirements=[{"requirement_id": "REQ_M1", "role": "ACTOR", "source_span": "certutil.exe", "observed_refs": ["OBS_01"], "reference_ids": ["1"], "modality": "GLOBAL_REQUIRED"}],
        requirement_to_candidate_mappings=[{"requirement_id": "REQ_M1", "candidate_aliases": ["C01"], "mapping_rationale": "actor"}],
        allow_unambiguous_rank_refs=True,
    )
    assert beh_dup["verified_structural_coverage"] is False
    assert any("AMBIGUOUS_HISTORICAL_RANK_REFERENCE:1" in v for v in beh_dup["violations"])


def test_p34_p35_missing_partial_scope_reason_rejected():
    ticket = {"case_id": "t_p34_e1", "title": "Certutil", "description": "Detect certutil.exe -urlcache.", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\certutil.exe"}, {"evidence_id": "OBS_01", "field": "CommandLine", "value": "certutil.exe -urlcache"}]
    hyps = [_cand("c1", "Image", "endswith", "\\certutil.exe", "OBS_01"), _cand("c2", "CommandLine", "contains", "-urlcache", "OBS_01")]
    gb, cr, am = _make_bundle(logcat="process_creation", observed_facts=obs, reference_guidance=[], hypotheses=hyps)
    rb = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    rm = map_requirements_to_candidates_v2(req_bundle=rb, gsel_bundle=gb, canonical_registry=cr, alias_maps=am, attrs=[])
    mat = materialize_gsel_v2_candidates(ticket_id="t_p34_e1", evidence_bundle_id="eb", title="t", detection_objective="Detect certutil.exe -urlcache", logsource_category="process_creation", selected_candidate_ids=["c1", "c2"], condition="c1 and c2", gsel_bundle=gb)
    beh = verify_task03j_e1_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=am, req_bundle=rb, req_mapping=rm,
        spec_dict=mat["spec_dict"], selected_aliases=["C01", "C02"], declared_global_claims=["C01", "C02"],
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect certutil.exe -urlcache",
        reduced_scope_explicit=True,
        abstention_or_partial_scope_reason="",
    )
    assert beh["verified_structural_coverage"] is False
    assert "MISSING_PARTIAL_SCOPE_REASON" in beh["violations"]


def test_p37_single_char_switches_and_hyphenated_words():
    toks = extract_indicator_tokens_v3("Detect command-line certutil.exe -f and reg.exe /y /d and/or built-in")
    assert "-line" not in toks
    assert "-in" not in toks
    assert "/or" not in toks
    assert "-f" in toks
    assert "/y" in toks
    assert "/d" in toks
    assert "certutil.exe" in toks

    sel_conds = [
        {"selection_id": "s1", "field": "Image", "operator": "endswith", "value": "\\certutil.exe"},
        {"selection_id": "s2", "field": "CommandLine", "operator": "contains", "value": "-urlcache"},
    ]
    # Single-char switch -f missing from predicates MUST be rejected
    aud = audit_objective_predicate_consistency_v3(
        detection_objective="Detect certutil.exe -urlcache -f",
        selection_conditions=sel_conds,
        condition="(s1 and s2)",
    )
    assert aud["objective_logic_consistent"] is False
    assert "-f" in aud["unsupported_required_claims"]

    # Unresolved objective with no extractable tokens MUST NOT be classified consistent
    aud_unres = audit_objective_predicate_consistency_v3(
        detection_objective="Detect suspicious activity",
        selection_conditions=sel_conds,
        condition="(s1 and s2)",
    )
    assert aud_unres["objective_logic_consistent"] is False
    assert len(aud_unres["unresolved_required_claims"]) == 1


def test_additional_verifier_collision_duplicate_and_branch_checks():
    ticket = {"case_id": "t_extra", "title": "Certutil", "description": "Detect certutil.exe -urlcache.", "logsource_category": "process_creation"}
    obs = [{"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\certutil.exe"}, {"evidence_id": "OBS_01", "field": "CommandLine", "value": "certutil.exe -urlcache"}]
    hyps = [_cand("c1", "Image", "endswith", "\\certutil.exe", "OBS_01"), _cand("c2", "CommandLine", "contains", "-urlcache", "OBS_01")]
    gb, cr, am = _make_bundle(logcat="process_creation", observed_facts=obs, reference_guidance=[], hypotheses=hyps)
    rb = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    rm = map_requirements_to_candidates_v2(req_bundle=rb, gsel_bundle=gb, canonical_registry=cr, alias_maps=am, attrs=[])
    mat = materialize_gsel_v2_candidates(ticket_id="t_extra", evidence_bundle_id="eb", title="t", detection_objective="Detect certutil.exe -urlcache", logsource_category="process_creation", selected_candidate_ids=["c1", "c2"], condition="c1 and c2", gsel_bundle=gb)
    beh = verify_task03j_e1_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=am, req_bundle=rb, req_mapping=rm,
        spec_dict=mat["spec_dict"], selected_aliases=["C01", "C02"], declared_global_claims=["C01", "C02"],
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect certutil.exe -urlcache",
        identified_requirements=[
            {"requirement_id": "REQ_DUP", "role": "ACTOR", "source_span": "certutil.exe", "observed_refs": ["OBS_01"], "reference_ids": [], "modality": "GLOBAL_REQUIRED"},
            {"requirement_id": "REQ_DUP", "role": "ACTOR", "source_span": "certutil.exe", "observed_refs": ["OBS_01"], "reference_ids": [], "modality": "GLOBAL_REQUIRED"},
        ],
        requirement_to_candidate_mappings=[
            {"requirement_id": "REQ_DUP", "candidate_aliases": ["C01"], "mapping_rationale": "a"},
            {"requirement_id": "REQ_DUP", "candidate_aliases": ["C01"], "mapping_rationale": "b"},
        ],
    )
    assert "DUPLICATE_MODEL_REQUIREMENT_ID:REQ_DUP" in beh["violations"]
    assert "DUPLICATE_MODEL_MAPPING_REQUIREMENT_ID:REQ_DUP" in beh["violations"]


# ---------------------------------------------------------------------------
# P38, P39, P41, P42: Transport Contract, Integrity, Batch Auth & Fail-Fast
# ---------------------------------------------------------------------------

def _abstain_json(reason: str = "mocked abstention") -> str:
    return json.dumps({
        "abstain": True, "identified_requirements": [], "requirement_to_candidate_mappings": [],
        "selected_aliases": [], "predicate_groups": [], "global_required_claims": [],
        "branch_local_required_claims": [], "alternative_claim_groups": [],
        "requirement_coverage_claims": [], "unsupported_or_unresolved_requirements": [],
        "reduced_scope_explicit": False, "detection_objective": "",
        "evidence_utilization_and_graph_citations": {"graph_evidence_aliases": [], "reference_utilization_summary": "", "graph_evidence_used": False},
        "abstention_or_partial_scope_reason": reason,
    })


def test_p41_strict_batch_authorization_and_integrity_guards(tmp_path, monkeypatch):
    assert runner.MANIFEST_PATH.exists(), "Run --mode preflight first"
    msha = _sha256_file(runner.MANIFEST_PATH)

    # Missing authorize_live_batch
    with pytest.raises(RuntimeError, match="authorize-live-batch"):
        runner.execute_or_resume(mode="execute", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=False)

    # Unrestricted batch_id="all" forbidden
    with pytest.raises(ValueError, match="batch_id='all'"):
        runner.execute_or_resume(mode="execute", expected_manifest_sha256=msha, batch_id="all", authorize_live_batch=True)

    # Cap > 10 forbidden
    with pytest.raises(ValueError, match="max_new_live_requests"):
        runner.execute_or_resume(mode="execute", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True, max_new_live_requests=11)

    # Prior batch acceptance required before batch_02
    monkeypatch.setattr(runner, "RUNS_ROOT", tmp_path / "runs")
    monkeypatch.setattr(runner, "verify_ollama_model_digest", lambda **kw: None)
    with pytest.raises(RuntimeError, match="Prior batch batch_01 has not been accepted"):
        runner.execute_or_resume(mode="execute", expected_manifest_sha256=msha, batch_id="batch_02", authorize_live_batch=True)

    # Runtime config mutation detected (P39)
    monkeypatch.setitem(RUNTIME_CONFIG, "temperature", 0.9)
    with pytest.raises(RuntimeError, match="Runtime configuration mismatch"):
        runner.execute_or_resume(mode="execute", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True)


def test_p38_p42_actual_transport_contract_and_fail_fast(tmp_path, monkeypatch):
    msha = _sha256_file(runner.MANIFEST_PATH)
    monkeypatch.setattr(runner, "RUNS_ROOT", tmp_path / "runs")
    monkeypatch.setattr(runner, "verify_ollama_model_digest", lambda **kw: None)

    seen_req_bytes: List[bytes] = []

    def _mock_transport_timeout(req_bytes: bytes) -> Dict[str, Any]:
        assert isinstance(req_bytes, bytes)
        seen_req_bytes.append(req_bytes)
        return {"transport_status": "TIMEOUT", "inference_latency_seconds": 5.0, "error": "timed out", "content": ""}

    monkeypatch.setattr(runner, "_call_ollama_once", _mock_transport_timeout)
    sum_to = runner.execute_or_resume(mode="execute", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True, max_new_live_requests=5)
    assert len(seen_req_bytes) == 1
    assert sum_to["fail_fast_triggered"] is True
    assert "TRANSPORT_FAILURE" in str(sum_to["fail_fast_reason"])

    # Empty response contract failure triggers fail-fast
    def _mock_empty_resp(req_bytes: bytes) -> Dict[str, Any]:
        assert isinstance(req_bytes, bytes)
        return {"transport_status": "OK", "inference_latency_seconds": 0.5, "prompt_eval_count": 100, "eval_count": 0, "done_reason": "stop", "content": "", "raw_response": {"done": True}}

    monkeypatch.setattr(runner, "RUNS_ROOT", tmp_path / "runs2")
    monkeypatch.setattr(runner, "_call_ollama_once", _mock_empty_resp)
    sum_empty = runner.execute_or_resume(mode="execute", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True, max_new_live_requests=5)
    assert sum_empty["fail_fast_triggered"] is True
    assert "RESPONSE_CONTRACT_FAILURE" in str(sum_empty["fail_fast_reason"])
