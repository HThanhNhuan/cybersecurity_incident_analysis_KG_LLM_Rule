"""Task 03J-E2 Regression Tests: P43-P46, P32-P42 Safety, and Section 11 Safeguards."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from backend.detection_spec.gsel_v2 import BehavioralHypothesisCandidate, GselV2GroundingBundle, materialize_gsel_v2_candidates
from backend.services.task03j_e_brgdg import extract_behavioral_requirements_v2, map_requirements_to_candidates_v2
from backend.services.task03j_e2_brgdg import (
    audit_objective_predicate_consistency_v4,
    canonicalize_windows_span,
    evaluate_claim_to_predicate_support,
    verify_task03j_e2_behavioral_completeness,
)
import scripts.run_task03j_e2_benchmark as e2_runner
from scripts.run_task03_experiment import _sha256_file


def _cand(cid: str, field: str, operator: str, value: str, obs_ref: str, logcat: str = "process_creation") -> BehavioralHypothesisCandidate:
    return BehavioralHypothesisCandidate(
        candidate_id=cid, logsource_category=logcat, field=field, operator=operator, value=value,
        observed_source_ref=obs_ref, observed_source_span=value, reference_knowledge_id="ref_test",
        support_strength="LITERAL_REFERENCE_SUPPORT", verification_status="ELIGIBLE",
        semantic_justification="test fixture", verification_requirements=[], scope_and_limitations="test",
    )


def _make_bundle(*, logcat: str, observed_facts: List[Dict[str, Any]], hypotheses: List[BehavioralHypothesisCandidate]) -> tuple[GselV2GroundingBundle, Dict[str, Any], Dict[str, Any]]:
    refs = [{"rank": 1, "evidence_id": "ref_test", "canonical_text": "test ref", "record_kind": "attack_procedure", "retrieval_origin": "FLAT"}]
    norm_obs_map: Dict[str, Dict[str, Any]] = {}
    for o in observed_facts:
        ev_id = str(o.get("evidence_id") or "OBS_01")
        ent = norm_obs_map.setdefault(ev_id, {"evidence_id": ev_id, "normalized_fields": {}})
        if o.get("field"):
            ent["normalized_fields"][str(o["field"])] = o.get("value")
    gb = GselV2GroundingBundle(logsource_category=logcat, observed_facts=list(norm_obs_map.values()), reference_guidance=refs, behavioral_hypotheses=hypotheses)
    cr = {
        "canonical_candidates": [
            {
                "canonical_candidate_id": h.candidate_id, "candidate_alias": f"C{i:02d}",
                "representative_candidate_id": h.candidate_id, "field": h.field, "operator": h.operator,
                "value": h.value, "observed_source_ref": h.observed_source_ref,
                "supporting_observation_ids": [h.observed_source_ref], "reference_knowledge_id": h.reference_knowledge_id,
                "verification_requirements": [], "support_strength": h.support_strength,
                "support_strengths": [h.support_strength], "supporting_reference_ids": [h.reference_knowledge_id],
                "has_graph_support": False, "logsource_category": logcat, "scope_and_limitations": "test",
            }
            for i, h in enumerate(hypotheses, start=1)
        ]
    }
    am = {
        "candidate_alias_to_id": {cc["candidate_alias"]: cc["representative_candidate_id"] for cc in cr["canonical_candidates"]},
        "candidate_id_to_alias": {cc["representative_candidate_id"]: cc["candidate_alias"] for cc in cr["canonical_candidates"]},
        "graph_alias_to_item": {},
    }
    return gb, cr, am


# ---------------------------------------------------------------------------
# P43: Boolean-aware objective verification
# ---------------------------------------------------------------------------

def test_p43_boolean_aware_objective_positive_and_negative():
    sel_conds = [
        {"selection_id": "s_img", "field": "Image", "operator": "endswith", "value": "\\esentutl.exe"},
        {"selection_id": "s_d", "field": "CommandLine", "operator": "contains", "value": "/d"},
        {"selection_id": "s_y", "field": "CommandLine", "operator": "contains", "value": "/y"},
    ]
    dnf_cond = "(s_img and s_d) or (s_img and s_y)"

    # Positive: mixed AND/OR objective matching DNF
    aud_ok = audit_objective_predicate_consistency_v4(
        detection_objective="Detect execution of esentutl.exe with /d or /y command-line arguments.",
        selection_conditions=sel_conds, condition=dnf_cond, logsource_category="process_creation",
    )
    assert aud_ok["objective_logic_consistent"] is True

    # Negative 1: claimed alternative /x missing from rule
    aud_miss_alt = audit_objective_predicate_consistency_v4(
        detection_objective="Detect esentutl.exe with /d or /x arguments.",
        selection_conditions=sel_conds, condition=dnf_cond, logsource_category="process_creation",
    )
    assert aud_miss_alt["objective_logic_consistent"] is False
    assert "/x" in aud_miss_alt["missing_alternative_claims"]

    # Negative 2: global claim missing in one branch (AND vs OR)
    aud_miss_glob = audit_objective_predicate_consistency_v4(
        detection_objective="Detect esentutl.exe with /d or /y arguments.",
        selection_conditions=sel_conds, condition="(s_img and s_d) or s_y", logsource_category="process_creation",
    )
    assert aud_miss_glob["objective_logic_consistent"] is False
    assert "esentutl.exe" in aud_miss_glob["partial_branch_claims"]

    # Negative 3: prose 'or' without grounded tokens on both sides cannot pass
    aud_prose = audit_objective_predicate_consistency_v4(
        detection_objective="Detect suspicious or malicious activity.",
        selection_conditions=sel_conds, condition=dnf_cond, logsource_category="process_creation",
    )
    assert aud_prose["objective_logic_consistent"] is False


# ---------------------------------------------------------------------------
# P44: Unified requirement-support semantics (registry & file fixtures)
# ---------------------------------------------------------------------------

def test_p44_unified_support_registry_parent_vs_exact():
    ticket = {"case_id": "t_p44", "title": "Run Key", "description": "Detect powershell.exe setting HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater.", "logsource_category": "registry_event"}
    obs = [
        {"evidence_id": "OBS_01", "field": "Image", "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
        {"evidence_id": "OBS_01", "field": "TargetObject", "value": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"},
    ]
    hyps = [
        _cand("c1", "Image", "endswith", "\\powershell.exe", "OBS_01", "registry_event"),
        _cand("c2", "TargetObject", "contains", "\\CurrentVersion\\Run", "OBS_01", "registry_event"),
    ]
    gb, cr, am = _make_bundle(logcat="registry_event", observed_facts=obs, hypotheses=hyps)
    rb = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=gb)
    rm = map_requirements_to_candidates_v2(req_bundle=rb, gsel_bundle=gb, canonical_registry=cr, alias_maps=am, attrs=[])
    mat = materialize_gsel_v2_candidates(ticket_id="t_p44", evidence_bundle_id="eb", title="t", detection_objective="Detect powershell.exe writing to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", logsource_category="registry_event", selected_candidate_ids=["c1", "c2"], condition="c1 and c2", gsel_bundle=gb)

    # Positive: model REQ_02 parent-path accepted ONLY with reduced_scope_explicit=True + reason
    beh_ok = verify_task03j_e2_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=am, req_bundle=rb, req_mapping=rm,
        spec_dict=mat["spec_dict"], selected_aliases=["C01", "C02"], declared_global_claims=["C01", "C02"],
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect powershell.exe writing to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        identified_requirements=[{"requirement_id": "REQ_02", "role": "TARGET", "source_span": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", "observed_refs": ["OBS_01"], "reference_ids": [], "modality": "GLOBAL_REQUIRED"}],
        requirement_to_candidate_mappings=[{"requirement_id": "REQ_02", "candidate_aliases": ["C02"], "mapping_rationale": "parent key"}],
        reduced_scope_explicit=True,
        abstention_or_partial_scope_reason="Covers parent Run key, not leaf Updater.",
    )
    assert beh_ok["verified_structural_coverage"] is True, beh_ok["violations"]
    assert beh_ok["original_incident_coverage"] == "PARTIAL_REDUCED_SCOPE"

    # Negative: reduced_scope_explicit=False rejects parent-path as full coverage
    beh_neg = verify_task03j_e2_behavioral_completeness(
        ticket=ticket, gsel_bundle=gb, alias_maps=am, req_bundle=rb, req_mapping=rm,
        spec_dict=mat["spec_dict"], selected_aliases=["C01", "C02"], declared_global_claims=["C01", "C02"],
        declared_branch_local_claims=[], declared_alternative_groups=[], declared_unsupported_reqs=[],
        generated_objective="Detect powershell.exe writing to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        identified_requirements=[{"requirement_id": "REQ_02", "role": "TARGET", "source_span": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", "observed_refs": ["OBS_01"], "reference_ids": [], "modality": "GLOBAL_REQUIRED"}],
        requirement_to_candidate_mappings=[{"requirement_id": "REQ_02", "candidate_aliases": ["C02"], "mapping_rationale": "parent key"}],
        reduced_scope_explicit=False,
    )
    assert beh_neg["verified_structural_coverage"] is False


# ---------------------------------------------------------------------------
# P45: Canonical requirement identity (backslash escaping vs UNC paths)
# ---------------------------------------------------------------------------

def test_p45_backslash_canonicalization_and_unc_preservation():
    assert canonicalize_windows_span("HKLM\\\\SOFTWARE\\\\Microsoft\\\\Run") == "HKLM\\SOFTWARE\\Microsoft\\Run"
    assert canonicalize_windows_span("\\\\server\\share\\payload.exe") == "\\\\server\\share\\payload.exe"


# ---------------------------------------------------------------------------
# P46: Telemetry-aware objective verification across all 5 categories
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "logcat,obj,sel_conds,expected_ok",
    [
        ("process_creation", "Detect certutil.exe -decode execution", [{"selection_id": "s1", "field": "Image", "operator": "endswith", "value": "\\certutil.exe"}, {"selection_id": "s2", "field": "CommandLine", "operator": "contains", "value": "-decode"}], True),
        ("registry_event", "Detect PowerShell writing to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", [{"selection_id": "s1", "field": "Image", "operator": "endswith", "value": "\\powershell.exe"}, {"selection_id": "s2", "field": "TargetObject", "operator": "contains", "value": "\\CurrentVersion\\Run"}], True),
        ("file_event", "Detect file drop into Windows Startup folder", [{"selection_id": "s1", "field": "TargetFilename", "operator": "contains", "value": "\\Start Menu\\Programs\\Startup\\"}], True),
        ("network_connection", "Detect connection to 198.51.100.10 on port 443", [{"selection_id": "s1", "field": "DestinationIp", "operator": "equals", "value": "198.51.100.10"}, {"selection_id": "s2", "field": "DestinationPort", "operator": "equals", "value": "443"}], True),
        ("dns_query", "Detect DNS query for evil.example.com", [{"selection_id": "s1", "field": "QueryName", "operator": "endswith", "value": ".example.com"}], True),
        ("file_event", "Detect suspicious activity", [{"selection_id": "s1", "field": "TargetFilename", "operator": "contains", "value": "\\Startup\\"}], False),
        ("network_connection", "Detect connection to 203.0.113.5", [{"selection_id": "s1", "field": "DestinationIp", "operator": "equals", "value": "198.51.100.10"}], False),
    ],
)
def test_p46_telemetry_aware_objective_all_5_categories(logcat, obj, sel_conds, expected_ok):
    cond = " and ".join(s["selection_id"] for s in sel_conds)
    aud = audit_objective_predicate_consistency_v4(detection_objective=obj, selection_conditions=sel_conds, condition=cond, logsource_category=logcat)
    assert aud["objective_logic_consistent"] is expected_ok


# ---------------------------------------------------------------------------
# Section 11 Execution Safeguards
# ---------------------------------------------------------------------------

def test_section11_resume_and_acceptance_safeguards(tmp_path):
    ckpt_fail = tmp_path / "fail.json"
    ckpt_fail.write_text(json.dumps({"terminal_outcome": "TRANSPORT_FAILURE"}), encoding="utf-8")
    assert e2_runner.should_resume_skip_checkpoint(ckpt_fail) is False

    ckpt_ok = tmp_path / "ok.json"
    ckpt_ok.write_text(json.dumps({"terminal_outcome": "COMPILED_STRUCTURALLY_COVERED"}), encoding="utf-8")
    assert e2_runner.should_resume_skip_checkpoint(ckpt_ok) is True

    msha = _sha256_file(e2_runner.MANIFEST_PATH)
    frozen = json.loads(e2_runner.MANIFEST_PATH.read_text(encoding="utf-8"))
    run_dir = tmp_path / "run"
    (run_dir / "batch_acceptances").mkdir(parents=True)
    # Incomplete acceptance record missing expected checkpoint/response sets must fail
    (run_dir / "batch_acceptances" / "batch_01_ACCEPTED.json").write_text(
        json.dumps({"manifest_sha256": msha, "batch_id": "batch_01", "methodology_version": e2_runner.TASK03J_E2_VERSION, "checkpoint_hashes": {}, "response_hashes": {}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="Incomplete checkpoint_hashes"):
        e2_runner.verify_prior_batch_accepted_strict(run_dir=run_dir, manifest_sha256=msha, batch_id="batch_02", frozen_manifest=frozen)
