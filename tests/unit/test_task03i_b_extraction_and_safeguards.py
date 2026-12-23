"""Regression and anti-overfitting tests for Task 03I-B typed extraction and safeguards."""

from __future__ import annotations

import hashlib
from pathlib import Path

from backend.detection_spec.gsel_v2 import BehavioralHypothesisCandidate, GselV2GroundingBundle
from backend.services.task03i_b_extraction import build_task03i_b_candidates
from backend.services.task03i_behavioral_coverage import evaluate_spec_branch_coverage, extract_behavioral_requirements
from backend.services.task03i_c_methodology import analyze_task03i_c_constraint_closure as analyze_constraint_closure

ROOT = Path(r"c:\CT502H\thesis-cti")


def test_actor_vs_target_executable_roles_and_same_exe_in_different_roles():
    # Same executable cmd.exe as actor in obs-1, and as target argument of powershell.exe in obs-2
    obs = [
        {
            "evidence_id": "obs-1",
            "logsource_category": "process_creation",
            "normalized_fields": {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami"},
        },
        {
            "evidence_id": "obs-2",
            "logsource_category": "process_creation",
            "normalized_fields": {"Image": "C:\\Windows\\System32\\powershell.exe", "CommandLine": "powershell.exe -c cmd.exe /c whoami"},
        },
    ]
    refs = [
        {"evidence_id": "ref-1", "record_kind": "attack_procedure", "canonical_text": "Adversaries use powershell.exe and cmd.exe /c to execute commands."}
    ]
    gb = build_task03i_b_candidates(
        logsource_category="process_creation",
        detection_objective="Detect powershell.exe invoking cmd.exe /c",
        observed_records=obs,
        reference_records=refs,
    )
    obs1_cmds = [h.value.lower() for h in gb.behavioral_hypotheses if h.observed_source_ref == "obs-1" and h.field == "CommandLine"]
    obs2_cmds = [h.value.lower() for h in gb.behavioral_hypotheses if h.observed_source_ref == "obs-2" and h.field == "CommandLine"]
    # obs-1 actor is cmd.exe -> MUST NOT extract cmd.exe as CommandLine target in obs-1
    assert "cmd.exe" not in obs1_cmds
    # obs-2 actor is powershell.exe -> cmd.exe IS in argument position -> MUST extract cmd.exe as CommandLine target in obs-2
    assert "cmd.exe" in obs2_cmds


def test_missing_reference_support_and_unrelated_observation_isolation():
    obs = [{"evidence_id": "obs-1", "logsource_category": "process_creation", "normalized_fields": {"Image": "C:\\Tools\\custom.exe", "CommandLine": "custom.exe -x"}}]
    refs = [{"evidence_id": "ref-1", "record_kind": "attack_procedure", "canonical_text": "Totally unrelated benign text."}]
    gb = build_task03i_b_candidates(
        logsource_category="process_creation",
        detection_objective="Detect custom.exe",
        observed_records=obs,
        reference_records=refs,
    )
    assert gb.behavioral_hypotheses == []
    assert any(r["reason"] == "NO_REFERENCE_SUPPORT_FOR_IMAGE_SUFFIX" for r in gb.rejected_candidates)


def test_more_than_three_predicates_limitation_and_unknown_req_and_invalid_dnf():
    h1 = BehavioralHypothesisCandidate(candidate_id="b1", logsource_category="process_creation", field="Image", operator="endswith", value="\\a.exe", observed_source_ref="obs-1", observed_source_span="Image=a.exe", reference_knowledge_id="r1", support_strength="DIRECT_MATCH", semantic_justification="x", scope_and_limitations="x", verification_requirements=["MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE"])
    h2 = BehavioralHypothesisCandidate(candidate_id="b2", logsource_category="process_creation", field="CommandLine", operator="contains", value="-a", observed_source_ref="obs-1", observed_source_span="CommandLine=-a", reference_knowledge_id="r1", support_strength="DIRECT_MATCH", semantic_justification="x", scope_and_limitations="x", verification_requirements=["MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"])
    h3 = BehavioralHypothesisCandidate(candidate_id="b3", logsource_category="process_creation", field="CommandLine", operator="contains", value="-b", observed_source_ref="obs-1", observed_source_span="CommandLine=-b", reference_knowledge_id="r1", support_strength="DIRECT_MATCH", semantic_justification="x", scope_and_limitations="x", verification_requirements=["MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"])
    h4 = BehavioralHypothesisCandidate(candidate_id="b4", logsource_category="process_creation", field="CommandLine", operator="contains", value="-c", observed_source_ref="obs-1", observed_source_span="CommandLine=-c", reference_knowledge_id="r1", support_strength="DIRECT_MATCH", semantic_justification="x", scope_and_limitations="x", verification_requirements=["UNKNOWN_REQ_XYZ"])
    bundle = GselV2GroundingBundle(
        logsource_category="process_creation",
        observed_facts=[{"evidence_id": "obs-1", "normalized_fields": {"Image": "C:\\a.exe", "CommandLine": "a.exe -a -b -c"}}],
        reference_guidance=[{"evidence_id": "r1", "record_kind": "attack_procedure"}],
        behavioral_hypotheses=[h1, h2, h3, h4],
    )
    rep = analyze_constraint_closure(
        ticket={"case_id": "t4", "title": "t4", "description": "a.exe -a -b -c", "logsource_category": "process_creation"},
        gsel_bundle=bundle,
        alias_maps={"candidate_id_to_alias": {"b1": "C01", "b2": "C02", "b3": "C03", "b4": "C04"}},
        max_closure_size=3,
    )
    assert "b4" in rep["rejected_unknown_requirement_candidates"]
    assert rep["observation_reports"][0]["search_limitation"] is not None

    req_b = extract_behavioral_requirements(
        ticket={"case_id": "t4", "description": "a.exe -a -b -c", "logsource_category": "process_creation"},
        fus={"observed_facts": bundle.observed_facts, "reference_guidance": bundle.reference_guidance},
        gsel_bundle=bundle,
    )
    cov = evaluate_spec_branch_coverage(
        req_bundle=req_b,
        spec_dict={"log_source": {"category": "process_creation"}, "selection_conditions": [{"selection_id": "s1", "field": "Image", "operator": "endswith", "value": "\\a.exe"}], "condition": "s1"},
    )
    assert cov["all_branches_cover_all_resolved"] is False


def test_frozen_historical_modules_and_manifests_untouched():
    assert hashlib.sha256((ROOT / "backend/services/task03e_recovery.py").read_bytes()).hexdigest() == "43c0f07063bae1ee0e095726fe1b0ecb675e6532cdd2a58ed58d59cf0b238155"
    assert hashlib.sha256((ROOT / "docs/research_refinement/task03g_gate1_closure/TASK03G_FINAL_EXECUTION_MANIFEST.json").read_bytes()).hexdigest() == "50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50"
    assert hashlib.sha256((ROOT / "docs/research_refinement/task03h_c_release/TASK03H_REVISION_EXECUTION_MANIFEST.json").read_bytes()).hexdigest() == "0ab1cf1e54923ef200153a0164b784d162475fd4b68ed33067ae36db8b55375f"
