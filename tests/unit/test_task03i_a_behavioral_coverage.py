"""Regression tests for Task 03I-A: P15-R constraint closure, P16-R behavioral coverage, and P19 accounting."""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

from backend.detection_spec.gsel_v2 import BehavioralHypothesisCandidate, GselV2GroundingBundle
from backend.services.task03i_behavioral_coverage import evaluate_spec_branch_coverage, extract_behavioral_requirements
from backend.services.task03i_constraint_closure import analyze_constraint_closure

ROOT = Path(r"c:\CT502H\thesis-cti")


def _cand(cid: str, field: str, op: str, val: str, obs: str = "obs-1", ls: str = "process_creation", reqs=None):
    return BehavioralHypothesisCandidate(
        candidate_id=cid,
        logsource_category=ls,
        field=field,
        operator=op,
        value=val,
        observed_source_ref=obs,
        observed_source_span=f"{field}={val}",
        reference_knowledge_id="ref-1",
        support_strength="DIRECT_MATCH",
        semantic_justification="test",
        scope_and_limitations="test",
        verification_requirements=list(reqs or []),
    )


def test_p15r_non_self_companion_mutual_closure_and_unknown_requirement_rejection():
    # Case 1: Self cannot satisfy own requirement; mutual pair (Image + CommandLine) succeeds
    h_img = _cand("b_img", "Image", "endswith", "\\powershell.exe", reqs=["MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE"])
    h_cmd = _cand("b_cmd", "CommandLine", "contains", "-enc", reqs=["MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"])
    h_unk = _cand("b_unk", "CommandLine", "contains", "-x", reqs=["UNKNOWN_CUSTOM_REQ"])

    # Only h_img alone -> NO closure (cannot self-satisfy)
    bundle_single = GselV2GroundingBundle(
        logsource_category="process_creation",
        observed_facts=[{"evidence_id": "obs-1", "normalized_fields": {"Image": "C:\\powershell.exe", "CommandLine": "powershell.exe -enc AAAA"}}],
        reference_guidance=[{"evidence_id": "ref-1", "record_kind": "attack_procedure"}],
        behavioral_hypotheses=[h_img],
    )
    rep_single = analyze_constraint_closure(
        ticket={"case_id": "t1", "title": "t1", "description": "powershell.exe -enc", "logsource_category": "process_creation"},
        gsel_bundle=bundle_single,
        alias_maps={"candidate_id_to_alias": {"b_img": "C01"}},
    )
    assert rep_single["local_role_availability"] is True
    assert rep_single["requirement_closure"] is False
    assert rep_single["complete_c0_feasibility"] is False
    assert rep_single["semantic_sufficiency"] == "NOT_ESTABLISHED_BY_STRUCTURE"

    # Mutual pair + unknown req candidate -> unknown req candidate rejected, mutual pair closes
    bundle_both = GselV2GroundingBundle(
        logsource_category="process_creation",
        observed_facts=[{"evidence_id": "obs-1", "normalized_fields": {"Image": "C:\\powershell.exe", "CommandLine": "powershell.exe -enc AAAA"}}],
        reference_guidance=[{"evidence_id": "ref-1", "record_kind": "attack_procedure"}],
        behavioral_hypotheses=[h_img, h_cmd, h_unk],
    )
    rep_both = analyze_constraint_closure(
        ticket={"case_id": "t1", "title": "t1", "description": "powershell.exe -enc", "logsource_category": "process_creation"},
        gsel_bundle=bundle_both,
        alias_maps={"candidate_id_to_alias": {"b_img": "C01", "b_cmd": "C02", "b_unk": "C03"}},
    )
    assert "b_unk" in rep_both["rejected_unknown_requirement_candidates"]
    assert rep_both["requirement_closure"] is True
    assert rep_both["complete_c0_feasibility"] is True


def test_p16r_behavioral_requirements_and_branch_coverage():
    h_img = _cand("b1", "Image", "endswith", "\\powershell.exe")
    h_enc = _cand("b2", "CommandLine", "contains", "-enc")
    bundle = GselV2GroundingBundle(
        logsource_category="process_creation",
        observed_facts=[{"evidence_id": "obs-1", "normalized_fields": {"Image": "C:\\powershell.exe", "CommandLine": "powershell.exe -Exec bypass -enc AAAA"}}],
        reference_guidance=[{"evidence_id": "ref-1", "record_kind": "attack_procedure"}],
        behavioral_hypotheses=[h_img, h_enc],
    )
    req_b = extract_behavioral_requirements(
        ticket={"case_id": "t2", "description": "Observed powershell.exe with -Exec bypass -enc", "logsource_category": "process_creation"},
        fus={"observed_facts": bundle.observed_facts, "reference_guidance": bundle.reference_guidance},
        gsel_bundle=bundle,
    )
    assert req_b["unresolved_count"] >= 1  # -Exec has no grounded candidate in bundle

    spec = {
        "log_source": {"category": "process_creation"},
        "selection_conditions": [
            {"selection_id": "s1", "field": "Image", "operator": "endswith", "value": "\\powershell.exe"},
            {"selection_id": "s2", "field": "CommandLine", "operator": "contains", "value": "-enc"},
        ],
        "condition": "s1 and s2",
    }
    cov = evaluate_spec_branch_coverage(req_bundle=req_b, spec_dict=spec)
    assert cov["branch_count"] == 1
    assert len(cov["branches"][0]["unresolved_requirements"]) >= 1
    assert cov["all_branches_cover_all_including_unresolved"] is False


def test_p19_complete_event_ledger_and_frozen_integrity():
    out_dir = ROOT / "docs/research_refinement/task03i_a_behavioral_coverage"
    with (out_dir / "TASK03I_A_COMPLETE_EVENT_LEDGER.csv").open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 171  # 57 GT evaluation events x 3 configs

    m3hc = ROOT / "docs/research_refinement/task03h_c_release/TASK03H_REVISION_EXECUTION_MANIFEST.json"
    assert hashlib.sha256(m3hc.read_bytes()).hexdigest() == "0ab1cf1e54923ef200153a0164b784d162475fd4b68ed33067ae36db8b55375f"
