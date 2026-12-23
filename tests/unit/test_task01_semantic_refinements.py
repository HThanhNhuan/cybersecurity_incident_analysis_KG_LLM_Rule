"""Offline Regression Tests for Task 01 Semantic Refinements (Zero LLM Calls)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.gsel_v2 import ALLOWED_LOGSOURCE_FIELDS, build_gsel_v2_behavioral_bundle, materialize_gsel_v2_candidates
from backend.detection_spec.task01_semantic_refinement import (
    audit_narrative_claims,
    audit_objective_predicate_consistency,
    build_verification_scope_report,
    canonicalize_verified_dnf_spec,
)

ROOT = Path(__file__).resolve().parents[2]
FREEZE_ZIP = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_final_scientific_freeze/SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip"


def _syn01_fixture(platform: str = "windows", op_override: str | None = None, cmd2_override: str | None = None):
    ticket = {
        "case_id": "syn_01_certutil_decode",
        "title": "Certutil Decode",
        "description": "Detect certutil.exe with -decode flag.",
        "platform": platform,
        "logsource_category": "process_creation",
    }
    obs = [
        {"evidence_id": "obs-1", "logsource_category": "process_creation", "normalized_fields": {"Image": r"C:\Windows\System32\certutil.exe", "CommandLine": "certutil.exe -decode a b"}},
        {"evidence_id": "obs-2", "logsource_category": "process_creation", "normalized_fields": {"Image": r"C:\Windows\System32\certutil.exe", "CommandLine": cmd2_override or "certutil.exe -decode c d"}},
    ]
    refs = [{"evidence_id": "ref-1", "record_kind": "attack_procedure", "canonical_text": "Adversaries run certutil.exe -decode to decode payloads."}]
    if cmd2_override and "-DECODE" in cmd2_override:
        refs = [
            {"evidence_id": "ref-1", "record_kind": "attack_procedure", "canonical_text": "Adversaries run certutil.exe -decode to decode payloads."},
            {"evidence_id": "ref-2", "record_kind": "attack_procedure", "canonical_text": "Adversaries run certutil.exe -DECODE to decode payloads."},
        ]
    gb = build_gsel_v2_behavioral_bundle(logsource_category="process_creation", detection_objective=ticket["description"], observed_records=obs, reference_records=refs)
    by_obs = {}
    for h in gb.behavioral_hypotheses:
        by_obs.setdefault(h.observed_source_ref, []).append(h)
    c1 = [h.candidate_id for h in by_obs["obs-1"] if h.value != "-DECODE"]
    c2 = [h.candidate_id for h in by_obs["obs-2"] if h.value != "-decode"] if (cmd2_override and "-DECODE" in cmd2_override) else [h.candidate_id for h in by_obs["obs-2"]]
    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id="b-syn01",
        title="SYN01",
        detection_objective=ticket["description"],
        logsource_category="process_creation",
        selected_candidate_ids=c1 + c2,
        condition=f"({c1[0]} and {c1[1]}) or ({c2[0]} and {c2[1]})",
        gsel_bundle=gb,
    )
    if op_override:
        mat["spec_dict"]["selection_conditions"][0]["operator"] = op_override
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id=ticket["case_id"], title=ticket["title"], description=ticket["description"], source="alert_replay"),
        evidence_bundle_summary={"evidence_bundle_id": "b-syn01"},
        evidence_items=[
            ContextEvidenceItem(evidence_id="obs-1", evidence_role="observation", evidence_type="observation", source="structured_telemetry", normalized_value="certutil.exe -decode a b", raw_value=json.dumps(obs[0]["normalized_fields"]), context="logsource=process_creation fields=['Image', 'CommandLine']"),
            ContextEvidenceItem(evidence_id="obs-2", evidence_role="observation", evidence_type="observation", source="structured_telemetry", normalized_value=cmd2_override or "certutil.exe -decode c d", raw_value=json.dumps(obs[1]["normalized_fields"]), context="logsource=process_creation fields=['Image', 'CommandLine']"),
            ContextEvidenceItem(evidence_id="ref-1", evidence_role="reference_knowledge", evidence_type="attack_procedure", source="enterprise-attack", normalized_value="Adversaries run certutil.exe -decode to decode payloads.", raw_value="Adversaries run certutil.exe -decode to decode payloads.", context="origin=FLAT_SHARED_BM25_DENSE_RRF"),
            ContextEvidenceItem(evidence_id="ref-2", evidence_role="reference_knowledge", evidence_type="attack_procedure", source="enterprise-attack", normalized_value="Adversaries run certutil.exe -DECODE to decode payloads.", raw_value="Adversaries run certutil.exe -DECODE to decode payloads.", context="origin=FLAT_SHARED_BM25_DENSE_RRF"),
        ],
        detection_context={
            "required_log_sources": ["process_creation"],
            "platforms": [platform or "windows"],
            "required_fields": sorted(ALLOWED_LOGSOURCE_FIELDS["process_creation"]),
            "category_allowed_fields": {"process_creation": sorted(ALLOWED_LOGSOURCE_FIELDS["process_creation"])},
        },
    )
    return ticket, gb, mat["spec_dict"], ctx


def test_objective_mixed_supported_and_unverified_required_claims_and_typed_matching():
    sels = [
        {"selection_id": "s1", "field": "Image", "operator": "endswith", "value": r"\schtasks.exe"},
        {"selection_id": "s2", "field": "CommandLine", "operator": "contains", "value": "/Create"},
    ]
    # 1. Mixed supported + unverified required claim (no extractable tokens) must block compilation
    r_mix = audit_objective_predicate_consistency(
        detection_objective="",
        selection_conditions=sels,
        condition="s1 and s2",
        structured_claims={
            "required_detection_claims": ["Detect schtasks.exe with /Create", "Ensure adversary intent is malicious"],
            "contextual_notes": [],
        },
    )
    assert r_mix["status"] == "PENDING_REVIEW"
    assert r_mix["blocks_compilation"] is True
    assert "Ensure adversary intent is malicious" in r_mix["unresolved_required_claims"]

    # 2. Typed compatibility: /Creat substring must NOT match /Create
    r_sub = audit_objective_predicate_consistency(
        detection_objective="Detect schtasks.exe with /Creat",
        selection_conditions=sels,
        condition="s1 and s2",
    )
    assert r_sub["status"] == "PENDING_REVIEW" and "/Creat" in r_sub["unsupported_required_claims"]

    # 3. Free-text objective is never silently downgraded to contextual_notes
    r_ft = audit_objective_predicate_consistency(
        detection_objective="Detect schtasks.exe with /Create; for example /TN may be present.",
        selection_conditions=sels,
        condition="s1 and s2",
    )
    assert r_ft["contextual_notes"] == []
    assert r_ft["status"] == "PENDING_REVIEW" and "/TN" in r_ft["unsupported_required_claims"]


def test_narrative_screening_vs_contradiction_with_provenance():
    obs = [{"evidence_id": "obs-1", "normalized_fields": {"Image": r"C:\Windows\System32\cmd.exe", "QueryName": "test.example.invalid"}}]
    refs = [{"evidence_id": "ref-1", "canonical_text": "DNS queries from cmd.exe."}]

    # Existing technical token with unsupported semantic assertion stays UNVERIFIED_CLAIM (NOT SUPPORTED_BY_EVIDENCE)
    r_screen = audit_narrative_claims(
        llm_decision={"incident_analysis_summary": "cmd.exe is definitely compromised.", "detection_objective": "Detect cmd.exe", "rationale": "cmd.exe observed.", "abstain": True},
        observed_records=obs,
        reference_records=refs,
    )
    for item in r_screen["audited_narratives"]:
        assert item["status"] == "UNVERIFIED_CLAIM"
        assert item["token_screening_status"] == "TOKENS_IN_EVIDENCE"

    # Generic contradictory evidence with explicit provenance -> CONTRADICTED_BY_EVIDENCE
    r_contra = audit_narrative_claims(
        llm_decision={"incident_analysis_summary": "Assertion contradicted by RFC/telemetry.", "abstain": True},
        observed_records=obs,
        reference_records=refs,
        contradictory_evidence=[{
            "field": "incident_analysis_summary",
            "source_provenance": "RFC-2606 / obs-1",
            "contradiction_reason": "Reserved test TLD does not establish malicious C2.",
        }],
    )
    assert r_contra["audited_narratives"][0]["status"] == "CONTRADICTED_BY_EVIDENCE"
    assert r_contra["audited_narratives"][0]["source_provenance"] == "RFC-2606 / obs-1"


def test_canonicalization_platform_case_sensitivity_branch_witnesses_and_gt10_predicates():
    # 1. Windows canonicalization preserves original branch witnesses and evidence lineage
    ticket, gb, spec_dict, ctx = _syn01_fixture(platform="windows")
    res = canonicalize_verified_dnf_spec(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gb, validator_context=ctx)
    assert res["status"] == "CANONICALIZED_AND_REVALIDATED"
    assert res["original_predicate_count"] == 4 and res["canonical_predicate_count"] == 2
    assert res["original_branch_count"] == 2 and res["canonical_branch_count"] == 1
    assert len(res["branch_provenance_map"][0]["original_branch_witnesses"]) == 2
    assert {"obs-1", "obs-2", "ref-1"}.issubset(set(res["canonical_spec_dict"]["evidence_ids"]))

    # 2. Missing platform does NOT assume Windows -> fails closed (UNCHANGED_UNSUPPORTED_EQUIVALENCE)
    t_nop, gb_nop, sd_nop, ctx_nop = _syn01_fixture(platform="")
    res_nop = canonicalize_verified_dnf_spec(ticket=t_nop, spec_dict=sd_nop, gsel_bundle=gb_nop, validator_context=ctx_nop)
    assert res_nop["status"] == "UNCHANGED_UNSUPPORTED_EQUIVALENCE"
    assert res_nop["canonical_spec_dict"] is None

    # 3. Non-Windows case-sensitive platform keeps -decode and -DECODE distinct (not merged across case)
    t_lin, gb_lin, sd_lin, ctx_lin = _syn01_fixture(platform="linux", cmd2_override="certutil.exe -DECODE c d")
    sd_lin["log_source"]["product"] = "linux"
    res_lin = canonicalize_verified_dnf_spec(ticket=t_lin, spec_dict=sd_lin, gsel_bundle=gb_lin, validator_context=ctx_lin)
    assert res_lin["status"] == "CANONICALIZED_AND_REVALIDATED"
    assert res_lin["canonical_predicate_count"] == 3
    assert res_lin["canonical_branch_count"] == 2

    # 4. >10 canonical predicates (11 predicates) verified structurally via reparsed AST DNF equality
    obs_11 = [
        {"evidence_id": f"obs-{i}", "logsource_category": "process_creation", "normalized_fields": {"Image": r"C:\Windows\System32\certutil.exe", "CommandLine": f"certutil.exe -flag{i:02d}"}}
        for i in range(11)
    ]
    refs_11 = [{"evidence_id": "ref-11", "record_kind": "attack_procedure", "canonical_text": "certutil.exe " + " ".join(f"-flag{i:02d}" for i in range(11))}]
    gb_11 = build_gsel_v2_behavioral_bundle(logsource_category="process_creation", detection_objective="Detect certutil.exe", observed_records=obs_11, reference_records=refs_11)
    by_obs_11 = {}
    for h in gb_11.behavioral_hypotheses:
        by_obs_11.setdefault(h.observed_source_ref, []).append(h.candidate_id)
    sel_11 = [cid for cids in by_obs_11.values() for cid in cids]
    cond_11 = " or ".join(f"({cids[0]} and {cids[1]})" for cids in by_obs_11.values())
    mat_11 = materialize_gsel_v2_candidates(ticket_id="t11", evidence_bundle_id="b11", title="T11", detection_objective="Detect certutil.exe", logsource_category="process_creation", selected_candidate_ids=sel_11, condition=cond_11, gsel_bundle=gb_11)
    ctx_11 = DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id="t11", title="T11", description="Detect certutil.exe", source="alert_replay"),
        evidence_bundle_summary={"evidence_bundle_id": "b11"},
        evidence_items=[ContextEvidenceItem(evidence_id=f"obs-{i}", evidence_role="observation", evidence_type="observation", source="structured_telemetry", normalized_value=f"certutil.exe -flag{i:02d}", raw_value=json.dumps(obs_11[i]["normalized_fields"]), context="logsource=process_creation fields=['Image', 'CommandLine']") for i in range(11)] + [ContextEvidenceItem(evidence_id="ref-11", evidence_role="reference_knowledge", evidence_type="attack_procedure", source="enterprise-attack", normalized_value="certutil.exe", raw_value="certutil.exe", context="origin=FLAT")],
        detection_context={"required_log_sources": ["process_creation"], "platforms": ["windows"], "required_fields": sorted(ALLOWED_LOGSOURCE_FIELDS["process_creation"]), "category_allowed_fields": {"process_creation": sorted(ALLOWED_LOGSOURCE_FIELDS["process_creation"])}},
    )
    res_11 = canonicalize_verified_dnf_spec(ticket={"case_id": "t11", "platform": "windows", "description": "Detect certutil.exe"}, spec_dict=mat_11["spec_dict"], gsel_bundle=gb_11, validator_context=ctx_11)
    assert res_11["status"] == "CANONICALIZED_AND_REVALIDATED"
    assert res_11["canonical_predicate_count"] == 12
    assert res_11["equivalence_verified"] is True


def test_historical_freeze_integrity():
    assert FREEZE_ZIP.exists()
    assert hashlib.sha256(FREEZE_ZIP.read_bytes()).hexdigest() == "cd71857ca67bd15e21cf51092f4fda51f5d5c7e8e8a9885be96b98d708b203f7"
