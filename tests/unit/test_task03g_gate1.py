"""Offline Regression Tests for Task 03G Gate 1 (Zero LLM Calls)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from backend.detection_spec.gsel_v2 import BehavioralHypothesisCandidate, GselV2GroundingBundle, materialize_gsel_v2_candidates
from backend.detection_spec.task01_semantic_refinement import canonicalize_verified_dnf_spec
from backend.rule_evaluation.app44d_metrics_adapter import aggregate_replay_traces
from backend.services.shared_retrieval_v2 import fuse_v2_research
from backend.services.task03e_recovery import build_canonical_candidate_registry, build_task03e_candidates
from backend.services.task03f_recovery import build_task03f_selection_payload
from backend.services.task03g_evaluator import (
    _build_val_ctx,
    canonicalize_task03g_spec,
    evaluate_task03g_downstream,
    evaluate_task03g_feasibility,
    verify_task03g_c0,
)
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.run_task03_experiment import validate_and_resolve_task03_decision

ROOT = Path(__file__).resolve().parents[2]


def _pub06_fixture():
    cdir = ROOT / "datasets/sigmagen_sied_v1/cases/pub_06_otrf_registry_run_key"
    ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
    gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
    raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])
    s1 = ingest_st1_v2(ticket_id="pub_06_otrf_registry_run_key", title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
    refs = [
        {"evidence_id": "rel-run-1", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "rank": 1, "score": 0.9, "provenance": {}, "canonical_text": r"Adversaries use PowerShell to add \CurrentVersion\Run registry persistence."},
        {"evidence_id": "rel-run-2", "record_kind": "attack_technique", "retrieval_origin": "FLAT", "rank": 2, "score": 0.8, "provenance": {}, "canonical_text": r"T1547.001 Boot or Logon Autostart Execution: Registry Run Keys."},
    ]
    fus = fuse_v2_research(st1_out=s1, flat_results=refs, max_reference_guidance=2)
    gb = build_task03e_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
    return ticket, fus, gb


def test_legacy_vs_recovered_canonicalization_and_post_c0_revalidation():
    cdir = ROOT / "datasets/sigmagen_sied_v1/cases/pub_07_splunk_encoded_powershell"
    ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
    ticket = {**ticket, "description": "Detect PowerShell encoded command execution."}
    gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
    raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])
    s1 = ingest_st1_v2(ticket_id="pub_07_splunk_encoded_powershell", title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
    refs = [
        {"evidence_id": "rel-ps-1", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "rank": 1, "score": 0.9, "provenance": {}, "canonical_text": "Adversaries execute powershell.exe -enc payloads for process execution."},
        {"evidence_id": "rel-ps-2", "record_kind": "attack_technique", "retrieval_origin": "FLAT", "rank": 2, "score": 0.8, "provenance": {}, "canonical_text": "T1059.001 PowerShell process creation and command execution."},
    ]
    fus = fuse_v2_research(st1_out=s1, flat_results=refs, max_reference_guidance=2)
    gb = build_task03e_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
    img_id = next(h.candidate_id for h in gb.behavioral_hypotheses if h.field == "Image")
    enc_id = next(h.candidate_id for h in gb.behavioral_hypotheses if h.value.lower() == "-enc")
    cids = [img_id, enc_id]
    mat = materialize_gsel_v2_candidates(ticket_id=ticket["case_id"], evidence_bundle_id="b1", title=ticket["title"], detection_objective=ticket["description"], logsource_category=ticket["logsource_category"], selected_candidate_ids=cids, condition=" and ".join(cids), gsel_bundle=gb)
    val_ctx = _build_val_ctx(ticket, fus, "test")

    # Legacy canonicalizer rejects PUB07 because it calls verify_gsel_v2_spec_with_c0_v2 ("PowerShell" != "powershell.exe")
    leg = canonicalize_verified_dnf_spec(ticket=ticket, spec_dict=mat["spec_dict"], gsel_bundle=gb, validator_context=val_ctx)
    assert leg["status"] == "SKIPPED_ORIGINAL_C0_REJECTED"

    # Recovered canonicalizer verifies with verify_task03g_c0 BEFORE and AFTER canonicalization
    rec = canonicalize_task03g_spec(ticket=ticket, spec_dict=mat["spec_dict"], gsel_bundle=gb, validator_context=val_ctx)
    assert rec["status"] == "CANONICALIZED_AND_REVALIDATED"
    assert rec["equivalence_verified"] is True
    assert rec["revalidated"] is True
    assert rec["c0_original"]["c0_accepted"] is True
    assert rec["c0_post"]["c0_accepted"] is True


def test_boundary_substring_collisions_unknown_reqs_and_unused_selections():
    ticket, _, gb = _pub06_fixture()
    h_img = next(h for h in gb.behavioral_hypotheses if h.field == "Image")
    h_tgt = next(h for h in gb.behavioral_hypotheses if h.field == "TargetObject")

    # Boundary collision: "Run" must NOT match "running" in objective
    bad_obj_spec = {
        "log_source": {"category": "registry_event", "product": "windows"},
        "detection_objective": "Detect running process persistence",
        "selection_conditions": [
            {"selection_id": h_tgt.candidate_id, "field": h_tgt.field, "operator": h_tgt.operator, "value": h_tgt.value, "evidence_ids": [h_tgt.observed_source_ref, h_tgt.reference_knowledge_id]},
            {"selection_id": h_img.candidate_id, "field": h_img.field, "operator": h_img.operator, "value": h_img.value, "evidence_ids": [h_img.observed_source_ref, h_img.reference_knowledge_id]},
        ],
        "condition": f"{h_tgt.candidate_id} and {h_img.candidate_id}",
    }
    assert not verify_task03g_c0(ticket=ticket, spec_dict=bad_obj_spec, gsel_bundle=gb)["c0_accepted"]

    # Unknown verification requirement must fail closed
    unk_req_h = h_img.model_copy(update={"verification_requirements": ["UNKNOWN_REQ_XYZ"]})
    gb_unk = gb.model_copy(update={"behavioral_hypotheses": [unk_req_h, h_tgt]})
    c0_unk = verify_task03g_c0(ticket=ticket, spec_dict={**bad_obj_spec, "detection_objective": ticket["description"]}, gsel_bundle=gb_unk)
    assert c0_unk["c0_violations"][0]["code"] == "UNKNOWN_VERIFICATION_REQUIREMENT"

    # Unused selection in condition must fail closed
    unused_spec = {**bad_obj_spec, "detection_objective": ticket["description"], "condition": h_tgt.candidate_id}
    c0_unused = verify_task03g_c0(ticket=ticket, spec_dict=unused_spec, gsel_bundle=gb)
    assert c0_unused["c0_violations"][0]["code"] == "UNUSED_SELECTION_IN_CONDITION"


def test_shared_downstream_evaluator_synthetic_fixture_and_early_graph_accounting():
    cdir = ROOT / "datasets/sigmagen_sied_v1/cases/pub_01_otrf_bitsadmin_download"
    ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
    gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
    raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])
    s1 = ingest_st1_v2(ticket_id="pub_01_otrf_bitsadmin_download", title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
    refs = [{"evidence_id": "analytic:AN0274", "record_kind": "analytic", "retrieval_origin": "GRAPH_DISCOVERED", "rank": 1, "score": None, "provenance": {}, "canonical_text": "Detects bitsadmin.exe process creation."}]
    fus = fuse_v2_research(st1_out=s1, flat_results=[], kg_results=refs, max_reference_guidance=1)
    gb = build_task03e_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=fus["reference_guidance"])
    feas = evaluate_task03g_feasibility(ticket=ticket, fus=fus, gsel_bundle=gb, canonical_registry=reg)
    sel = build_task03f_selection_payload(ticket=ticket, fus=fus, canonical_registry=reg, feasibility_summary=feas)

    # Synthetic offline test fixture (NOT an actual LLM output): selects single Image predicate -> C0 rejects via MUST_PAIR, graph_provenance MUST still record 1 selected!
    synthetic_fixture = json.dumps({
        "incident_analysis_summary": "Synthetic offline test fixture for early-return graph accounting.",
        "detection_objective": "Detect bitsadmin.exe execution",
        "required_detection_claims": ["C01"],
        "contextual_notes": [],
        "predicate_groups": [["C01"]],
        "reference_knowledge_utilization": "Synthetic fixture",
        "graph_evidence_used": True,
        "graph_evidence_aliases": ["G01"],
        "graph_evidence_utilization": "Synthetic fixture",
        "rationale": "Synthetic fixture",
        "limitations_or_abstention": "Synthetic fixture",
        "abstain": False,
    })
    out = evaluate_task03g_downstream(
        ticket=ticket,
        fus=fus,
        gsel_bundle=gb,
        alias_maps=sel["alias_maps"],
        decision_content_str=synthetic_fixture,
        validate_and_resolve_fn=validate_and_resolve_task03_decision,
    )
    assert out["overall_status"] == "C0_REJECTED"
    assert out["graph_provenance"]["graph_supported_selected_count"] == 1
    assert out["graph_provenance"]["graph_supported_compiled_count"] == 0


def test_binary_metrics_schema_and_unauthorized_dispatch_blocked():
    bm = aggregate_replay_traces([{"event_id": "e1", "status": "MATCH", "ground_truth_label": "ATTACK"}])["metrics"]
    assert "f1_score" in bm and "false_positive_rate" in bm

    proc = subprocess.run(
        [sys.executable, "-m", "scripts.run_task03g_improved_benchmark", "--mode", "execute"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert "LIVE EXECUTION BLOCKED" in (proc.stdout + proc.stderr)
