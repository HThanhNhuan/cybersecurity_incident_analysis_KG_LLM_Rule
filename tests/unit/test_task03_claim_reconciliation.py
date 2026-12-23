"""Offline Regression Tests for Task 03 Claim Reconciliation Adapter (Zero LLM Calls)."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

from backend.detection_spec.task03_claim_reconciliation import (
    reconcile_structured_required_claims,
    verify_selected_graph_provenance,
)
from backend.services.shared_retrieval_v2 import fuse_v2_research
from backend.services.task02_kg_refinement import build_task02_candidates
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.run_task03_experiment import (
    GATE5_FREEZE_SHA256,
    GATE5_FREEZE_ZIP,
    build_alias_maps,
    validate_and_resolve_task03_decision,
)

ROOT = Path(__file__).resolve().parents[2]


def _pub05_fixture():
    cdir = ROOT / "datasets/sigmagen_sied_v1/cases/pub_05_splunk_schtasks"
    ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
    gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
    raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])
    s1 = ingest_st1_v2(ticket_id="pub_05_splunk_schtasks", title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
    flat_mock = [{
        "evidence_id": "relationship--4cb2ba08-aebd-47f2-b1ea-9e28a2f64f77",
        "record_kind": "attack_procedure",
        "retrieval_origin": "FLAT",
        "rank": 1,
        "score": 0.9,
        "provenance": {},
        "canonical_text": "Adversaries may abuse schtasks.exe /Create /SC /TN /TR for scheduled task persistence.",
    }]
    fus = fuse_v2_research(st1_out=s1, flat_results=flat_mock, max_reference_guidance=1)
    gb = build_task02_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
    amaps = build_alias_maps(gb, fus)
    img_alias = next(a for a, cid in amaps["candidate_alias_to_id"].items() if any(h.candidate_id == cid and h.field == "Image" for h in gb.behavioral_hypotheses))
    create_alias = next(a for a, cid in amaps["candidate_alias_to_id"].items() if any(h.candidate_id == cid and h.field == "CommandLine" and h.value.lower() == "/create" for h in gb.behavioral_hypotheses))
    sc_alias = next(a for a, cid in amaps["candidate_alias_to_id"].items() if any(h.candidate_id == cid and h.field == "CommandLine" and h.value.lower() == "/sc" for h in gb.behavioral_hypotheses))
    tn_alias = next(a for a, cid in amaps["candidate_alias_to_id"].items() if any(h.candidate_id == cid and h.field == "CommandLine" and h.value.lower() == "/tn" for h in gb.behavioral_hypotheses))
    return gb, amaps, img_alias, create_alias, sc_alias, tn_alias


def _sel_conds(gb, aliases, amaps):
    by_id = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    out = []
    for a in aliases:
        cid = amaps["candidate_alias_to_id"][a]
        h = by_id[cid]
        out.append({"selection_id": cid, "field": h.field, "operator": h.operator, "value": h.value, "evidence_ids": [h.observed_source_ref, h.reference_knowledge_id]})
    return out


def test_valid_selected_aliases_reconcile_to_consistent():
    gb, amaps, img_a, cr_a, _, _ = _pub05_fixture()
    sels = _sel_conds(gb, [img_a, cr_a], amaps)
    cond = f"{sels[0]['selection_id']} and {sels[1]['selection_id']}"
    res = reconcile_structured_required_claims(
        detection_objective="Detect schtasks.exe /Create",
        required_detection_claims=[img_a, cr_a],
        contextual_notes=["Scheduled tasks may also specify /TN"],
        alias_maps=amaps,
        gsel_bundle=gb,
        selection_conditions=sels,
        condition=cond,
    )
    assert res["status"] == "CONSISTENT"
    assert len(res["resolved_alias_claims"]) == 2
    assert not res["rejected_alias_claims"]


def test_unknown_and_unselected_aliases_remain_pending_review():
    gb, amaps, img_a, cr_a, _, tn_a = _pub05_fixture()
    sels = _sel_conds(gb, [img_a, cr_a], amaps)
    cond = f"{sels[0]['selection_id']} and {sels[1]['selection_id']}"

    unk_res = reconcile_structured_required_claims(
        detection_objective="Detect schtasks.exe /Create",
        required_detection_claims=[img_a, "C99"],
        contextual_notes=[],
        alias_maps=amaps,
        gsel_bundle=gb,
        selection_conditions=sels,
        condition=cond,
    )
    assert unk_res["status"] == "PENDING_REVIEW"
    assert unk_res["rejected_alias_claims"][0]["reason"] == "UNKNOWN_CANDIDATE_ALIAS"

    unsel_res = reconcile_structured_required_claims(
        detection_objective="Detect schtasks.exe /Create",
        required_detection_claims=[img_a, tn_a],
        contextual_notes=[],
        alias_maps=amaps,
        gsel_bundle=gb,
        selection_conditions=sels,
        condition=cond,
    )
    assert unsel_res["status"] == "PENDING_REVIEW"
    assert unsel_res["rejected_alias_claims"][0]["reason"] == "UNSELECTED_CANDIDATE_ALIAS"


def test_partial_dnf_branch_alias_rejected():
    gb, amaps, img_a, cr_a, sc_a, _ = _pub05_fixture()
    sels = _sel_conds(gb, [img_a, cr_a, sc_a], amaps)
    c_img, c_cr, c_sc = sels[0]["selection_id"], sels[1]["selection_id"], sels[2]["selection_id"]
    cond = f"({c_img} and {c_cr}) or ({c_img} and {c_sc})"

    res = reconcile_structured_required_claims(
        detection_objective="Detect schtasks.exe",
        required_detection_claims=[img_a, cr_a],
        contextual_notes=[],
        alias_maps=amaps,
        gsel_bundle=gb,
        selection_conditions=sels,
        condition=cond,
    )
    assert res["status"] == "PENDING_REVIEW"
    assert res["rejected_alias_claims"][0]["reason"] == "PARTIAL_DNF_BRANCH_ONLY"


def test_mixed_alias_free_text_and_overclaim_and_empty_mandatory_claims():
    gb, amaps, img_a, cr_a, _, _ = _pub05_fixture()
    sels = _sel_conds(gb, [img_a, cr_a], amaps)
    cond = f"{sels[0]['selection_id']} and {sels[1]['selection_id']}"

    mixed = reconcile_structured_required_claims(
        detection_objective="Detect schtasks.exe /Create",
        required_detection_claims=[img_a, "Verify /TN task name and /TR action"],
        contextual_notes=[],
        alias_maps=amaps,
        gsel_bundle=gb,
        selection_conditions=sels,
        condition=cond,
    )
    assert mixed["status"] == "PENDING_REVIEW"

    empty_overclaim = reconcile_structured_required_claims(
        detection_objective="Detect schtasks.exe /Create /TN /TR persistence",
        required_detection_claims=[],
        contextual_notes=[],
        alias_maps=amaps,
        gsel_bundle=gb,
        selection_conditions=sels,
        condition=cond,
    )
    assert empty_overclaim["status"] == "PENDING_REVIEW"
    assert empty_overclaim["fallback_to_detection_objective"] is True


def test_empty_registry_abstention_and_historical_outcomes_preserved():
    abstain_json = json.dumps({
        "incident_analysis_summary": "DNS query observed",
        "detection_objective": "Abstain on empty registry",
        "required_detection_claims": [],
        "contextual_notes": [],
        "predicate_groups": [],
        "reference_knowledge_utilization": "None",
        "graph_evidence_used": False,
        "graph_evidence_aliases": [],
        "graph_evidence_utilization": "None",
        "rationale": "Empty registry",
        "limitations_or_abstention": "Abstaining",
        "abstain": True,
    })
    dec = validate_and_resolve_task03_decision(
        content_str=abstain_json,
        alias_maps={"candidate_alias_to_id": {}, "candidate_id_to_alias": {}, "graph_alias_to_item": {}},
    )
    assert dec["ok"] and dec["parsed"].abstain

    # Historical Gate 5 and original Task 03 3/9 live batch coverage preserved intact
    assert hashlib.sha256(GATE5_FREEZE_ZIP.read_bytes()).hexdigest() == GATE5_FREEZE_SHA256
    rows = list(csv.DictReader((ROOT / "docs/research_refinement/TASK03_PAIRED_EXPERIMENT_RESULTS.csv").open(encoding="utf-8")))
    assert len(rows) == 9
    assert sum(1 for r in rows if r["overall_status"] == "SUCCEEDED") == 3
    assert sum(1 for r in rows if r["overall_status"] == "OBJECTIVE_CONSISTENCY_PENDING_REVIEW") == 3
    assert sum(1 for r in rows if r["overall_status"] == "ABSTAINED") == 3

    # Reference-ID-level graph provenance check
    gp = verify_selected_graph_provenance(
        selected_predicates=[{"candidate_id": "c1", "reference_knowledge_id": "rel-flat"}],
        compiled_selection_conditions=[{"selection_id": "c1", "evidence_ids": ["obs-1", "rel-flat"]}],
        reference_records=[{"evidence_id": "rel-flat", "retrieval_origin": "FLAT"}, {"evidence_id": "analytic:AN0578", "retrieval_origin": "GRAPH_DISCOVERED"}],
    )
    assert gp["graph_supported_selected_count"] == 0
    assert gp["graph_supported_compiled_count"] == 0
