"""Offline Regression Tests for Task 03C Full Benchmark & Hardened Reconciliation (Zero LLM Calls)."""

from __future__ import annotations

import json
from pathlib import Path

from backend.detection_spec.task03_claim_reconciliation import reconcile_structured_required_claims
from backend.services.shared_retrieval_v2 import fuse_v2_research
from backend.services.task02_kg_refinement import build_task02_candidates
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.run_task03_experiment import build_alias_maps
from scripts.run_task03c_full_benchmark import ALL_16_CASES, CONTROL_CASES, _check_context_budget_nonfatal

ROOT = Path(__file__).resolve().parents[2]


def test_alias_claims_cannot_bypass_detection_objective_overclaim():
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
    img_a = next(a for a, cid in amaps["candidate_alias_to_id"].items() if any(h.candidate_id == cid and h.field == "Image" for h in gb.behavioral_hypotheses))
    cr_a = next(a for a, cid in amaps["candidate_alias_to_id"].items() if any(h.candidate_id == cid and h.field == "CommandLine" and h.value.lower() == "/create" for h in gb.behavioral_hypotheses))
    by_id = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    sels = [
        {"selection_id": amaps["candidate_alias_to_id"][a], "logsource_category": "process_creation", "field": by_id[amaps["candidate_alias_to_id"][a]].field, "operator": by_id[amaps["candidate_alias_to_id"][a]].operator, "value": by_id[amaps["candidate_alias_to_id"][a]].value}
        for a in (img_a, cr_a)
    ]
    cond = f"{sels[0]['selection_id']} and {sels[1]['selection_id']}"

    # Valid alias claims + unsupported /TN /TR in detection_objective MUST return PENDING_REVIEW!
    res = reconcile_structured_required_claims(
        detection_objective="Detect schtasks.exe /Create with /TN and /TR parameters",
        required_detection_claims=[img_a, cr_a],
        contextual_notes=[],
        alias_maps=amaps,
        gsel_bundle=gb,
        selection_conditions=sels,
        condition=cond,
        logsource_category="process_creation",
    )
    assert res["status"] == "PENDING_REVIEW"


def test_syn08_control_case_and_16_case_scope():
    assert len(ALL_16_CASES) == 16
    assert CONTROL_CASES == {"syn_08_insufficient_evidence_ctrl"}
    assert len([c for c in ALL_16_CASES if c not in CONTROL_CASES]) == 15

    cdir = ROOT / "datasets/sigmagen_sied_v1/cases/syn_08_insufficient_evidence_ctrl"
    ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
    gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
    raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])
    s1 = ingest_st1_v2(ticket_id="syn_08_insufficient_evidence_ctrl", title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
    fus = fuse_v2_research(st1_out=s1, flat_results=[], max_reference_guidance=0)
    gb = build_task02_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
    assert len(gb.behavioral_hypotheses) == 0


def test_nonfatal_context_budget_check_records_blocker():
    huge_prompt = "x " * 40000
    b = _check_context_budget_nonfatal(huge_prompt, {"type": "object"})
    assert not b["budget_safe"]
    assert b["blocker"] and "CONTEXT_BUDGET_EXCEEDED" in b["blocker"]
