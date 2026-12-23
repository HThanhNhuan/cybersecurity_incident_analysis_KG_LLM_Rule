"""Offline Regression Tests for Task 03 Integrated Pipeline & Preflight (Zero LLM Calls)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from backend.services.shared_retrieval_v2 import fuse_v2_research
from backend.services.task02_kg_refinement import build_task02_candidates, check_analytic_telemetry_compatibility
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.run_task03_experiment import (
    BENIGN_EVENTS_PATH,
    GATE5_FREEZE_SHA256,
    GATE5_FREEZE_ZIP,
    build_alias_maps,
    build_task03_response_schema,
    replay_task03_rule,
    validate_and_resolve_task03_decision,
    verify_and_compile_task03_decision,
)

ROOT = Path(__file__).resolve().parents[2]


def test_eventcode_1_does_not_collide_with_eventcode_11_or_12():
    an_file = {
        "name": "Analytic File Create",
        "description": "Monitors file creation events.",
        "log_sources": [{"name": "WinEventLog:Sysmon", "channel": "EventCode=11"}],
        "metadata": {"platforms": ["Windows"]},
    }
    an_reg = {
        "name": "Analytic Registry",
        "description": "Monitors registry key creation.",
        "log_sources": [{"name": "WinEventLog:Sysmon", "channel": "EventCode=12"}],
        "metadata": {"platforms": ["Windows"]},
    }
    c_file_on_proc, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="process_creation", analytic_node=an_file)
    c_file_on_file, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="file_event", analytic_node=an_file)
    c_reg_on_proc, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="process_creation", analytic_node=an_reg)
    c_reg_on_reg, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="registry_event", analytic_node=an_reg)

    assert c_file_on_proc == "UNKNOWN"
    assert c_file_on_file == "COMPATIBLE"
    assert c_reg_on_proc == "UNKNOWN"
    assert c_reg_on_reg == "COMPATIBLE"


def test_empty_registry_enforces_abstention_and_fails_closed():
    schema = build_task03_response_schema([], [])
    assert schema["properties"]["abstain"] == {"type": "boolean", "const": True}
    assert schema["properties"]["predicate_groups"]["maxItems"] == 0
    assert schema["properties"]["required_detection_claims"]["maxItems"] == 0

    bad_payload = json.dumps({
        "incident_analysis_summary": "DNS query observed",
        "detection_objective": "Detect DNS DGA",
        "required_detection_claims": [],
        "contextual_notes": [],
        "predicate_groups": [["C01"]],
        "reference_knowledge_utilization": "None",
        "graph_evidence_used": False,
        "graph_evidence_aliases": [],
        "graph_evidence_utilization": "None",
        "rationale": "Attempted without candidates",
        "limitations_or_abstention": "None",
        "abstain": False,
    })
    res = validate_and_resolve_task03_decision(
        content_str=bad_payload,
        alias_maps={"candidate_alias_to_id": {}, "candidate_id_to_alias": {}, "graph_alias_to_item": {}},
    )
    assert not res["ok"]
    assert res["failure_category"] == "EMPTY_REGISTRY_REQUIRES_ABSTENTION"


def test_integrated_pipeline_compiles_valid_claims_and_blocks_unsupported_claims():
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

    valid_decision = json.dumps({
        "incident_analysis_summary": "Scheduled task creation via schtasks.exe /Create",
        "detection_objective": "Detect process creation of schtasks.exe with /Create",
        "required_detection_claims": ["schtasks.exe execution", "/Create flag in CommandLine"],
        "contextual_notes": ["Tasks may also specify /TN and /TR parameters"],
        "predicate_groups": [[img_alias, create_alias]],
        "reference_knowledge_utilization": "Used procedure reference",
        "graph_evidence_used": False,
        "graph_evidence_aliases": [],
        "graph_evidence_utilization": "No graph evidence",
        "rationale": "Selects executable and /Create flag",
        "limitations_or_abstention": "May match benign scheduled task creation",
        "abstain": False,
    })
    ok_res = verify_and_compile_task03_decision(ticket=ticket, s1_out=s1, fus=fus, gb=gb, alias_maps=amaps, decision_content_str=valid_decision)
    assert ok_res["compilation_status"] == "COMPILED"
    assert ok_res["pysigma_status"] == "VALID"
    assert ok_res["objective_screening_status"] != "PENDING_REVIEW"

    replay = replay_task03_rule(case_id="pub_05_splunk_schtasks", spec_dict=ok_res["final_spec_dict"], include_benign_robustness=True)
    assert replay["benign_robustness_metrics"] is not None
    # Hard negatives t03_ben_pub05_02 and t03_ben_pub05_04 both use schtasks.exe /Create!
    assert replay["benign_robustness_metrics"]["confusion_matrix"]["fp"] == 2
    assert replay["benign_robustness_metrics"]["confusion_matrix"]["tn"] == 2

    unsupported_decision = json.dumps({
        "incident_analysis_summary": "Scheduled task creation via schtasks.exe /Create /TN",
        "detection_objective": "Detect process creation of schtasks.exe with /Create and /TN",
        "required_detection_claims": ["schtasks.exe execution", "/Create flag", "/TN parameter"],
        "contextual_notes": [],
        "predicate_groups": [[img_alias, create_alias]],
        "reference_knowledge_utilization": "Used procedure reference",
        "graph_evidence_used": False,
        "graph_evidence_aliases": [],
        "graph_evidence_utilization": "No graph evidence",
        "rationale": "Claims /TN without selecting /TN",
        "limitations_or_abstention": "None",
        "abstain": False,
    })
    blocked_res = verify_and_compile_task03_decision(ticket=ticket, s1_out=s1, fus=fus, gb=gb, alias_maps=amaps, decision_content_str=unsupported_decision)
    assert blocked_res["objective_screening_status"] == "PENDING_REVIEW"
    assert blocked_res["compilation_status"] == "NOT_RUN"
    assert blocked_res["sigma_yaml"] is None


def test_benign_robustness_file_and_frozen_baselines_intact():
    assert BENIGN_EVENTS_PATH.exists()
    rows = [json.loads(l) for l in BENIGN_EVENTS_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(rows) == 10
    assert all(r["ground_truth_label"] == "benign" and r.get("provenance") and r.get("annotation_rationale") for r in rows)
    ids = {r["benchmark_event_id"] for r in rows}
    assert {"t03_ben_pub05_04", "t03_ben_syn01_04"}.issubset(ids)
    assert hashlib.sha256(GATE5_FREEZE_ZIP.read_bytes()).hexdigest() == GATE5_FREEZE_SHA256


def test_prompt_fairness_and_abstention_narrative_audit():
    from scripts.run_task03_experiment import build_task03_user_prompt
    cdir = ROOT / "datasets/sigmagen_sied_v1/cases/syn_06_dns_dga_beacon"
    ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
    gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
    raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])
    s1 = ingest_st1_v2(ticket_id="syn_06_dns_dga_beacon", title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
    fus = fuse_v2_research(st1_out=s1, flat_results=[], max_reference_guidance=0)
    gb = build_task02_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
    amaps = build_alias_maps(gb, fus)
    prompt_str = build_task03_user_prompt(ticket=ticket, s1_out=s1, fus=fus, gb=gb, alias_maps=amaps)
    assert "experiment_config" not in prompt_str

    abstain_payload = json.dumps({
        "incident_analysis_summary": "Observed DNS queries without supported DGA candidates",
        "detection_objective": "Abstain due to empty candidate registry",
        "required_detection_claims": [],
        "contextual_notes": ["DNS entropy/length heuristics are not supported in Sigma predicates"],
        "predicate_groups": [],
        "reference_knowledge_utilization": "No admissible candidates",
        "graph_evidence_used": False,
        "graph_evidence_aliases": [],
        "graph_evidence_utilization": "None",
        "rationale": "Empty candidate registry",
        "limitations_or_abstention": "Abstaining as required",
        "abstain": True,
    })
    res = verify_and_compile_task03_decision(ticket=ticket, s1_out=s1, fus=fus, gb=gb, alias_maps=amaps, decision_content_str=abstain_payload)
    assert res["overall_status"] == "ABSTAINED"
    assert res["narrative_audit_status"] == "AUDITED"
