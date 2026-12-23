"""Offline Regression Tests for Gate 3 V3 Structured Decision Contract (Zero LLM Calls)."""

from __future__ import annotations

import json
from pathlib import Path

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle
from scripts.run_gate3_pub05_live_pair_v3 import (
    Gate3V3LLMDecision,
    _EvalEvent,
    build_alias_maps,
    build_gate3_v3_response_schema,
    process_arm_downstream_v3,
    validate_and_resolve_v3_decision,
)


def _multi_obs_fixture():
    ticket = {
        "case_id": "pub_05_splunk_schtasks",
        "title": "Schtasks Persistence",
        "description": "Observed schtasks.exe /Create configuring scheduled task persistence.",
        "platform": "windows",
        "logsource_category": "process_creation",
    }
    obs = [
        {
            "evidence_id": "obs-pub05_gen_01",
            "logsource_category": "process_creation",
            "normalized_fields": {
                "Image": r"C:\Windows\System32\schtasks.exe",
                "CommandLine": r'"C:\Windows\System32\schtasks.exe" /Create /F /TN "Disk Diag"',
            },
        },
        {
            "evidence_id": "obs-pub05_gen_02",
            "logsource_category": "process_creation",
            "normalized_fields": {
                "Image": r"C:\Windows\System32\schtasks.exe",
                "CommandLine": r'"C:\Windows\System32\schtasks.exe" /Create /SC MINUTE',
            },
        },
    ]
    refs = [
        {
            "evidence_id": "rel-1",
            "record_kind": "attack_procedure",
            "retrieval_origin": "FLAT_SHARED_BM25_DENSE_RRF",
            "canonical_text": "Lucifer used schtasks.exe /Create to persist scheduled tasks.",
        },
        {
            "evidence_id": "strategy:DET0441",
            "record_kind": "detection_strategy",
            "retrieval_origin": "GRAPH_DISCOVERED",
            "canonical_text": "Detection of Suspicious Scheduled Task Creation on Windows via schtasks.exe.",
        },
    ]
    fus = {"observed_facts": obs, "reference_guidance": refs}
    gb = build_gsel_v2_behavioral_bundle(
        logsource_category="process_creation",
        detection_objective=ticket["description"],
        observed_records=obs,
        reference_records=refs,
    )
    amap = build_alias_maps(gb, [], fus)
    return ticket, fus, gb, amap


def _base_decision(**overrides):
    d = {
        "incident_analysis_summary": "Observed schtasks.exe /Create execution.",
        "detection_objective": "Detect Windows process creation where Image ends with schtasks.exe and CommandLine contains /create.",
        "predicate_groups": [["C01", "C02"]],
        "reference_knowledge_utilization": "Used rel-1.",
        "graph_evidence_used": False,
        "graph_evidence_aliases": [],
        "graph_evidence_utilization": "NONE",
        "rationale": "Grounded in observed schtasks.exe /Create and rel-1.",
        "limitations_or_abstention": "Requires held-out validation.",
        "abstain": False,
    }
    d.update(overrides)
    return json.dumps(d)


def test_schema_requires_all_10_fields_and_enum_constraints():
    schema = build_gate3_v3_response_schema(["C01", "C02"], ["G01"])
    assert len(schema["properties"]) == 10
    assert set(schema["required"]) == set(schema["properties"].keys())
    assert schema["properties"]["predicate_groups"]["items"]["items"]["enum"] == ["C01", "C02"]
    assert schema["properties"]["graph_evidence_aliases"]["items"]["enum"] == ["G01"]


def test_rejects_missing_fields_unknown_aliases_empty_selection_and_invalid_graph_citations():
    _, _, _, amap = _multi_obs_fixture()

    # 1. Missing field
    raw_missing = json.loads(_base_decision())
    del raw_missing["abstain"]
    r_miss = validate_and_resolve_v3_decision(content_str=json.dumps(raw_missing), alias_maps=amap)
    assert r_miss["ok"] is False and r_miss["failure_category"] == "MISSING_REQUIRED_FIELDS"

    # 2. Unknown alias
    r_unk = validate_and_resolve_v3_decision(content_str=_base_decision(predicate_groups=[["C01", "C99"]]), alias_maps=amap)
    assert r_unk["ok"] is False and r_unk["failure_category"] == "UNKNOWN_CANDIDATE_ALIASES"

    # 3. Empty non-abstaining selection
    r_emp = validate_and_resolve_v3_decision(content_str=_base_decision(predicate_groups=[], abstain=False), alias_maps=amap)
    assert r_emp["ok"] is False and r_emp["failure_category"] == "EMPTY_OR_MALFORMED_PREDICATE_GROUPS"

    # 4. Invalid graph citations
    r_g1 = validate_and_resolve_v3_decision(content_str=_base_decision(graph_evidence_used=True, graph_evidence_aliases=["G99"]), alias_maps=amap)
    assert r_g1["ok"] is False and r_g1["failure_category"] == "INVALID_GRAPH_CITATIONS"
    r_g2 = validate_and_resolve_v3_decision(content_str=_base_decision(graph_evidence_used=False, graph_evidence_aliases=["G01"]), alias_maps=amap)
    assert r_g2["ok"] is False and r_g2["failure_category"] == "INVALID_GRAPH_CITATIONS"


def test_dnf_semantics_provenance_reconstruction_c0_gates_and_full_downstream(tmp_path: Path):
    ticket, fus, gb, amap = _multi_obs_fixture()
    by_obs = {}
    for alias, cid in amap["candidate_alias_to_id"].items():
        h = next(x for x in gb.behavioral_hypotheses if x.candidate_id == cid)
        by_obs.setdefault(h.observed_source_ref, []).append((alias, h))

    obs1_img = next(a for a, h in by_obs["obs-pub05_gen_01"] if h.field == "Image")
    obs1_cmd = next(a for a, h in by_obs["obs-pub05_gen_01"] if h.field == "CommandLine")
    obs2_img = next(a for a, h in by_obs["obs-pub05_gen_02"] if h.field == "Image")
    obs2_cmd = next(a for a, h in by_obs["obs-pub05_gen_02"] if h.field == "CommandLine")

    eval_evs = [
        _EvalEvent("ev1", "ATTACK", "pub_05_splunk_schtasks", {"logsource_category": "process_creation", "platform": "windows", "Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Create /TN X"}),
        _EvalEvent("ev2", "BENIGN", "pub_05_splunk_schtasks", {"logsource_category": "process_creation", "platform": "windows", "Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Query"}),
    ]

    # 1. Valid multi-group DNF with graph citation -> full pipeline succeeds and reconstructs provenance
    ok_res = process_arm_downstream_v3(
        arm="M3",
        ticket=ticket,
        fus=fus,
        gb=gb,
        alias_maps=amap,
        content_str=_base_decision(
            predicate_groups=[[obs1_img, obs1_cmd], [obs2_img, obs2_cmd]],
            graph_evidence_used=True,
            graph_evidence_aliases=["G01"],
            graph_evidence_utilization="Used G01 strategy:DET0441.",
        ),
        eval_evs=eval_evs,
        out_dir=tmp_path,
    )
    assert ok_res["status"] == "SUCCEEDED"
    assert ok_res["validator_status"] == "VERIFIED"
    assert ok_res["pysigma_valid"] is True
    assert " or " in ok_res["deterministic_resolution"]["serialized_condition"]
    assert "obs-pub05_gen_01" in ok_res["deterministic_resolution"]["reconstructed_evidence_ids"]
    assert ok_res["deterministic_resolution"]["llm_cited_graph_evidence_ids"] == ["strategy:DET0441"]
    assert ok_res["diagnostic_replay"]["confusion_matrix"] == {"tp": 1, "fp": 0, "tn": 1, "fn": 0}

    # 2. Cross-observation conjunction rejected by C0 V2
    cross_res = process_arm_downstream_v3(
        arm="M3",
        ticket=ticket,
        fus=fus,
        gb=gb,
        alias_maps=amap,
        content_str=_base_decision(predicate_groups=[[obs1_img, obs2_cmd]]),
        eval_evs=eval_evs,
        out_dir=tmp_path,
    )
    assert cross_res["status"] == "C0_V2_REJECTED"
    assert cross_res["c0_v2"]["c0_violations"][0]["code"] == "CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED"

    # 3. Objective PENDING_REVIEW remains blocked by C0 V2
    pend_res = process_arm_downstream_v3(
        arm="M3",
        ticket=ticket,
        fus=fus,
        gb=gb,
        alias_maps=amap,
        content_str=_base_decision(
            predicate_groups=[[obs1_img, obs1_cmd]],
            detection_objective="Detect adversary persistence via Windows Task Scheduler (T1053.005).",
        ),
        eval_evs=eval_evs,
        out_dir=tmp_path,
    )
    assert pend_res["status"] == "C0_V2_REJECTED"
    assert pend_res["c0_v2"]["objective_compatibility_status"] == "PENDING_REVIEW"
