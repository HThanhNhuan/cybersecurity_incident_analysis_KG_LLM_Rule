"""Offline Regression Tests for Gate 3 V2 LLM Output Contract (Zero LLM Calls)."""

from __future__ import annotations

import json
from pathlib import Path

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle
from scripts.run_gate3_pub05_live_pair_v2 import (
    Gate3V2LLMSelectionOutput,
    _EvalEvent,
    process_arm_downstream_v2,
    validate_v2_llm_output,
)

ROOT = Path(__file__).resolve().parents[2]
ORIG_LIVE = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live/live_run"


def _pub05_fixture():
    ticket = {
        "case_id": "pub_05_splunk_schtasks",
        "title": "Schtasks Persistence Creation Variants",
        "description": "Observed schtasks.exe /Create configuring scheduled task persistence.",
        "platform": "windows",
        "logsource_category": "process_creation",
    }
    obs = [{
        "evidence_id": "obs-pub05_gen_01",
        "logsource_category": "process_creation",
        "normalized_fields": {
            "Image": r"C:\Windows\System32\schtasks.exe",
            "CommandLine": r'"C:\Windows\System32\schtasks.exe" /Create /F /TN "Disk Diag"',
        },
    }]
    refs = [{
        "evidence_id": "relationship--5d972f64-4c81-43ce-ba08-2c791bd78287",
        "record_kind": "attack_procedure",
        "retrieval_origin": "FLAT_SHARED_BM25_DENSE_RRF",
        "canonical_text": "Lucifer established persistence by creating a scheduled task using schtasks.exe /Create.",
    }]
    fus = {"observed_facts": obs, "reference_guidance": refs}
    gb = build_gsel_v2_behavioral_bundle(
        logsource_category="process_creation",
        detection_objective=ticket["description"],
        observed_records=obs,
        reference_records=refs,
    )
    return ticket, fus, gb


def test_schema_requires_all_10_fields():
    schema = Gate3V2LLMSelectionOutput.model_json_schema()
    assert len(schema["properties"]) == 10
    assert set(schema["required"]) == set(schema["properties"].keys())


def test_captured_v1_m2_missing_supporting_evidence_ids_detected():
    raw_m2 = json.loads((ORIG_LIVE / "M2_raw_response.json").read_text(encoding="utf-8"))
    content_str = raw_m2["raw_response"]["message"]["content"]
    _, fus, gb = _pub05_fixture()
    res = validate_v2_llm_output(
        content_str=content_str,
        candidates_by_id={h.candidate_id: h for h in gb.behavioral_hypotheses},
        admitted_evidence_ids={"obs-pub05_gen_01", "relationship--5d972f64-4c81-43ce-ba08-2c791bd78287"},
    )
    assert res["ok"] is False
    assert res["failure_category"] == "MISSING_REQUIRED_FIELDS"
    assert "supporting_evidence_ids" in res["missing_fields"]


def test_captured_v1_m3_missing_selections_condition_and_citations_detected():
    raw_m3 = json.loads((ORIG_LIVE / "M3_raw_response.json").read_text(encoding="utf-8"))
    content_str = raw_m3["raw_response"]["message"]["content"]
    _, fus, gb = _pub05_fixture()
    res = validate_v2_llm_output(
        content_str=content_str,
        candidates_by_id={h.candidate_id: h for h in gb.behavioral_hypotheses},
        admitted_evidence_ids={"obs-pub05_gen_01", "relationship--5d972f64-4c81-43ce-ba08-2c791bd78287"},
    )
    assert res["ok"] is False
    assert res["failure_category"] == "MISSING_REQUIRED_FIELDS"
    assert set(res["missing_fields"]) == {"selected_candidate_ids", "boolean_condition", "supporting_evidence_ids"}


def test_valid_v2_fixture_succeeds_and_high_level_objective_remains_blocked(tmp_path: Path):
    ticket, fus, gb = _pub05_fixture()
    cids = [h.candidate_id for h in gb.behavioral_hypotheses]
    eval_evs = [
        _EvalEvent("ev1", "ATTACK", "pub_05_splunk_schtasks", {"logsource_category": "process_creation", "platform": "windows", "Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Create /TN X"}),
        _EvalEvent("ev2", "BENIGN", "pub_05_splunk_schtasks", {"logsource_category": "process_creation", "platform": "windows", "Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Query"}),
    ]

    # 1. Valid operational detection objective succeeds end-to-end
    valid_payload = Gate3V2LLMSelectionOutput(
        incident_analysis_summary="Process creation of schtasks.exe with /Create.",
        detection_objective="Detect Windows process creation where Image ends with schtasks.exe and CommandLine contains /create.",
        selected_candidate_ids=cids,
        boolean_condition=" and ".join(cids),
        supporting_evidence_ids=["obs-pub05_gen_01", "relationship--5d972f64-4c81-43ce-ba08-2c791bd78287"],
        reference_knowledge_utilization="Cited relationship--5d972f64-4c81-43ce-ba08-2c791bd78287.",
        graph_evidence_utilization="NONE_GRAPH_FREE_ARM",
        rationale="Grounded in obs-pub05_gen_01 and relationship--5d972f64-4c81-43ce-ba08-2c791bd78287.",
        limitations_or_abstention="Requires held-out validation; effectiveness is not guaranteed.",
        abstain=False,
    ).model_dump_json()
    ok_res = process_arm_downstream_v2(arm="M2", ticket=ticket, fus=fus, gb=gb, content_str=valid_payload, eval_evs=eval_evs, out_dir=tmp_path)
    assert ok_res["status"] == "SUCCEEDED"
    assert ok_res["validator_status"] == "VERIFIED"
    assert ok_res["pysigma_valid"] is True
    assert ok_res["diagnostic_replay"]["confusion_matrix"] == {"tp": 1, "fp": 0, "tn": 1, "fn": 0}

    # 2. High-level ATT&CK-only objective without field/indicator overlap remains blocked by C0 V2
    high_level_payload = Gate3V2LLMSelectionOutput(
        incident_analysis_summary="Process creation of schtasks.exe with /Create.",
        detection_objective="Detect adversary persistence via Windows Task Scheduler (T1053.005).",
        selected_candidate_ids=cids,
        boolean_condition=" and ".join(cids),
        supporting_evidence_ids=["obs-pub05_gen_01", "relationship--5d972f64-4c81-43ce-ba08-2c791bd78287"],
        reference_knowledge_utilization="Cited relationship--5d972f64-4c81-43ce-ba08-2c791bd78287.",
        graph_evidence_utilization="NONE_GRAPH_FREE_ARM",
        rationale="Grounded in obs-pub05_gen_01.",
        limitations_or_abstention="High-level objective test.",
        abstain=False,
    ).model_dump_json()
    blk_res = process_arm_downstream_v2(arm="M2", ticket=ticket, fus=fus, gb=gb, content_str=high_level_payload, eval_evs=eval_evs, out_dir=tmp_path)
    assert blk_res["status"] == "C0_V2_REJECTED"
    assert blk_res["c0_v2"]["objective_compatibility_status"] == "PENDING_REVIEW"
