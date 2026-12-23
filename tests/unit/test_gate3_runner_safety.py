"""Offline Preflight Safety Tests for Gate 3 Live Runner (Zero LLM Calls)."""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle
from scripts.run_gate3_pub05_live_pair import (
    Gate3LLMSelectionOutput,
    PersistentDispatchLedger,
    _EvalEvent,
    enforce_context_budget,
    extract_supporting_span,
    process_arm_downstream,
    validate_llm_selection_consistency,
    verify_ollama_model_digest,
)


def test_persistent_dispatch_ledger_blocks_retries_and_excess_requests(tmp_path: Path):
    ledger_p = tmp_path / "GATE3_DISPATCH_LEDGER.jsonl"
    ledger = PersistentDispatchLedger(ledger_p, max_requests=2)
    ledger.reserve(arm="M2", request_sha256="abc")
    ledger.finalize(arm="M2", status="FAILED_UNCERTAIN", detail="timeout")

    # Re-instantiating across process restart must still block M2 retry
    ledger_restarted = PersistentDispatchLedger(ledger_p, max_requests=2)
    with pytest.raises(RuntimeError, match="automatic retry is forbidden"):
        ledger_restarted.reserve(arm="M2", request_sha256="abc")

    ledger_restarted.reserve(arm="M3", request_sha256="def")
    ledger_restarted.finalize(arm="M3", status="COMPLETED")

    with pytest.raises(RuntimeError, match="budget exhausted"):
        ledger_restarted.reserve(arm="M4", request_sha256="ghi")


def test_context_budget_enforcement_with_safety_margin():
    info = enforce_context_budget("sys", "user prompt", {"type": "object"}, num_ctx=16384, num_predict=8192)
    assert info["budget_safe"] is True
    assert "uncertainty_note" in info

    huge_prompt = "token " * 10000
    with pytest.raises(RuntimeError, match="Context budget exceeded"):
        enforce_context_budget("sys", huge_prompt, {"type": "object"}, num_ctx=16384, num_predict=8192)


def test_supporting_span_extraction_centers_on_hit_not_blind_prefix():
    prefix = "A" * 400
    suffix = " threat actors executed schtasks.exe /Create /SC MINUTE for persistence."
    span = extract_supporting_span(prefix + suffix, ["schtasks.exe"], max_chars=200)
    assert "schtasks.exe" in span
    assert "/Create" in span


def test_selection_consistency_checks_reject_inconsistencies_without_repair():
    out = Gate3LLMSelectionOutput(
        incident_analysis_summary="Summary",
        detection_objective="Detect schtasks.exe /Create",
        selected_candidate_ids=["c1", "c2"],
        boolean_condition="c1 and c_unknown",
        supporting_evidence_ids=["obs-1", "bad-ev"],
        reference_knowledge_utilization="Used ref",
        graph_evidence_utilization="None",
        rationale="Rationale",
        limitations_or_abstention="None",
        abstain=False,
    )
    errs = validate_llm_selection_consistency(
        llm_out=out,
        admitted_candidate_ids={"c1", "c2"},
        admitted_evidence_ids={"obs-1", "ref-1"},
    )
    assert any("CONDITION_IDENTIFIER_MISMATCH" in e for e in errs)
    assert any("UNKNOWN_SUPPORTING_EVIDENCE_IDS" in e for e in errs)


def test_downstream_serialization_and_reconciled_bundle_id(tmp_path: Path):
    ticket = {
        "case_id": "pub_05_splunk_schtasks",
        "title": "Schtasks Persistence",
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
        "evidence_id": "rel-1",
        "record_kind": "attack_procedure",
        "retrieval_origin": "FLAT_SHARED_BM25_DENSE_RRF",
        "canonical_text": "Adversaries used schtasks.exe /Create to configure scheduled task persistence.",
    }]
    fus = {"observed_facts": obs, "reference_guidance": refs}
    gb = build_gsel_v2_behavioral_bundle(
        logsource_category="process_creation",
        detection_objective=ticket["description"],
        observed_records=obs,
        reference_records=refs,
    )
    cids = [h.candidate_id for h in gb.behavioral_hypotheses]
    llm_json = Gate3LLMSelectionOutput(
        incident_analysis_summary="Schtasks creation observed.",
        detection_objective=ticket["description"],
        selected_candidate_ids=cids,
        boolean_condition=" and ".join(cids),
        supporting_evidence_ids=["obs-pub05_gen_01", "rel-1"],
        reference_knowledge_utilization="Used rel-1",
        graph_evidence_utilization="NOT_APPLICABLE_M2",
        rationale="Grounded in obs-pub05_gen_01 and rel-1.",
        limitations_or_abstention="Needs held-out validation.",
        abstain=False,
    ).model_dump_json()

    eval_evs = [
        _EvalEvent("ev1", "ATTACK", "pub_05_splunk_schtasks", {"logsource_category": "process_creation", "platform": "windows", "Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Create /TN X"}),
        _EvalEvent("ev2", "BENIGN", "pub_05_splunk_schtasks", {"logsource_category": "process_creation", "platform": "windows", "Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Query"}),
    ]
    res = process_arm_downstream(arm="M2", ticket=ticket, fus=fus, gb=gb, content_str=llm_json, eval_evs=eval_evs, out_dir=tmp_path)
    assert res["status"] == "SUCCEEDED"
    assert res["validator_status"] == "VERIFIED"
    assert res["materialization"]["spec_dict"]["evidence_bundle_id"] == "gate3-pub_05_splunk_schtasks-M2"
    assert res["pysigma_valid"] is True
    assert res["diagnostic_replay"]["confusion_matrix"] == {"tp": 1, "fp": 0, "tn": 1, "fn": 0}


def test_verify_installed_ollama_digest():
    actual = verify_ollama_model_digest(
        tags_endpoint="http://127.0.0.1:11434/api/tags",
        model="gpt-oss:20b",
        pinned_digest="f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe",
    )
    assert actual.startswith("f38aa0c53da5")
