"""Offline Regression Tests for Task 02 KG Refinement & Attribution (Zero LLM Calls)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from backend.services.task02_kg_refinement import (
    attribute_task02_predicates,
    build_task02_candidates,
    check_analytic_compatibility_for_contexts,
    check_analytic_telemetry_compatibility,
    extract_cli_tokens_contextual,
)

ROOT = Path(__file__).resolve().parents[2]
FREEZE_ZIP = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_final_scientific_freeze/SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip"


def test_logsource_compatibility_classification():
    an_proc = {
        "name": "Analytic 0258",
        "description": "Detects schtasks.exe process creation.",
        "log_sources": [{"name": "WinEventLog:Sysmon", "channel": "EventCode=1"}],
        "metadata": {"platforms": ["Windows"]},
    }
    an_mac = {
        "name": "Analytic 0260",
        "description": "Detects launchd",
        "log_sources": [{"name": "macos:unifiedlog", "channel": "process launch"}],
        "metadata": {"platforms": ["macOS"]},
    }
    an_unk = {"name": "Analytic X", "description": "Generic note", "log_sources": [], "metadata": {}}

    c1, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="process_creation", analytic_node=an_proc)
    c2, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="dns_query", analytic_node=an_proc)
    c3, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="process_creation", analytic_node=an_mac)
    c4, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="process_creation", analytic_node=an_unk)

    assert c1 == "COMPATIBLE"
    assert c2 == "INCOMPATIBLE"
    assert c3 == "INCOMPATIBLE"
    assert c4 == "UNKNOWN"


def test_contextual_cli_extraction_excludes_prose_hyphens_and_preserves_flags():
    txt = "DNS-based behavior-chain detection for schtasks.exe /Create and certutil.exe `-decode`."
    toks = extract_cli_tokens_contextual(txt)
    assert "/Create" in toks
    assert "-decode" in toks
    assert "schtasks.exe" in toks
    assert "certutil.exe" in toks
    assert "-based" not in toks
    assert "-chain" not in toks


def test_explicit_predicate_attribution_distinguishes_flat_graph_and_both():
    obs = [{"evidence_id": "obs-1", "normalized_fields": {"Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Create"}}]
    refs = [
        {"evidence_id": "rel-flat", "record_kind": "attack_procedure", "retrieval_origin": "FLAT_SHARED_BM25_DENSE_RRF", "canonical_text": "Adversaries run schtasks.exe /Create for persistence."},
        {"evidence_id": "analytic:AN0258", "record_kind": "analytic", "retrieval_origin": "GRAPH_DISCOVERED", "canonical_text": "Detects scheduled task creation using schtasks.exe on Windows."},
    ]
    gpaths = [[{"source_id": "strategy:DET0441", "relation_type": "DETECTS", "target_id": "entity:attack_technique:T1053.005"}, {"source_id": "strategy:DET0441", "relation_type": "HAS_ANALYTIC", "target_id": "analytic:AN0258"}]]
    gb = build_task02_candidates(logsource_category="process_creation", detection_objective="Detect schtasks.exe /Create", observed_records=obs, reference_records=refs)
    attrs = attribute_task02_predicates(gsel_bundle=gb, reference_records=refs, graph_paths=gpaths)
    by_id = {a["canonical_predicate_identity"]: a for a in attrs}
    assert by_id[r"process_creation:Image:endswith:\schtasks.exe"]["attribution_class"] == "BOTH"
    assert by_id["process_creation:CommandLine:contains:/create"]["attribution_class"] == "FLAT_ONLY"
    assert all(a["llm_selection_outcome"] == "NOT_EVALUATED" for a in attrs)


def test_historical_gate5_and_task01_untouched():
    assert FREEZE_ZIP.exists()
    assert hashlib.sha256(FREEZE_ZIP.read_bytes()).hexdigest() == "cd71857ca67bd15e21cf51092f4fda51f5d5c7e8e8a9885be96b98d708b203f7"
    assert (ROOT / "docs/research_refinement/TASK01_CLOSURE_REPORT.md").exists()


def test_conflicting_event_ids_and_generic_terms_remain_unknown():
    an_conflict = {
        "name": "Analytic Conflict",
        "description": "Monitors both EventCode=1 process creation and EventCode=22 dns_query.",
        "log_sources": [{"name": "WinEventLog:Sysmon", "channel": "EventCode=1 / EventCode=22"}],
        "metadata": {"platforms": ["Windows"]},
    }
    an_generic_proc = {
        "name": "Analytic Generic Sysmon",
        "description": "Mentions sysmon and process generically without explicit event ID or category.",
        "log_sources": [{"name": "WinEventLog:Sysmon", "channel": "Generic"}],
        "metadata": {"platforms": ["Windows"]},
    }
    an_generic_dns = {
        "name": "Analytic Generic Domain",
        "description": "Mentions domain registration without DNS telemetry.",
        "log_sources": [{"name": "ThreatIntel", "channel": "Feed"}],
        "metadata": {"platforms": ["Windows"]},
    }
    c_conf_proc, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="process_creation", analytic_node=an_conflict)
    c_conf_dns, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="dns_query", analytic_node=an_conflict)
    c_gen_proc, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="process_creation", analytic_node=an_generic_proc)
    c_gen_dns, _ = check_analytic_telemetry_compatibility(obs_platform="windows", obs_logsource="dns_query", analytic_node=an_generic_dns)

    assert c_conf_proc == "UNKNOWN"
    assert c_conf_dns == "UNKNOWN"
    assert c_gen_proc == "UNKNOWN"
    assert c_gen_dns == "UNKNOWN"


def test_multi_observation_compatibility_evaluates_all_contexts():
    an_dns = {
        "name": "Analytic DNS",
        "description": "Detects suspicious EventCode=22 dns_query.",
        "log_sources": [{"name": "WinEventLog:Sysmon", "channel": "EventCode=22"}],
        "metadata": {"platforms": ["Windows"]},
    }
    c_multi, _ = check_analytic_compatibility_for_contexts(
        obs_contexts=[("windows", "process_creation"), ("windows", "dns_query")],
        analytic_node=an_dns,
    )
    c_single, _ = check_analytic_compatibility_for_contexts(
        obs_contexts=[("windows", "process_creation")],
        analytic_node=an_dns,
    )
    assert c_multi == "COMPATIBLE"
    assert c_single == "INCOMPATIBLE"


def test_gsel_v2_contract_parity_missing_objective_and_pending_review():
    obs = [{"evidence_id": "obs-1", "normalized_fields": {"Image": r"C:\Windows\System32\certutil.exe", "CommandLine": "certutil.exe -decode payload.b64 out.exe"}}]
    refs = [
        {"evidence_id": "rel-flat", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "Adversaries use certutil.exe to decode downloaded payloads for execution."},
    ]
    missing_obj = build_task02_candidates(logsource_category="process_creation", detection_objective="   ", observed_records=obs, reference_records=refs)
    assert not missing_obj.behavioral_hypotheses
    assert missing_obj.rejected_candidates == [{"reason": "MISSING_DETECTION_OBJECTIVE"}]

    pending_bundle = build_task02_candidates(logsource_category="process_creation", detection_objective="Detect certutil decoding", observed_records=obs, reference_records=refs)
    assert any(h.field == "Image" and h.verification_status == "ELIGIBLE" for h in pending_bundle.behavioral_hypotheses)
    assert any(u.field == "CommandLine" and u.value == "-decode" and u.verification_status == "PENDING_REVIEW" and u.support_strength == "UNVERIFIED_BEHAVIORAL_HYPOTHESIS" for u in pending_bundle.unverified_semantic_hypotheses)
