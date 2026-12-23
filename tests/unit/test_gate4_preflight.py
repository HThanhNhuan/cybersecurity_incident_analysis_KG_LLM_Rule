"""Offline Preflight Tests for Gate 4 Three-Case Live Experiment (Zero New LLM Calls)."""

from __future__ import annotations

import json
from pathlib import Path

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle
from scripts.run_gate4_live_experiment import (
    PersistentDispatchLedger,
    _EvalEvent,
    build_alias_maps,
    build_gate4_response_schema,
    process_arm_downstream_gate4,
    validate_and_resolve_gate4_decision,
)

ROOT = Path(__file__).resolve().parents[2]
G4_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate4_three_case_live"
PUB05_V3 = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live_v3/live_run/GATE3_V3_LIVE_RESULTS.json"


def test_gate4_ledger_enforces_max_4_requests_no_retries(tmp_path: Path):
    lp = tmp_path / "GATE4_DISPATCH_LEDGER.jsonl"
    ledger = PersistentDispatchLedger(lp, max_requests=4)
    for k in ("syn_01_certutil_decode__M2", "syn_01_certutil_decode__M3", "syn_06_dns_dga_beacon__M2", "syn_06_dns_dga_beacon__M3"):
        ledger.reserve(slot_key=k, request_sha256="h")
        ledger.finalize(slot_key=k, status="COMPLETED")
    import pytest
    with pytest.raises(RuntimeError, match="automatic retry is forbidden"):
        ledger.reserve(slot_key="syn_01_certutil_decode__M2", request_sha256="h")
    with pytest.raises(RuntimeError, match="Dispatch budget exhausted"):
        ledger.reserve(slot_key="extra__M2", request_sha256="h")


def test_syn06_empty_registry_enforces_abstention_only_contract(tmp_path: Path):
    schema = build_gate4_response_schema([], ["G01"])
    assert schema["properties"]["predicate_groups"]["maxItems"] == 0
    assert schema["properties"]["abstain"] == {"type": "boolean", "const": True}

    amap = {"candidate_alias_to_id": {}, "candidate_id_to_alias": {}, "graph_alias_to_item": {"G01": {"evidence_id": "strategy:DET001", "record_kind": "detection_strategy"}}}
    ticket = {"case_id": "syn_06_dns_dga_beacon", "title": "DNS DGA", "description": "Detect DGA DNS queries.", "platform": "windows", "logsource_category": "dns_query"}
    fus = {"observed_facts": [], "reference_guidance": []}
    gb = build_gsel_v2_behavioral_bundle(logsource_category="dns_query", detection_objective=ticket["description"], observed_records=[], reference_records=[])

    # Non-abstaining on empty registry must be rejected
    bad_payload = json.dumps({
        "incident_analysis_summary": "DGA DNS.",
        "detection_objective": "Detect DNS QueryName DGA.",
        "predicate_groups": [],
        "reference_knowledge_utilization": "None.",
        "graph_evidence_used": False,
        "graph_evidence_aliases": [],
        "graph_evidence_utilization": "NONE",
        "rationale": "None.",
        "limitations_or_abstention": "None.",
        "abstain": False,
    })
    r_bad = validate_and_resolve_gate4_decision(content_str=bad_payload, alias_maps=amap)
    assert r_bad["ok"] is False and r_bad["failure_category"] == "EMPTY_REGISTRY_REQUIRES_ABSTENTION"

    # Valid abstention on empty registry
    ok_abstain = json.dumps({
        "incident_analysis_summary": "High-entropy DGA DNS query observed.",
        "detection_objective": "Detect DNS QueryName DGA queries.",
        "predicate_groups": [],
        "reference_knowledge_utilization": "No literal QueryName corroboration in reference guidance.",
        "graph_evidence_used": True,
        "graph_evidence_aliases": ["G01"],
        "graph_evidence_utilization": "Reviewed G01 but no predicate candidates could be grounded.",
        "rationale": "Empty candidate registry; abstaining.",
        "limitations_or_abstention": "Abstaining due to zero admissible candidates.",
        "abstain": True,
    })
    r_ok = process_arm_downstream_gate4(
        case_id="syn_06_dns_dga_beacon", arm="M3", ticket=ticket, fus=fus, gb=gb, alias_maps=amap,
        content_str=ok_abstain, eval_evs=[], gt_events={}, out_dir=tmp_path,
    )
    assert r_ok["status"] == "EMPTY_REGISTRY_ABSTENTION"
    assert r_ok["llm_cited_graph_evidence_ids"] == ["strategy:DET001"]


def test_syn01_and_syn06_frozen_dry_run_contexts_and_pub05_reuse():
    assert PUB05_V3.exists()
    pub05_data = json.loads(PUB05_V3.read_text(encoding="utf-8"))
    assert pub05_data["M2"]["status"] == "SUCCEEDED" and pub05_data["M3"]["status"] == "SUCCEEDED"

    manifest = json.loads((G4_DIR / "GATE4_CONFIGURATION_MANIFEST.json").read_text(encoding="utf-8"))
    assert len(manifest["slots_summary"]) == 4
    for slot_key, info in manifest["slots_summary"].items():
        prompt = (G4_DIR / f"GATE4_{slot_key}_PROMPT.txt").read_text(encoding="utf-8")
        schema = json.loads((G4_DIR / f"GATE4_{slot_key}_SCHEMA.json").read_text(encoding="utf-8"))
        for forbidden in ("SYN01_EVAL_", "SYN06_EVAL_", "UNSEEN_POSITIVE_VARIANT", "ground_truth_label", "GATE2"):
            assert forbidden not in prompt
        assert info["token_estimate"]["budget_safe"] is True
        if info["case_id"] == "syn_06_dns_dga_beacon":
            assert info["abstention_only_enforced"] is True
            assert schema["properties"]["abstain"] == {"type": "boolean", "const": True}
        else:
            assert info["candidate_records"] > 0
            assert info["abstention_only_enforced"] is False
