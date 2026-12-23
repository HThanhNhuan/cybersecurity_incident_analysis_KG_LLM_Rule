"""Comprehensive 20-Item Acceptance Matrix & Real PUB05 Upstream Context Tests for Gate 3 V3."""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle, materialize_gsel_v2_candidates
from backend.detection_spec.typed_predicate_grounding_c0_v2 import verify_gsel_v2_spec_with_c0_v2
from scripts.run_gate3_pub05_live_pair_v3 import (
    SYSTEM_PROMPT,
    _EvalEvent,
    build_alias_maps,
    build_gate3_v3_response_schema,
    enforce_context_budget,
    process_arm_downstream_v3,
    validate_and_resolve_v3_decision,
)

ROOT = Path(__file__).resolve().parents[2]
V3_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live_v3"
V1_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live/live_run"
V2_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live_v2/live_run"


def _fixture_bundle():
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
    eval_evs = [
        _EvalEvent("ev1", "ATTACK", "pub_05_splunk_schtasks", {"logsource_category": "process_creation", "platform": "windows", "Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Create /TN X"}),
        _EvalEvent("ev2", "BENIGN", "pub_05_splunk_schtasks", {"logsource_category": "process_creation", "platform": "windows", "Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Query"}),
    ]
    return ticket, fus, gb, amap, eval_evs


def _decision(**kw):
    d = {
        "incident_analysis_summary": "Observed schtasks.exe /Create.",
        "detection_objective": "Detect Windows process creation where Image ends with schtasks.exe and CommandLine contains /create.",
        "predicate_groups": [["C01", "C02"]],
        "reference_knowledge_utilization": "Used rel-1.",
        "graph_evidence_used": False,
        "graph_evidence_aliases": [],
        "graph_evidence_utilization": "NONE",
        "rationale": "Grounded in observed telemetry and rel-1.",
        "limitations_or_abstention": "Requires held-out validation.",
        "abstain": False,
    }
    d.update(kw)
    return json.dumps(d)


def test_matrix_1_to_8_and_15_16_structured_contract(tmp_path: Path):
    ticket, fus, gb, amap, eval_evs = _fixture_bundle()
    by_obs = {}
    for alias, cid in amap["candidate_alias_to_id"].items():
        h = next(x for x in gb.behavioral_hypotheses if x.candidate_id == cid)
        by_obs.setdefault(h.observed_source_ref, []).append((alias, h))
    o1_img = next(a for a, h in by_obs["obs-pub05_gen_01"] if h.field == "Image")
    o1_cmd = next(a for a, h in by_obs["obs-pub05_gen_01"] if h.field == "CommandLine")
    o2_img = next(a for a, h in by_obs["obs-pub05_gen_02"] if h.field == "Image")
    o2_cmd = next(a for a, h in by_obs["obs-pub05_gen_02"] if h.field == "CommandLine")

    # 1. Valid single-observation decision (+ 17 Validator, 18 Sigma/pySigma, 19 Replay)
    r1 = process_arm_downstream_v3(arm="M2", ticket=ticket, fus=fus, gb=gb, alias_maps=amap, content_str=_decision(predicate_groups=[[o1_img, o1_cmd]]), eval_evs=eval_evs, out_dir=tmp_path)
    assert r1["status"] == "SUCCEEDED" and r1["validator_status"] == "VERIFIED" and r1["pysigma_valid"] is True
    assert r1["diagnostic_replay"]["confusion_matrix"] == {"tp": 1, "fp": 0, "tn": 1, "fn": 0}

    # 2. Valid multi-observation DNF decision
    r2 = process_arm_downstream_v3(arm="M3", ticket=ticket, fus=fus, gb=gb, alias_maps=amap, content_str=_decision(predicate_groups=[[o1_img, o1_cmd], [o2_img, o2_cmd]]), eval_evs=eval_evs, out_dir=tmp_path)
    assert r2["status"] == "SUCCEEDED" and " or " in r2["deterministic_resolution"]["serialized_condition"]

    # 3. Explicit insufficient-evidence abstention
    r3 = process_arm_downstream_v3(arm="M2", ticket=ticket, fus=fus, gb=gb, alias_maps=amap, content_str=_decision(predicate_groups=[], abstain=True, limitations_or_abstention="Insufficient evidence."), eval_evs=eval_evs, out_dir=tmp_path)
    assert r3["status"] == "LLM_ABSTAINED"

    # 4. Missing required output fields
    raw4 = json.loads(_decision())
    del raw4["abstain"]
    r4 = validate_and_resolve_v3_decision(content_str=json.dumps(raw4), alias_maps=amap)
    assert r4["failure_category"] == "MISSING_REQUIRED_FIELDS"

    # 5. Unknown/fabricated candidate aliases
    r5 = validate_and_resolve_v3_decision(content_str=_decision(predicate_groups=[[o1_img, "C99"]]), alias_maps=amap)
    assert r5["failure_category"] == "UNKNOWN_CANDIDATE_ALIASES"

    # 6. Unknown/fabricated graph aliases
    r6 = validate_and_resolve_v3_decision(content_str=_decision(graph_evidence_used=True, graph_evidence_aliases=["G99"]), alias_maps=amap)
    assert r6["failure_category"] == "INVALID_GRAPH_CITATIONS"

    # 7. Empty groups without abstention
    r7 = validate_and_resolve_v3_decision(content_str=_decision(predicate_groups=[[]], abstain=False), alias_maps=amap)
    assert r7["failure_category"] == "EMPTY_OR_MALFORMED_PREDICATE_GROUPS"

    # 8. Duplicate aliases within group
    r8 = validate_and_resolve_v3_decision(content_str=_decision(predicate_groups=[[o1_img, o1_img]]), alias_maps=amap)
    assert r8["failure_category"] == "DUPLICATE_ALIAS_IN_GROUP"

    # 15. Context budget overflow
    with pytest.raises(RuntimeError, match="Context budget exceeded"):
        enforce_context_budget(SYSTEM_PROMPT, "tok " * 10000, build_gate3_v3_response_schema(["C01"], []), num_ctx=16384, num_predict=8192)

    # 16. Downstream exception handling & result persistence
    r16 = process_arm_downstream_v3(arm="M2", ticket=ticket, fus=fus, gb=gb, alias_maps=amap, content_str="not-json", eval_evs=eval_evs, out_dir=tmp_path)
    assert r16["status"] == "INVALID_JSON"


def test_matrix_9_to_14_and_20_c0_gates_and_historical_integrity(tmp_path: Path):
    ticket, fus, gb, amap, eval_evs = _fixture_bundle()
    by_obs = {}
    for alias, cid in amap["candidate_alias_to_id"].items():
        h = next(x for x in gb.behavioral_hypotheses if x.candidate_id == cid)
        by_obs.setdefault(h.observed_source_ref, []).append((alias, h))
    o1_img = next(a for a, h in by_obs["obs-pub05_gen_01"] if h.field == "Image")
    o1_cmd = next(a for a, h in by_obs["obs-pub05_gen_01"] if h.field == "CommandLine")
    o2_cmd = next(a for a, h in by_obs["obs-pub05_gen_02"] if h.field == "CommandLine")

    # 9. Cross-observation conjunction
    r9 = process_arm_downstream_v3(arm="M2", ticket=ticket, fus=fus, gb=gb, alias_maps=amap, content_str=_decision(predicate_groups=[[o1_img, o2_cmd]]), eval_evs=eval_evs, out_dir=tmp_path)
    assert r9["status"] == "C0_V2_REJECTED" and r9["c0_v2"]["c0_violations"][0]["code"] == "CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED"

    # 10. Unsupported field/operator/value
    b_unsup = build_gsel_v2_behavioral_bundle(logsource_category="process_creation", detection_objective="Test", observed_records=[{"evidence_id": "obs-1", "normalized_fields": {"UnsupportedField": "x"}}], reference_records=fus["reference_guidance"])
    assert len(b_unsup.behavioral_hypotheses) == 0

    # 11. Overbroad executable-only selection
    r11 = process_arm_downstream_v3(arm="M2", ticket=ticket, fus=fus, gb=gb, alias_maps=amap, content_str=_decision(predicate_groups=[[o1_img]]), eval_evs=eval_evs, out_dir=tmp_path)
    assert r11["status"] == "C0_V2_REJECTED" and r11["c0_v2"]["c0_violations"][0]["code"] == "EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED"

    # 12. Pending or incompatible detection objective
    r12 = process_arm_downstream_v3(arm="M2", ticket=ticket, fus=fus, gb=gb, alias_maps=amap, content_str=_decision(predicate_groups=[[o1_img, o1_cmd]], detection_objective="Detect T1053.005 persistence"), eval_evs=eval_evs, out_dir=tmp_path)
    assert r12["status"] == "C0_V2_REJECTED" and r12["c0_v2"]["objective_compatibility_status"] == "PENDING_REVIEW"

    # 13. Candidate/provenance tampering & 14. Incorrect Boolean group materialization
    mat = materialize_gsel_v2_candidates(ticket_id="pub_05_splunk_schtasks", evidence_bundle_id="b", title="T", detection_objective=ticket["description"], logsource_category="process_creation", selected_candidate_ids=[amap["candidate_alias_to_id"][o1_img], amap["candidate_alias_to_id"][o1_cmd]], condition=f"{amap['candidate_alias_to_id'][o1_img]} and {amap['candidate_alias_to_id'][o1_cmd]}", gsel_bundle=gb)
    tam = json.loads(json.dumps(mat["spec_dict"]))
    tam["selection_conditions"][0]["value"] = r"\powershell.exe"
    assert verify_gsel_v2_spec_with_c0_v2(ticket=ticket, spec_dict=tam, gsel_bundle=gb)["c0_violations"][0]["code"] == "CANDIDATE_TAMPERING_DETECTED"
    bad_bool = json.loads(json.dumps(mat["spec_dict"]))
    bad_bool["condition"] = f"{amap['candidate_alias_to_id'][o1_img]} and unknown_id"
    assert verify_gsel_v2_spec_with_c0_v2(ticket=ticket, spec_dict=bad_bool, gsel_bundle=gb)["c0_violations"][0]["code"] == "UNKNOWN_CONDITION_IDENTIFIER"

    # 20. Historical V1/V2 artifact integrity preserved
    assert (V1_DIR / "GATE3_DISPATCH_LEDGER.jsonl").exists()
    assert (V2_DIR / "GATE3_V2_DISPATCH_LEDGER.jsonl").exists()


def test_section_c_actual_pub05_m2_m3_frozen_contexts_no_leakage():
    for arm in ("M2", "M3"):
        prompt_txt = (V3_DIR / f"GATE3_V3_{arm}_PROMPT.txt").read_text(encoding="utf-8")
        amap = json.loads((V3_DIR / f"GATE3_V3_{arm}_ALIAS_MAP.json").read_text(encoding="utf-8"))
        schema = json.loads((V3_DIR / f"GATE3_V3_{arm}_SCHEMA.json").read_text(encoding="utf-8"))

        # No evaluation leakage or deterministic answer embedded
        for forbidden in ("PUB05_EVAL_", "UNSEEN_POSITIVE_VARIANT", "ground_truth_label", "SoundIentifier", "GATE2"):
            assert forbidden not in prompt_txt

        # Alias completeness & dynamic schema enum compatibility
        c_aliases = list(amap["candidate_alias_to_id"].keys())
        assert len(c_aliases) >= 30
        assert schema["properties"]["predicate_groups"]["items"]["items"]["enum"] == c_aliases
        if arm == "M3":
            g_aliases = list(amap["graph_alias_to_item"].keys())
            assert g_aliases == ["G01"]
            assert schema["properties"]["graph_evidence_aliases"]["items"]["enum"] == g_aliases
        else:
            assert schema["properties"]["graph_evidence_aliases"]["maxItems"] == 0
