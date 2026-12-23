"""Unit tests for Task 03H-A P11 claim normalization, P12 feedback, and frozen integrity."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from backend.detection_spec.gsel_v2 import BehavioralHypothesisCandidate, GselV2GroundingBundle
from backend.services.task03h_recovery import (
    build_task03h_verification_feedback,
    evaluate_task03h_downstream,
    normalize_structured_claim_value,
    reconcile_task03h_claims,
)
from scripts.run_task03_experiment import validate_and_resolve_task03_decision
from scripts.run_task03g_improved_benchmark import MANIFEST_PATH, _cache_response_path, build_all_48_task03g_cells

ROOT = Path(r"c:\CT502H\thesis-cti")
RUN_DIR = ROOT / "docs/research_refinement/task03g_runs/50acdc2519d2"
FROZEN_MANIFEST_SHA256 = "50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50"


def _make_bundle_and_sels(two_branches: bool = False):
    h1 = BehavioralHypothesisCandidate(
        candidate_id="beh_1",
        logsource_category="process_creation",
        field="Image",
        operator="endswith",
        value="\\WMIC.exe",
        observed_source_ref="obs-1",
        observed_source_span="Image=WMIC.exe",
        reference_knowledge_id="ref-1",
        support_strength="DIRECT_MATCH",
        semantic_justification="WMIC.exe process creation",
        scope_and_limitations="Observed process name only",
        verification_requirements=[],
    )
    h2 = BehavioralHypothesisCandidate(
        candidate_id="beh_2",
        logsource_category="process_creation",
        field="CommandLine",
        operator="contains",
        value="Shadowcopy Delete",
        observed_source_ref="obs-1",
        observed_source_span="CommandLine=wmic.exe Shadowcopy Delete",
        reference_knowledge_id="ref-1",
        support_strength="DIRECT_MATCH",
        semantic_justification="Shadowcopy deletion command",
        scope_and_limitations="Command line substring",
        verification_requirements=[],
    )
    h3 = BehavioralHypothesisCandidate(
        candidate_id="beh_3",
        logsource_category="process_creation",
        field="Image",
        operator="endswith",
        value="\\WMIC.exe",
        observed_source_ref="obs-2",
        observed_source_span="Image=WMIC.exe",
        reference_knowledge_id="ref-1",
        support_strength="DIRECT_MATCH",
        semantic_justification="WMIC.exe process creation",
        scope_and_limitations="Observed process name only",
        verification_requirements=[],
    )
    bundle = GselV2GroundingBundle(
        logsource_category="process_creation",
        observed_facts=[
            {"evidence_id": "obs-1", "normalized_fields": {"Image": "C:\\Windows\\System32\\wbem\\WMIC.exe", "CommandLine": "wmic.exe Shadowcopy Delete"}},
            {"evidence_id": "obs-2", "normalized_fields": {"Image": "C:\\Windows\\System32\\wbem\\WMIC.exe", "CommandLine": "wmic.exe process call create"}},
        ],
        reference_guidance=[{"evidence_id": "ref-1", "record_kind": "attack_procedure"}],
        behavioral_hypotheses=[h1, h2, h3] if two_branches else [h1, h2],
    )
    sels = [
        {"selection_id": "beh_1", "field": "Image", "operator": "endswith", "value": "\\WMIC.exe", "evidence_ids": ["obs-1", "ref-1"]},
        {"selection_id": "beh_2", "field": "CommandLine", "operator": "contains", "value": "Shadowcopy Delete", "evidence_ids": ["obs-1", "ref-1"]},
    ]
    if two_branches:
        sels.append({"selection_id": "beh_3", "field": "Image", "operator": "endswith", "value": "\\WMIC.exe", "evidence_ids": ["obs-2", "ref-1"]})
    return bundle, sels


def test_p11_claim_value_normalization_preserves_literal_quotes_and_rejects_mismatches():
    assert normalize_structured_claim_value("'Shadowcopy Delete'") == ("Shadowcopy Delete", True)
    assert normalize_structured_claim_value('"/d"') == ("/d", True)
    assert normalize_structured_claim_value("'\\\\WMIC.exe'") == ("\\WMIC.exe", True)
    assert normalize_structured_claim_value("foo'bar") == ("foo'bar", False)

    bundle, sels = _make_bundle_and_sels(two_branches=False)
    # Outer quotes match selected values -> CONSISTENT
    res_ok = reconcile_task03h_claims(
        detection_objective="Detect WMIC.exe Shadowcopy Delete.",
        required_detection_claims=["CommandLine contains 'Shadowcopy Delete'", "Image endswith '\\\\WMIC.exe'"],
        contextual_notes=[],
        alias_maps={},
        gsel_bundle=bundle,
        selection_conditions=sels,
        condition="beh_1 and beh_2",
        logsource_category="process_creation",
    )
    assert res_ok["status"] == "CONSISTENT"
    assert len(res_ok["normalization_events"]) == 2

    # Genuinely different value -> PENDING_REVIEW
    res_diff = reconcile_task03h_claims(
        detection_objective="Detect WMIC.exe Shadowcopy Create.",
        required_detection_claims=["CommandLine contains 'Shadowcopy Create'"],
        contextual_notes=[],
        alias_maps={},
        gsel_bundle=bundle,
        selection_conditions=sels,
        condition="beh_1 and beh_2",
        logsource_category="process_creation",
    )
    assert res_diff["status"] == "PENDING_REVIEW"

    # Missing coverage in second DNF branch -> PENDING_REVIEW
    bundle_2, sels_2 = _make_bundle_and_sels(two_branches=True)
    res_partial = reconcile_task03h_claims(
        detection_objective="Detect WMIC.exe Shadowcopy Delete.",
        required_detection_claims=["CommandLine contains 'Shadowcopy Delete'"],
        contextual_notes=[],
        alias_maps={},
        gsel_bundle=bundle_2,
        selection_conditions=sels_2,
        condition="(beh_1 and beh_2) or beh_3",
        logsource_category="process_creation",
    )
    assert res_partial["status"] == "PENDING_REVIEW"


def test_real_saved_syn05_m3_recovers_and_syn07_m3_feedback_and_frozen_integrity():
    assert hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest() == FROZEN_MANIFEST_SHA256
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    m_by_key = {f"{m['case_id']}__{m['config']}": m for m in manifest["cells"]}

    cells = build_all_48_task03g_cells()
    by_key = {f"{c['case_id']}__{c['config']}": c for c in cells}

    # SYN05 M3 recovers via P11 normalization on actual saved response
    k5 = "syn_05_wmic_shadowcopy_delete__M3"
    c5, mc5 = by_key[k5], m_by_key[k5]
    r5 = json.loads(_cache_response_path(RUN_DIR / "responses", mc5["request_payload_sha256"], mc5["alias_map_sha256"], FROZEN_MANIFEST_SHA256).read_text(encoding="utf-8"))
    res5 = evaluate_task03h_downstream(
        ticket=c5["ticket"],
        fus=c5["fus"],
        gsel_bundle=c5["gb"],
        alias_maps=c5["alias_maps"],
        decision_content_str=r5["content"],
        validate_and_resolve_fn=validate_and_resolve_task03_decision,
        attrs=c5["attrs"],
    )
    assert res5["overall_status"] == "SUCCEEDED"
    assert len(res5["normalization_events"]) >= 1

    # SYN07 M3 produces revision_eligible=True feedback with compatible grounded options
    k7 = "syn_07_startup_folder_drop__M3"
    c7 = by_key[k7]
    ck7 = json.loads((RUN_DIR / "checkpoints" / f"{k7}.json").read_text(encoding="utf-8"))
    fb7 = build_task03h_verification_feedback(
        case_id=c7["case_id"],
        config=c7["config"],
        ticket=c7["ticket"],
        gsel_bundle=c7["gb"],
        alias_maps=c7["alias_maps"],
        feasibility=c7["feas"],
        downstream_result=ck7["result"],
    )
    assert fb7["revision_eligible"] is True
    assert len(fb7["invalid_branches"]) >= 1
    assert all(opt["observation_id"] in {b["relevant_observation_id"] for b in fb7["invalid_branches"]} for opt in fb7["compatible_grounded_options"])

    # PUB04 M3 is ineligible for revision
    k4 = "pub_04_otrf_psh_httplistener__M3"
    c4 = by_key[k4]
    ck4 = json.loads((RUN_DIR / "checkpoints" / f"{k4}.json").read_text(encoding="utf-8"))
    fb4 = build_task03h_verification_feedback(
        case_id=c4["case_id"],
        config=c4["config"],
        ticket=c4["ticket"],
        gsel_bundle=c4["gb"],
        alias_maps=c4["alias_maps"],
        feasibility=c4["feas"],
        downstream_result=ck4["result"],
    )
    assert fb4["revision_eligible"] is False
