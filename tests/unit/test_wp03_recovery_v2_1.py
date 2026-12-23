"""AW09 WP03 Recovery V2.1 — Mandatory Regression & Real Runner Integration Tests (Zero Live Inference)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import (
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
)
from backend.detection_spec.recovery_v2 import (
    canonicalize_recovery_v2_aliases,
    compute_token_budget_v21,
    enrich_context_for_recovery_v2,
    run_recovery_v2_reprocess,
)
from backend.detection_spec.telemetry_evidence_adapter_v21 import load_controlled_telemetry_observations
from backend.detection_spec.typed_predicate_grounding import _extract_ticket_fps
from backend.detection_spec.typed_predicate_grounding_r1 import TypedPredicateGroundingServiceR1
from scripts.run_wp03_local_campaign import run_local_campaign

ROOT = Path(__file__).resolve().parents[2]
V21_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/recovery_v2_1"
PILOT_MANIFEST_PATH = V21_DIR / "WP03_LOCAL_RECOVERY_PILOT_V2_1_MANIFEST.json"
PILOT_PENDING_PATH = V21_DIR / "WP03_LOCAL_RECOVERY_PILOT_V2_1_AUTHORIZATION_PENDING.json"
PINNED_DIGEST = "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe"


def _ticket(tid: str = "TKT-V21-001", desc: str = "powershell.exe -enc TESTDATA") -> Dict[str, Any]:
    return {"ticket_id": tid, "title": "Controlled PowerShell", "description": desc, "platform": "Windows"}


def _ground(ticket: Dict[str, Any], recs: List[Dict[str, Any]], *, enable_graph_arm: bool = False) -> Dict[str, Any]:
    tid, fps, _, _ = _extract_ticket_fps(ticket)
    return TypedPredicateGroundingServiceR1().ground_typed_detection_support(
        ticket,
        {
            "source_ticket_identity": {"ticket_id": tid},
            "source_text_fingerprints": fps,
            "kg_projection": "enabled" if enable_graph_arm else "disabled",
            "selected_records": recs,
        },
        enable_graph_arm=enable_graph_arm,
    )


def test_a1_false_complete_readiness_prevented():
    """Even with non-empty required_log_sources & required_fields, status is NOT COMPLETE without admitted atomic predicates."""
    t = _ticket(desc="Generic prose without atomic predicates")
    ev = {
        "evidence_id": "ev-prose-1",
        "source": "mitre_attack",
        "source_record_id": "m-1",
        "evidence_role": "reference_knowledge",
        "evidence_type": "detection",
        "origin": "FLAT_ONLY",
        "canonical_text": "Detected through Sysmon logs.",
        "raw_value": "Detected through Sysmon logs.",
        "provenance": {"source": "mitre_attack"},
    }
    gr = _ground(t, [ev])
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id=t["ticket_id"], title=t["title"], description=t["description"], source="test"),
        evidence_items=[ContextEvidenceItem(evidence_id="ev-prose-1", evidence_role="reference_knowledge", evidence_type="detection", source="mitre_attack", normalized_value=ev["canonical_text"], raw_value=ev["raw_value"], candidate_origin="FLAT")],
        detection_context={"required_log_sources": ["process_creation"], "required_fields": ["CommandLine"]},
    )
    v21 = enrich_context_for_recovery_v2(ctx, grounding_result=gr)
    gc = v21.detection_context["grounding_completeness"]
    assert gc["status"] != "COMPLETE"
    assert gc["predicate_supported"] is False
    assert gc["incident_applicable"] is False
    assert "NO_ADMITTED_OBSERVED_ATOMIC_PREDICATES" in gc["missing_data_reasons"]


def test_a2_kg_only_telemetry_record_cannot_alter_shared_base_telemetry():
    t = _ticket()
    base_ev = {
        "evidence_id": "ev-base-1",
        "source": "mitre_attack",
        "source_record_id": "m-base",
        "evidence_role": "reference_knowledge",
        "evidence_type": "detection",
        "origin": "FLAT_ONLY",
        "canonical_text": "Detected through Sysmon logs.",
        "raw_value": "Detected through Sysmon logs.",
        "provenance": {"source": "mitre_attack"},
    }
    kg_tel_ev = {
        "evidence_id": "ev-kg-tel",
        "source": "mitre_attack",
        "source_record_id": "m-kg",
        "evidence_role": "reference_knowledge",
        "evidence_type": "detection",
        "origin": "FLAT_ONLY",
        "canonical_text": "Detected through Windows Security logs and powershell logsource.",
        "raw_value": "Detected through Windows Security logs and powershell logsource.",
        "provenance": {"source": "mitre_attack"},
    }
    gr_m2 = _ground(t, [base_ev])
    gr_m3 = _ground(t, [base_ev, kg_tel_ev])

    base_item = ContextEvidenceItem(evidence_id="ev-base-1", evidence_role="reference_knowledge", evidence_type="detection", source="mitre_attack", normalized_value=base_ev["canonical_text"], raw_value=base_ev["raw_value"], candidate_origin="FLAT")
    kg_item = ContextEvidenceItem(evidence_id="ev-kg-tel", evidence_role="reference_knowledge", evidence_type="detection", source="mitre_attack", normalized_value=kg_tel_ev["canonical_text"], raw_value=kg_tel_ev["raw_value"], candidate_origin="GRAPH_DISCOVERED")

    ctx_m2 = DetectionGenerationContext(ticket=ContextTicketSummary(ticket_id=t["ticket_id"], title=t["title"], description=t["description"], source="test"), evidence_items=[base_item], detection_context={})
    ctx_m3 = DetectionGenerationContext(ticket=ContextTicketSummary(ticket_id=t["ticket_id"], title=t["title"], description=t["description"], source="test"), evidence_items=[base_item, kg_item], detection_context={})

    v21_m2 = enrich_context_for_recovery_v2(ctx_m2, grounding_result=gr_m2)
    v21_m3 = enrich_context_for_recovery_v2(ctx_m3, grounding_result=gr_m3, base_evidence_items=[base_item])

    assert v21_m2.detection_context["compatible_services"] == v21_m3.detection_context["compatible_services"] == ["sysmon"]
    assert "powershell" not in v21_m3.detection_context["compatible_services"]
    assert len(v21_m3.detection_context.get("m3_kg_telemetry_records") or []) >= 1


def test_a3_ambiguous_aliases_removed_and_no_global_fallback():
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id="T1", title="T", description="D", source="test"),
        evidence_items=[],
        detection_context={"required_log_sources": ["process_creation"], "category_allowed_fields": {"process_creation": ["Image", "CommandLine"]}},
    )
    spec = DetectionSpecification(
        ticket_id="T1",
        evidence_bundle_id="b1",
        title="Ambiguous",
        detection_objective="Test ambiguous alias",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=[]),
        selection_conditions=[
            DetectionSelection(selection_id="sel_1", field="process_name", operator=SelectionOperator.CONTAINS, value="pwsh", evidence_ids=[]),
        ],
        condition="sel_1",
        rationale="r",
    )
    new_spec, applied, _ = canonicalize_recovery_v2_aliases(spec, ctx)
    assert new_spec.selection_conditions[0].field == "process_name"
    assert not applied

    # Unsupported category must not fall back to global SIGMA_SCHEMA_FIELDS
    spec_dns = spec.model_copy(deep=True)
    spec_dns.log_source.category = "dns"
    spec_dns.selection_conditions[0].field = "query_name"
    new_dns, applied_dns, rej_dns = canonicalize_recovery_v2_aliases(spec_dns, ctx)
    assert new_dns.log_source.category == "dns"
    assert new_dns.selection_conditions[0].field == "query_name"
    assert any(r["reason"] == "CATEGORY_NOT_SUPPORTED_BY_INCIDENT_CONTEXT" for r in rej_dns)


def test_a4_partial_essential_predicate_removal_rolled_back():
    t = _ticket()
    obs = load_controlled_telemetry_observations(ROOT / "datasets/app44d_splunk_parity/controlled_events.jsonl", case_id="case_01_powershell_encoded", event_uids=["SGD212_001"])
    gr = _ground(t, obs)
    ctx = enrich_context_for_recovery_v2(
        DetectionGenerationContext(
            ticket=ContextTicketSummary(ticket_id=t["ticket_id"], title=t["title"], description=t["description"], source="test"),
            evidence_items=[ContextEvidenceItem(evidence_id=obs[0]["evidence_id"], evidence_role="observation", evidence_type="indicator", source=obs[0]["source"], normalized_value=obs[0]["canonical_text"], raw_value=obs[0]["raw_value"], candidate_origin="FLAT")],
            detection_context={"required_log_sources": ["process_creation"], "required_fields": ["EventID", "Image", "CommandLine"]},
        ),
        grounding_result=gr,
    )
    spec = DetectionSpecification(
        ticket_id=t["ticket_id"],
        evidence_bundle_id="b1",
        title="Partial Deletion Guard",
        detection_objective="Guard two selections",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=[obs[0]["evidence_id"]]),
        required_fields=["CommandLine"],
        selection_conditions=[
            DetectionSelection(selection_id="sel_1", field="CommandLine", operator=SelectionOperator.EQUALS, value="powershell.exe -enc TESTDATA", evidence_ids=[obs[0]["evidence_id"]]),
            DetectionSelection(selection_id="sel_2", field="UnknownField", operator=SelectionOperator.EQUALS, value="x", evidence_ids=[obs[0]["evidence_id"]]),
        ],
        condition="sel_1 and sel_2",
        rationale="Two selections",
        evidence_ids=[obs[0]["evidence_id"]],
    )
    res = run_recovery_v2_reprocess(ticket=t, spec=spec, context=ctx, grounding_result=gr)
    assert len(res["revised_spec"]["selection_conditions"]) == 2
    assert len(res["rolled_back_repairs"]) >= 1
    assert res["status"] == "VERIFICATION_REJECTED"


def test_a5_and_a6_attack_hydration_and_missing_vs_abstention():
    t = _ticket()
    ev = {
        "evidence_id": "ev-att-only",
        "source": "mitre_attack",
        "source_record_id": "m-att",
        "evidence_role": "reference_knowledge",
        "evidence_type": "attack_mapping",
        "origin": "FLAT_ONLY",
        "canonical_text": "Mapping for T1059.001 PowerShell.",
        "raw_value": "Mapping for T1059.001 PowerShell.",
        "provenance": {"source": "mitre_attack"},
    }
    gr = _ground(t, [ev])
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id=t["ticket_id"], title=t["title"], description=t["description"], source="test"),
        evidence_items=[ContextEvidenceItem(evidence_id="ev-att-only", evidence_role="reference_knowledge", evidence_type="attack_mapping", source="mitre_attack", normalized_value=ev["canonical_text"], raw_value=ev["raw_value"], candidate_origin="FLAT")],
        detection_context={"attack_techniques": ["T1059.001", "T9999"]},
    )
    v21 = enrich_context_for_recovery_v2(ctx, grounding_result=gr)
    hydrated_ids = [a["attack_id"] for a in v21.grounded_attacks]
    assert hydrated_ids == ["T1059.001"]  # T9999 not in evidence -> never hydrated

    res_missing = run_recovery_v2_reprocess(ticket=t, spec=None, context=v21, grounding_result=gr)
    assert res_missing["status"] == "MISSING_OR_MALFORMED_DRAFT"

    abstain_spec = DetectionSpecification(
        ticket_id=t["ticket_id"],
        evidence_bundle_id="b-abs",
        title="Abstained",
        detection_objective="No telemetry",
        log_source=DetectionLogSource(category=None, product=None, source_evidence_ids=[]),
        selection_conditions=[],
        condition="selection",
        rationale="Abstained",
        limitations=["INSUFFICIENT_TELEMETRY"],
    )
    res_abs = run_recovery_v2_reprocess(ticket=t, spec=abstain_spec, context=v21, grounding_result=gr)
    assert res_abs["status"] == "MODEL_ABSTENTION"


def test_b_telemetry_adapter_strips_evaluation_labels():
    obs = load_controlled_telemetry_observations(
        ROOT / "datasets/app44d_splunk_parity/controlled_events.jsonl",
        case_id="case_01_powershell_encoded",
        event_uids=["SGD212_001"],
    )
    assert len(obs) == 1
    rec = obs[0]
    assert rec["provenance"]["evaluation_labels_stripped"] is True
    assert "test_category" not in json.dumps(rec)
    assert "POSITIVE" not in json.dumps(rec)
    assert "both_match" not in json.dumps(rec)


def test_c_and_d_real_runner_v21_route_and_token_budget(tmp_path: Path):
    """Execute actual run_local_campaign V2.1 route with mocked Ollama HTTP only -> real C0 + Validator + Compiler + pySigma."""
    man = json.loads(PILOT_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PILOT_PENDING_PATH.read_text(encoding="utf-8"))
    pos_req = json.loads((ROOT / man["requests"][0]["source_request_artifact_path"]).read_text(encoding="utf-8"))
    ev_id = pos_req["context_json"]["evidence_items"][0]["evidence_id"]

    # Check token budget gate
    assert man["requests"][0]["token_budget"]["budget_safe"] is True
    assert man["requests"][0]["generation_eligibility"] == "GENERATION_ELIGIBLE"
    assert man["requests"][2]["generation_eligibility"] == "EXPECTED_SAFE_ABSTENTION"

    auth = {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": [man["requests"][0]["local_request_id"], man["requests"][1]["local_request_id"]],
        "total_authorized_cap": 2,
        "authorization_timestamp": "2026-12-06T00:00:00Z",
    }

    valid_pos_draft = json.dumps({
        "title": "Encoded PowerShell Execution (Controlled Lab)",
        "detection_objective": "Detect powershell.exe -enc TESTDATA process creation",
        "attack_techniques": [],
        "log_source": {"category": "process_creation", "product": "windows", "source_evidence_ids": [ev_id]},
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {"selection_id": "sel_1", "field": "image", "operator": "equals", "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "evidence_ids": [ev_id], "rationale": "PowerShell binary"},
            {"selection_id": "sel_2", "field": "command_line", "operator": "equals", "value": "powershell.exe -enc TESTDATA", "evidence_ids": [ev_id], "rationale": "Encoded command"},
        ],
        "filters": [],
        "condition": "sel_1 and sel_2",
        "rationale": "Grounded in controlled Sysmon observation",
        "evidence_ids": [],  # T6 recomputes union
        "model_confidence": 0.9,
        "limitations": ["SYNTHETIC_CONTROLLED"],
    })

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            return httpx.Response(200, json={
                "model": "gpt-oss:20b",
                "done": True,
                "done_reason": "stop",
                "prompt_eval_count": 3000,
                "eval_count": 350,
                "total_duration": 1_000_000_000,
                "message": {"role": "assistant", "content": valid_pos_draft},
            })
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_handler))
    out_dir = tmp_path / "out_v21"
    state_dir = tmp_path / "state_v21"
    res = run_local_campaign(
        PILOT_MANIFEST_PATH,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        http_client=cli,
    )
    assert res["dispatched_this_session"] == 1
    fo = json.loads((out_dir / man["requests"][0]["local_request_id"] / "final_outcome.json").read_text(encoding="utf-8"))
    assert fo["status"] == "VERIFIED_AND_COMPILED"
    assert fo["compiler_invoked"] is True
    assert fo["replay_effectiveness"] == "NOT_EVALUATED"
    vr = fo["verification_result"]
    for req_key in ("pre_revision", "attempted_repairs", "rejected_repairs", "rolled_back_repairs", "repairs", "revised_spec", "post_revision", "pysigma_validation"):
        assert req_key in vr, f"Missing {req_key}"
    assert vr["pysigma_validation"]["passed"] is True
    assert vr["pysigma_validation"]["core_validator_status"] in ("PASS", "PASSED", "VALID")


def test_c2_m3_context_reconstruction_preserves_graph_and_both_arms_run(tmp_path: Path):
    """Both M2 and M3 (with graph_context) run cleanly through real run_local_campaign V2.1 route."""
    from backend.detection_spec.recovery_v2 import reconstruct_generation_context

    man = json.loads(PILOT_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PILOT_PENDING_PATH.read_text(encoding="utf-8"))
    m3_req = json.loads((ROOT / man["requests"][1]["source_request_artifact_path"]).read_text(encoding="utf-8"))
    reconstructed = reconstruct_generation_context(m3_req["context_json"])
    assert len(reconstructed.graph_context) == 1
    assert reconstructed.graph_context[0].relation_type == "DETECTS"
    assert reconstructed.graph_context[0].target_node_id == "T1059.001"

    pos_req = json.loads((ROOT / man["requests"][0]["source_request_artifact_path"]).read_text(encoding="utf-8"))
    ev_id = pos_req["context_json"]["evidence_items"][0]["evidence_id"]
    auth = {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": [man["requests"][0]["local_request_id"], man["requests"][1]["local_request_id"]],
        "total_authorized_cap": 2,
        "authorization_timestamp": "2026-12-06T00:00:00Z",
    }
    valid_draft = json.dumps({
        "title": "Encoded PowerShell Execution",
        "detection_objective": "Detect powershell.exe -enc TESTDATA",
        "attack_techniques": [],
        "log_source": {"category": "process_creation", "product": "windows", "source_evidence_ids": [ev_id]},
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {"selection_id": "sel_1", "field": "Image", "operator": "equals", "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "evidence_ids": [ev_id]},
            {"selection_id": "sel_2", "field": "CommandLine", "operator": "equals", "value": "powershell.exe -enc TESTDATA", "evidence_ids": [ev_id]},
        ],
        "filters": [],
        "condition": "sel_1 and sel_2",
        "rationale": "Grounded",
        "evidence_ids": [ev_id],
        "model_confidence": 0.9,
        "limitations": [],
    })

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            return httpx.Response(200, json={"model": "gpt-oss:20b", "done": True, "done_reason": "stop", "prompt_eval_count": 3000, "eval_count": 300, "total_duration": 1_000_000_000, "message": {"role": "assistant", "content": valid_draft}})
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_handler))
    out_dir = tmp_path / "out_both"
    res = run_local_campaign(
        PILOT_MANIFEST_PATH,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state_both",
        allow_isolated_test_state=True,
        http_client=cli,
    )
    assert res["dispatched_this_session"] == 2
    for lid in (man["requests"][0]["local_request_id"], man["requests"][1]["local_request_id"]):
        fo = json.loads((out_dir / lid / "final_outcome.json").read_text(encoding="utf-8"))
        assert fo["status"] == "VERIFIED_AND_COMPILED"


def test_c3_captured_m3_offline_recovery_and_abstention_no_keyerror(tmp_path: Path):
    """Verify captured M3 offline recovery artifact and MODEL_ABSTENTION / MISSING_OR_MALFORMED_DRAFT without KeyError."""
    from backend.detection_spec.recovery_v2 import reconstruct_generation_context

    rec_path = V21_DIR / "pilot_v2_1/offline_recovery/PILOTV21-POS-01-M3/m3_offline_recovery_outcome.json"
    rec = json.loads(rec_path.read_text(encoding="utf-8"))
    assert rec["ledger_raw_capture_verified"] is True
    assert rec["context_graph_relations_preserved"] == 1
    assert rec["recovery_outcome"]["status"] == "VERIFICATION_REJECTED"
    assert rec["recovery_outcome"]["post_revision"]["spec_validator_status"] == "VERIFIED"

    # Also test MODEL_ABSTENTION and MISSING_OR_MALFORMED_DRAFT through run_local_campaign V2.1 route (no KeyError on revised_spec)
    man = json.loads(PILOT_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PILOT_PENDING_PATH.read_text(encoding="utf-8"))
    auth = {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": [man["requests"][0]["local_request_id"], man["requests"][1]["local_request_id"]],
        "total_authorized_cap": 2,
        "authorization_timestamp": "2026-12-06T00:00:00Z",
    }
    abstain_json = json.dumps({
        "title": "Abstained",
        "detection_objective": "Abstained",
        "attack_techniques": [],
        "log_source": {"category": None, "product": None, "source_evidence_ids": []},
        "required_fields": [],
        "selection_conditions": [],
        "filters": [],
        "condition": "selection",
        "rationale": "Abstained",
        "evidence_ids": [],
        "model_confidence": 0.1,
        "limitations": ["INSUFFICIENT_TELEMETRY"],
    })
    responses = iter([abstain_json, "{malformed-json"])

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            return httpx.Response(200, json={"model": "gpt-oss:20b", "done": True, "done_reason": "stop", "prompt_eval_count": 3000, "eval_count": 100, "total_duration": 1_000_000_000, "message": {"role": "assistant", "content": next(responses)}})
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_handler))
    out_dir = tmp_path / "out_abs"
    run_local_campaign(
        PILOT_MANIFEST_PATH,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state_abs",
        allow_isolated_test_state=True,
        http_client=cli,
    )
    fo0 = json.loads((out_dir / man["requests"][0]["local_request_id"] / "final_outcome.json").read_text(encoding="utf-8"))
    fo1 = json.loads((out_dir / man["requests"][1]["local_request_artifact_path"] if False else (out_dir / man["requests"][1]["local_request_id"] / "final_outcome.json")).read_text(encoding="utf-8"))
    assert fo0["status"] == "MODEL_ABSTENTION"
    assert fo0["verification_result"]["revised_spec"] is None
    assert fo1["status"] == "MISSING_OR_MALFORMED_DRAFT"
    assert fo1["verification_result"]["revised_spec"] is None


def test_d_m2_single_replacement_authorization_smoke(tmp_path: Path):
    """Mocked zero-inference smoke test for single-arm M2 replacement route."""
    rep_man_path = V21_DIR / "WP03_LOCAL_RECOVERY_PILOT_V2_1_M2_REPLACEMENT_MANIFEST.json"
    rep_auth_path = V21_DIR / "WP03_LOCAL_RECOVERY_PILOT_V2_1_M2_REPLACEMENT_AUTH_GRANTED.json"
    rep_man = json.loads(rep_man_path.read_text(encoding="utf-8"))
    rep_auth = json.loads(rep_auth_path.read_text(encoding="utf-8"))
    assert rep_auth["approved_request_ids"] == ["PILOTV21-POS-01-M2-REP01"]
    assert rep_auth["total_authorized_cap"] == 1

    ev_id = "tel-v21-sgd212_001"
    valid_draft = json.dumps({
        "title": "Encoded PowerShell Execution",
        "detection_objective": "Detect powershell.exe -enc TESTDATA",
        "attack_techniques": [],
        "log_source": {"category": "process_creation", "product": "windows", "source_evidence_ids": [ev_id]},
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {"selection_id": "sel_1", "field": "Image", "operator": "equals", "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "evidence_ids": [ev_id]},
            {"selection_id": "sel_2", "field": "CommandLine", "operator": "equals", "value": "powershell.exe -enc TESTDATA", "evidence_ids": [ev_id]},
        ],
        "filters": [],
        "condition": "sel_1 and sel_2",
        "rationale": "Grounded",
        "evidence_ids": [ev_id],
        "model_confidence": 0.9,
        "limitations": [],
    })

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            return httpx.Response(200, json={"model": "gpt-oss:20b", "done": True, "done_reason": "stop", "prompt_eval_count": 3000, "eval_count": 300, "total_duration": 1_000_000_000, "message": {"role": "assistant", "content": valid_draft}})
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_handler))
    out_dir = tmp_path / "out_rep"
    res = run_local_campaign(
        rep_man_path,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=rep_man["campaign_manifest_sha256"],
        authorization_record=rep_auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state_rep",
        allow_isolated_test_state=True,
        http_client=cli,
    )
    assert res["dispatched_this_session"] == 1
    assert res["remaining_authorized_budget"] == 0
    fo = json.loads((out_dir / "PILOTV21-POS-01-M2-REP01/final_outcome.json").read_text(encoding="utf-8"))
    assert fo["status"] == "VERIFIED_AND_COMPILED"
