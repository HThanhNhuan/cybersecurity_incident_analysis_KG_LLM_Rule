"""WP03 — Offline Acceptance Tests for Grounded Predicate Selection (Zero Live Inference).

Clearly labeled as engineering feasibility tests using actual controlled telemetry and
frozen grounding records, with real C0/DetectionSpecValidator/SigmaCompiler/pySigma gates.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import httpx
import pytest

from backend.detection_spec.context_models import ContextEvidenceItem, ContextTicketSummary, DetectionGenerationContext
from backend.detection_spec.detection_spec_models import AttackTechniqueReference
from backend.detection_spec.grounded_predicate_selection import (
    LLMPredicateSelectionDraft,
    build_grounded_predicate_registry,
    compute_registry_sha256,
    materialize_predicate_selection,
)
from backend.detection_spec.prompt_builder import (
    DEFAULT_PROMPT_VERSION,
    DetectionPromptBuilder,
    PROMPT_VERSION_CONDITION_ALIGNED_V1,
    PROMPT_VERSION_GROUNDED_SELECTION_V1,
)
from backend.detection_spec.recovery_v2 import enrich_context_for_recovery_v2, reconstruct_generation_context
from backend.detection_spec.telemetry_evidence_adapter_v21 import load_controlled_telemetry_observations
from backend.detection_spec.typed_predicate_grounding import _extract_ticket_fps
from backend.detection_spec.typed_predicate_grounding_r1 import TypedPredicateGroundingServiceR1
from scripts.run_wp03_local_campaign import run_local_campaign

ROOT = Path(__file__).resolve().parents[2]
CONTROLLED_DATASET = ROOT / "datasets/app44d_splunk_parity/controlled_events.jsonl"
PILOT_V21_MANIFEST = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/recovery_v2_1/WP03_LOCAL_RECOVERY_PILOT_V2_1_MANIFEST.json"
PINNED_DIGEST = "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe"


def _load_pos_fixture():
    man = json.loads(PILOT_V21_MANIFEST.read_text(encoding="utf-8"))
    m2_req = json.loads((ROOT / man["requests"][0]["source_request_artifact_path"]).read_text(encoding="utf-8"))
    m3_req = json.loads((ROOT / man["requests"][1]["source_request_artifact_path"]).read_text(encoding="utf-8"))
    return m2_req, m3_req


def test_01_02_valid_selection_exact_windows_path_and_real_compiler_pysigma():
    """Engineering feasibility test: valid selection -> exact Windows path preserved -> real C0/Validator/Compiler/pySigma pass."""
    assert DEFAULT_PROMPT_VERSION == PROMPT_VERSION_CONDITION_ALIGNED_V1
    m2_req, _ = _load_pos_fixture()
    base_ids = {e["evidence_id"] for e in m2_req["context_json"]["evidence_items"]}
    reg = build_grounded_predicate_registry(m2_req["grounding_result"], base_evidence_ids=base_ids)
    assert len(reg.observed_predicates) == 2
    pids = [p.predicate_id for p in reg.observed_predicates]

    img_entry = next(p for p in reg.observed_predicates if p.field == "Image")
    assert img_entry.value == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    assert "\\\\" not in img_entry.value  # single backslash preserved, not double-escaped

    sel = LLMPredicateSelectionDraft(
        title="Controlled Encoded PowerShell Selection",
        detection_objective="Detect powershell.exe -enc TESTDATA",
        log_source_category="process_creation",
        log_source_product="windows",
        selected_predicate_ids=pids,
        condition=f"{pids[0]} and {pids[1]}",
        rationale="Selected from grounded predicate registry",
        model_confidence=0.9,
        limitations=["SYNTHETIC_CONTROLLED"],
    )
    ctx = DetectionGenerationContext.model_validate(m2_req["context_json"])
    res = materialize_predicate_selection(
        selection_draft=sel,
        registry=reg,
        ticket=m2_req["ticket"],
        context=ctx,
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
        require_incident_applicability=True,
    )
    assert res["status"] == "VERIFIED_AND_COMPILED"
    assert res["compiler_invoked"] is True
    assert res["verification_result"]["c0_accepted"] is True
    assert res["verification_result"]["spec_validator_status"] == "VERIFIED"
    assert res["pysigma_validation"]["passed"] is True
    assert res["pysigma_validation"]["core_validator_status"] in ("PASS", "PASSED", "VALID")


def test_03_unknown_predicate_id_rejected():
    m2_req, _ = _load_pos_fixture()
    reg = build_grounded_predicate_registry(m2_req["grounding_result"])
    sel = LLMPredicateSelectionDraft(
        title="Unknown ID",
        detection_objective="Should fail",
        log_source_category="process_creation",
        selected_predicate_ids=["pred_does_not_exist"],
        condition="pred_does_not_exist",
        rationale="test",
    )
    res = materialize_predicate_selection(
        selection_draft=sel,
        registry=reg,
        ticket=m2_req["ticket"],
        context=DetectionGenerationContext.model_validate(m2_req["context_json"]),
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
    )
    assert res["status"] == "MATERIALIZATION_REJECTED"
    assert any("UNKNOWN_PREDICATE_ID" in e for e in res["materialization_errors"])
    assert res["compiler_invoked"] is False


def test_04_reference_only_predicate_rejected_for_incident_rules():
    ticket = {"ticket_id": "TKT-REF-1", "title": "Ref Only", "description": "PowerShell", "platform": "Windows"}
    tid, fps, _, _ = _extract_ticket_fps(ticket)
    ref_ev = {
        "evidence_id": "ev-ref-1",
        "source": "mitre_attack",
        "source_record_id": "m-ref-1",
        "evidence_role": "reference_knowledge",
        "evidence_type": "analytic",
        "origin": "FLAT_ONLY",
        "canonical_text": 'process_creation CommandLine contains "powershell.exe"',
        "raw_value": 'process_creation CommandLine contains "powershell.exe"',
        "provenance": {"source": "mitre_attack"},
    }
    gr = TypedPredicateGroundingServiceR1().ground_typed_detection_support(
        ticket,
        {"source_ticket_identity": {"ticket_id": tid}, "source_text_fingerprints": fps, "kg_projection": "disabled", "selected_records": [ref_ev]},
        enable_graph_arm=False,
    )
    reg = build_grounded_predicate_registry(gr)
    assert len(reg.observed_predicates) == 0
    assert len(reg.reference_only_predicates) == 1
    ref_pid = reg.reference_only_predicates[0].predicate_id

    sel = LLMPredicateSelectionDraft(
        title="Ref Only Attempt",
        detection_objective="Should be rejected",
        log_source_category="process_creation",
        selected_predicate_ids=[ref_pid],
        condition=ref_pid,
        rationale="test",
    )
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id=tid, title=ticket["title"], description=ticket["description"], source="test"),
        evidence_items=[ContextEvidenceItem(evidence_id="ev-ref-1", evidence_role="reference_knowledge", evidence_type="analytic", source="mitre_attack", normalized_value=ref_ev["canonical_text"], raw_value=ref_ev["raw_value"], candidate_origin="FLAT")],
        detection_context={"required_log_sources": ["process_creation"]},
    )
    res = materialize_predicate_selection(
        selection_draft=sel,
        registry=reg,
        ticket=ticket,
        context=ctx,
        grounding_result=gr,
        evidence_bundle_id="b-ref",
        require_incident_applicability=True,
    )
    assert res["status"] == "MATERIALIZATION_REJECTED"
    assert any("INADMISSIBLE_NON_OBSERVED_PREDICATE" in e for e in res["materialization_errors"])


def test_05_and_06_unsupported_condition_and_incompatible_logsource_rejected():
    m2_req, _ = _load_pos_fixture()
    reg = build_grounded_predicate_registry(m2_req["grounding_result"])
    pid = reg.observed_predicates[0].predicate_id
    ctx = DetectionGenerationContext.model_validate(m2_req["context_json"])

    sel_bad_cond = LLMPredicateSelectionDraft(
        title="Bad Condition",
        detection_objective="Should reject",
        log_source_category="process_creation",
        selected_predicate_ids=[pid],
        condition=f"{pid} and pred_undeclared",
        rationale="test",
    )
    res_cond = materialize_predicate_selection(
        selection_draft=sel_bad_cond,
        registry=reg,
        ticket=m2_req["ticket"],
        context=ctx,
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
    )
    assert res_cond["status"] == "MATERIALIZATION_REJECTED"
    assert any("UNSUPPORTED_CONDITION_REFERENCE" in e for e in res_cond["materialization_errors"])

    sel_bad_ls = LLMPredicateSelectionDraft(
        title="Bad LogSource",
        detection_objective="Should reject",
        log_source_category="dns_query",
        selected_predicate_ids=[pid],
        condition=pid,
        rationale="test",
    )
    res_ls = materialize_predicate_selection(
        selection_draft=sel_bad_ls,
        registry=reg,
        ticket=m2_req["ticket"],
        context=ctx,
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
    )
    assert res_ls["status"] == "MATERIALIZATION_REJECTED"
    assert any("INCOMPATIBLE_LOG_SOURCE_CATEGORY" in e for e in res_ls["materialization_errors"])


def test_07_insufficient_telemetry_abstention():
    m2_req, _ = _load_pos_fixture()
    reg = build_grounded_predicate_registry(m2_req["grounding_result"])
    sel_abs = LLMPredicateSelectionDraft(
        title="Abstained",
        detection_objective="Insufficient telemetry",
        selected_predicate_ids=[],
        condition="selection",
        rationale="No observed predicates",
        abstain=True,
        limitations=["INSUFFICIENT_TELEMETRY"],
    )
    res = materialize_predicate_selection(
        selection_draft=sel_abs,
        registry=reg,
        ticket=m2_req["ticket"],
        context=DetectionGenerationContext.model_validate(m2_req["context_json"]),
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
    )
    assert res["status"] == "MODEL_ABSTENTION"
    assert res["materialized_spec"] is None
    assert res["compiler_invoked"] is False


def test_08_and_09_m2_m3_base_registry_parity_and_kg_lineage():
    m2_req, m3_req = _load_pos_fixture()
    base_ids = {e["evidence_id"] for e in m2_req["context_json"]["evidence_items"]}
    reg_m2 = build_grounded_predicate_registry(m2_req["grounding_result"], base_evidence_ids=base_ids)
    reg_m3 = build_grounded_predicate_registry(m3_req["grounding_result"], base_evidence_ids=base_ids)
    assert [p.model_dump() for p in reg_m2.observed_predicates] == [p.model_dump() for p in reg_m3.observed_predicates]

    # Prompt includes registry and M3 preserves KG ATT&CK reference
    sys_p, usr_p = DetectionPromptBuilder.build_prompt(
        reconstruct_generation_context(m3_req["context_json"]),
        prompt_version=PROMPT_VERSION_GROUNDED_SELECTION_V1,
        predicate_registry_json=reg_m3.model_dump_json(indent=2),
    )
    assert "LLMPredicateSelectionDraft" in sys_p
    assert "ref-v21-t1059-001" in usr_p
    assert reg_m3.observed_predicates[0].predicate_id in usr_p


def test_10_real_runner_grounded_selection_mocked_llm_feasibility(tmp_path: Path):
    """Engineering feasibility test: real run_local_campaign -> grounded_predicate_selection_v1 -> real C0/Compiler/pySigma."""
    m2_req, m3_req = _load_pos_fixture()
    base_ids = {e["evidence_id"] for e in m2_req["context_json"]["evidence_items"]}
    reg_m3 = build_grounded_predicate_registry(m3_req["grounding_result"], base_evidence_ids=base_ids)
    pids = [p.predicate_id for p in reg_m3.observed_predicates]

    # Build temporary manifest for grounded_predicate_selection_v1 route
    from scripts.run_wp03_live_campaign import _sha256_json
    sys_p, usr_p = DetectionPromptBuilder.build_prompt(
        reconstruct_generation_context(m3_req["context_json"]),
        prompt_version=PROMPT_VERSION_GROUNDED_SELECTION_V1,
        predicate_registry_json=reg_m3.model_dump_json(indent=2),
    )
    req_body = {
        "local_request_id": "SEL-TEST-M3",
        "source_planned_request_id": "SEL-TEST-M3",
        "case_id": m3_req["case_id"],
        "arm": "M3",
        "prompt_version": PROMPT_VERSION_GROUNDED_SELECTION_V1,
        "system_prompt": sys_p,
        "user_prompt": usr_p,
        "prompt_sha256": _sha256_json({"system_prompt": sys_p, "user_prompt": usr_p}),
        "context_sha256": m3_req["context_sha256"],
        "input_fingerprint": m3_req["input_fingerprint"],
        "evidence_bundle_id": m3_req["evidence_bundle_id"],
        "ticket": m3_req["ticket"],
        "context_json": m3_req["context_json"],
        "grounding_result": m3_req["grounding_result"],
        "predicate_registry": reg_m3.model_dump(mode="json"),
        "token_budget": {"budget_safe": True},
        "generation_eligibility": "GENERATION_ELIGIBLE",
    }
    req_sha = _sha256_json(req_body)
    req_path = tmp_path / "SEL-TEST-M3.json"
    req_path.write_text(json.dumps({**req_body, "canonical_request_sha256": req_sha}), encoding="utf-8")

    rc = {
        "provider": "ollama_local",
        "endpoint": "http://127.0.0.1:11434/api/chat",
        "model": "gpt-oss:20b",
        "pinned_model_digest": PINNED_DIGEST,
        "quantization": "MXFP4",
        "num_gpu": 0,
        "num_ctx": 16384,
        "num_predict": 8192,
        "http_timeout_seconds": 1800.0,
        "response_format": "LLMPredicateSelectionDraft.model_json_schema()",
        "retries": 0,
        "fallback": False,
        "repair": False,
    }
    man_body = {
        "campaign_id": "TEST_SEL_V1",
        "pipeline_version": "grounded_predicate_selection_v1",
        "is_replacement_manifest": True,
        "max_authorized_dispatches": 1,
        "runtime_config": rc,
        "requests": [{
            "local_request_id": "SEL-TEST-M3",
            "source_planned_request_id": "SEL-TEST-M3",
            "case_id": m3_req["case_id"],
            "arm": "M3",
            "source_request_artifact_path": str(req_path),
            "canonical_request_sha256": req_sha,
            "prompt_sha256": req_body["prompt_sha256"],
            "context_sha256": req_body["context_sha256"],
            "input_fingerprint": req_body["input_fingerprint"],
            "registry_sha256": reg_m3.registry_sha256,
        }],
    }
    man_sha = _sha256_json(man_body)
    man_path = tmp_path / "man.json"
    man_path.write_text(json.dumps({**man_body, "campaign_manifest_sha256": man_sha}), encoding="utf-8")
    auth = {
        "live_authorization": "GRANTED",
        "campaign_id": "TEST_SEL_V1",
        "campaign_manifest_sha256": man_sha,
        "replacement_for_failed_request_id": "TEST",
        "approved_request_ids": ["SEL-TEST-M3"],
        "total_authorized_cap": 1,
        "authorization_timestamp": "2026-12-06T00:00:00Z",
        "runtime_config": rc,
    }
    mock_sel = LLMPredicateSelectionDraft(
        title="Controlled PowerShell Selection",
        detection_objective="Detect encoded PowerShell",
        log_source_category="process_creation",
        log_source_product="windows",
        selected_predicate_ids=pids,
        condition=f"{pids[0]} and {pids[1]}",
        attack_techniques=[AttackTechniqueReference(attack_id="T1059.001", technique_name="PowerShell", subtechnique=True, parent_technique_id="T1059", evidence_ids=["ref-v21-t1059-001"])],
        rationale="Selected from registry",
        model_confidence=0.9,
        limitations=["SYNTHETIC_CONTROLLED"],
    ).model_dump_json()

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            return httpx.Response(200, json={"model": "gpt-oss:20b", "done": True, "done_reason": "stop", "prompt_eval_count": 2000, "eval_count": 150, "total_duration": 1_000_000_000, "message": {"role": "assistant", "content": mock_sel}})
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_handler))
    out_dir = tmp_path / "out"
    res = run_local_campaign(
        man_path,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man_sha,
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state",
        allow_isolated_test_state=True,
        http_client=cli,
    )
    assert res["dispatched_this_session"] == 1
    fo = json.loads((out_dir / "SEL-TEST-M3/final_outcome.json").read_text(encoding="utf-8"))
    assert fo["status"] == "VERIFIED_AND_COMPILED"
    assert fo["compiler_invoked"] is True
    assert fo["verification_result"]["pysigma_validation"]["passed"] is True


def test_11_non_admitted_evidence_and_duplicate_id_rejected():
    m2_req, _ = _load_pos_fixture()
    gr = json.loads(json.dumps(m2_req["grounding_result"]))
    # Inject a non-admitted predicate validation into verified_predicates (primary bundle list)
    gr["pre_generation_grounding_bundle"]["verified_predicates"].append({
        "evidence_id": "ev-not-admitted",
        "atomic_predicates": [{
            "logsource": "process_creation",
            "field": "CommandLine",
            "operator": "contains",
            "value": "evil",
            "epistemic_mode": "OBSERVED_INCIDENT",
            "status": "SUPPORTED",
            "source_span": "CommandLine contains evil",
        }],
    })
    reg = build_grounded_predicate_registry(gr)
    assert "ev-not-admitted" in reg.rejected_non_admitted_evidence_ids
    assert all("ev-not-admitted" not in p.supporting_evidence_ids for p in reg.all_entries())

    pid = reg.observed_predicates[0].predicate_id
    sel_dup = LLMPredicateSelectionDraft(
        title="Dup",
        detection_objective="Dup",
        log_source_category="process_creation",
        selected_predicate_ids=[pid, pid],
        condition=pid,
        rationale="dup",
    )
    res_dup = materialize_predicate_selection(
        selection_draft=sel_dup,
        registry=reg,
        ticket=m2_req["ticket"],
        context=DetectionGenerationContext.model_validate(m2_req["context_json"]),
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
    )
    assert res_dup["status"] == "MATERIALIZATION_REJECTED"
    assert any("DUPLICATE_PREDICATE_ID" in e for e in res_dup["materialization_errors"])


def test_12_actual_prepared_pair_mocked_runner_acceptance(tmp_path: Path):
    """Engineering feasibility test: run ACTUAL prepared WP03_GROUNDED_SELECTION_FEASIBILITY_V1 manifest & granted auth via mocked HTTP."""
    sel_dir = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/grounded_selection_v1"
    man_path = sel_dir / "WP03_GROUNDED_SELECTION_FEASIBILITY_V1_MANIFEST.json"
    auth_path = sel_dir / "WP03_GROUNDED_SELECTION_FEASIBILITY_V1_AUTH_GRANTED.json"
    man = json.loads(man_path.read_text(encoding="utf-8"))
    auth = json.loads(auth_path.read_text(encoding="utf-8"))

    m2_req = json.loads((ROOT / man["requests"][0]["source_request_artifact_path"]).read_text(encoding="utf-8"))
    m3_req = json.loads((ROOT / man["requests"][1]["source_request_artifact_path"]).read_text(encoding="utf-8"))
    assert m2_req["predicate_registry"]["observed_predicates"] == m3_req["predicate_registry"]["observed_predicates"]
    assert m2_req["token_budget"]["budget_safe"] is True
    assert m3_req["token_budget"]["budget_safe"] is True

    pids = m2_req["predicate_registry"]["selectable_predicate_ids"]
    mock_m2 = LLMPredicateSelectionDraft(
        title="Controlled PowerShell (M2)",
        detection_objective="Detect powershell.exe -enc TESTDATA",
        log_source_category="process_creation",
        log_source_product="windows",
        selected_predicate_ids=pids,
        condition=f"{pids[0]} and {pids[1]}",
        attack_techniques=[],
        rationale="Selected from registry",
        model_confidence=0.9,
        limitations=["SYNTHETIC_CONTROLLED"],
    ).model_dump_json()
    mock_m3 = LLMPredicateSelectionDraft(
        title="Controlled PowerShell (M3)",
        detection_objective="Detect powershell.exe -enc TESTDATA",
        log_source_category="process_creation",
        log_source_product="windows",
        selected_predicate_ids=pids,
        condition=f"{pids[0]} and {pids[1]}",
        attack_techniques=[AttackTechniqueReference(attack_id="T1059.001", technique_name="PowerShell", subtechnique=True, parent_technique_id="T1059", evidence_ids=["ref-v21-t1059-001"])],
        rationale="Selected from registry with T1059.001 reference",
        model_confidence=0.9,
        limitations=["SYNTHETIC_CONTROLLED"],
    ).model_dump_json()

    chat_payloads = []
    resps = iter([mock_m2, mock_m3])

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            chat_payloads.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"model": "gpt-oss:20b", "done": True, "done_reason": "stop", "prompt_eval_count": 2500, "eval_count": 150, "total_duration": 1_000_000_000, "message": {"role": "assistant", "content": next(resps)}})
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_handler))
    out_dir = tmp_path / "out_actual_pair"
    res = run_local_campaign(
        man_path,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state_actual_pair",
        allow_isolated_test_state=True,
        http_client=cli,
    )
    assert res["dispatched_this_session"] == 2
    assert len(chat_payloads) == 2
    assert chat_payloads[0]["format"] == LLMPredicateSelectionDraft.model_json_schema()
    for lid in ("GSEL-POS-01-M2", "GSEL-POS-01-M3"):
        fo = json.loads((out_dir / lid / "final_outcome.json").read_text(encoding="utf-8"))
        assert fo["status"] == "VERIFIED_AND_COMPILED"
        assert fo["compiler_invoked"] is True
        assert fo["verification_result"]["pysigma_validation"]["passed"] is True


def test_13_deterministic_v1_logsource_resolution_and_guards():
    """Section D: missing unanimous category + unambiguous product resolve; conflicting/mixed/missing-platform guarded."""
    m2_req, _ = _load_pos_fixture()
    reg = build_grounded_predicate_registry(m2_req["grounding_result"])
    pids = reg.selectable_predicate_ids
    ctx = DetectionGenerationContext.model_validate(m2_req["context_json"])

    # 1 & 2. Missing category (unanimous) + missing product (unambiguous Windows) resolve & pass real gates
    sel_missing = LLMPredicateSelectionDraft(
        title="Missing LogSource Selection",
        detection_objective="Detect powershell.exe -enc TESTDATA",
        log_source_category=None,
        log_source_product=None,
        selected_predicate_ids=pids,
        condition=f"{pids[0]} and {pids[1]}",
        rationale="test",
    )
    res_ok = materialize_predicate_selection(
        selection_draft=sel_missing,
        registry=reg,
        ticket=m2_req["ticket"],
        context=ctx,
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
        logsource_resolution_policy="deterministic_v1",
    )
    assert res_ok["status"] == "VERIFIED_AND_COMPILED"
    assert res_ok["materialized_spec"]["log_source"]["category"] == "process_creation"
    assert res_ok["materialized_spec"]["log_source"]["product"] == "windows"
    assert len(res_ok["logsource_resolutions"]) == 2

    # 3. Explicitly conflicting category is rejected (never overwritten)
    sel_conflict = sel_missing.model_copy(update={"log_source_category": "dns_query"})
    res_conf = materialize_predicate_selection(
        selection_draft=sel_conflict,
        registry=reg,
        ticket=m2_req["ticket"],
        context=ctx,
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
        logsource_resolution_policy="deterministic_v1",
    )
    assert res_conf["status"] == "MATERIALIZATION_REJECTED"

    # 4. Mixed-category predicates are rejected when category omitted
    reg_mixed = reg.model_copy(deep=True)
    p2 = reg_mixed.observed_predicates[1].model_copy(update={"log_source_category": "dns_query"})
    reg_mixed.observed_predicates[1] = p2
    reg_mixed.registry_sha256 = compute_registry_sha256(reg_mixed)
    res_mixed = materialize_predicate_selection(
        selection_draft=sel_missing,
        registry=reg_mixed,
        ticket=m2_req["ticket"],
        context=ctx,
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
        logsource_resolution_policy="deterministic_v1",
    )
    assert res_mixed["status"] == "MATERIALIZATION_REJECTED"
    assert any("AMBIGUOUS_MIXED_LOG_SOURCE_CATEGORIES" in e for e in res_mixed["materialization_errors"])

    # 5. Missing/ambiguous platform is NOT fabricated
    no_plat_ticket = {**m2_req["ticket"], "platform": None}
    res_noplat = materialize_predicate_selection(
        selection_draft=sel_missing,
        registry=reg,
        ticket=no_plat_ticket,
        context=ctx,
        grounding_result=m2_req["grounding_result"],
        evidence_bundle_id=m2_req["evidence_bundle_id"],
        logsource_resolution_policy="deterministic_v1",
    )
    assert res_noplat["materialized_spec"]["log_source"]["product"] is None


def test_14_direct_runner_deterministic_v1_no_manual_recovery(tmp_path: Path):
    """Verify run_local_campaign supports logsource_resolution_policy='deterministic_v1' directly without post-hoc recovery."""
    sel_dir = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/grounded_selection_v1"
    man = json.loads((sel_dir / "WP03_GROUNDED_SELECTION_FEASIBILITY_V1_MANIFEST.json").read_text(encoding="utf-8"))
    auth = json.loads((sel_dir / "WP03_GROUNDED_SELECTION_FEASIBILITY_V1_AUTH_GRANTED.json").read_text(encoding="utf-8"))
    man["logsource_resolution_policy"] = "deterministic_v1"
    # Recompute manifest hash with logsource_resolution_policy set
    from scripts.run_wp03_live_campaign import _sha256_json
    man_body = {k: v for k, v in man.items() if k != "campaign_manifest_sha256"}
    new_sha = _sha256_json(man_body)
    man["campaign_manifest_sha256"] = new_sha
    man_path = tmp_path / "man_det_v1.json"
    man_path.write_text(json.dumps(man), encoding="utf-8")
    auth = {**auth, "campaign_manifest_sha256": new_sha}

    m2_req = json.loads((ROOT / man["requests"][0]["source_request_artifact_path"]).read_text(encoding="utf-8"))
    pids = m2_req["predicate_registry"]["selectable_predicate_ids"]
    mock_missing_ls = LLMPredicateSelectionDraft(
        title="Missing LogSource Direct Runner Test",
        detection_objective="Detect powershell.exe -enc TESTDATA",
        log_source_category=None,
        log_source_product=None,
        selected_predicate_ids=pids,
        condition=f"{pids[0]} and {pids[1]}",
        rationale="Selected from registry without logsource",
    ).model_dump_json()

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            return httpx.Response(200, json={"model": "gpt-oss:20b", "done": True, "done_reason": "stop", "prompt_eval_count": 2000, "eval_count": 120, "total_duration": 1_000_000_000, "message": {"role": "assistant", "content": mock_missing_ls}})
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_handler))
    out_dir = tmp_path / "out_det_v1"
    res = run_local_campaign(
        man_path,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=new_sha,
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state_det_v1",
        allow_isolated_test_state=True,
        http_client=cli,
    )
    assert res["dispatched_this_session"] == 1
    fo = json.loads((out_dir / "GSEL-POS-01-M2/final_outcome.json").read_text(encoding="utf-8"))
    assert fo["status"] == "VERIFIED_AND_COMPILED"
    assert len(fo["verification_result"]["logsource_resolutions"]) == 2
    assert fo["verification_result"]["pysigma_validation"]["passed"] is True
