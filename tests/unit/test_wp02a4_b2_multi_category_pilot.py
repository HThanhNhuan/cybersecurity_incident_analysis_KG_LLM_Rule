"""AW09-WP02A.4-B2 — Final Safety Gate Offline Preflight, Budget, Fingerprint, Fatal-Abort & Mock Tests."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any, Dict

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PILOT_DIR = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot"
RUNNER_PATH = PILOT_DIR / "run_multi_category_pilot.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("run_multi_category_pilot", RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _make_mock_provider(
    *,
    pilot_ctx: Any,
    handler: Any,
    model: str = "openai/gpt-oss-20b",
    base_url: str = "https://api.groq.com/openai/v1",
    max_retries: int = 0,
) -> Any:
    from backend.detection_spec.groq_provider import GroqProvider

    client = httpx.Client(transport=httpx.MockTransport(handler))
    return GroqProvider(
        model=model,
        api_key="gsk_mock_mc_pilot_0000",
        live_enabled=True,
        base_url=base_url,
        http_client=client,
        structured_output_mode="json_schema",
        strict_json_schema=True,
        structured_output_mode_version="groq_strict_schema_v2",
        max_completion_tokens=8192,
        timeout=45.0,
        max_retries=max_retries,
        prompt_version="condition_aligned_v1",
        pilot_context=pilot_ctx,
    )


def _chat_completion_response(
    request: httpx.Request,
    payload: Dict[str, Any],
    *,
    model: str = "openai/gpt-oss-20b",
    req_id: str = "req_mock_01",
) -> httpx.Response:
    return httpx.Response(
        status_code=200,
        json={
            "id": "chatcmpl-mock-01",
            "object": "chat.completion",
            "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": json.dumps(payload)}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
        },
        headers={"x-request-id": req_id} if req_id else {},
        request=request,
    )


def _extract_ctx(user_prompt: str) -> Dict[str, Any]:
    s = user_prompt.index("<UNTRUSTED_SECURITY_DATA>") + len("<UNTRUSTED_SECURITY_DATA>")
    e = user_prompt.index("</UNTRUSTED_SECURITY_DATA>")
    return json.loads(user_prompt[s:e].strip())


def _build_grounded_payload(
    user_prompt: str,
    *,
    extra_attack_techniques=None,
    condition: str = "sel_1",
    extra_selections=None,
) -> Dict[str, Any]:
    ctx_j = _extract_ctx(user_prompt)
    ev_items = ctx_j.get("evidence_items") or []
    # Prefer indicator evidence for selection, and attack/any evidence for technique
    ind_evs = [e for e in ev_items if "indicator" in str(e.get("evidence_type", "")).lower()]
    sel_ev = ind_evs[0] if ind_evs else ev_items[0]
    atk_evs = [e for e in ev_items if "attack" in str(e.get("evidence_type", "")).lower() or "mitre" in str(e.get("source", "")).lower()]
    atk_ev = atk_evs[0] if atk_evs else sel_ev

    cat = ctx_j["detection_context"]["required_log_sources"][0]
    fld = ctx_j["detection_context"]["required_fields"][0]
    sec_inds = ctx_j["ticket"].get("security_indicators") or []
    val = (sec_inds[0].get("value") if sec_inds else None) or sel_ev.get("normalized_value") or sel_ev.get("raw_value") or "powershell.exe"

    grounded_atks = [
        {
            "attack_id": a["attack_id"],
            "technique_name": a.get("technique_name") or a["attack_id"],
            "subtechnique": "." in a["attack_id"],
            "parent_technique_id": a["attack_id"].split(".")[0] if "." in a["attack_id"] else None,
            "evidence_ids": [atk_ev["evidence_id"]],
            "revoked": False,
            "deprecated": False,
        }
        for a in (ctx_j.get("grounded_attacks") or [])[:1]
    ]
    sels = [
        {"selection_id": "sel_1", "field": fld, "operator": "contains", "value": str(val), "evidence_ids": [sel_ev["evidence_id"]], "rationale": "Grounded match"}
    ] + list(extra_selections or [])
    used_eids = sorted({eid for s in sels for eid in s["evidence_ids"]} | {eid for a in grounded_atks + list(extra_attack_techniques or []) for eid in a["evidence_ids"]} | {sel_ev["evidence_id"]})
    return {
        "title": f"Grounded {cat} Detection",
        "detection_objective": f"Detect grounded threat activity in {cat}.",
        "attack_techniques": grounded_atks + list(extra_attack_techniques or []),
        "log_source": {"category": cat, "product": "windows", "service": None, "dataset": None, "source_evidence_ids": [sel_ev["evidence_id"]]},
        "required_fields": [fld],
        "selection_conditions": sels,
        "filters": [],
        "condition": condition,
        "rationale": "Grounded mock draft.",
        "evidence_ids": used_eids,
        "model_confidence": 0.9,
        "limitations": ["Mock test fixture"],
    }


def test_01_offline_preflight_locks_6_fingerprints_and_blocks_n01(tmp_path: Path):
    runner = _load_runner()
    res = runner.run_offline_preflight(staging_root=tmp_path / "pf", write_outputs=False, prepare_fingerprints=False)
    pf = res["preflight"]
    assert pf["configured_readiness"] is True
    assert pf["verified_external_execution"] is False
    assert pf["external_llm_calls"] == 0
    assert pf["credential_access"] == 0
    assert pf["historical_and_production_db_writes"] == 0
    assert pf["scientific_cohort_eligible"] is False
    assert pf["protected_artifacts"]["ok"] is True
    assert pf["historical_evidence"]["ok"] is True
    assert pf["fingerprints_verified_count"] == 6
    assert pf["global_budget_reservations"] == 0
    assert pf["global_budget_dispatches"] == 0
    n01 = [c for c in res["cases"] if c["slot"] == "N01"][0]
    assert n01["grounding_outcome"] == "BLOCKED_INSUFFICIENT_GROUNDING"
    assert n01["canonical_request_fingerprint_sha256"] is None
    assert n01["per_case_reservations"] == 0
    assert n01["per_case_dispatches"] == 0


def test_02_genuine_positive_e2e_mock_reaches_rule_ready_and_compiles(tmp_path: Path):
    runner = _load_runner()

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            payload = _build_grounded_payload(body["messages"][1]["content"])
            return _chat_completion_response(request, payload)
        return _make_mock_provider(pilot_ctx=pilot_ctx, handler=_handler)

    out_file = tmp_path / "e2e_pos.json"
    res = runner.run_multi_category_pilot(staging_root=tmp_path / "m1", out_path=out_file, provider_factory=_factory, allow_live_groq_network=False)
    assert res["aborted"] is False
    assert res["scientific_cohort_eligible"] is False
    assert out_file.exists()

    # P02 (TICKET-DS-003) has authoritative grounded ATT&CK + indicator -> must reach RULE_READY!
    p02 = [c for c in res["cases"] if c["slot"] == "P02"][0]
    assert p02["json_parse_status"] == "PASSED"
    assert p02["pydantic_validation_status"] == "PASSED"
    assert p02["final_spec_status"] == "VERIFIED"
    assert p02["sigma_compilation_status"] in ("COMPILED", "SUCCEEDED")
    assert p02["sigma_conformance_status"] == "CONFORMANCE_VERIFIED"
    assert p02["final_workflow_stage"] == "RULE_READY"
    assert p02["outcome_classification"] == "COMPLETED_RULE_READY"
    assert p02["rule_id"] is not None, (p02["sigma_compilation_status"], p02["final_workflow_status"], p02["error_code"], p02["revision_status"])
    assert p02["actual_external_execution_verified"] is False
    assert p02["scientific_cohort_eligible"] is False

    n01 = [c for c in res["cases"] if c["slot"] == "N01"][0]
    assert n01["outcome_classification"] == "BLOCKED_NEGATIVE_CONTROL"
    assert n01["mock_dispatch_count"] == 0
    assert n01["per_case_reservations"] == 0
    assert n01["rule_id"] is None


def test_03_integrated_global_and_per_case_pre_dispatch_budget_enforcement(tmp_path: Path):
    runner = _load_runner()
    transport_calls = {"count": 0}

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            transport_calls["count"] += 1
            body = json.loads(request.content.decode("utf-8"))
            payload = _build_grounded_payload(body["messages"][1]["content"])
            return _chat_completion_response(request, payload)
        return _make_mock_provider(pilot_ctx=pilot_ctx, handler=_handler)

    # Cap global budget at 2: P01 & P02 dispatch, P03 is blocked BEFORE transport, P04..N01 SKIPPED_AFTER_ABORT
    out_file = tmp_path / "budget_abort.json"
    res = runner.run_multi_category_pilot(
        staging_root=tmp_path / "m_budget",
        out_path=out_file,
        provider_factory=_factory,
        allow_live_groq_network=False,
        global_max_dispatches=2,
    )
    assert transport_calls["count"] == 2
    assert res["global_budget"]["actual_dispatches"] == 2
    assert res["global_budget"]["reservations"] == 2
    assert res["aborted"] is True
    assert res["fatal_abort_classification"] == "BUDGET_VIOLATION"
    p03 = [c for c in res["cases"] if c["slot"] == "P03"][0]
    assert p03["outcome_classification"] == "FATAL_ABORTED"
    for skipped_slot in ("P04", "P05", "P06", "N01"):
        sc = [c for c in res["cases"] if c["slot"] == skipped_slot][0]
        assert sc["outcome_classification"] == "SKIPPED_AFTER_ABORT"

    # Also verify CompositePilotBudgetGuard atomically prevents per-case 2nd dispatch and N01 dispatch
    from backend.detection_spec.groq_provider import GroqBudgetExceededError, SharedPilotBudgetGuard

    gg = SharedPilotBudgetGuard(max_dispatches=6, max_primary=6, max_repair=0, max_retry=0)
    cg = SharedPilotBudgetGuard(max_dispatches=1, max_primary=1, max_repair=0, max_retry=0)
    comp = runner.CompositePilotBudgetGuard(global_guard=gg, case_guard=cg)
    comp.reserve_dispatch(invocation_id="i1", purpose="SPEC_DRAFT", attempt_number=1)
    with pytest.raises(GroqBudgetExceededError):
        comp.reserve_dispatch(invocation_id="i2", purpose="SPEC_DRAFT", attempt_number=1)
    assert gg.used_dispatches == 1 and cg.used_dispatches == 1

    n01_cg = SharedPilotBudgetGuard(max_dispatches=1, max_primary=0, max_repair=0, max_retry=0)
    n01_comp = runner.CompositePilotBudgetGuard(global_guard=gg, case_guard=n01_cg)
    with pytest.raises(GroqBudgetExceededError):
        n01_comp.reserve_dispatch(invocation_id="n01", purpose="SPEC_DRAFT", attempt_number=1)
    assert gg.used_dispatches == 1 and n01_cg.used_dispatches == 0


def test_04_fail_closed_fingerprint_and_config_gates(tmp_path: Path):
    runner = _load_runner()

    # 1. Missing fingerprint manifest -> fail closed
    with pytest.raises(runner.PilotFatalAbortError, match="FINGERPRINT_MISMATCH"):
        runner.run_multi_category_pilot(
            staging_root=tmp_path / "f1",
            provider_factory=lambda *_: None,
            fingerprint_manifest_path=tmp_path / "nonexistent.json",
        )

    # 2. Malformed / missing slot fingerprint manifest -> fail closed
    bad_fp = tmp_path / "bad_fp.json"
    bad_fp.write_text(json.dumps({"fingerprints": {"P01": {"canonical_request_fingerprint_sha256": "bad"}}}), encoding="utf-8")
    with pytest.raises(runner.PilotFatalAbortError, match="FINGERPRINT_MISMATCH"):
        runner.run_multi_category_pilot(staging_root=tmp_path / "f2", provider_factory=lambda *_: None, fingerprint_manifest_path=bad_fp)

    # 3. Runtime fingerprint mismatch -> FATAL_ABORTED + SKIPPED_AFTER_ABORT
    tampered_fp = tmp_path / "tampered_fp.json"
    orig_fp_doc = json.loads((PILOT_DIR / "REQUEST_FINGERPRINT_MANIFEST.json").read_text(encoding="utf-8"))
    orig_fp_doc["fingerprints"]["P01"]["canonical_request_fingerprint_sha256"] = "0" * 64
    tampered_fp.write_text(json.dumps(orig_fp_doc), encoding="utf-8")

    res_fp = runner.run_multi_category_pilot(
        staging_root=tmp_path / "f3",
        provider_factory=lambda ctx, c: _make_mock_provider(pilot_ctx=ctx, handler=lambda r: _chat_completion_response(r, {})),
        fingerprint_manifest_path=tampered_fp,
    )
    assert res_fp["aborted"] is True
    assert res_fp["fatal_abort_classification"] == "FINGERPRINT_MISMATCH"
    assert res_fp["cases"][1]["outcome_classification"] == "SKIPPED_AFTER_ABORT"

    # 4. Unauthorized endpoint / wrong max_retries -> FATAL_ABORTED
    res_ep = runner.run_multi_category_pilot(
        staging_root=tmp_path / "f4",
        provider_factory=lambda ctx, c: _make_mock_provider(pilot_ctx=ctx, handler=lambda r: _chat_completion_response(r, {}), base_url="https://evil.example/v1"),
    )
    assert res_ep["aborted"] is True
    assert res_ep["fatal_abort_classification"] == "UNAUTHORIZED_ENDPOINT"

    res_ret = runner.run_multi_category_pilot(
        staging_root=tmp_path / "f5",
        provider_factory=lambda ctx, c: _make_mock_provider(pilot_ctx=ctx, handler=lambda r: _chat_completion_response(r, {}), max_retries=1),
    )
    assert res_ret["aborted"] is True
    assert res_ret["fatal_abort_classification"] == "PROVIDER_CONFIGURATION_REJECTION"


def test_05_fatal_abort_model_mismatch_persists_partial_evidence(tmp_path: Path):
    runner = _load_runner()
    out_file = tmp_path / "model_mismatch.json"

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            payload = _build_grounded_payload(body["messages"][1]["content"])
            return _chat_completion_response(request, payload, model="wrong/model-id", req_id="req_mm")
        return _make_mock_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res = runner.run_multi_category_pilot(staging_root=tmp_path / "mm", out_path=out_file, provider_factory=_factory)
    assert res["aborted"] is True
    assert res["fatal_abort_classification"] == "MODEL_IDENTITY_MISMATCH"
    assert res["cases"][0]["outcome_classification"] == "FATAL_ABORTED"
    assert res["cases"][1]["outcome_classification"] == "SKIPPED_AFTER_ABORT"
    assert out_file.exists()


def test_06_deterministic_revision_and_empty_attack_and_ambiguous_c6(tmp_path: Path):
    runner = _load_runner()

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            up = body["messages"][1]["content"]
            ctx_j = _extract_ctx(up)
            ev_id = ctx_j["evidence_items"][0]["evidence_id"]
            if case["slot"] == "P02":
                # Grounded T1071 + ungrounded T9999.999 -> R1 drops T9999.999 and compiles!
                payload = _build_grounded_payload(
                    up,
                    extra_attack_techniques=[{"attack_id": "T9999.999", "technique_name": "Fake", "subtechnique": True, "parent_technique_id": "T9999", "evidence_ids": [ev_id], "revoked": False, "deprecated": False}],
                )
                return _chat_completion_response(request, payload)
            if case["slot"] == "P01":
                # Empty attack_techniques=[] is permitted by DeterministicSigmaCompiler when VERIFIED -> compiles with empty tags
                payload = _build_grounded_payload(up)
                payload["attack_techniques"] = []
                return _chat_completion_response(request, payload)
            # Multi-selection ambiguous 'selection' -> unrepairable C6, no RULE_READY
            payload = _build_grounded_payload(
                up,
                condition="selection",
                extra_selections=[{"selection_id": "sel_2", "field": ctx_j["detection_context"]["required_fields"][0], "operator": "contains", "value": "extra", "evidence_ids": [ev_id]}],
            )
            return _chat_completion_response(request, payload)
        return _make_mock_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res = runner.run_multi_category_pilot(staging_root=tmp_path / "rev", provider_factory=_factory)
    assert res["aborted"] is False
    p01 = [c for c in res["cases"] if c["slot"] == "P01"][0]
    assert p01["final_spec_status"] == "VERIFIED"
    assert p01["outcome_classification"] == "COMPLETED_RULE_READY"

    p02 = [c for c in res["cases"] if c["slot"] == "P02"][0]
    assert p02["final_spec_status"] == "VERIFIED"
    assert p02["revision_status"] == "REVALIDATED_VERIFIED"
    assert len(p02["deterministic_revision_attempt_ids"]) == 1
    assert p02["provider_attempt_ids"]
    assert p02["revision_transformations"]
    assert len(p02["revision_original_draft_sha256"]) == 1
    assert p02["mock_dispatch_count"] == 1
    assert p02["per_case_actual_transport_dispatches"] == 1
    assert p02["responses_received"] == 1

    p03 = [c for c in res["cases"] if c["slot"] == "P03"][0]
    assert p03["outcome_classification"] == "REJECTED_SEMANTIC"
    assert p03["rule_id"] is None


def test_07_case_level_schema_http_timeout_and_offline_isolation(tmp_path: Path):
    runner = _load_runner()

    # Offline mode without provider_factory must fail closed
    with pytest.raises(runner.PilotFatalAbortError, match="OFFLINE_ISOLATION_VIOLATION"):
        runner.run_multi_category_pilot(staging_root=tmp_path / "iso", provider_factory=None, allow_live_groq_network=False)

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            if case["slot"] == "P01":
                return httpx.Response(200, json={"id": "c1", "model": "openai/gpt-oss-20b", "choices": [{"index": 0, "message": {"role": "assistant", "content": "{bad_json"}}]}, headers={"x-request-id": "req_bad"}, request=request)
            if case["slot"] == "P02":
                return httpx.Response(400, json={"error": {"message": "json_validate_failed", "type": "invalid_request_error", "code": "json_validate_failed"}}, headers={"x-request-id": "req_400"}, request=request)
            raise httpx.ReadTimeout("Simulated read timeout", request=request)
        return _make_mock_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res = runner.run_multi_category_pilot(staging_root=tmp_path / "errs", provider_factory=_factory)
    assert res["aborted"] is False
    p01 = [c for c in res["cases"] if c["slot"] == "P01"][0]
    assert p01["json_parse_status"] == "FAILED"
    p02 = [c for c in res["cases"] if c["slot"] == "P02"][0]
    assert p02["json_parse_status"] == "NOT_EXECUTED_HTTP_REJECTED"
    assert p02["pydantic_validation_status"] == "NOT_EXECUTED_HTTP_REJECTED"
    assert p02["token_usage"] == "NOT_RECORDED"
    p03 = [c for c in res["cases"] if c["slot"] == "P03"][0]
    assert p03["json_parse_status"] == "NOT_EXECUTED_NO_RESPONSE"
    assert p03["responses_received"] == 0
    for c in res["cases"]:
        assert c["rule_id"] is None
        assert c["mock_dispatch_count"] <= 1


def test_08_fatal_http_401_and_invalid_response_format_stop_subsequent_dispatches(tmp_path: Path):
    runner = _load_runner()

    # 1. HTTP 401 authentication rejection -> fatal abort after 1st dispatch
    calls_401 = {"n": 0}

    def _f401(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _h(request: httpx.Request) -> httpx.Response:
            calls_401["n"] += 1
            return httpx.Response(401, json={"error": {"message": "Invalid API Key", "type": "authentication_error"}}, headers={"x-request-id": "req_401"}, request=request)
        return _make_mock_provider(pilot_ctx=pilot_ctx, handler=_h)

    res_401 = runner.run_multi_category_pilot(staging_root=tmp_path / "m401", provider_factory=_f401)
    assert calls_401["n"] == 1
    assert res_401["aborted"] is True
    assert res_401["fatal_abort_classification"] == "PROVIDER_CONFIGURATION_REJECTION"
    assert res_401["cases"][0]["outcome_classification"] == "FATAL_ABORTED"
    assert res_401["cases"][0]["json_parse_status"] == "NOT_EXECUTED_HTTP_REJECTED"
    assert res_401["cases"][1]["outcome_classification"] == "SKIPPED_AFTER_ABORT"

    # 2. HTTP 400 invalid response_format (not json_validate_failed) -> fatal abort after 1st dispatch
    calls_rf = {"n": 0}

    def _frf(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _h(request: httpx.Request) -> httpx.Response:
            calls_rf["n"] += 1
            return httpx.Response(400, json={"error": {"message": "Invalid response_format json_schema", "type": "invalid_request_error", "code": "invalid_response_format"}}, headers={"x-request-id": "req_rf"}, request=request)
        return _make_mock_provider(pilot_ctx=pilot_ctx, handler=_h)

    res_rf = runner.run_multi_category_pilot(staging_root=tmp_path / "mrf", provider_factory=_frf)
    assert calls_rf["n"] == 1
    assert res_rf["aborted"] is True
    assert res_rf["fatal_abort_classification"] == "PROVIDER_CONFIGURATION_REJECTION"
    assert res_rf["cases"][1]["outcome_classification"] == "SKIPPED_AFTER_ABORT"


def test_09_live_mode_cannot_bypass_fingerprints_or_budget_or_fail_preflight(tmp_path: Path, monkeypatch):
    runner = _load_runner()

    with pytest.raises(runner.PilotFatalAbortError, match="FINGERPRINT_MISMATCH"):
        runner.run_multi_category_pilot(allow_live_groq_network=True, require_locked_fingerprints=False)

    with pytest.raises(runner.PilotFatalAbortError, match="BUDGET_VIOLATION"):
        runner.run_multi_category_pilot(allow_live_groq_network=True, global_max_dispatches=7)

    # Even with valid args, pre-live offline preflight refusal aborts before any credential/network dispatch
    monkeypatch.setattr(
        runner,
        "run_offline_preflight",
        lambda **kw: {"preflight": {"configured_readiness": False, "fingerprints_verified_count": 0}, "cases": [], "fingerprints": {}},
    )
    with pytest.raises(runner.PilotFatalAbortError, match="FINGERPRINT_MISMATCH"):
        runner.run_multi_category_pilot(allow_live_groq_network=True)
