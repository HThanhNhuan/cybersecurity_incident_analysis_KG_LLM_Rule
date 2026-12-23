"""AW09-WP03-B1-P0 — Mandatory End-to-End Acceptance & Closure Tests (A–F)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from backend.detection_spec.integrated_pipeline_a55 import IntegratedOfflinePipelineA55
from backend.detection_spec.integration_preflight_c0 import IntegrationPreflightServiceC0
from scripts.run_wp03_live_campaign import (
    DEFAULT_ADJUDICATION_REL_PATH,
    FrozenRequestContextResolver,
    _sha256_file_bytes,
    build_groq_execution_adapter,
    reprocess_captured_provider_response,
    run_campaign,
)
from scripts.score_wp03_blind_eval import compute_raw_score, create_blinded_scoring_packet, score_blinded_submission

ROOT = Path(__file__).resolve().parents[2]
FINAL_MANIFEST_PATH = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json"
B0_MANIFEST_PATH = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/b0_final_dispatch_preflight/WP03_B0_FROZEN_CAMPAIGN_MANIFEST.json"


class _FakeUsage:
    prompt_tokens = 110
    completion_tokens = 55
    total_tokens = 165


class _FakeChoice:
    finish_reason = "stop"

    def __init__(self, content: str) -> None:
        self.message = SimpleNamespace(content=content)


class _FakeResponse:
    def __init__(self, content: str) -> None:
        self.id = "chatcmpl-test-001"
        self.model = "openai/gpt-oss-20b"
        self.choices = [_FakeChoice(content)]
        self.usage = _FakeUsage()


class _FakeChatCompletions:
    def __init__(self, contents: List[str], calls_log: list) -> None:
        self._contents = list(contents)
        self._calls_log = calls_log

    def create(self, **kwargs):
        idx = min(len(self._calls_log), len(self._contents) - 1)
        self._calls_log.append({
            "model": kwargs.get("model"),
            "max_completion_tokens": kwargs.get("max_completion_tokens"),
            "messages_count": len(kwargs.get("messages") or []),
            "messages": kwargs.get("messages"),
        })
        return _FakeResponse(self._contents[idx])


class _FakeOpenAIClient:
    def __init__(self, contents: List[str], calls_log: list) -> None:
        self.chat = SimpleNamespace(completions=_FakeChatCompletions(contents, calls_log))


def _valid_approvals() -> tuple[dict, dict, dict, str, str]:
    manifest = json.loads(FINAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    sha = manifest["campaign_manifest_sha256"]
    adj_sha = _sha256_file_bytes(ROOT / DEFAULT_ADJUDICATION_REL_PATH)
    pair_ids = [manifest["requests"][0]["planned_request_id"], manifest["requests"][1]["planned_request_id"]]
    human = {
        "overall_status": "APPROVED",
        "researcher_approval_ref": "TEST-HUMAN-REF",
        "approved_adjudication_artifact_sha256": adj_sha,
        "approved_evaluation_scope": manifest["campaign_id"],
    }
    auth = {
        "live_authorization": "GRANTED",
        "campaign_id": manifest["campaign_id"],
        "campaign_manifest_sha256": sha,
        "approved_adjudication_artifact_sha256": adj_sha,
        "researcher_approval_ref": "TEST-HUMAN-REF",
        "approved_request_ids": pair_ids,
        "total_authorized_cap": 2,
        "authorization_timestamp": "2026-12-05T00:00:00Z",
        "provider_config": manifest["provider_config"],
    }
    return manifest, human, auth, sha, adj_sha


def _ungrounded_draft_json() -> str:
    return json.dumps({
        "title": "Ungrounded Draft",
        "detection_objective": "Ungrounded T9999",
        "attack_techniques": [{"attack_id": "T9999", "technique_name": "Fake", "subtechnique": False, "parent_technique_id": None, "evidence_ids": ["bad-ev"], "revoked": False, "deprecated": False}],
        "log_source": {"category": "process_creation", "product": "windows", "service": None, "dataset": None, "source_evidence_ids": ["bad-ev"]},
        "required_fields": ["CommandLine"],
        "selection_conditions": [{"selection_id": "sel_0", "field": "CommandLine", "operator": "contains", "value": "bad", "evidence_ids": ["bad-ev"], "rationale": "Bad"}],
        "filters": [],
        "condition": "sel_0",
        "rationale": "Ungrounded",
        "evidence_ids": ["bad-ev"],
        "model_confidence": 0.9,
        "limitations": [],
    })


def test_scenario_a_final_cli_dry_run_and_manifest_identity(tmp_path: Path):
    """F01 + Scenario A: Actual final CLI dry-run on final manifest passes with 0 external dispatches."""
    assert FINAL_MANIFEST_PATH.read_text(encoding="utf-8") == B0_MANIFEST_PATH.read_text(encoding="utf-8")
    out_dir = tmp_path / "cli_dry"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/run_wp03_live_campaign.py"), "--manifest", str(FINAL_MANIFEST_PATH), "--out-dir", str(out_dir), "--mode", "dry-run"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "WP03_CAMPAIGN_RUNNER_OK" in proc.stdout
    summary = json.loads((out_dir / "campaign_run_summary.json").read_text(encoding="utf-8"))
    assert summary["mode"] == "dry-run"
    assert summary["dispatched_this_session"] == 0
    assert summary["records_written_this_session"] == 32
    assert summary["campaign_manifest_sha256"] != summary["manifest_file_bytes_sha256"]


def test_scenario_b_controlled_valid_proposal_full_a55_verification_and_compilation():
    """F02 + F03 + Scenario B: Controlled valid mocked proposal invokes C0, Validator, SigmaCompiler, Schema, PySigma."""
    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)
    t_ctrl = SimpleNamespace(
        ticket_id="WP03-TEST-VALID-01",
        title="PowerShell Encoded Execution",
        description="powershell process_creation: Image equals alpha.exe",
        observables=[],
        platform="windows",
        telemetry_source="windows_process_creation",
    )
    f_ctrl = {
        "source_ticket_identity": {"ticket_id": "WP03-TEST-VALID-01"},
        "source_text_fingerprints": {
            "title_sha256": hashlib.sha256(b"PowerShell Encoded Execution").hexdigest(),
            "body_sha256": hashlib.sha256(b"powershell process_creation: Image equals alpha.exe").hexdigest(),
        },
        "kg_projection": "disabled",
        "selected_records": [
            {"evidence_id": "ev-1", "source": "cti_realm", "source_record_id": "sr-1", "evidence_role": "observation", "evidence_type": "indicator", "raw_value": "T1059.001 powershell process_creation: Image equals alpha.exe", "origin": "FLAT_ONLY", "effective_graph_support": False},
            {"evidence_id": "ev-2", "source": "mitre_attack", "source_record_id": "T1059.001", "evidence_role": "reference_knowledge", "evidence_type": "attack_technique", "raw_value": "T1059.001 PowerShell", "origin": "FLAT_ONLY", "effective_graph_support": False},
        ],
    }
    g_ctrl = c0.ground_and_preflight(t_ctrl, f_ctrl, evidence_catalog={r["evidence_id"]: r for r in f_ctrl["selected_records"]}, enable_graph_arm=False)
    ctx_ctrl = pipe.assemble_real_context(t_ctrl, g_ctrl, f_ctrl, runtime_graph=None, enable_graph_arm=False)
    prm_ctrl = pipe.serialize_prompt_offline(ctx_ctrl)
    req_obj = {
        "planned_request_id": "CTRL-01",
        "case_id": "WP03-TEST-VALID-01",
        "arm": "M2",
        "evidence_bundle_id": ctx_ctrl["evidence_bundle"].bundle_id,
        "context_sha256": ctx_ctrl["context_sha256"],
        "prompt_sha256": prm_ctrl["prompt_sha256"],
        "system_prompt": prm_ctrl["system_prompt"],
        "user_prompt": prm_ctrl["user_prompt"],
    }

    class _Resolver:
        def __init__(self):
            self.pipe = pipe
        def resolve_and_verify(self, _r):
            return {"enriched": t_ctrl, "grounding_result": g_ctrl, "context_result": ctx_ctrl, "prompt_result": prm_ctrl}

    valid_json = json.dumps({
        "title": "Valid Grounded Rule",
        "detection_objective": "Detect alpha.exe",
        "attack_techniques": [{"attack_id": "T1059.001", "technique_name": "PowerShell", "subtechnique": True, "parent_technique_id": "T1059", "evidence_ids": ["ev-2"], "revoked": False, "deprecated": False}],
        "log_source": {"category": "process_creation", "product": "windows", "service": None, "dataset": None, "source_evidence_ids": ["ev-1"]},
        "required_fields": ["Image"],
        "selection_conditions": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"], "rationale": "Grounded"}],
        "filters": [],
        "condition": "sel_0",
        "rationale": "Grounded",
        "evidence_ids": ["ev-1", "ev-2"],
        "model_confidence": 0.8,
        "limitations": [],
    })
    calls: List[Dict[str, Any]] = []
    captured_events: List[Dict[str, Any]] = []
    adapter = build_groq_execution_adapter(model="openai/gpt-oss-20b", timeout=45.0, max_completion_tokens=8192, client=_FakeOpenAIClient([valid_json], calls), live_enabled=True, api_key="mock-key")
    resp = adapter(req_obj, on_raw_capture=lambda cap: captured_events.append(cap))
    assert len(calls) == 1
    assert len(captured_events) == 1
    assert captured_events[0]["raw_content"] == valid_json

    out = reprocess_captured_provider_response(req_obj, resp["raw_content"], _Resolver())  # type: ignore[arg-type]
    assert out["status"] == "VERIFIED_AND_COMPILED"
    assert out["compiler_invoked"] is True
    assert out["verified_system_output"] is not None
    assert out["raw_detection_spec_candidate"] is not None
    assert out["verified_system_output"]["sigma_compilation"]["schema_validation_status"] != "NOT_EVALUATED"
    assert out["verified_system_output"]["sigma_compilation"]["replay_status"] == "NOT_EVALUATED"
    assert out["replay_effectiveness"] == "NOT_EVALUATED"


def test_scenario_c_rejected_proposal_and_malformed_capture(tmp_path: Path):
    """F02 + F03 + Scenario C: Rejected proposal & malformed JSON preserve RAW_RESPONSE_CAPTURED and never invoke compiler or extra LLM calls."""
    manifest, human, auth, sha, adj_sha = _valid_approvals()
    calls: List[Dict[str, Any]] = []
    state_dir = tmp_path / "rej_state"
    res = run_campaign(
        FINAL_MANIFEST_PATH,
        tmp_path / "rej_out",
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=sha,
        human_approval_record=human,
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        provider_client=_FakeOpenAIClient([_ungrounded_draft_json()], calls),
        provider_api_key="mock-key",
        expected_adjudication_sha256=adj_sha,
    )
    assert res["dispatched_this_session"] == 1
    assert len(calls) == 1
    events = [json.loads(line) for line in (state_dir / "campaign_ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [e["event_type"] for e in events] == ["DISPATCH_RESERVED", "RAW_RESPONSE_CAPTURED", "FINAL_OUTCOME"]
    assert events[2]["status"] == "VERIFICATION_REJECTED"
    assert events[2]["compiler_invoked"] is False
    assert events[2]["verified_system_output"] is None
    assert events[2]["raw_provider_response"] == events[1]["raw_capture"]["raw_content"]

    # Malformed JSON must still durably write RAW_RESPONSE_CAPTURED before failing parse
    mal_calls: List[Dict[str, Any]] = []
    mal_state = tmp_path / "mal_state"
    run_campaign(
        FINAL_MANIFEST_PATH,
        tmp_path / "mal_out",
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=sha,
        human_approval_record=human,
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=mal_state,
        allow_isolated_test_state=True,
        provider_client=_FakeOpenAIClient(["{BROKEN_JSON"], mal_calls),
        provider_api_key="mock-key",
        expected_adjudication_sha256=adj_sha,
    )
    mal_events = [json.loads(line) for line in (mal_state / "campaign_ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [e["event_type"] for e in mal_events] == ["DISPATCH_RESERVED", "RAW_RESPONSE_CAPTURED", "FINAL_OUTCOME"]
    assert mal_events[1]["raw_capture"]["raw_content"] == "{BROKEN_JSON"
    assert mal_events[2]["status"] == "MALFORMED_RESPONSE"


def test_scenario_d_campaign_wide_budget_across_output_dirs_and_interrupted_skip(tmp_path: Path):
    """F04 + Scenario D: Changing output_dir cannot reset cap=2; lock precedes ledger read; interrupted reservations count & skip."""
    manifest, human, auth, sha, adj_sha = _valid_approvals()
    calls: List[Dict[str, Any]] = []
    state_dir = tmp_path / "shared_campaign_state"
    r1 = run_campaign(
        FINAL_MANIFEST_PATH,
        tmp_path / "out_dir_A",
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=sha,
        human_approval_record=human,
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        provider_client=_FakeOpenAIClient([_ungrounded_draft_json(), _ungrounded_draft_json()], calls),
        provider_api_key="mock-key",
        expected_adjudication_sha256=adj_sha,
    )
    assert r1["lock_acquired_before_ledger_read"] is True
    assert r1["dispatched_this_session"] == 2
    assert r1["remaining_authorized_budget"] == 0

    r2 = run_campaign(
        FINAL_MANIFEST_PATH,
        tmp_path / "out_dir_B",
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=sha,
        human_approval_record=human,
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        provider_client=_FakeOpenAIClient([_ungrounded_draft_json()], calls),
        provider_api_key="mock-key",
        expected_adjudication_sha256=adj_sha,
    )
    assert r2["dispatched_this_session"] == 0
    assert r2["total_reserved_attempts"] == 2
    assert len(calls) == 2

    # Interrupted reservation (DISPATCH_RESERVED without outcome) counts against budget and is never resent
    int_state = tmp_path / "int_state"
    int_state.mkdir(parents=True, exist_ok=True)
    req0 = manifest["requests"][0]
    (int_state / "campaign_ledger.jsonl").write_text(
        json.dumps({
            "event_type": "DISPATCH_RESERVED",
            "campaign_id": manifest["campaign_id"],
            "campaign_manifest_sha256": sha,
            "authorization_fingerprint": "prior-fp",
            "planned_request_id": req0["planned_request_id"],
            "attempt_index": 1,
            "mode": "live",
        }) + "\n",
        encoding="utf-8",
    )
    int_calls: List[Dict[str, Any]] = []
    r_int = run_campaign(
        FINAL_MANIFEST_PATH,
        tmp_path / "int_out",
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=sha,
        human_approval_record=human,
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=int_state,
        allow_isolated_test_state=True,
        provider_client=_FakeOpenAIClient([_ungrounded_draft_json()], int_calls),
        provider_api_key="mock-key",
        expected_adjudication_sha256=adj_sha,
    )
    assert r_int["dispatched_this_session"] == 1
    assert r_int["uncertain_interrupted_skipped"] == [req0["planned_request_id"]]
    assert int_calls == [manifest["requests"][1]["planned_request_id"]] or len(int_calls) == 1


def test_scenario_e_authorization_binding_blocks_mismatches(tmp_path: Path):
    """F05 + Scenario E: Pending approval, adjudication mismatch, full provider_config mismatch, invalid IDs, and incomplete pairs block."""
    manifest, human, auth, sha, adj_sha = _valid_approvals()

    with pytest.raises(PermissionError, match="overall_status=APPROVED"):
        run_campaign(FINAL_MANIFEST_PATH, tmp_path / "e1", mode="live", authorize_live=True, expected_manifest_sha256=sha, human_approval_record={**human, "overall_status": "PENDING_HUMAN_APPROVAL"}, authorization_record=auth, repo_root=ROOT, expected_adjudication_sha256=adj_sha)

    with pytest.raises(PermissionError, match="approved_adjudication_artifact_sha256 mismatch"):
        run_campaign(FINAL_MANIFEST_PATH, tmp_path / "e2", mode="live", authorize_live=True, expected_manifest_sha256=sha, human_approval_record={**human, "approved_adjudication_artifact_sha256": "0" * 64}, authorization_record=auth, repo_root=ROOT, expected_adjudication_sha256=adj_sha)

    bad_cfg = {**manifest["provider_config"], "effective_timeout_seconds": 99.0}
    with pytest.raises(PermissionError, match="full frozen provider_config mismatch"):
        run_campaign(FINAL_MANIFEST_PATH, tmp_path / "e3", mode="live", authorize_live=True, expected_manifest_sha256=sha, human_approval_record=human, authorization_record={**auth, "provider_config": bad_cfg}, repo_root=ROOT, expected_adjudication_sha256=adj_sha)

    with pytest.raises(PermissionError, match="incomplete M2/M3 pairs"):
        run_campaign(FINAL_MANIFEST_PATH, tmp_path / "e4", mode="live", authorize_live=True, expected_manifest_sha256=sha, human_approval_record=human, authorization_record={**auth, "approved_request_ids": [manifest["requests"][0]["planned_request_id"]], "total_authorized_cap": 1}, repo_root=ROOT, expected_adjudication_sha256=adj_sha)

    with pytest.raises(PermissionError, match="invalid approved_request_ids"):
        run_campaign(FINAL_MANIFEST_PATH, tmp_path / "e5", mode="live", authorize_live=True, expected_manifest_sha256=sha, human_approval_record=human, authorization_record={**auth, "approved_request_ids": ["NO-SUCH-REQ"], "total_authorized_cap": 1}, repo_root=ROOT, expected_adjudication_sha256=adj_sha)


def test_scenario_f_recursive_blinding_and_discrete_lc_validation(tmp_path: Path):
    """F07 + Scenario F: Nested arm metadata stripped; L/C in {0,1} enforced; missing eligibility/GT yields NOT_EVALUATED."""
    pkt = create_blinded_scoring_packet(
        "TKT-8841",
        {"arm": "M2", "nested": {"origin": "FLAT", "list_items": [{"enable_graph_arm": False, "kg_projection": "none"}]}},
        {"arm": "M3", "nested": {"origin": "KG_ONLY", "list_items": [{"enable_graph_arm": True, "kg_projection": "v2"}]}},
        evidence_content=[{"evidence_id": "ev-1", "raw_value": "evidence text"}],
        private_key_dir=tmp_path / "keys",
    )
    dumped = json.dumps(pkt["blinded_arms"])
    assert "origin" not in dumped
    assert "enable_graph_arm" not in dumped
    assert "kg_projection" not in dumped
    assert pkt["evidence_content"][0]["raw_value"] == "evidence text"

    with pytest.raises(ValueError, match="INVALID_DISCRETE_METRIC_L"):
        compute_raw_score(1.0, 0.5, 1.0, 1.0, 1.0, 0.0)
    with pytest.raises(ValueError, match="INVALID_DISCRETE_METRIC_C"):
        compute_raw_score(1.0, 1, 1.0, 0.5, 1.0, 0.0)

    assert score_blinded_submission("TKT-8841", "ARM_A", {"T": 1.0, "L": 1, "P": 1.0, "C": 1, "G": 1.0, "U": 0.0}, eligible_for_full_raw_score=False, ground_truth_confirmed=True)["raw_score"] == "NOT_EVALUATED"
    assert score_blinded_submission("TKT-8841", "ARM_A", {"T": 1.0, "L": 1, "P": 1.0, "C": 1, "G": 1.0, "U": 0.0}, eligible_for_full_raw_score=True, ground_truth_confirmed=False)["raw_score"] == "NOT_EVALUATED"
    assert score_blinded_submission("TKT-8841", "ARM_A", {"T": 1.0, "L": 1, "P": 1.0, "C": 1, "G": 1.0, "U": 0.0}, eligible_for_full_raw_score=True, ground_truth_confirmed=True)["raw_score"] == 1.0


def test_micropatch_typeerror_cannot_cause_duplicate_invocation(tmp_path: Path):
    """Micro-patch 1: Internal TypeError inside provider must never trigger a second invocation."""
    manifest, human, auth, sha, adj_sha = _valid_approvals()
    invocations = 0

    def _raising_provider(req_obj, *, on_raw_capture=None):
        nonlocal invocations
        invocations += 1
        raise TypeError("Simulated internal TypeError after dispatch")

    state_dir = tmp_path / "typeerr_state"
    res = run_campaign(
        FINAL_MANIFEST_PATH,
        tmp_path / "typeerr_out",
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=sha,
        human_approval_record=human,
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        provider_dispatch_fn=_raising_provider,
        expected_adjudication_sha256=adj_sha,
    )
    assert invocations == 1
    assert res["total_reserved_attempts"] == 1
    assert res["observed_external_dispatches"] == 0
    events = [json.loads(line) for line in (state_dir / "campaign_ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [e["event_type"] for e in events] == ["DISPATCH_RESERVED", "PROVIDER_FAILURE"]
    assert events[1]["error_type"] == "TypeError"


def test_micropatch_failed_compilation_cannot_produce_verified_and_compiled():
    """Micro-patch 2: gate_passed=True with failed compilation/schema/pySigma must not mark VERIFIED_AND_COMPILED."""
    manifest = json.loads(FINAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    req_obj = json.loads((ROOT / manifest["requests"][0]["request_artifact_path"]).read_text(encoding="utf-8"))

    for comp_st, sch_st, pys_st, expected_st in [
        ("INVALID_SPECIFICATION", "PASS", "PASS", "COMPILATION_FAILED"),
        ("COMPILED", "FAIL", "PASS", "SCHEMA_VALIDATION_FAILED"),
        ("COMPILED", "PASS", "FAIL", "PYSIGMA_PARSE_FAILED"),
    ]:
        class _FakePipe:
            def verify_and_compile_controlled_proposal(self, *_args):
                return {
                    "identity_binding_ok": True,
                    "gate_passed": True,
                    "compiler_invoked": True,
                    "c0_verification": {"accepted": True},
                    "spec_validator": {"status": "VERIFIED"},
                    "sigma_compilation": {
                        "compilation_status": comp_st,
                        "schema_validation_status": sch_st,
                        "pysigma_parse_status": pys_st,
                    },
                }

        class _FakeResolver:
            pipe = _FakePipe()
            def resolve_and_verify(self, _r):
                return {"enriched": None, "grounding_result": {}, "context_result": {}}

        out = reprocess_captured_provider_response(req_obj, _ungrounded_draft_json(), _FakeResolver())  # type: ignore[arg-type]
        assert out["status"] == expected_st
        assert out["verified_system_output"] is None
        assert out["raw_detection_spec_candidate"] is not None
        assert out["replay_effectiveness"] == "NOT_EVALUATED"


def test_micropatch_frozen_provider_settings_and_full_telemetry_across_arms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Micro-patch 3: Env vars cannot alter frozen settings; both arms use identical config & preserve telemetry."""
    monkeypatch.setenv("GROQ_STRUCTURED_OUTPUT_MODE", "json_object")
    monkeypatch.setenv("GROQ_STRUCTURED_OUTPUT_STRICT", "true")
    monkeypatch.setenv("GROQ_TIMEOUT_SECONDS", "12.0")

    manifest, human, auth, sha, adj_sha = _valid_approvals()
    calls: List[Dict[str, Any]] = []
    state_dir = tmp_path / "frozen_cfg_state"
    res = run_campaign(
        FINAL_MANIFEST_PATH,
        tmp_path / "frozen_cfg_out",
        mode="live",
        authorize_live=True,
        expected_manifest_sha256=sha,
        human_approval_record=human,
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        provider_client=_FakeOpenAIClient([_ungrounded_draft_json(), _ungrounded_draft_json()], calls),
        provider_api_key="mock-key",
        expected_adjudication_sha256=adj_sha,
    )
    assert res["total_reserved_attempts"] == 2
    assert res["observed_external_dispatches"] == 0
    events = [json.loads(line) for line in (state_dir / "campaign_ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    outcomes = [e for e in events if e["event_type"] == "FINAL_OUTCOME"]
    assert len(outcomes) == 2
    assert outcomes[0]["effective_provider_config"] == outcomes[1]["effective_provider_config"]
    assert outcomes[0]["effective_provider_config"]["structured_output_mode"] == "json_schema"
    assert outcomes[0]["effective_provider_config"]["strict_json_schema"] is False
    assert outcomes[0]["effective_provider_config"]["effective_timeout_seconds"] == 45.0
    for oc in outcomes:
        telem = oc["provider_telemetry"]
        assert telem["runtime_model"] == "openai/gpt-oss-20b"
        assert telem["request_fingerprint_sha256"]
        assert telem["actual_external_dispatch_count"] == 0
        assert "http_status" in telem
        assert "provider_request_id" in telem
        assert "scientific_cohort_eligible" in telem


def test_micropatch_canonical_state_and_auth_scope_enforced(tmp_path: Path):
    """Micro-patch 4: Non-canonical state dir without test flag, mismatched scope, and cap!=len(ids) are blocked."""
    manifest, human, auth, sha, adj_sha = _valid_approvals()

    with pytest.raises(PermissionError, match="CANONICAL_CAMPAIGN_STATE_REQUIRED"):
        run_campaign(
            FINAL_MANIFEST_PATH,
            tmp_path / "c1",
            mode="live",
            authorize_live=True,
            expected_manifest_sha256=sha,
            human_approval_record=human,
            authorization_record=auth,
            repo_root=ROOT,
            campaign_state_dir=tmp_path / "rogue_state",
            expected_adjudication_sha256=adj_sha,
        )

    with pytest.raises(PermissionError, match="approved_evaluation_scope must match campaign_id"):
        run_campaign(
            FINAL_MANIFEST_PATH,
            tmp_path / "c2",
            mode="live",
            authorize_live=True,
            expected_manifest_sha256=sha,
            human_approval_record={**human, "approved_evaluation_scope": "WRONG_SCOPE"},
            authorization_record=auth,
            repo_root=ROOT,
            expected_adjudication_sha256=adj_sha,
        )

    with pytest.raises(PermissionError, match="total_authorized_cap=1 must equal len\\(approved_request_ids\\)=2"):
        run_campaign(
            FINAL_MANIFEST_PATH,
            tmp_path / "c3",
            mode="live",
            authorize_live=True,
            expected_manifest_sha256=sha,
            human_approval_record=human,
            authorization_record={**auth, "total_authorized_cap": 1},
            repo_root=ROOT,
            expected_adjudication_sha256=adj_sha,
        )
