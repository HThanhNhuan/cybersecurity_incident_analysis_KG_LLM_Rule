"""AW09 — Focused Offline Tests for Local Ollama Paired Campaign Runner."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest

from scripts.run_wp03_live_campaign import _sha256_json
from scripts.run_wp03_local_campaign import run_local_campaign
from scripts.score_wp03_blind_eval import build_local_pair_evaluation_packet

ROOT = Path(__file__).resolve().parents[2]
LOCAL_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign"
LOCAL_MANIFEST_PATH = LOCAL_DIR / "WP03_LOCAL_CAMPAIGN_MANIFEST.json"
PENDING_AUTH_PATH = LOCAL_DIR / "authorization_record.local.pending.json"
PINNED_DIGEST = "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe"

VALID_DRAFT_JSON = json.dumps({
    "title": "Suspicious Windows Process",
    "detection_objective": "Detect suspicious process creation",
    "attack_techniques": [],
    "log_source": {
        "category": "process_creation",
        "product": "windows",
        "source_evidence_ids": ["EV-001"],
    },
    "required_fields": ["CommandLine"],
    "selection_conditions": [
        {
            "selection_id": "sel_0",
            "field": "CommandLine",
            "operator": "contains",
            "value": "powershell",
            "evidence_ids": ["EV-001"],
            "rationale": "PowerShell indicator",
        }
    ],
    "filters": [],
    "condition": "sel_0",
    "rationale": "Grounded rationale",
    "evidence_ids": ["EV-001"],
    "model_confidence": 0.75,
    "limitations": [],
})


def _pair1_auth(man: Dict[str, Any], pending: Dict[str, Any]) -> Dict[str, Any]:
    pair1_ids = [man["requests"][0]["local_request_id"], man["requests"][1]["local_request_id"]]
    return {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": pair1_ids,
        "total_authorized_cap": 2,
        "authorization_timestamp": "2026-12-05T00:00:00Z",
    }


def _mock_http_client(
    *,
    digest: str = PINNED_DIGEST,
    done: bool = True,
    done_reason: str = "stop",
    content: str = VALID_DRAFT_JSON,
    raw_chat_bytes: bytes | None = None,
    raise_chat_exc: Exception | None = None,
    chat_calls: List[Dict[str, Any]],
) -> httpx.Client:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": digest}]})
        if request.url.path == "/api/chat":
            payload = json.loads(request.content.decode("utf-8"))
            chat_calls.append(payload)
            if raise_chat_exc is not None:
                raise raise_chat_exc
            if raw_chat_bytes is not None:
                return httpx.Response(200, content=raw_chat_bytes, headers={"content-type": "application/json"})
            return httpx.Response(
                200,
                json={
                    "model": "gpt-oss:20b",
                    "done": done,
                    "done_reason": done_reason,
                    "prompt_eval_count": 4300,
                    "eval_count": 200,
                    "load_duration": 500_000_000,
                    "prompt_eval_duration": 1_000_000_000,
                    "eval_duration": 2_000_000_000,
                    "total_duration": 3_500_000_000,
                    "message": {"role": "assistant", "content": content},
                },
            )
        return httpx.Response(404)

    return httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_handler))


def test_local_cli_dry_run_and_pending_auth_blocks(tmp_path: Path):
    out_dry = tmp_path / "dry"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/run_wp03_local_campaign.py"),
            "--manifest",
            str(LOCAL_MANIFEST_PATH),
            "--out-dir",
            str(out_dry),
            "--mode",
            "dry-run",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "WP03_LOCAL_CAMPAIGN_RUNNER_OK" in proc.stdout
    summary = json.loads((out_dry / "local_campaign_summary.json").read_text(encoding="utf-8"))
    assert summary["dispatched_this_session"] == 0
    assert summary["records_written_this_session"] == 32

    man = json.loads(LOCAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    with pytest.raises(PermissionError, match="live_authorization=GRANTED required"):
        run_local_campaign(
            LOCAL_MANIFEST_PATH,
            tmp_path / "blk",
            mode="live",
            authorize_local=True,
            expected_manifest_sha256=man["campaign_manifest_sha256"],
            authorization_record=pending,
            repo_root=ROOT,
        )


def test_scenario_a_valid_draft_accepted_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    man = json.loads(LOCAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    auth = _pair1_auth(man, pending)
    calls: List[Dict[str, Any]] = []

    def _fake_reprocess(req_obj: Dict[str, Any], raw_content: str | None, resolver: Any) -> Dict[str, Any]:
        return {
            "status": "VERIFIED_AND_COMPILED",
            "raw_detection_spec_candidate": json.loads(raw_content or "{}"),
            "verification_result": {"gate_passed": True, "errors": []},
            "verified_system_output": {"sigma_yaml": "title: Mocked Rule\nstatus: experimental\n"},
            "compiler_invoked": True,
        }

    monkeypatch.setattr("scripts.run_wp03_local_campaign.reprocess_captured_provider_response", _fake_reprocess)

    state_dir = tmp_path / "state_a"
    out_dir = tmp_path / "out_a"
    res = run_local_campaign(
        LOCAL_MANIFEST_PATH,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        http_client=_mock_http_client(chat_calls=calls),
    )
    assert res["dispatched_this_session"] == 1
    lid = man["requests"][0]["local_request_id"]
    outcome = json.loads((out_dir / lid / "final_outcome.json").read_text(encoding="utf-8"))
    assert outcome["status"] == "VERIFIED_AND_COMPILED"
    assert outcome["compiler_invoked"] is True
    assert outcome["verified_system_output"]["sigma_yaml"].startswith("title: Mocked Rule")
    assert outcome["telemetry"]["prompt_tokens"] == 4300
    assert outcome["telemetry"]["generated_tokens"] == 200
    assert outcome["telemetry"]["model_digest"] == PINNED_DIGEST


def test_scenario_b_valid_draft_verification_rejected(tmp_path: Path):
    man = json.loads(LOCAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    auth = _pair1_auth(man, pending)
    calls: List[Dict[str, Any]] = []
    state_dir = tmp_path / "state_b"
    out_dir = tmp_path / "out_b"

    run_local_campaign(
        LOCAL_MANIFEST_PATH,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_dir,
        allow_isolated_test_state=True,
        http_client=_mock_http_client(chat_calls=calls),
    )
    lid = man["requests"][0]["local_request_id"]
    outcome = json.loads((out_dir / lid / "final_outcome.json").read_text(encoding="utf-8"))
    assert outcome["status"] == "VERIFICATION_REJECTED"
    assert outcome["compiler_invoked"] is False
    assert outcome["verified_system_output"] is None
    assert outcome["verification_result"]["gate_passed"] is False


def test_scenario_c_and_h_token_exhaustion_and_resume(tmp_path: Path):
    man = json.loads(LOCAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    auth = _pair1_auth(man, pending)

    len_calls: List[Dict[str, Any]] = []
    state_ok = tmp_path / "state_ok"
    out_ok = tmp_path / "out_ok"
    r1 = run_local_campaign(
        LOCAL_MANIFEST_PATH,
        out_ok,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_ok,
        allow_isolated_test_state=True,
        http_client=_mock_http_client(done_reason="length", chat_calls=len_calls),
    )
    assert r1["dispatched_this_session"] == 1
    assert len(len_calls) == 1
    assert len_calls[0]["options"] == {"num_gpu": 0, "num_ctx": 16384, "num_predict": 8192}
    ok_events = [json.loads(l) for l in (state_ok / "campaign_ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [e["event_type"] for e in ok_events] == ["DISPATCH_RESERVED", "RAW_RESPONSE_CAPTURED", "FINAL_OUTCOME"]
    assert ok_events[2]["status"] == "TOKEN_EXHAUSTION"
    assert ok_events[2]["compiler_invoked"] is False
    assert ok_events[2]["verified_system_output"] is None

    # Resume dispatches only second request (no duplicate)
    r2 = run_local_campaign(
        LOCAL_MANIFEST_PATH,
        out_ok,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=state_ok,
        allow_isolated_test_state=True,
        http_client=_mock_http_client(done_reason="stop", chat_calls=len_calls),
    )
    assert r2["previously_reserved_attempts"] == 1
    assert r2["dispatched_this_session"] == 1
    assert r2["remaining_authorized_budget"] == 0
    assert len(len_calls) == 2


def test_scenario_d_malformed_http_and_invalid_json_preservation(tmp_path: Path):
    man = json.loads(LOCAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    auth = _pair1_auth(man, pending)

    # d1: Malformed HTTP envelope (raw_ollama_http_response.json preserved before json.loads fails)
    calls_d1: List[Dict[str, Any]] = []
    state_d1 = tmp_path / "state_d1"
    out_d1 = tmp_path / "out_d1"
    run_local_campaign(
        LOCAL_MANIFEST_PATH,
        out_d1,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_d1,
        allow_isolated_test_state=True,
        http_client=_mock_http_client(raw_chat_bytes=b"{not-valid-http-json", chat_calls=calls_d1),
    )
    lid = man["requests"][0]["local_request_id"]
    assert (out_d1 / lid / "raw_ollama_http_response.json").read_bytes() == b"{not-valid-http-json"
    d1_events = [json.loads(l) for l in (state_d1 / "campaign_ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [e["event_type"] for e in d1_events] == ["DISPATCH_RESERVED", "RAW_RESPONSE_CAPTURED", "PROVIDER_FAILURE"]
    assert d1_events[2]["status"] == "MALFORMED_RESPONSE"

    # d2: Valid HTTP envelope with invalid model JSON content
    calls_d2: List[Dict[str, Any]] = []
    state_d2 = tmp_path / "state_d2"
    out_d2 = tmp_path / "out_d2"
    run_local_campaign(
        LOCAL_MANIFEST_PATH,
        out_d2,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_d2,
        allow_isolated_test_state=True,
        http_client=_mock_http_client(content="{invalid-model-json", chat_calls=calls_d2),
    )
    raw_prov_d2 = json.loads((out_d2 / lid / "raw_provider_response.json").read_text(encoding="utf-8"))
    assert raw_prov_d2["raw_content"] == "{invalid-model-json"
    outcome_d2 = json.loads((out_d2 / lid / "final_outcome.json").read_text(encoding="utf-8"))
    assert outcome_d2["status"] == "MALFORMED_RESPONSE"
    assert outcome_d2["compiler_invoked"] is False


def test_scenario_e_timeout_classification(tmp_path: Path):
    man = json.loads(LOCAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    auth = _pair1_auth(man, pending)
    calls: List[Dict[str, Any]] = []
    state_e = tmp_path / "state_e"
    out_e = tmp_path / "out_e"

    run_local_campaign(
        LOCAL_MANIFEST_PATH,
        out_e,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        session_max_dispatches=1,
        repo_root=ROOT,
        campaign_state_dir=state_e,
        allow_isolated_test_state=True,
        http_client=_mock_http_client(raise_chat_exc=httpx.ReadTimeout("timed out"), chat_calls=calls),
    )
    events = [json.loads(l) for l in (state_e / "campaign_ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [e["event_type"] for e in events] == ["DISPATCH_RESERVED", "PROVIDER_FAILURE"]
    assert events[1]["status"] == "TIMEOUT"
    lid = man["requests"][0]["local_request_id"]
    assert (out_e / lid / "provider_failure.json").exists()


def test_scenario_f_and_g_preflight_blocks_before_reservation(tmp_path: Path):
    man = json.loads(LOCAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    auth = _pair1_auth(man, pending)

    # (g) Model digest mismatch blocks BEFORE DISPATCH_RESERVED and BEFORE /api/chat
    bad_calls: List[Dict[str, Any]] = []
    state_g = tmp_path / "state_g"
    with pytest.raises(RuntimeError, match="LOCAL_MODEL_DIGEST_MISMATCH"):
        run_local_campaign(
            LOCAL_MANIFEST_PATH,
            tmp_path / "out_g",
            mode="live",
            authorize_local=True,
            expected_manifest_sha256=man["campaign_manifest_sha256"],
            authorization_record=auth,
            session_max_dispatches=1,
            repo_root=ROOT,
            campaign_state_dir=state_g,
            allow_isolated_test_state=True,
            http_client=_mock_http_client(digest="0" * 64, chat_calls=bad_calls),
        )
    assert len(bad_calls) == 0
    assert not (state_g / "campaign_ledger.jsonl").exists()

    # (f) Source request hash mismatch blocks BEFORE DISPATCH_RESERVED and BEFORE /api/chat
    tampered_req = tmp_path / "tampered_req.json"
    orig_req = json.loads((ROOT / man["requests"][0]["source_request_artifact_path"]).read_text(encoding="utf-8"))
    orig_req["prompt_sha256"] = "f" * 64
    tampered_req.write_text(json.dumps(orig_req), encoding="utf-8")

    tampered_man = json.loads(json.dumps(man))
    tampered_man["requests"][0]["source_request_artifact_path"] = str(tampered_req)
    # Recompute manifest hash with tampered pointer while keeping original entry canonical_request_sha256
    no_sha = {k: v for k, v in tampered_man.items() if k != "campaign_manifest_sha256"}
    tampered_sha = _sha256_json(no_sha)
    tampered_man["campaign_manifest_sha256"] = tampered_sha
    tampered_man_path = tmp_path / "tampered_manifest.json"
    tampered_man_path.write_text(json.dumps(tampered_man), encoding="utf-8")
    tampered_auth = {**auth, "campaign_manifest_sha256": tampered_sha}

    state_f = tmp_path / "state_f"
    calls_f: List[Dict[str, Any]] = []
    with pytest.raises(ValueError, match="SOURCE_REQUEST_HASH_MISMATCH"):
        run_local_campaign(
            tampered_man_path,
            tmp_path / "out_f",
            mode="live",
            authorize_local=True,
            expected_manifest_sha256=tampered_sha,
            authorization_record=tampered_auth,
            session_max_dispatches=1,
            repo_root=ROOT,
            campaign_state_dir=state_f,
            allow_isolated_test_state=True,
            http_client=_mock_http_client(chat_calls=calls_f),
        )
    assert len(calls_f) == 0
    assert not (state_f / "campaign_ledger.jsonl").exists()


def test_scenario_i_raw_artifacts_and_blinded_scoring_packet(tmp_path: Path):
    man = json.loads(LOCAL_MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    auth = _pair1_auth(man, pending)
    calls: List[Dict[str, Any]] = []
    state_i = tmp_path / "state_i"
    out_i = tmp_path / "out_i"

    run_local_campaign(
        LOCAL_MANIFEST_PATH,
        out_i,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=state_i,
        allow_isolated_test_state=True,
        http_client=_mock_http_client(chat_calls=calls),
    )

    lid0 = man["requests"][0]["local_request_id"]
    lid1 = man["requests"][1]["local_request_id"]
    for lid in (lid0, lid1):
        req_dir = out_i / lid
        for fname in (
            "raw_ollama_http_response.json",
            "raw_provider_response.json",
            "final_outcome.json",
        ):
            assert (req_dir / fname).exists(), f"Missing {fname} for {lid}"

    o0 = json.loads((out_i / lid0 / "final_outcome.json").read_text(encoding="utf-8"))
    o1 = json.loads((out_i / lid1 / "final_outcome.json").read_text(encoding="utf-8"))
    # Requests 0 and 1 are TKT-8841 M3 and M2
    m3_out, m2_out = (o0, o1) if o0["arm"] == "M3" else (o1, o0)
    pkt = build_local_pair_evaluation_packet(
        "TKT-8841",
        m2_out,
        m3_out,
        kg_exclusive_evidence_ids=["EV-001", "EV-999"],
        private_key_dir=tmp_path / "keys",
    )
    blinded = pkt["blinded_scoring_packet"]
    assert blinded["case_id"] == "TKT-8841"
    assert set(blinded["blinded_arms"].keys()) == {"ARM_A", "ARM_B"}
    assert "arm" not in blinded["blinded_arms"]["ARM_A"]
    assert "arm" not in blinded["blinded_arms"]["ARM_B"]
    assert (tmp_path / "keys" / "TKT-8841_unblinding_key.json").exists()

    diag = pkt["kg_diagnostic_metrics_separate_from_primary_score"]
    assert diag["kg_exclusive_lineage_status"] == "KNOWN"
    assert diag["kg_exclusive_serialized_count"] == 2
    assert diag["kg_exclusive_cited_by_raw_candidate"] == ["EV-001"]
    assert diag["kg_exclusive_accepted_by_verification"] == "NOT_AVAILABLE_WITHOUT_PER_EVIDENCE_ADJUDICATION"
    assert diag["kg_exclusive_relevant_by_adjudication"] == "NOT_AVAILABLE"
    assert "local_request_id" not in blinded["blinded_arms"]["ARM_A"]
    assert "local_request_id" not in blinded["blinded_arms"]["ARM_B"]

    pkt_na = build_local_pair_evaluation_packet("TICKET-LLM-001", m2_out, m3_out, kg_exclusive_evidence_ids=[])
    assert pkt_na["kg_diagnostic_metrics_separate_from_primary_score"]["kg_exclusive_cited_by_raw_candidate"] == "N/A"

    pkt_unk = build_local_pair_evaluation_packet("TICKET-LLM-001", m2_out, m3_out, kg_exclusive_evidence_ids=None)
    assert pkt_unk["kg_diagnostic_metrics_separate_from_primary_score"]["kg_exclusive_lineage_status"] == "UNKNOWN_NOT_PROVIDED"
    assert pkt_unk["kg_diagnostic_metrics_separate_from_primary_score"]["kg_exclusive_serialized_count"] == "UNKNOWN"
