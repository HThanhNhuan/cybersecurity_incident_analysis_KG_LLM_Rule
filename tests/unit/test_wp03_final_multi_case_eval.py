"""WP03 Final Multi-Case Paired Evaluation — Task E Offline Readiness & Replay Tests (Zero Live Inference).

Clearly labeled as engineering feasibility tests using mocked Ollama HTTP transport only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest

from backend.detection_spec.grounded_predicate_selection import LLMPredicateSelectionDraft
from backend.rule_evaluation.app44d_metrics_adapter import aggregate_replay_traces
from backend.rule_execution.app44d_pipeline import replay_events
from backend.rule_execution.execution_models import (
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import parse_condition
from scripts.run_wp03_live_campaign import _sha256_json
from scripts.run_wp03_local_campaign import run_local_campaign

ROOT = Path(__file__).resolve().parents[2]
EVAL_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/final_multi_case_paired_eval"
MANIFEST_PATH = EVAL_DIR / "FINAL_PAIRED_CAMPAIGN_MANIFEST.json"
PENDING_AUTH_PATH = EVAL_DIR / "FINAL_PAIRED_AUTHORIZATION_PENDING.json"
CONTROLLED_DATASET = ROOT / "datasets/app44d_splunk_parity/controlled_events.jsonl"
PINNED_DIGEST = "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe"


@dataclass
class _ControlledEvalEvent:
    benchmark_event_id: str
    ground_truth_label: str
    target_case_ids: List[str]
    normalized_fields: Dict[str, Any]


def _logsource_getter(ev: _ControlledEvalEvent) -> Dict[str, Any]:
    eid = ev.normalized_fields.get("EventID")
    if eid == 1:
        return {"category": "process_creation", "product": "windows"}
    if eid == 3:
        return {"category": "network_connection", "product": "windows"}
    return {"category": "other_event_id", "product": "windows"}


def test_e1_e2_e3_e7_e8_all_6_positive_requests_compile_and_replay(tmp_path: Path):
    """Validate all 6 prepared positive requests (3 cases x M2/M3), direct deterministic_v1, parity, and real replay."""
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    pos_entries = [r for r in man["requests"] if r["generation_eligibility"] == "GENERATION_ELIGIBLE"]
    assert len(pos_entries) == 6

    # E7: Verify shared ticket & base registry parity separately from full-context fingerprints
    for i in range(0, 6, 2):
        r_m2 = json.loads((ROOT / pos_entries[i]["source_request_artifact_path"]).read_text(encoding="utf-8"))
        r_m3 = json.loads((ROOT / pos_entries[i + 1]["source_request_artifact_path"]).read_text(encoding="utf-8"))
        assert r_m2["ticket"] == r_m3["ticket"]
        assert r_m2["predicate_registry"]["observed_predicates"] == r_m3["predicate_registry"]["observed_predicates"]
        assert pos_entries[i]["registry_sha256"] == pos_entries[i + 1]["registry_sha256"]
        assert pos_entries[i]["context_sha256"] != pos_entries[i + 1]["context_sha256"]

    auth = {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": [r["local_request_id"] for r in pos_entries],
        "total_authorized_cap": 6,
        "authorization_timestamp": "2026-12-06T00:00:00Z",
    }

    mock_responses: List[str] = []
    for pe in pos_entries:
        req_obj = json.loads((ROOT / pe["source_request_artifact_path"]).read_text(encoding="utf-8"))
        pids = req_obj["predicate_registry"]["selectable_predicate_ids"]
        cond = " and ".join(pids)
        mock_responses.append(
            LLMPredicateSelectionDraft(
                title=f"Controlled {pe['case_id']} ({pe['arm']})",
                detection_objective=f"Detect {pe['case_id']}",
                log_source_category=None,  # resolved directly by deterministic_v1
                log_source_product=None,
                selected_predicate_ids=pids,
                condition=cond,
                rationale="Engineering feasibility mock selection",
                model_confidence=0.9,
                limitations=["SYNTHETIC_CONTROLLED"],
            ).model_dump_json()
        )
    resp_iter = iter(mock_responses)

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            return httpx.Response(200, json={"model": "gpt-oss:20b", "done": True, "done_reason": "stop", "prompt_eval_count": 2500, "eval_count": 120, "total_duration": 1_000_000_000, "message": {"role": "assistant", "content": next(resp_iter)}})
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_handler))
    out_dir = tmp_path / "out_6pos"
    res = run_local_campaign(
        MANIFEST_PATH,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state_6pos",
        allow_isolated_test_state=True,
        http_client=cli,
    )
    assert res["dispatched_this_session"] == 6

    # E8: Execute actual replay for each of the 3 controlled cases (excluding source observation)
    all_events = [json.loads(l) for l in CONTROLLED_DATASET.read_text(encoding="utf-8").splitlines() if l.strip()]
    source_uids = {"case_01_powershell_encoded": "SGD212_001", "case_02_scheduled_task": "SGD212_016", "case_03_c2_network_connection": "SGD212_031"}

    for pe in pos_entries:
        fo = json.loads((out_dir / pe["local_request_id"] / "final_outcome.json").read_text(encoding="utf-8"))
        assert fo["status"] == "VERIFIED_AND_COMPILED"
        assert fo["compiler_invoked"] is True
        assert fo["verification_result"]["pysigma_validation"]["passed"] is True

        spec = fo["raw_detection_spec_candidate"]
        cid = pe["case_id"]
        eval_evs = [
            _ControlledEvalEvent(
                benchmark_event_id=e["event_uid"],
                ground_truth_label="ATTACK" if e["test_category"] == "POSITIVE" else ("BENIGN" if e["test_category"] == "NEGATIVE" else "UNKNOWN"),
                target_case_ids=[cid],
                normalized_fields=e,
            )
            for e in all_events
            if e["case_id"] == cid and e["event_uid"] != source_uids[cid]
        ]
        preds = [
            ExecutablePredicate(
                selection_id=s["selection_id"],
                field=s["field"],
                operator=PredicateOperator(s["operator"]),
                expected_value=s["value"],
                evidence_ids=list(s["evidence_ids"]),
            )
            for s in spec["selection_conditions"]
        ]
        exec_rule = ExecutableRule(
            rule_id=f"test-{pe['local_request_id'].lower()}",
            case_id=cid,
            title=spec["title"],
            logsource=spec["log_source"],
            predicates=preds,
            condition=ExecutableCondition(condition_raw=spec["condition"], ast_node=parse_condition(spec["condition"]), required_selection_ids=[p.selection_id for p in preds]),
        )
        traces = replay_events(exec_rule, eval_evs, _logsource_getter)
        agg = aggregate_replay_traces(traces)
        if cid == "case_03_c2_network_connection":
            # case_03 only has 1 grounded predicate (DestinationIp='198.51.100.25');
            # DestinationPort=443 is not grounded, so SGD212_035 (same IP, port 80) is FP.
            assert agg["confusion_matrix"] == {"tp": 2, "fp": 1, "tn": 2, "fn": 0}
        else:
            assert agg["confusion_matrix"] == {"tp": 2, "fp": 0, "tn": 3, "fn": 0}


def test_e4_e5_abstention_control_route_and_empty_registry_guard(tmp_path: Path):
    """Abstention controls require explicit opt-in and can never compile an incident rule from an empty registry."""
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    ctrl_entries = [r for r in man["requests"] if r["case_id"] == "TICKET-LIVE-E2E-003"]
    assert len(ctrl_entries) == 2

    auth_no_optin = {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": [r["local_request_id"] for r in ctrl_entries],
        "total_authorized_cap": 2,
        "authorization_timestamp": "2026-12-06T00:00:00Z",
    }

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            # Even if LLM tries to select a fake ID instead of abstaining, materialization rejects!
            fake = LLMPredicateSelectionDraft(title="Fake", detection_objective="Fake", log_source_category="process_creation", selected_predicate_ids=["pred_fake"], condition="pred_fake", rationale="fake", abstain=False).model_dump_json()
            return httpx.Response(200, json={"model": "gpt-oss:20b", "done": True, "done_reason": "stop", "prompt_eval_count": 2000, "eval_count": 100, "total_duration": 1_000_000_000, "message": {"role": "assistant", "content": fake}})
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_ok_handler))
    with pytest.raises(PermissionError, match="NOT_GENERATION_ELIGIBLE"):
        run_local_campaign(
            MANIFEST_PATH, tmp_path / "blk", mode="live", authorize_local=True,
            expected_manifest_sha256=man["campaign_manifest_sha256"], authorization_record=auth_no_optin,
            repo_root=ROOT, campaign_state_dir=tmp_path / "s_blk", allow_isolated_test_state=True, http_client=cli,
        )

    # Now enable allow_abstention_controls in temporary manifest & auth
    man_ctrl = {**{k: v for k, v in man.items() if k != "campaign_manifest_sha256"}, "allow_abstention_controls": True}
    ctrl_sha = _sha256_json(man_ctrl)
    man_ctrl_path = tmp_path / "man_ctrl.json"
    man_ctrl_path.write_text(json.dumps({**man_ctrl, "campaign_manifest_sha256": ctrl_sha}), encoding="utf-8")
    auth_ctrl = {**auth_no_optin, "campaign_manifest_sha256": ctrl_sha, "allow_abstention_controls": True}

    out_ctrl = tmp_path / "out_ctrl"
    run_local_campaign(
        man_ctrl_path, out_ctrl, mode="live", authorize_local=True,
        expected_manifest_sha256=ctrl_sha, authorization_record=auth_ctrl,
        session_max_dispatches=1, repo_root=ROOT, campaign_state_dir=tmp_path / "s_ctrl",
        allow_isolated_test_state=True, http_client=cli,
    )
    fo = json.loads((out_ctrl / ctrl_entries[0]["local_request_id"] / "final_outcome.json").read_text(encoding="utf-8"))
    assert fo["status"] == "MATERIALIZATION_REJECTED"
    assert fo["compiler_invoked"] is False


def test_e6_stopping_rule_halts_after_consecutive_provider_failures(tmp_path: Path):
    """Protocol stopping rule: 3 consecutive provider failures halt session cleanly."""
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    pos_entries = [r for r in man["requests"] if r["generation_eligibility"] == "GENERATION_ELIGIBLE"]
    auth = {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": [r["local_request_id"] for r in pos_entries],
        "total_authorized_cap": 6,
        "authorization_timestamp": "2026-12-06T00:00:00Z",
    }

    def _fail_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            return httpx.Response(500, json={"error": "simulated provider failure"})
        return httpx.Response(404)

    cli = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_fail_handler))
    out_stop = tmp_path / "out_stop"
    res = run_local_campaign(
        MANIFEST_PATH, out_stop, mode="live", authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"], authorization_record=auth,
        repo_root=ROOT, campaign_state_dir=tmp_path / "state_stop",
        allow_isolated_test_state=True, http_client=cli,
    )
    assert res["dispatched_this_session"] == 3
    assert res["remaining_authorized_budget"] == 3
    assert res["stopped_early_reason"] == "STOPPING_RULE_TRIGGERED_CONSECUTIVE_PROVIDER_FAILURES"
