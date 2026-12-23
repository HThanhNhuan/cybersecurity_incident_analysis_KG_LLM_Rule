"""WP03 SIED V1 Final Paired KG Evaluation — Offline Readiness & Replay Tests (Zero Live Inference).

Clearly labeled as offline engineering integration tests using mocked Ollama HTTP transport only.
Does NOT constitute scientific LLM results.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

import httpx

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
from scripts.run_wp03_local_campaign import run_local_campaign

ROOT = Path(__file__).resolve().parents[2]
EVAL_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_final_eval"
MANIFEST_PATH = EVAL_DIR / "SIED_V1_FINAL_CAMPAIGN_MANIFEST.json"
PENDING_AUTH_PATH = EVAL_DIR / "SIED_V1_AUTHORIZATION_PENDING.json"
CASES_DIR = ROOT / "datasets/sigmagen_sied_v1/cases"
PINNED_DIGEST = "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe"


@dataclass
class _SiedEvalEvent:
    benchmark_event_id: str
    ground_truth_label: str
    target_case_ids: List[str]
    normalized_fields: Dict[str, Any]


def _logsource_getter(ev: _SiedEvalEvent) -> Dict[str, Any]:
    return {"category": ev.normalized_fields.get("logsource_category", "unknown"), "product": "windows"}


def test_sied_v1_all_30_positive_requests_compile_and_replay_offline(tmp_path: Path):
    """Offline engineering readiness: all 30 positive requests (15 cases x M2/M3) compile and replay."""
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    pos_entries = [r for r in man["requests"] if r["generation_eligibility"] == "GENERATION_ELIGIBLE"]
    assert len(pos_entries) == 30

    # Verify M2/M3 shared ticket & observed predicate parity, while M3 context differs
    for i in range(0, 30, 2):
        assert pos_entries[i]["shared_input_sha256"] == pos_entries[i + 1]["shared_input_sha256"]
        assert pos_entries[i]["registry_sha256"] == pos_entries[i + 1]["registry_sha256"]
        assert pos_entries[i]["context_sha256"] != pos_entries[i + 1]["context_sha256"]

    auth = {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": [r["local_request_id"] for r in pos_entries],
        "total_authorized_cap": 30,
        "authorization_timestamp": "2026-12-06T00:00:00Z",
    }

    mock_responses: List[str] = []
    for pe in pos_entries:
        req_obj = json.loads((ROOT / pe["source_request_artifact_path"]).read_text(encoding="utf-8"))
        # Select one grounded predicate per distinct field (avoiding AND-ing mutually exclusive values across GEN_01/GEN_02)
        seen_fields = set()
        pids: List[str] = []
        for op in req_obj["predicate_registry"]["observed_predicates"]:
            pid = op["predicate_id"]
            if pid in req_obj["predicate_registry"]["selectable_predicate_ids"] and op["field"] not in seen_fields:
                seen_fields.add(op["field"])
                pids.append(pid)
        mock_responses.append(
            LLMPredicateSelectionDraft(
                title=f"SIED {pe['case_id']} ({pe['arm']})",
                detection_objective=f"Detect {pe['case_id']}",
                log_source_category=None,
                log_source_product=None,
                selected_predicate_ids=pids,
                condition=" and ".join(pids),
                rationale="Offline mocked engineering readiness check",
                model_confidence=0.9,
                limitations=["OFFLINE_MOCK_READINESS"],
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
    out_dir = tmp_path / "out_30pos"
    res = run_local_campaign(
        MANIFEST_PATH,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state_30pos",
        allow_isolated_test_state=True,
        http_client=cli,
    )
    assert res["dispatched_this_session"] == 30

    for pe in pos_entries:
        fo = json.loads((out_dir / pe["local_request_id"] / "final_outcome.json").read_text(encoding="utf-8"))
        assert fo["status"] == "VERIFIED_AND_COMPILED", f"{pe['local_request_id']} failed: {fo.get('verification_result')}"
        assert fo["compiler_invoked"] is True
        assert fo["verification_result"]["pysigma_validation"]["passed"] is True

        spec = fo["raw_detection_spec_candidate"]
        cid = pe["case_id"]
        cdir = CASES_DIR / cid
        eval_lines = [json.loads(l) for l in (cdir / "evaluation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        gt_obj = json.loads((cdir / "ground_truth.json").read_text(encoding="utf-8"))
        gt_map = {g["event_uid"]: g["ground_truth_label"] for g in gt_obj["events"]}

        eval_evs = [
            _SiedEvalEvent(
                benchmark_event_id=e["event_uid"],
                ground_truth_label=gt_map[e["event_uid"]],
                target_case_ids=[cid],
                normalized_fields=e,
            )
            for e in eval_lines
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
        assert agg["total_events"] == len(eval_evs)


def test_sied_v1_abstention_controls_blocked_and_empty_registry_guarded(tmp_path: Path):
    """Offline engineering readiness: syn_08 abstention controls require opt-in and never compile."""
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    ctrl_entries = [r for r in man["requests"] if r["generation_eligibility"] != "GENERATION_ELIGIBLE"]
    assert len(ctrl_entries) == 2

    auth_no_opt = {
        **pending,
        "live_authorization": "GRANTED",
        "approved_request_ids": [r["local_request_id"] for r in ctrl_entries],
        "total_authorized_cap": 2,
        "authorization_timestamp": "2026-12-06T00:00:00Z",
    }
    cli0 = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})))
    import pytest
    with pytest.raises(PermissionError, match="NOT_GENERATION_ELIGIBLE"):
        run_local_campaign(
            MANIFEST_PATH,
            tmp_path / "out_ctrl0",
            mode="live",
            authorize_local=True,
            expected_manifest_sha256=man["campaign_manifest_sha256"],
            authorization_record=auth_no_opt,
            repo_root=ROOT,
            campaign_state_dir=tmp_path / "state_ctrl0",
            allow_isolated_test_state=True,
            http_client=cli0,
        )

    man_opt = {**man, "allow_abstention_controls": True}
    from scripts.run_wp03_live_campaign import _sha256_json
    opt_sha = _sha256_json({k: v for k, v in man_opt.items() if k != "campaign_manifest_sha256"})
    man_opt["campaign_manifest_sha256"] = opt_sha
    opt_manifest = tmp_path / "opt_manifest.json"
    opt_manifest.write_text(json.dumps(man_opt), encoding="utf-8")
    auth_opt = {**auth_no_opt, "allow_abstention_controls": True, "campaign_manifest_sha256": opt_sha}

    def _ctrl_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "gpt-oss:20b", "digest": PINNED_DIGEST}]})
        if request.url.path == "/api/chat":
            draft = LLMPredicateSelectionDraft(title="Ctrl", detection_objective="Ctrl", selected_predicate_ids=[], condition="", rationale="Insufficient telemetry", model_confidence=0.1, abstain=True).model_dump_json()
            return httpx.Response(200, json={"model": "gpt-oss:20b", "done": True, "done_reason": "stop", "prompt_eval_count": 1000, "eval_count": 40, "total_duration": 1000, "message": {"role": "assistant", "content": draft}})
        return httpx.Response(404)

    cli1 = httpx.Client(base_url="http://127.0.0.1:11434", transport=httpx.MockTransport(_ctrl_handler))
    out_opt = tmp_path / "out_ctrl1"
    res1 = run_local_campaign(
        opt_manifest,
        out_opt,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=opt_sha,
        authorization_record=auth_opt,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state_ctrl1",
        allow_isolated_test_state=True,
        http_client=cli1,
    )
    assert res1["dispatched_this_session"] == 2
    for ce in ctrl_entries:
        fo = json.loads((out_opt / ce["local_request_id"] / "final_outcome.json").read_text(encoding="utf-8"))
        assert fo["status"] == "MODEL_ABSTENTION"
        assert fo["compiler_invoked"] is False
