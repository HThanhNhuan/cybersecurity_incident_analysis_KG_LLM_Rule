"""WP03 SIED V1 Balanced Treatment — Offline Mocked Integration Validation (Zero Live Inference).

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
EVAL_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_balanced_eval"
MANIFEST_PATH = EVAL_DIR / "SIED_V1_BALANCED_CAMPAIGN_MANIFEST.json"
PENDING_AUTH_PATH = EVAL_DIR / "SIED_V1_BALANCED_AUTHORIZATION_PENDING.json"
APPROVED_GT_PATH = EVAL_DIR / "SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json"
APPROVED_REPLAY_PATH = EVAL_DIR / "SIED_V1_BALANCED_REPLAY_MANIFEST_APPROVED.json"
FAIRNESS_PATH = EVAL_DIR / "SIED_V1_BALANCED_PROMPT_FAIRNESS_AUDIT.json"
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


def test_sied_v1_balanced_32_requests_offline_readiness(tmp_path: Path):
    """Verify balanced M2/M3 fairness and run all 32 requests (30 positive + 2 abstention ctrl) offline."""
    fairness = json.loads(FAIRNESS_PATH.read_text(encoding="utf-8"))
    assert fairness["all_pairs_fairness_verified"] is True
    assert fairness["positive_pairs_with_equalized_atk_prior"] == 15
    assert fairness["selectable_predicate_range_positives"] == [2, 4]
    assert fairness["syn_08_identical_context_and_prompt"] is True

    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    pending = json.loads(PENDING_AUTH_PATH.read_text(encoding="utf-8"))
    assert man["total_requests"] == 32
    assert man["positive_request_count"] == 30
    assert man["abstention_control_request_count"] == 2
    assert man["allow_abstention_controls"] is True

    auth = {
        **pending,
        "live_authorization": "GRANTED",
        "authorization_timestamp": "2026-12-06T00:00:00Z",
    }

    mock_responses: List[str] = []
    for entry in man["requests"]:
        req_obj = json.loads((ROOT / entry["source_request_artifact_path"]).read_text(encoding="utf-8"))
        if entry["generation_eligibility"] != "GENERATION_ELIGIBLE":
            mock_responses.append(
                LLMPredicateSelectionDraft(
                    title="Abstention Control",
                    detection_objective="Insufficient telemetry",
                    selected_predicate_ids=[],
                    condition="",
                    rationale="No observed telemetry",
                    model_confidence=0.1,
                    abstain=True,
                ).model_dump_json()
            )
            continue

        seen_fields = set()
        pids: List[str] = []
        for op in req_obj["predicate_registry"]["observed_predicates"]:
            pid = op["predicate_id"]
            if pid in req_obj["predicate_registry"]["selectable_predicate_ids"] and op["field"] not in seen_fields:
                seen_fields.add(op["field"])
                pids.append(pid)
        mock_responses.append(
            LLMPredicateSelectionDraft(
                title=f"Balanced {entry['case_id']} ({entry['arm']})",
                detection_objective=f"Detect {entry['case_id']}",
                selected_predicate_ids=pids,
                condition=" and ".join(pids),
                rationale="Offline mocked readiness check",
                model_confidence=0.9,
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
    out_dir = tmp_path / "out_32"
    res = run_local_campaign(
        MANIFEST_PATH,
        out_dir,
        mode="live",
        authorize_local=True,
        expected_manifest_sha256=man["campaign_manifest_sha256"],
        authorization_record=auth,
        repo_root=ROOT,
        campaign_state_dir=tmp_path / "state_32",
        allow_isolated_test_state=True,
        http_client=cli,
    )
    assert res["dispatched_this_session"] == 32

    approved_gt = json.loads(APPROVED_GT_PATH.read_text(encoding="utf-8"))
    approved_replay = json.loads(APPROVED_REPLAY_PATH.read_text(encoding="utf-8"))
    assert approved_replay["ground_truth_review_status"] == "APPROVED_BY_RESEARCHER"
    approved_gt_by_case = {c["case_id"]: {e["event_uid"]: e["final_label"] for e in c["events"]} for c in approved_gt["cases"]}
    assert approved_gt_by_case["pub_02_otrf_netsh_firewall"]["PUB02_EVAL_01"] == "UNKNOWN"

    for entry in man["requests"]:
        fo = json.loads((out_dir / entry["local_request_id"] / "final_outcome.json").read_text(encoding="utf-8"))
        if entry["generation_eligibility"] != "GENERATION_ELIGIBLE":
            assert fo["status"] == "MODEL_ABSTENTION"
            assert fo["compiler_invoked"] is False
            continue
        assert fo["status"] == "VERIFIED_AND_COMPILED"
        assert fo["verification_result"]["pysigma_validation"]["passed"] is True
        spec = fo["raw_detection_spec_candidate"]
        cid = entry["case_id"]
        cdir = CASES_DIR / cid
        eval_lines = [json.loads(l) for l in (cdir / "evaluation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        gt_map = approved_gt_by_case[cid]
        eval_evs = [_SiedEvalEvent(e["event_uid"], gt_map[e["event_uid"]], [cid], e) for e in eval_lines]
        preds = [ExecutablePredicate(selection_id=s["selection_id"], field=s["field"], operator=PredicateOperator(s["operator"]), expected_value=s["value"], evidence_ids=list(s["evidence_ids"])) for s in spec["selection_conditions"]]
        exec_rule = ExecutableRule(rule_id=f"bal-{entry['local_request_id'].lower()}", case_id=cid, title=spec["title"], logsource=spec["log_source"], predicates=preds, condition=ExecutableCondition(condition_raw=spec["condition"], ast_node=parse_condition(spec["condition"]), required_selection_ids=[p.selection_id for p in preds]))
        agg = aggregate_replay_traces(replay_events(exec_rule, eval_evs, _logsource_getter))
        assert agg["total_events"] == len(eval_evs)
        if cid == "pub_02_otrf_netsh_firewall":
            # PUB02_EVAL_01 is UNKNOWN (not ATTACK), so TP=0 and UNKNOWN is excluded from TN
            assert agg["confusion_matrix"]["tp"] == 0
            assert agg["confusion_matrix"]["tn"] == 1
