"""Isolated regression tests for scripts/finalize_task03g_live_results.py."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts import finalize_task03g_live_results as fin
from scripts import run_task03g_improved_benchmark as runner

ROOT = Path(r"c:\CT502H\thesis-cti")


def test_parse_variant_fraction_handles_na_missing_malformed_and_valid():
    assert fin.parse_variant_fraction("N/A")[0] is None
    assert fin.parse_variant_fraction(None) == (None, "MISSING_VALUE")
    assert fin.parse_variant_fraction("") == (None, "NOT_APPLICABLE")
    assert fin.parse_variant_fraction(True)[0] is None
    assert fin.parse_variant_fraction(0.75)[0] is None
    assert fin.parse_variant_fraction("1/0")[0] is None
    assert fin.parse_variant_fraction("3/2")[0] is None
    assert fin.parse_variant_fraction("abc/def")[0] is None
    assert fin.parse_variant_fraction("-1/2")[0] is None
    assert fin.parse_variant_fraction("2/3") == ((2, 3), "OK")
    assert fin.parse_variant_fraction("0/5") == ((0, 5), "OK")


def test_original_manifest_and_runner_hashes_preserved():
    msha = hashlib.sha256(runner.MANIFEST_PATH.read_bytes()).hexdigest()
    assert msha == "50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50"
    rsha = hashlib.sha256((ROOT / "scripts/run_task03g_improved_benchmark.py").read_bytes()).hexdigest()
    assert rsha == "c1f7196229c5bcb8d9db77168695421943af8d2a3228987f90b6deedd86f5897"


def test_standalone_finalizer_with_na_variant_metrics_and_corrupt_response(tmp_path: Path):
    # Build a synthetic 48-cell manifest + run dir using actual saved checkpoint/response schema
    m_cells = []
    seen = {}
    for cid in runner.ALL_16_CASES:
        for cfg in runner.CONFIGS:
            req_sha = hashlib.sha256(f"{cid}:{cfg}".encode()).hexdigest()
            reg_sha = hashlib.sha256(f"reg:{cid}:{cfg}".encode()).hexdigest()
            al_sha = hashlib.sha256(f"al:{cid}:{cfg}".encode()).hexdigest()
            if cid in runner.CONTROL_CASES or cid.startswith("syn_06"):
                act = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
                reused = None
            elif req_sha in seen:
                act = "REUSED_IDENTICAL_BATCH_RESPONSE"
                reused = seen[req_sha]
            else:
                act = "NEW_LIVE_REQUEST"
                reused = None
                seen[req_sha] = f"{cid}__{cfg}"
            m_cells.append({
                "case_id": cid,
                "case_role": "CONTROL_CASE" if cid in runner.CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg,
                "dispatch_action": act,
                "canonical_registry_sha256": reg_sha,
                "alias_map_sha256": al_sha,
                "request_payload_sha256": req_sha,
                "reuses_identical_input_from": reused,
                "budget": {"budget_safe": True},
            })

    mpath = tmp_path / "MANIFEST.json"
    mpath.write_text(json.dumps({"cells": m_cells}, indent=2), encoding="utf-8")
    msha = hashlib.sha256(mpath.read_bytes()).hexdigest()

    run_dir = tmp_path / "run"
    (run_dir / "responses").mkdir(parents=True)
    (run_dir / "checkpoints").mkdir(parents=True)

    for idx, mc in enumerate(m_cells):
        cid, cfg = mc["case_id"], mc["config"]
        key = f"{cid}__{cfg}"
        if mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            inf_src = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
            rsha_val = "NONE"
            res = {"overall_status": "DETERMINISTIC_PREFLIGHT_ABSTENTION", "abstained": True}
        else:
            inf_src = mc["dispatch_action"]
            content = json.dumps({"idx": idx})
            rsha_val = hashlib.sha256(content.encode()).hexdigest()
            rfile = runner._cache_response_path(run_dir / "responses", mc["request_payload_sha256"], mc["alias_map_sha256"], msha)
            rfile.write_text(json.dumps({
                "transport_status": "OK" if idx % 5 != 4 else "TIMEOUT",
                "inference_latency_seconds": 1.5,
                "prompt_eval_count": 100,
                "eval_count": 20,
                "manifest_sha256": msha,
                "request_sha256": mc["request_payload_sha256"],
                "alias_map_sha256": mc["alias_map_sha256"],
                "model_digest": runner.RUNTIME_CONFIG["pinned_model_digest"],
                "runtime_config": runner.RUNTIME_CONFIG,
                "methodology_version": runner.TASK03G_VERSION,
                "content": content,
                "response_content_sha256": rsha_val,
            }), encoding="utf-8")
            if idx % 5 == 0:
                res = {
                    "overall_status": "SUCCEEDED",
                    "replay": {
                        "sied_v1_metrics": {
                            "confusion_matrix": {"tp": 1, "fp": 0, "tn": 1, "fn": 0},
                            "accounting": {"unknown_label_events": 1, "indeterminate_events": 0, "errored_events": 0, "skipped_events": 0},
                            "exact_repeat_recall": "N/A",
                            "unseen_variant_recall": "N/A",
                        },
                        "sied_v1_traces": [],
                        "benign_robustness_metrics": {"confusion_matrix": {"fp": 0, "tn": 5}},
                    },
                }
            elif idx % 5 == 4:
                res = {"overall_status": "TIMEOUT"}
            else:
                res = {"overall_status": "C0_REJECTED", "failure_category": "C0_REJECTED"}

        (run_dir / "checkpoints" / f"{key}.json").write_text(json.dumps({
            "manifest_sha256": msha,
            "case_id": cid,
            "config": cfg,
            "request_sha256": mc["request_payload_sha256"],
            "canonical_registry_sha256": mc["canonical_registry_sha256"],
            "alias_map_sha256": mc["alias_map_sha256"],
            "response_sha256": rsha_val,
            "inference_source": inf_src,
            "result": res,
        }), encoding="utf-8")

    out_dir = tmp_path / "out"
    summary = fin.audit_and_finalize_live_run(
        run_dir=run_dir,
        manifest_path=mpath,
        expected_manifest_sha256=msha,
        out_dir=out_dir,
    )
    assert summary["integrity"]["additional_llm_inference_executed"] == 0
    assert summary["integrity"]["checkpoint_count"] == 48
    assert summary["generalization"][0]["exact_repeat_cond_recall"] == "N/A"
    assert summary["aggregate"][0]["end_to_end_neg_events_total"] == 23

    # Corrupt response artifact -> rejected
    r0 = sorted((run_dir / "responses").glob("*.json"))[0]
    rec = json.loads(r0.read_text(encoding="utf-8"))
    rec["content"] = "tampered"
    r0.write_text(json.dumps(rec), encoding="utf-8")
    with pytest.raises(RuntimeError, match="FINALIZE_BLOCKED"):
        fin.audit_and_finalize_live_run(run_dir=run_dir, manifest_path=mpath, expected_manifest_sha256=msha, out_dir=out_dir)
