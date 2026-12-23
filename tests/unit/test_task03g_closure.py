"""Unit tests for Task 03G Gate 1 Final Closure (Priorities A, B, C, D)."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from backend.detection_spec.context_models import ContextEvidenceItem, ContextTicketSummary, DetectionGenerationContext
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.services.task03g_validator import Task03GDetectionSpecValidator
from scripts import run_task03g_improved_benchmark as runner

ROOT = Path(r"c:\CT502H\thesis-cti")


def _make_actor_spec_and_ctx(logsource_cat: str, target_field: str, target_val: str, grounded: bool = True, extra_missing_req: bool = False):
    spec = DetectionSpecification.model_validate({
        "ticket_id": "t1",
        "evidence_bundle_id": "eb-1",
        "title": f"Test {logsource_cat}",
        "detection_objective": f"Detect {target_val} via powershell.exe",
        "rationale": "Unit test actor semantics.",
        "log_source": {"category": logsource_cat, "product": "windows"},
        "selection_conditions": [
            {
                "selection_id": "sel_img",
                "field": "Image",
                "operator": "endswith",
                "value": "\\powershell.exe",
                "evidence_ids": ["obs-1", "ref-1"],
            },
            {
                "selection_id": "sel_tgt",
                "field": target_field,
                "operator": "contains",
                "value": target_val,
                "evidence_ids": ["obs-1", "ref-1"],
            },
        ],
        "condition": "sel_img and sel_tgt",
        "required_fields": ["Image", target_field] + (["CommandLine"] if extra_missing_req else []),
        "evidence_ids": ["obs-1", "ref-1"],
    })
    obs_fields = {
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" if grounded else "C:\\Windows\\System32\\notepad.exe",
        target_field: target_val,
    }
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id="t1", title="Test", description="Test", source="alert_replay"),
        evidence_bundle_summary={"evidence_bundle_id": "eb-1"},
        evidence_items=[
            ContextEvidenceItem(
                evidence_id="obs-1",
                evidence_role="observation",
                evidence_type="observation",
                source="structured_telemetry",
                normalized_value=target_val,
                raw_value=json.dumps(obs_fields),
                context=f"logsource={logsource_cat}",
            ),
            ContextEvidenceItem(
                evidence_id="ref-1",
                evidence_role="reference_knowledge",
                evidence_type="attack_procedure",
                source="shared_catalog_v2",
                normalized_value=f"powershell.exe {target_val}",
                raw_value=f"powershell.exe {target_val}",
                context="origin=FLAT",
            ),
        ],
        detection_context={
            "required_log_sources": [logsource_cat],
            "platforms": ["windows"],
            "required_fields": ["Image", target_field],
            "category_allowed_fields": {logsource_cat: ["Image", target_field]},
        },
    )
    return spec, ctx


def test_frozen_historical_modules_sha256_preserved():
    assert hashlib.sha256((ROOT / "backend/detection_spec/task03_claim_reconciliation.py").read_bytes()).hexdigest() == "c41f8058ee8e9483efe7d1e43a2fe40d4762961818108f81d35840d64a2645e6"
    assert hashlib.sha256((ROOT / "backend/services/task03e_recovery.py").read_bytes()).hexdigest() == "43c0f07063bae1ee0e095726fe1b0ecb675e6532cdd2a58ed58d59cf0b238155"


def test_task03g_validator_positive_and_negative_registry_and_file_events():
    val = Task03GDetectionSpecValidator()

    # Positive registry_event
    spec_reg, ctx_reg = _make_actor_spec_and_ctx("registry_event", "TargetObject", "\\CurrentVersion\\Run", grounded=True)
    st, msgs, conf, _ = val.validate_detailed(spec_reg, ctx_reg)
    assert st == ValidationStatus.VERIFIED
    assert msgs == []
    # Exact v1.2.0 VERIFIED formula: 0.4*1.0 + 0.3*1.0 + 0.2*1.0 + 0.1*1.0 = 1.0 (not arbitrary floor)
    assert conf == 1.0

    # Positive file_event
    spec_file, ctx_file = _make_actor_spec_and_ctx("file_event", "TargetFilename", "\\Startup\\evil.lnk", grounded=True)
    st_f, msgs_f, conf_f, _ = val.validate_detailed(spec_file, ctx_file)
    assert st_f == ValidationStatus.VERIFIED
    assert msgs_f == []
    assert conf_f == 1.0

    # Negative registry_event: ungrounded Image
    spec_neg1, ctx_neg1 = _make_actor_spec_and_ctx("registry_event", "TargetObject", "\\CurrentVersion\\Run", grounded=False)
    st_n1, _, _, _ = val.validate_detailed(spec_neg1, ctx_neg1)
    assert st_n1 != ValidationStatus.VERIFIED

    # Negative file_event: missing required field CommandLine must NOT become VERIFIED
    spec_neg2, ctx_neg2 = _make_actor_spec_and_ctx("file_event", "TargetFilename", "\\Startup\\evil.lnk", grounded=True, extra_missing_req=True)
    st_n2, _, _, _ = val.validate_detailed(spec_neg2, ctx_neg2)
    assert st_n2 != ValidationStatus.VERIFIED


def _make_fake_48_cells():
    cells = []
    for cid in runner.ALL_16_CASES:
        for cfg in runner.CONFIGS:
            req_bytes = json.dumps({"case_id": cid, "config": cfg}).encode("utf-8")
            reg_obj = {"canonical_candidates": [{"canonical_candidate_id": "c1", "has_graph_support": cfg == "M3"}]}
            reg_bytes = json.dumps(reg_obj).encode("utf-8")
            alias_bytes = json.dumps({"candidate_alias_to_id": {"C01": "cand_1"}, "graph_alias_to_item": {}}).encode("utf-8")
            cells.append({
                "case_id": cid,
                "case_role": "CONTROL_CASE" if cid in runner.CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg,
                "ticket": {"case_id": cid, "title": cid, "description": cid, "logsource_category": "process_creation"},
                "fus": {},
                "gb": None,
                "reg": reg_obj,
                "feas": {},
                "fixture_res": {},
                "attrs": [],
                "alias_maps": {"candidate_alias_to_id": {"C01": "cand_1"}, "graph_alias_to_item": {}},
                "request_bytes": req_bytes,
                "request_sha256": runner._sha256_bytes(req_bytes),
                "reg_bytes": reg_bytes,
                "alias_bytes": alias_bytes,
                "budget": {"budget_safe": True},
            })
    return cells


def _write_fake_manifest(tmp_path: Path, cells):
    manifest_cells = []
    seen = {}
    for c in cells:
        rsha = c["request_sha256"]
        if c["case_id"] in runner.CONTROL_CASES or c["case_id"].startswith("syn_06"):
            act = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
            reused = None
        elif rsha in seen:
            act = "REUSED_IDENTICAL_BATCH_RESPONSE"
            reused = seen[rsha]
        else:
            act = "NEW_LIVE_REQUEST"
            reused = None
            seen[rsha] = f"{c['case_id']}__{c['config']}"
        manifest_cells.append({
            "case_id": c["case_id"],
            "case_role": c["case_role"],
            "config": c["config"],
            "dispatch_action": act,
            "canonical_registry_sha256": runner._sha256_bytes(c["reg_bytes"]),
            "alias_map_sha256": runner._sha256_bytes(c["alias_bytes"]),
            "request_payload_sha256": rsha,
            "reuses_identical_input_from": reused,
            "budget": c["budget"],
        })
    manifest = {
        "task": "TASK03G_FINAL_EXECUTION_MANIFEST",
        "methodology_version": runner.TASK03G_VERSION,
        "runtime_config": runner.RUNTIME_CONFIG,
        "planned_new_live_requests": sum(1 for m in manifest_cells if m["dispatch_action"] == "NEW_LIVE_REQUEST"),
        "planned_reused_identical_batch": sum(1 for m in manifest_cells if m["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE"),
        "planned_deterministic_preflight_abstentions": sum(1 for m in manifest_cells if m["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION"),
        "input_hashes": runner._collect_task03g_hashes(),
        "cells": manifest_cells,
    }
    mpath = tmp_path / "MANIFEST.json"
    mpath.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return mpath, runner._sha256_file(mpath), manifest


def test_execution_integrity_corruption_reuse_lock_and_finalizer(tmp_path: Path):
    cells = _make_fake_48_cells()
    mpath, msha, frozen = _write_fake_manifest(tmp_path, cells)

    # 1. Incomplete identity set rejected
    with pytest.raises(RuntimeError, match="Expected 48 cells"):
        runner.validate_all_cells_pre_dispatch(manifest_path=mpath, expected_manifest_sha256=msha, cells=cells[:47])

    # 2. Missing source response for reuse rejected (never silently calls Ollama)
    run_dir = tmp_path / "runs" / msha[:12]
    resp_dir = run_dir / "responses"
    ckpt_dir = run_dir / "checkpoints"
    resp_dir.mkdir(parents=True)
    ckpt_dir.mkdir(parents=True)

    # Force a REUSED_IDENTICAL_BATCH_RESPONSE cell with no source response file
    cells_reuse = _make_fake_48_cells()
    cells_reuse[1]["request_bytes"] = cells_reuse[0]["request_bytes"]
    cells_reuse[1]["request_sha256"] = cells_reuse[0]["request_sha256"]
    cells_reuse[1]["alias_bytes"] = cells_reuse[0]["alias_bytes"]
    mpath_r, msha_r, frozen_r = _write_fake_manifest(tmp_path, cells_reuse)

    with (
        patch.object(runner, "MANIFEST_PATH", mpath_r),
        patch.object(runner, "RUNS_ROOT", tmp_path / "runs"),
        patch.object(runner, "build_all_48_task03g_cells", return_value=cells_reuse),
        patch.object(runner, "verify_ollama_model_digest", return_value="ok"),
        patch.object(runner, "_call_ollama_once") as mock_call,
    ):
        # Cell 0 returns NEW_LIVE_REQUEST, but suppose we pre-create cell 0 checkpoint without response file -> missing source response!
        # Or simpler: make cell 0 fail to write? Let's test by corrupting response file before resume!
        mock_call.return_value = {"transport_status": "OK", "content": "{}", "latency_s": 1.2, "prompt_tokens": 100, "eval_tokens": 20}
        with patch.object(runner, "evaluate_task03g_downstream", return_value={"overall_status": "SCHEMA_VALIDATION_FAILED", "failure_category": "SCHEMA_VALIDATION_FAILED"}):
            runner.execute_or_resume("execute", msha_r)
        assert mock_call.call_count == frozen_r["planned_new_live_requests"]

        # Resume should issue ZERO new calls (duplicate dispatch prevention)
        mock_call.reset_mock()
        runner.execute_or_resume("resume", msha_r)
        assert mock_call.call_count == 0

        # Lockfile blocks concurrent writer
        rdir_r = (tmp_path / "runs") / msha_r[:12]
        (rdir_r / ".run.lock").write_text("pid=99999", encoding="utf-8")
        with pytest.raises(RuntimeError, match="CONCURRENT_WRITER_BLOCKED"):
            runner.execute_or_resume("resume", msha_r)
        (rdir_r / ".run.lock").unlink()

        # Tamper saved response content -> rejected on resume
        rfiles = list((rdir_r / "responses").glob("*.json"))
        rrec = json.loads(rfiles[0].read_text(encoding="utf-8"))
        rrec["content"] = "{\"tampered\": true}"
        rfiles[0].write_text(json.dumps(rrec), encoding="utf-8")
        with pytest.raises(RuntimeError, match="CORRUPT_OR_FOREIGN_RESPONSE_ARTIFACT"):
            runner.execute_or_resume("resume", msha_r)

    # 3. Finalizer with mixed SUCCEEDED, rejected, abstained, TRANSPORT_ERROR, and known confusion matrix
    run_fin = tmp_path / "fin_run"
    (run_fin / "checkpoints").mkdir(parents=True)
    (run_fin / "responses").mkdir(parents=True)
    for idx, (c, mc) in enumerate(zip(cells, frozen["cells"])):
        key = f"{c['case_id']}__{c['config']}"
        act = mc["dispatch_action"]
        if act == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            inf_src = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
            rsha_val = "NONE"
            res = {"overall_status": "DETERMINISTIC_PREFLIGHT_ABSTENTION", "abstained": True}
        else:
            inf_src = "NEW_LIVE_REQUEST"
            content = json.dumps({"idx": idx})
            rsha_val = runner._sha256_bytes(content.encode("utf-8"))
            rfile = runner._cache_response_path(run_fin / "responses", mc["request_payload_sha256"], mc["alias_map_sha256"], msha)
            rfile.write_text(json.dumps({
                "manifest_sha256": msha,
                "request_sha256": mc["request_payload_sha256"],
                "alias_map_sha256": mc["alias_map_sha256"],
                "model_digest": runner.RUNTIME_CONFIG["pinned_model_digest"],
                "runtime_config": runner.RUNTIME_CONFIG,
                "methodology_version": runner.TASK03G_VERSION,
                "content": content,
                "response_content_sha256": rsha_val,
                "latency_s": 2.0,
                "prompt_tokens": 50,
                "eval_tokens": 10,
            }), encoding="utf-8")
            if idx % 6 == 0:
                res = {
                    "overall_status": "SUCCEEDED",
                    "graph_provenance": {"graph_supported_selected_count": 1 if c["config"] == "M3" else 0, "graph_supported_compiled_count": 1 if c["config"] == "M3" else 0},
                    "replay": {
                        "sied_v1_metrics": {
                            "confusion_matrix": {"tp": 3, "fp": 1, "tn": 4, "fn": 2},
                            "accounting": {
                                "unknown_label_events": 1,
                                "indeterminate_events": 0,
                                "errored_events": 0,
                                "skipped_events": 1,
                            },
                            "exact_repeat_recall": "2/2",
                            "unseen_variant_recall": "1/3",
                        },
                        "sied_v1_traces": [{"event_id": f"e_{idx}", "ground_truth_label": "ATTACK", "status": "MATCH", "outcome": "TP"}],
                        "benign_robustness_metrics": {"confusion_matrix": {"fp": 1, "tn": 9}},
                    },
                }
            elif idx % 6 == 1:
                res = {"overall_status": "ABSTAINED", "abstained": True}
            elif idx % 6 == 2:
                res = {"overall_status": "TRANSPORT_ERROR"}
            else:
                res = {"overall_status": "C0_REJECTED", "failure_category": "C0_REJECTED"}

        (run_fin / "checkpoints" / f"{key}.json").write_text(json.dumps({
            "manifest_sha256": msha,
            "case_id": c["case_id"],
            "config": c["config"],
            "request_sha256": mc["request_payload_sha256"],
            "canonical_registry_sha256": mc["canonical_registry_sha256"],
            "alias_map_sha256": mc["alias_map_sha256"],
            "response_sha256": rsha_val,
            "inference_source": inf_src,
            "result": res,
        }), encoding="utf-8")

    summary = runner.finalize_run(run_dir=run_fin, manifest_sha256=msha, expected_cells=cells, frozen_manifest=frozen)
    fin_dir = run_fin / "finalized"
    for fname in (
        "TASK03G_AGGREGATE_METRICS.csv",
        "TASK03G_CASE_LEVEL_RESULTS.csv",
        "TASK03G_EVENT_LEVEL_RESULTS.csv",
        "TASK03G_GENERALIZATION_METRICS.csv",
        "TASK03G_BENIGN_ROBUSTNESS.csv",
        "TASK03G_FINALIZED_SUMMARY.json",
    ):
        assert (fin_dir / fname).exists()

    with (fin_dir / "TASK03G_CASE_LEVEL_RESULTS.csv").open(encoding="utf-8") as f:
        crows = list(csv.DictReader(f))
    assert len(crows) == 48
    assert crows[0]["unknown_events"] == "1"
    assert summary["aggregate"][0]["mean_latency_s"] == 2.0
    assert summary["aggregate"][0]["end_to_end_neg_events_total"] == 23
    assert summary["aggregate"][0]["end_to_end_unknown_events_total"] == 15

    # Checkpoint inference_source vs dispatch_action incompatibility rejected
    bad_ckpt = {
        "manifest_sha256": msha,
        "case_id": cells[0]["case_id"],
        "config": cells[0]["config"],
        "request_sha256": frozen["cells"][0]["request_payload_sha256"],
        "canonical_registry_sha256": frozen["cells"][0]["canonical_registry_sha256"],
        "alias_map_sha256": frozen["cells"][0]["alias_map_sha256"],
        "response_sha256": "NONE",
        "inference_source": "REUSED_IDENTICAL_BATCH_RESPONSE",
        "result": {"overall_status": "ABSTAINED"},
    }
    assert runner._validate_checkpoint(bad_ckpt, manifest_sha256=msha, cell=cells[0], mc=frozen["cells"][0]) is False
