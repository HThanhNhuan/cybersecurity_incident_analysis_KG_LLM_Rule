"""Task 03J-E2 Execution Integration Closure Tests (P47-P49, Batch 02 Dry-Run & Finalization)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from backend.services.task03j_e2_brgdg import TASK03J_E2_VERSION
import scripts.run_task03j_e2_closure_benchmark as runner
from scripts.run_task03_experiment import RUNTIME_CONFIG, _sha256_bytes, _sha256_file
from scripts.run_task03g_improved_benchmark import _cache_response_path


def _abstain_json(reason: str = "mocked abstention") -> str:
    return json.dumps({
        "abstain": True, "identified_requirements": [], "requirement_to_candidate_mappings": [],
        "selected_aliases": [], "predicate_groups": [], "global_required_claims": [],
        "branch_local_required_claims": [], "alternative_claim_groups": [],
        "requirement_coverage_claims": [], "unsupported_or_unresolved_requirements": [],
        "reduced_scope_explicit": False, "detection_objective": "",
        "evidence_utilization_and_graph_citations": {"graph_evidence_aliases": [], "reference_utilization_summary": "", "graph_evidence_used": False},
        "abstention_or_partial_scope_reason": reason,
    })


def _mock_ok_ollama(req_bytes: bytes) -> Dict[str, Any]:
    assert isinstance(req_bytes, bytes)
    return {
        "transport_status": "OK",
        "inference_latency_seconds": 0.5,
        "prompt_eval_count": 500,
        "eval_count": 100,
        "done_reason": "stop",
        "content": _abstain_json("mocked batch 02+ abstention"),
        "raw_response": {"done": True},
    }


def test_p47_e2_manifest_and_192_artifact_validation(tmp_path, monkeypatch):
    msha = _sha256_file(runner.MANIFEST_PATH)
    monkeypatch.setattr(runner, "RUNS_ROOT", tmp_path / "runs")
    monkeypatch.setattr(runner, "verify_ollama_model_digest", lambda **kw: None)

    # 1. Incorrect manifest hash rejected
    with pytest.raises(RuntimeError, match="Manifest SHA-256 mismatch"):
        runner.execute_or_resume_e2(mode="execute", expected_manifest_sha256="0" * 64, batch_id="batch_01", authorize_live_batch=True)

    # 2. Changed runtime config rejected
    monkeypatch.setitem(RUNTIME_CONFIG, "temperature", 0.77)
    with pytest.raises(RuntimeError, match="Runtime configuration mismatch"):
        runner.execute_or_resume_e2(mode="execute", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True)
    monkeypatch.undo()

    # 3. Corrupted frozen artifact rejected (in tmp copy of REQ_DIR)
    tmp_req = tmp_path / "requests"
    tmp_req.mkdir()
    for p in runner.REQ_DIR.glob("*.json"):
        (tmp_req / p.name).write_bytes(p.read_bytes())
    first_req = next(tmp_req.glob("*.json"))
    first_req.write_text('{"corrupted": true}', encoding="utf-8")
    monkeypatch.setattr(runner, "REQ_DIR", tmp_req)
    with pytest.raises(RuntimeError, match="Frozen request file hash mismatch"):
        runner.execute_or_resume_e2(mode="execute", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True)


def test_p48_resume_safeguards_block_technical_failures_and_recover_cached(tmp_path, monkeypatch):
    msha = _sha256_file(runner.MANIFEST_PATH)
    runs_root = tmp_path / "runs"
    run_dir = runs_root / msha[:12]
    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    journal_path = run_dir / "TASK03J_E2_DISPATCH_JOURNAL.jsonl"
    ckpt_dir.mkdir(parents=True)
    resp_dir.mkdir(parents=True)

    monkeypatch.setattr(runner, "RUNS_ROOT", runs_root)
    monkeypatch.setattr(runner, "verify_ollama_model_digest", lambda **kw: None)
    monkeypatch.setattr(runner, "_call_ollama_once", _mock_ok_ollama)

    # Migrate E1 Batch 01 cleanly first so batch_01 has 21 valid checkpoints
    mig = runner.migrate_e1_batch01_responses_to_e2(e2_manifest_sha256=msha, run_dir=run_dir)
    assert mig["migrated_unique_e1_responses"] == 10
    assert mig["remaining_unique_live_requests"] == 27

    # 1. Valid completed checkpoints -> resume skips all 21 with 0 new calls
    res_skip = runner.execute_or_resume_e2(mode="resume", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True)
    assert res_skip["live_calls_made_this_invocation"] == 0

    # 2. RESPONSE_CONTRACT_FAILURE checkpoint blocks continuation
    any_b01_ckpt = ckpt_dir / "pub_01_otrf_bitsadmin_download__M3.json"
    orig_ckpt_bytes = any_b01_ckpt.read_bytes()
    bad_ckpt = json.loads(orig_ckpt_bytes.decode("utf-8"))
    bad_ckpt["terminal_outcome"] = "RESPONSE_CONTRACT_FAILURE"
    any_b01_ckpt.write_text(json.dumps(bad_ckpt), encoding="utf-8")
    with pytest.raises(RuntimeError, match="TECHNICAL_FAILURE_CHECKPOINT_BLOCKED"):
        runner.execute_or_resume_e2(mode="resume", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True)

    # 3. IMPLEMENTATION_FAILURE checkpoint blocks continuation
    bad_ckpt["terminal_outcome"] = "IMPLEMENTATION_FAILURE"
    any_b01_ckpt.write_text(json.dumps(bad_ckpt), encoding="utf-8")
    with pytest.raises(RuntimeError, match="TECHNICAL_FAILURE_CHECKPOINT_BLOCKED"):
        runner.execute_or_resume_e2(mode="resume", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True)
    any_b01_ckpt.write_bytes(orig_ckpt_bytes)

    # 4. Valid cached response WITHOUT a completed checkpoint evaluates cleanly with 0 new calls
    any_b01_ckpt.unlink()
    res_recov = runner.execute_or_resume_e2(mode="resume", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True)
    assert res_recov["live_calls_made_this_invocation"] == 0
    assert any_b01_ckpt.exists()

    # 5. TRANSPORT_FAILURE response artifact blocks continuation when checkpoint missing
    any_b01_ckpt.unlink()
    frozen = json.loads(runner.MANIFEST_PATH.read_text(encoding="utf-8"))
    mc0 = next(m for m in frozen["cells"] if m["case_id"] == "pub_01_otrf_bitsadmin_download" and m["config"] == "M3")
    rf0 = _cache_response_path(resp_dir, mc0["request_payload_sha256"], mc0["alias_map_sha256"], msha)
    orig_rf = rf0.read_bytes()
    rrec = json.loads(orig_rf.decode("utf-8"))
    rrec["transport_status"] = "TIMEOUT"
    rf0.write_text(json.dumps(rrec), encoding="utf-8")
    with pytest.raises(RuntimeError, match="TECHNICAL_FAILURE_RESPONSE_BLOCKED"):
        runner.execute_or_resume_e2(mode="resume", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True)
    rf0.write_bytes(orig_rf)

    # 6. Interrupted dispatch (DISPATCH_STARTED without DISPATCH_COMPLETED and missing response) blocks continuation
    journal_path.write_text(
        json.dumps({"event": "DISPATCH_STARTED", "key": "pub_01_otrf_bitsadmin_download__M3", "request_sha256": mc0["request_payload_sha256"], "cache_filename": rf0.name}) + "\n",
        encoding="utf-8",
    )
    rf0.unlink()
    with pytest.raises(RuntimeError, match="UNCERTAIN_INFLIGHT_REQUEST_BLOCKED"):
        runner.execute_or_resume_e2(mode="resume", expected_manifest_sha256=msha, batch_id="batch_01", authorize_live_batch=True)


def test_p49_batch02_dry_run_and_e2_finalization(tmp_path, monkeypatch):
    msha = _sha256_file(runner.MANIFEST_PATH)
    frozen = json.loads(runner.MANIFEST_PATH.read_text(encoding="utf-8"))
    runs_root = tmp_path / "runs"
    run_dir = runs_root / msha[:12]

    monkeypatch.setattr(runner, "RUNS_ROOT", runs_root)
    monkeypatch.setattr(runner, "verify_ollama_model_digest", lambda **kw: None)
    call_count = {"n": 0}

    def _counting_mock(req_bytes: bytes) -> Dict[str, Any]:
        call_count["n"] += 1
        return _mock_ok_ollama(req_bytes)

    monkeypatch.setattr(runner, "_call_ollama_once", _counting_mock)

    # 1. Migrate E1 Batch 01 into isolated temp run_dir
    mig = runner.migrate_e1_batch01_responses_to_e2(e2_manifest_sha256=msha, run_dir=run_dir)
    assert mig["migrated_unique_e1_responses"] == 10
    assert mig["newly_executed_e2_inference"] == 0
    assert mig["remaining_unique_live_requests"] == 27

    # 2. Missing batch_01 acceptance blocks batch_02
    with pytest.raises(RuntimeError, match="Prior batch batch_01 acceptance record missing"):
        runner.execute_or_resume_e2(mode="execute", expected_manifest_sha256=msha, batch_id="batch_02", authorize_live_batch=True)

    # 3. Test-only acceptance permits mocked Batch 02 (dispatches exactly 10 new requests, lock released)
    runner.record_batch_acceptance_e2(run_dir=run_dir, manifest_sha256=msha, batch_id="batch_01", frozen_manifest=frozen, accepted_by="test_dry_run")
    b2 = runner.execute_or_resume_e2(mode="execute", expected_manifest_sha256=msha, batch_id="batch_02", authorize_live_batch=True, max_new_live_requests=10)
    assert b2["live_calls_made_this_invocation"] == 10
    assert b2["cumulative_unique_responses"] == 20
    assert b2["remaining_unique_budget"] == 17
    assert not (run_dir / ".run.lock").exists()

    # 4. Complete batch_03 (10) & batch_04 (7) and verify E2 finalization consistency
    runner.record_batch_acceptance_e2(run_dir=run_dir, manifest_sha256=msha, batch_id="batch_02", frozen_manifest=frozen, accepted_by="test_dry_run")
    b3 = runner.execute_or_resume_e2(mode="execute", expected_manifest_sha256=msha, batch_id="batch_03", authorize_live_batch=True, max_new_live_requests=10)
    assert b3["live_calls_made_this_invocation"] == 10

    runner.record_batch_acceptance_e2(run_dir=run_dir, manifest_sha256=msha, batch_id="batch_03", frozen_manifest=frozen, accepted_by="test_dry_run")
    b4 = runner.execute_or_resume_e2(mode="execute", expected_manifest_sha256=msha, batch_id="batch_04", authorize_live_batch=True, max_new_live_requests=10)
    assert b4["live_calls_made_this_invocation"] == 7
    assert call_count["n"] == 27

    fin = runner.execute_or_resume_e2(mode="finalize", expected_manifest_sha256=msha, batch_id="batch_04")
    assert fin["methodology_version"] == TASK03J_E2_VERSION
    assert fin["total_cells"] == 48
    assert fin["event_ledger_rows"] == 171
    assert fin["migrated_from_e1_count"] == 10
    assert fin["newly_executed_e2_count"] == 27
    assert fin["reused_count"] == 2
    for cfg in ("M2_A", "M3", "M2_B"):
        assert fin["aggregate_by_config"][cfg]["positive_cases_total"] == 15
