"""AW09-WP02A.4-B2 — Quota-Aware Single-Case Continuation Offline Test Suite (15 Required Checks)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CONT_DIR = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation"
CONT_RUNNER_PATH = CONT_DIR / "run_quota_aware_continuation.py"
ORIG_TEST_PATH = REPO_ROOT / "tests/unit/test_wp02a4_b2_multi_category_pilot.py"


def _load_cont_runner():
    spec = importlib.util.spec_from_file_location("run_quota_aware_continuation", CONT_RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _load_orig_test_helpers():
    spec = importlib.util.spec_from_file_location("orig_pilot_tests", ORIG_TEST_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _make_mock_provider(*, pilot_ctx: Any, handler: Any) -> Any:
    from backend.detection_spec.groq_provider import GroqProvider

    client = httpx.Client(transport=httpx.MockTransport(handler))
    return GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_mock_cont_0000",
        live_enabled=True,
        base_url="https://api.groq.com/openai/v1",
        http_client=client,
        structured_output_mode="json_schema",
        strict_json_schema=True,
        structured_output_mode_version="groq_strict_schema_v2",
        max_completion_tokens=8192,
        timeout=45.0,
        max_retries=0,
        prompt_version="condition_aligned_v1",
        pilot_context=pilot_ctx,
    )


def test_01_only_p02_to_p06_eligible(tmp_path: Path):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    for bad_slot in ("P01", "N01", "P99", "INVALID"):
        with pytest.raises(mod.ContinuationFatalError) as exc:
            mod.execute_single_continuation_case(
                case_slot=bad_slot,
                ledger_path=ledger_path,
                staging_root=tmp_path / f"stg_{bad_slot}",
                out_dir=tmp_path / f"out_{bad_slot}",
            )
        assert exc.value.code == "INELIGIBLE_CASE_SLOT"


def test_02_single_case_per_invocation_contract(tmp_path: Path):
    mod = _load_cont_runner()
    ledger = mod.PersistentContinuationLedger(tmp_path / "ledger.json")
    ledger.initialize()
    guard = mod.LedgerBackedBudgetGuard(ledger=ledger, slot="P02", run_id="run-single-test")
    assert guard.max_dispatches == 1
    assert guard.max_primary == 1
    assert guard.max_repair == 0
    assert guard.max_retry == 0

    proc = subprocess.run(
        [sys.executable, str(CONT_RUNNER_PATH), "--execute-live"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "Invalid or missing --case-slot" in (proc.stderr + proc.stdout)


def test_03_persistent_5_dispatch_budget_across_invocations(tmp_path: Path):
    mod = _load_cont_runner()
    orig = _load_orig_test_helpers()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    calls: List[str] = []
    for idx, slot in enumerate(("P02", "P03", "P04", "P05", "P06"), start=1):
        def _handler(request: httpx.Request, _s=slot) -> httpx.Response:
            calls.append(_s)
            body = json.loads(request.content.decode("utf-8"))
            payload = orig._build_grounded_payload(body["messages"][1]["content"])
            return orig._chat_completion_response(request, payload, req_id=f"req_mock_{_s}")

        res = mod.execute_single_continuation_case(
            case_slot=slot,
            ledger_path=ledger_path,
            staging_root=tmp_path / f"stg_{slot}",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg, _h=_handler: _make_mock_provider(pilot_ctx=ctx, handler=_h),
        )
        assert res["mock_dispatches"] == 1
        assert res["actual_external_dispatches"] == 0
        assert res["confirmed_transport_dispatched"] is True
        assert len(calls) == idx
        ledger_state = mod.PersistentContinuationLedger(ledger_path).read()
        assert ledger_state["used_dispatches"] == idx
        assert slot in ledger_state["reserved_slots"]


def test_04_duplicate_slot_dispatch_blocked(tmp_path: Path):
    mod = _load_cont_runner()
    orig = _load_orig_test_helpers()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        body = json.loads(request.content.decode("utf-8"))
        payload = orig._build_grounded_payload(body["messages"][1]["content"])
        return orig._chat_completion_response(request, payload, req_id="req_dup_01")

    res = mod.execute_single_continuation_case(
        case_slot="P02",
        ledger_path=ledger_path,
        staging_root=tmp_path / "stg_1",
        out_dir=tmp_path / "out",
        provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler),
    )
    assert res["mock_dispatches"] == 1
    assert res["actual_external_dispatches"] == 0

    with pytest.raises(mod.ContinuationFatalError) as exc:
        mod.execute_single_continuation_case(
            case_slot="P02",
            ledger_path=ledger_path,
            staging_root=tmp_path / "stg_2",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler),
        )
    assert exc.value.code == "DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED"
    assert calls == 1


def test_05_concurrent_execution_cannot_bypass_ledger_lock(tmp_path: Path):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "ledger.json"
    ledger = mod.PersistentContinuationLedger(ledger_path)
    ledger.initialize()

    # Parallel reservation attempts for the same slot: exactly 1 succeeds
    def _try_reserve_same(i: int) -> str:
        try:
            ledger.reserve_slot("P02", run_id=f"run_{i}", invocation_id=f"inv_{i}")
            return "OK"
        except mod.ContinuationFatalError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes_same = list(pool.map(_try_reserve_same, range(4)))
    assert outcomes_same.count("OK") == 1
    assert outcomes_same.count("DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED") == 3

    # Parallel reservation attempts across remaining 4 slots + 1 extra attempt: total used capped at 5
    def _try_reserve_slot(slot: str) -> str:
        try:
            ledger.reserve_slot(slot, run_id=f"run_{slot}", invocation_id=f"inv_{slot}")
            return "OK"
        except mod.ContinuationFatalError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=5) as pool:
        outcomes_multi = list(pool.map(_try_reserve_slot, ["P03", "P04", "P05", "P06", "P03"]))
    assert outcomes_multi.count("OK") == 4
    assert ledger.read()["used_dispatches"] == 5


def test_06_sixth_dispatch_rejected_before_transport(tmp_path: Path):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "ledger.json"
    ledger = mod.PersistentContinuationLedger(ledger_path)
    ledger.initialize()
    for slot in ("P02", "P03", "P04", "P05", "P06"):
        ledger.reserve_slot(slot, run_id=f"run_{slot}", invocation_id=f"inv_{slot}")

    transport_calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal transport_calls
        transport_calls += 1
        return httpx.Response(200, json={}, request=request)

    with pytest.raises(mod.ContinuationFatalError) as exc:
        mod.execute_single_continuation_case(
            case_slot="P02",
            ledger_path=ledger_path,
            staging_root=tmp_path / "stg_6",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler),
        )
    assert exc.value.code == "CONTINUATION_BUDGET_EXHAUSTED"
    assert transport_calls == 0


def test_07_fingerprint_and_original_evidence_mismatch_abort_before_transport(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    transport_calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal transport_calls
        transport_calls += 1
        return httpx.Response(200, json={}, request=request)

    # 7a: Original evidence mismatch aborts before dispatch
    monkeypatch.setattr(mod, "ORIGINAL_LIVE_JSON_SHA256", "0" * 64)
    with pytest.raises(mod.ContinuationFatalError) as exc1:
        mod.execute_single_continuation_case(
            case_slot="P02",
            ledger_path=ledger_path,
            staging_root=tmp_path / "stg_ev",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler),
        )
    assert exc1.value.code == "ORIGINAL_EVIDENCE_INTEGRITY_FAILED"
    assert transport_calls == 0

    # 7b: Fingerprint mismatch aborts before dispatch
    monkeypatch.undo()
    fake_pilot_dir = tmp_path / "fake_pilot_dir"
    fake_pilot_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("run_multi_category_pilot.py", "CURRENT_RUNTIME_CONFIGURATION.json", "PILOT_CASE_MANIFEST.json"):
        (fake_pilot_dir / fname).write_text((mod.PILOT_DIR / fname).read_text(encoding="utf-8"), encoding="utf-8")
    fp_data = json.loads((mod.PILOT_DIR / "REQUEST_FINGERPRINT_MANIFEST.json").read_text(encoding="utf-8"))
    fp_data["fingerprints"]["P02"]["canonical_request_fingerprint_sha256"] = "f" * 64
    (fake_pilot_dir / "REQUEST_FINGERPRINT_MANIFEST.json").write_text(json.dumps(fp_data), encoding="utf-8")
    monkeypatch.setattr(mod, "PILOT_DIR", fake_pilot_dir)

    with pytest.raises(mod.ContinuationFatalError) as exc2:
        mod.execute_single_continuation_case(
            case_slot="P02",
            ledger_path=ledger_path,
            staging_root=tmp_path / "stg_fp",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler),
        )
    assert exc2.value.code == "FINGERPRINT_MISMATCH"
    assert transport_calls == 0


def test_08_mock_http_429_stops_without_retry_and_consumes_one_dispatch(tmp_path: Path):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    calls = 0

    def _handler_429(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            status_code=429,
            json={"error": {"message": "Rate limit reached for TPM", "type": "tokens", "code": "rate_limit_exceeded"}},
            headers={"x-request-id": "req_429_cont", "retry-after": "12"},
            request=request,
        )

    res = mod.execute_single_continuation_case(
        case_slot="P03",
        ledger_path=ledger_path,
        staging_root=tmp_path / "stg_429",
        out_dir=tmp_path / "out",
        provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_429),
    )
    assert calls == 1
    assert res["http_status"] == 429
    assert res["outcome_classification"] == "HTTP_429_QUOTA_EXHAUSTED"
    assert res["recommended_exit_code"] == 2
    assert res["mock_dispatches"] == 1
    assert res["actual_external_dispatches"] == 0
    assert res["confirmed_transport_dispatched"] is True
    assert res["rate_limit_metadata"]["retry_after_seconds"] == 12.0
    ledger_state = mod.PersistentContinuationLedger(ledger_path).read()
    assert ledger_state["used_dispatches"] == 1
    assert ledger_state["reserved_slots"]["P03"]["status"] == "COMPLETED_HTTP_429"


@pytest.mark.parametrize("status_code", [401, 403])
def test_09_mock_http_401_403_fails_closed_without_retry(tmp_path: Path, status_code: int):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    calls = 0

    def _handler_auth(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            status_code=status_code,
            json={"error": {"message": "Auth rejected", "type": "invalid_request_error", "code": "invalid_api_key"}},
            headers={"x-request-id": f"req_{status_code}_cont"},
            request=request,
        )

    with pytest.raises(mod.ContinuationFatalError) as exc:
        mod.execute_single_continuation_case(
            case_slot="P04",
            ledger_path=ledger_path,
            staging_root=tmp_path / "stg_auth",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_auth),
        )
    assert exc.value.code == "PROVIDER_AUTH_REJECTION"
    assert exc.value.exit_code == 3
    assert calls == 1
    ledger_state = mod.PersistentContinuationLedger(ledger_path).read()
    assert ledger_state["reserved_slots"]["P04"]["status"] == "FAILED_FATAL"
    assert ledger_state["campaign_halted"] is True

    # Subsequent slot must be blocked before transport
    with pytest.raises(mod.ContinuationFatalError) as exc_next:
        mod.execute_single_continuation_case(
            case_slot="P05",
            ledger_path=ledger_path,
            staging_root=tmp_path / "stg_next",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_auth),
        )
    assert exc_next.value.code == "CAMPAIGN_HALTED_FATAL_PROVIDER_REJECTION"
    assert calls == 1


def test_10_reserved_in_flight_slot_cannot_be_reused(tmp_path: Path):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "ledger.json"
    ledger = mod.PersistentContinuationLedger(ledger_path)
    ledger.initialize()
    ledger.reserve_slot("P05", run_id="crashed-run", invocation_id="crashed-inv")

    transport_calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal transport_calls
        transport_calls += 1
        return httpx.Response(200, json={}, request=request)

    with pytest.raises(mod.ContinuationFatalError) as exc:
        mod.execute_single_continuation_case(
            case_slot="P05",
            ledger_path=ledger_path,
            staging_root=tmp_path / "stg_inflight",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler),
        )
    assert exc.value.code == "DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED"
    assert transport_calls == 0


def test_11_missing_or_corrupted_ledger_fails_closed_before_dispatch(tmp_path: Path):
    mod = _load_cont_runner()
    missing_path = tmp_path / "does_not_exist.json"
    transport_calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal transport_calls
        transport_calls += 1
        return httpx.Response(200, json={}, request=request)

    with pytest.raises(mod.ContinuationFatalError) as exc_missing:
        mod.execute_single_continuation_case(
            case_slot="P02",
            ledger_path=missing_path,
            staging_root=tmp_path / "stg_m",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler),
        )
    assert exc_missing.value.code == "LEDGER_MISSING"
    assert transport_calls == 0

    corrupted_path = tmp_path / "corrupt.json"
    ledger = mod.PersistentContinuationLedger(corrupted_path)
    data = ledger.initialize()
    data["used_dispatches"] = 0
    data["ledger_sha256"] = "tampered"
    corrupted_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(mod.ContinuationFatalError) as exc_corrupt:
        mod.execute_single_continuation_case(
            case_slot="P02",
            ledger_path=corrupted_path,
            staging_root=tmp_path / "stg_c",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler),
        )
    assert exc_corrupt.value.code == "LEDGER_CORRUPTED"
    assert transport_calls == 0


def test_12_mock_http_200_p02_reaches_persisted_rule_ready(tmp_path: Path):
    mod = _load_cont_runner()
    orig = _load_orig_test_helpers()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    def _handler_200(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        payload = orig._build_grounded_payload(body["messages"][1]["content"])
        return orig._chat_completion_response(request, payload, req_id="req_p02_200")

    res = mod.execute_single_continuation_case(
        case_slot="P02",
        ledger_path=ledger_path,
        staging_root=tmp_path / "stg_p02",
        out_dir=tmp_path / "out",
        provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_200),
    )
    assert res["selected_slot"] == "P02"
    assert res["http_status"] == 200
    assert res["json_parse_status"] == "PASSED"
    assert res["pydantic_validation_status"] == "PASSED"
    assert res["final_spec_status"] == "VERIFIED"
    assert res["sigma_compilation_status"] == "COMPILED"
    assert res["sigma_conformance_status"] == "CONFORMANCE_VERIFIED"
    assert res["outcome_classification"] == "COMPLETED_RULE_READY"
    assert res["recommended_exit_code"] == 0
    assert res["rule_id"] is not None
    assert res["rule_artifact_sha256"] is not None
    assert res["actual_external_execution_verified"] is False
    assert res["staging_db_path"].endswith("continuation_P02.db")
    assert res["post_execution_integrity"]["ok"] is True


def test_13_unexecuted_cases_remain_not_executed_in_status(tmp_path: Path):
    mod = _load_cont_runner()
    orig = _load_orig_test_helpers()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    def _handler_200(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        payload = orig._build_grounded_payload(body["messages"][1]["content"])
        return orig._chat_completion_response(request, payload, req_id="req_p02_status")

    mod.execute_single_continuation_case(
        case_slot="P02",
        ledger_path=ledger_path,
        staging_root=tmp_path / "stg_st",
        out_dir=tmp_path / "out",
        provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_200),
    )
    st = mod.get_continuation_status(ledger_path=ledger_path)
    assert st["continuation_denominator"]["used_dispatches"] == 1
    assert st["continuation_denominator"]["remaining_dispatches"] == 4
    assert st["slots"]["P02"]["status"] == "COMPLETED_HTTP_200"
    for unexec in ("P03", "P04", "P05", "P06"):
        assert st["slots"][unexec]["status"] == "NOT_EXECUTED"


def test_14_preflight_and_status_zero_dispatches_and_zero_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    mod = _load_cont_runner()
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    pre = mod.run_continuation_preflight(ledger_path=tmp_path / "missing_ledger.json", write_outputs=False)
    assert pre["configured_readiness"] is True
    assert pre["external_llm_calls"] == 0
    assert pre["credential_access"] == 0
    assert pre["verified_external_execution"] is False

    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()
    st = mod.get_continuation_status(ledger_path=ledger_path)
    assert st["continuation_denominator"]["used_dispatches"] == 0
    assert st["original_pilot_denominator"]["http_200_rule_ready"] == 1


def test_15_execute_live_refuses_without_confirmations(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM", raising=False)
    monkeypatch.delenv("SIGMAGEN_QUOTA_READY_CONFIRM", raising=False)
    proc = subprocess.run(
        [sys.executable, str(CONT_RUNNER_PATH), "--execute-live", "--case-slot", "P02"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 4
    assert "HUMAN_AUTHORIZATION_REQUIRED" in (proc.stderr + proc.stdout)


def test_16_deleting_ledger_after_reservation_blocks_reinitialization(tmp_path: Path):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "ledger.json"
    ledger = mod.PersistentContinuationLedger(ledger_path)
    ledger.initialize()
    ledger.reserve_slot("P02", run_id="run-lost", invocation_id="inv-lost")

    # Simulate unexpected ledger deletion
    ledger_path.unlink()

    with pytest.raises(mod.ContinuationFatalError) as exc_init:
        ledger.initialize()
    assert exc_init.value.code == "CAMPAIGN_ALREADY_INITIALIZED_LEDGER_MISSING"

    with pytest.raises(mod.ContinuationFatalError) as exc_read:
        ledger.read()
    assert exc_read.value.code == "CAMPAIGN_ALREADY_INITIALIZED_LEDGER_MISSING"


def test_17_windows_cross_process_ledger_enforcement(tmp_path: Path):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "cross_proc_ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    worker_path = tmp_path / "worker.py"
    worker_path.write_text(
        "\n".join(
            [
                "import importlib.util, pathlib, sys",
                f"spec = importlib.util.spec_from_file_location('cont', {repr(str(CONT_RUNNER_PATH))})",
                "mod = importlib.util.module_from_spec(spec)",
                "spec.loader.exec_module(mod)",
                "ledger = mod.PersistentContinuationLedger(pathlib.Path(sys.argv[1]))",
                "slot, run_id = sys.argv[2], sys.argv[3]",
                "try:",
                "    ledger.reserve_slot(slot, run_id=run_id, invocation_id='inv-' + run_id)",
                "    print('OK:' + slot)",
                "except mod.ContinuationFatalError as e:",
                "    print('ERR:' + e.code)",
            ]
        ),
        encoding="utf-8",
    )

    # 17a: Two independent processes racing on the same slot P02
    p1 = subprocess.Popen([sys.executable, str(worker_path), str(ledger_path), "P02", "p1"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = subprocess.Popen([sys.executable, str(worker_path), str(ledger_path), "P02", "p2"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out1, _ = p1.communicate(timeout=30)
    out2, _ = p2.communicate(timeout=30)
    race_outs = [out1.strip(), out2.strip()]
    assert race_outs.count("OK:P02") == 1
    assert race_outs.count("ERR:DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED") == 1

    # 17b: Interrupted RESERVED_IN_FLIGHT slot remains unavailable to a subsequent subprocess
    p_reuse = subprocess.run([sys.executable, str(worker_path), str(ledger_path), "P02", "p3"], capture_output=True, text=True, check=False)
    assert p_reuse.stdout.strip() == "ERR:DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED"

    # 17c: Concurrent processes across remaining slots + extra cannot exceed 5 dispatches
    procs = [
        subprocess.Popen([sys.executable, str(worker_path), str(ledger_path), slot, f"m{i}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for i, slot in enumerate(["P03", "P04", "P05", "P06", "P03", "P04"])
    ]
    outs = [p.communicate(timeout=30)[0].strip() for p in procs]
    assert sum(1 for o in outs if o.startswith("OK:")) == 4
    assert mod.PersistentContinuationLedger(ledger_path).read()["used_dispatches"] == 5


def test_18_human_authorization_boundary_and_unsafe_override_prevention(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    mod = _load_cont_runner()

    # Direct live call without HumanAuthorizationContext fails before credential access
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(mod.ContinuationFatalError) as exc_no_auth:
        mod.execute_single_continuation_case(case_slot="P02", allow_live_groq_network=True)
    assert exc_no_auth.value.code == "HUMAN_AUTHORIZATION_REQUIRED"

    # Forged / unsealed HumanAuthorizationContext fails
    forged = mod.HumanAuthorizationContext(
        slot="P02",
        invocation_nonce="forged",
        confirmed_case_token="EXECUTE_P02",
        confirmed_quota_ready=True,
        authorized_at_utc="2026-12-04T00:00:00Z",
        seal_hmac="0" * 64,
    )
    with pytest.raises(mod.ContinuationFatalError) as exc_forged:
        mod.execute_single_continuation_case(case_slot="P02", allow_live_groq_network=True, human_auth=forged)
    assert exc_forged.value.code == "HUMAN_AUTHORIZATION_REQUIRED"

    # Incorrect interactive case confirmation fails
    monkeypatch.setenv("SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM", "YES_EXECUTE_MULTI_CATEGORY_PILOT")
    monkeypatch.setenv("SIGMAGEN_QUOTA_READY_CONFIRM", "YES_QUOTA_AVAILABLE")
    answers = iter(["QUOTA_READY", "EXECUTE_P03"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    with pytest.raises(mod.ContinuationFatalError) as exc_bad_confirm:
        mod.HumanAuthorizationContext.issue_from_interactive_confirmation("P02")
    assert exc_bad_confirm.value.code == "HUMAN_AUTHORIZATION_REQUIRED"

    # Valid sealed auth for P02 cannot be reused for P03, nor with alternate ledger/factory/staging_root
    answers2 = iter(["QUOTA_READY", "EXECUTE_P02"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers2))
    valid_p02_auth = mod.HumanAuthorizationContext.issue_from_interactive_confirmation("P02")

    with pytest.raises(mod.ContinuationFatalError) as exc_slot_mismatch:
        mod.execute_single_continuation_case(case_slot="P03", allow_live_groq_network=True, human_auth=valid_p02_auth)
    assert exc_slot_mismatch.value.code == "HUMAN_AUTHORIZATION_REQUIRED"

    with pytest.raises(mod.ContinuationFatalError) as exc_override:
        mod.execute_single_continuation_case(
            case_slot="P02",
            ledger_path=tmp_path / "alt.json",
            allow_live_groq_network=True,
            human_auth=valid_p02_auth,
        )
    assert exc_override.value.code == "UNSAFE_LIVE_OVERRIDE"

    # CLI rejects multiple modes and --case-slot without --execute-live
    proc_multi = subprocess.run(
        [sys.executable, str(CONT_RUNNER_PATH), "--status", "--preflight-only"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_multi.returncode != 0
    proc_bad_slot = subprocess.run(
        [sys.executable, str(CONT_RUNNER_PATH), "--status", "--case-slot", "P02"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad_slot.returncode == 4


def test_19_mock_http_400_config_rejection_halts_campaign(tmp_path: Path):
    mod = _load_cont_runner()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    calls = 0

    def _handler_400(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            status_code=400,
            json={"error": {"message": "response_format invalid", "type": "invalid_request_error", "code": "json_validate_failed"}},
            headers={"x-request-id": "req_400_cont"},
            request=request,
        )

    with pytest.raises(mod.ContinuationFatalError) as exc:
        mod.execute_single_continuation_case(
            case_slot="P02",
            ledger_path=ledger_path,
            staging_root=tmp_path / "stg_400",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_400),
        )
    assert exc.value.code == "PROVIDER_CONFIGURATION_REJECTION"
    assert exc.value.exit_code == 3
    assert calls == 1
    st = mod.get_continuation_status(ledger_path=ledger_path)
    assert st["campaign_halted"] is True
    assert st["slots"]["P02"]["outcome_classification"] == "FAILED_FATAL_CONFIG"

    # Next case blocked before transport
    with pytest.raises(mod.ContinuationFatalError) as exc2:
        mod.execute_single_continuation_case(
            case_slot="P03",
            ledger_path=ledger_path,
            staging_root=tmp_path / "stg_400_next",
            out_dir=tmp_path / "out",
            provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_400),
        )
    assert exc2.value.code == "CAMPAIGN_HALTED_FATAL_PROVIDER_REJECTION"
    assert calls == 1


def test_20_case_level_json_timeout_and_semantic_classifications(tmp_path: Path):
    mod = _load_cont_runner()
    orig = _load_orig_test_helpers()
    ledger_path = tmp_path / "ledger.json"
    mod.PersistentContinuationLedger(ledger_path).initialize()

    # 20a: HTTP 200 with invalid JSON -> REJECTED_JSON_GENERATION
    def _handler_bad_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-badjson",
                "object": "chat.completion",
                "model": "openai/gpt-oss-20b",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "{not_json"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
            },
            headers={"x-request-id": "req_badjson"},
            request=request,
        )

    res_json = mod.execute_single_continuation_case(
        case_slot="P02",
        ledger_path=ledger_path,
        staging_root=tmp_path / "stg_json",
        out_dir=tmp_path / "out",
        provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_bad_json),
    )
    assert res_json["outcome_classification"] == "REJECTED_JSON_GENERATION"
    assert res_json["json_parse_status"] == "FAILED"
    assert res_json["recommended_exit_code"] == 1

    # 20b: Transport timeout -> FAILED_TIMEOUT_OR_UNCERTAIN (confirmed_transport_dispatched == False)
    def _handler_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Simulated read timeout", request=request)

    res_to = mod.execute_single_continuation_case(
        case_slot="P03",
        ledger_path=ledger_path,
        staging_root=tmp_path / "stg_to",
        out_dir=tmp_path / "out",
        provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_timeout),
    )
    assert res_to["outcome_classification"] == "FAILED_TIMEOUT_OR_UNCERTAIN"
    assert res_to["confirmed_transport_dispatched"] is False
    assert res_to["responses_received"] == 0
    assert res_to["recommended_exit_code"] == 1

    # 20c: Semantic rejection (unrepairable ungrounded field & evidence) -> REJECTED_SEMANTIC
    def _handler_semantic(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        payload = orig._build_grounded_payload(body["messages"][1]["content"])
        payload["required_fields"] = ["UngroundedBogusField"]
        payload["selection_conditions"] = [
            {
                "selection_id": "sel_1",
                "field": "UngroundedBogusField",
                "operator": "contains",
                "value": "bogus",
                "evidence_ids": ["EV-UNGROUNDED-9999"],
                "rationale": "Ungrounded field",
            }
        ]
        payload["evidence_ids"] = ["EV-UNGROUNDED-9999"]
        return orig._chat_completion_response(request, payload, req_id="req_sem_rej")

    res_sem = mod.execute_single_continuation_case(
        case_slot="P04",
        ledger_path=ledger_path,
        staging_root=tmp_path / "stg_sem",
        out_dir=tmp_path / "out",
        provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_semantic),
    )
    assert res_sem["outcome_classification"] == "REJECTED_SEMANTIC"
    assert res_sem["recommended_exit_code"] == 1

    # 20d: Compiler rejection -> REJECTED_COMPILER
    def _handler_compiler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        payload = orig._build_grounded_payload(
            body["messages"][1]["content"],
            extra_attack_techniques=[
                {
                    "attack_id": "T9999",
                    "technique_name": "Ungrounded Technique",
                    "subtechnique": False,
                    "parent_technique_id": None,
                    "evidence_ids": ["EV-UNGROUNDED-9999"],
                    "revoked": False,
                    "deprecated": False,
                }
            ],
        )
        return orig._chat_completion_response(request, payload, req_id="req_comp_rej")

    res_comp = mod.execute_single_continuation_case(
        case_slot="P05",
        ledger_path=ledger_path,
        staging_root=tmp_path / "stg_comp",
        out_dir=tmp_path / "out",
        provider_factory=lambda ctx, _cfg: _make_mock_provider(pilot_ctx=ctx, handler=_handler_compiler),
    )
    assert res_comp["outcome_classification"] in ("REJECTED_COMPILER", "REJECTED_SEMANTIC")
    assert res_comp["recommended_exit_code"] == 1


def _p02_classify_fixture(mod: Any) -> Dict[str, Any]:
    """Faithful P02 classification input derived from observed persisted telemetry."""
    from types import SimpleNamespace

    exp_fp = "7707e9371118e280b50ab7d8f3ba56b2733a67ee5c7f9387d5aff564c017e9d8"
    return {
        "case_slot": "P02",
        "http_st": 200,
        "tel": {
            "requested_model": "openai/gpt-oss-20b",
            "runtime_model": "openai/gpt-oss-20b",
            "request_fingerprint_sha256": exp_fp,
            "invocation_id": "e4de6b1b-c6fb-4630-a1bc-008cd4261a93",
            "provider_request_id": "req_01m909n0ayejm9ca054nakhkax",
            "external_execution_verified": True,
            "vendor_execution_provenance": "VENDOR_RESPONSE_CORROBORATED",
            "execution_origin": "ACTUAL_EXTERNAL_TRANSPORT",
            "endpoint_classification": "OFFICIAL_VENDOR_ENDPOINT",
            "provider_trusted_external": True,
            "provider_vendor": "groq",
        },
        "ao": [{"attempt_number": 1, "outcome": "SUCCEEDED"}],
        "draft_meta": {"draft": {"title": "Detect Suspicious Outbound Network Connection to C2"}},
        "run_rec": SimpleNamespace(status="COMPLETED", current_stage="RULE_READY"),
        "spec_rec": SimpleNamespace(validation_status="VERIFIED"),
        "rule_rec": SimpleNamespace(
            id="305e6d80-4240-4b45-b283-a660b7d41f76",
            artifact_sha256="3b004114abcd1ffb1e00a5b16e6165a2f5690a015dc363bb800b23b7bd28a277",
        ),
        "val_rec": SimpleNamespace(conformance_status="CONFORMANCE_VERIFIED"),
        "comp_meta": {"compilation_status": "COMPILED"},
        "wf_err": None,
        "caught_err": None,
        "cfg": {"model": "openai/gpt-oss-20b"},
        "exp_fp": exp_fp,
        "cap": {"observed_fingerprint": exp_fp},
        "allow_live_groq_network": True,
    }


def test_21_actual_p02_provenance_contract_reconciles_to_rule_ready():
    mod = _load_cont_runner()
    p02_json = CONT_DIR / "continuation_runs/run_20261204T102953Z_P02_376748/CONTINUATION_P02_RESULT.json"
    fx = _p02_classify_fixture(mod)
    if p02_json.exists():
        raw = json.loads(p02_json.read_text(encoding="utf-8"))
        assert raw["transport_provenance"] == fx["tel"]["vendor_execution_provenance"]
        assert raw["actual_external_execution_verified"] is True
        assert raw["actual_provider_attempt_id"] == "NOT_RECORDED"
    outcome, ledger_st, exit_code, halt = mod._classify_outcome(**fx)
    assert outcome == "COMPLETED_RULE_READY"
    assert ledger_st == "COMPLETED_HTTP_200"
    assert exit_code == 0
    assert halt is None


def test_22_corroborated_external_execution_passes_all_predicates():
    mod = _load_cont_runner()
    fx = _p02_classify_fixture(mod)
    outcome, _, exit_code, _ = mod._classify_outcome(**fx)
    assert outcome == "COMPLETED_RULE_READY"
    assert exit_code == 0


def test_23_mocked_execution_rejected_in_live_classification():
    mod = _load_cont_runner()
    fx = _p02_classify_fixture(mod)
    fx["tel"]["vendor_execution_provenance"] = "MOCKED_NOT_VENDOR"
    fx["tel"]["external_execution_verified"] = False
    outcome, ledger_st, exit_code, _ = mod._classify_outcome(**fx)
    assert outcome == "FAILED_VERIFICATION_INCOMPLETE"
    assert ledger_st == "FAILED_ERROR"
    assert exit_code == 1


def test_24_pending_or_uncorroborated_vendor_rejected():
    mod = _load_cont_runner()
    fx = _p02_classify_fixture(mod)
    fx["tel"]["vendor_execution_provenance"] = "OFFICIAL_VENDOR_TRANSPORT_PENDING_OR_UNCORROBORATED"
    outcome, _, exit_code, _ = mod._classify_outcome(**fx)
    assert outcome == "FAILED_VERIFICATION_INCOMPLETE"
    assert exit_code == 1


@pytest.mark.parametrize("bad_origin", [None, "", "MOCK_TRANSPORT", "LOCAL_SIMULATION"])
def test_25_missing_or_invalid_execution_origin_rejected(bad_origin: Any):
    mod = _load_cont_runner()
    fx = _p02_classify_fixture(mod)
    if bad_origin is None:
        fx["tel"].pop("execution_origin", None)
    else:
        fx["tel"]["execution_origin"] = bad_origin
    outcome, _, exit_code, _ = mod._classify_outcome(**fx)
    assert outcome == "FAILED_VERIFICATION_INCOMPLETE"
    assert exit_code == 1


@pytest.mark.parametrize("bad_ep", [None, "", "CUSTOM_ENDPOINT", "LOCALHOST_ENDPOINT"])
def test_26_missing_or_invalid_endpoint_classification_rejected(bad_ep: Any):
    mod = _load_cont_runner()
    fx = _p02_classify_fixture(mod)
    if bad_ep is None:
        fx["tel"].pop("endpoint_classification", None)
    else:
        fx["tel"]["endpoint_classification"] = bad_ep
    outcome, _, exit_code, _ = mod._classify_outcome(**fx)
    assert outcome == "FAILED_VERIFICATION_INCOMPLETE"
    assert exit_code == 1


@pytest.mark.parametrize("bad_verified", [None, False, 1, "true", "True"])
def test_27_missing_false_or_nontyped_external_verified_rejected(bad_verified: Any):
    mod = _load_cont_runner()
    fx = _p02_classify_fixture(mod)
    if bad_verified is None:
        fx["tel"].pop("external_execution_verified", None)
    else:
        fx["tel"]["external_execution_verified"] = bad_verified
    outcome, _, exit_code, _ = mod._classify_outcome(**fx)
    assert outcome == "FAILED_VERIFICATION_INCOMPLETE"
    assert exit_code == 1


@pytest.mark.parametrize(
    "mutator",
    [
        lambda fx: fx["tel"].update({"runtime_model": "other-model"}),
        lambda fx: fx["tel"].update({"request_fingerprint_sha256": "0" * 64}),
        lambda fx: fx["tel"].update({"provider_request_id": ""}),
        lambda fx: setattr(fx["val_rec"], "conformance_status", "CONFORMANCE_FAILED"),
        lambda fx: fx.update({"rule_rec": None}),
    ],
)
def test_28_existing_model_fingerprint_correlation_and_rule_failures_rejected(mutator: Any):
    mod = _load_cont_runner()
    fx = _p02_classify_fixture(mod)
    mutator(fx)
    outcome, _, exit_code, _ = mod._classify_outcome(**fx)
    assert outcome == "FAILED_VERIFICATION_INCOMPLETE"
    assert exit_code == 1


def test_29_p02_remains_consumed_and_cannot_dispatch_again():
    mod = _load_cont_runner()
    real_ledger_path = mod.DEFAULT_LEDGER_PATH
    if not real_ledger_path.exists():
        pytest.skip("Real continuation ledger not present in workspace")
    ledger = mod.PersistentContinuationLedger(real_ledger_path)
    state = ledger.read()
    assert state["used_dispatches"] == 1
    assert "P02" in state["reserved_slots"]
    with pytest.raises(mod.ContinuationFatalError) as exc:
        ledger.check_slot_available("P02")
    assert exc.value.code == "DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED"
