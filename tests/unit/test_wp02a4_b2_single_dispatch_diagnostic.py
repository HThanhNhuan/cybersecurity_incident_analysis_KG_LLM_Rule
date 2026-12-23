"""AW09-WP02A.4-B2 — Focused Offline Tests for Single-Dispatch P01 Diagnostic Runner (F01-F04)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from backend.detection_spec.groq_provider import (
    GroqBudgetExceededError,
    GroqProvider,
    SharedPilotBudgetGuard,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DIAG_DIR = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_single_dispatch_diagnostic"
DIAG_RUNNER_PATH = DIAG_DIR / "run_p01_single_diagnostic.py"
DIAG_MANIFEST_PATH = DIAG_DIR / "diag_p01_manifest.json"
ORIG_LIVE_JSON = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/live_pilot_result_r2.json"
ORIG_LIVE_JSON_SHA256 = "e4813664ada0dd2b754dd58a94a58fbb6f03e9759c54b531cc642d32b03d895c"


def _load_diag_runner():
    spec = importlib.util.spec_from_file_location("run_p01_single_diagnostic", DIAG_RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def test_diag_01_preflight_only_and_cli_confirmation_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Offline preflight succeeds non-interactively; --execute-live requires flags AND interactive TTY confirmation."""
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    runner = _load_diag_runner()
    pre_out = tmp_path / "diag_pre.json"
    rc = runner.run_diagnostic_preflight_only(tmp_path / "stage_pre", out_path=pre_out)
    assert rc == 0
    payload = json.loads(pre_out.read_text(encoding="utf-8"))
    assert payload["mode"] == "diagnostic_preflight_only"
    assert payload["external_llm_calls_executed"] == 0
    assert payload["result_path"] == str(pre_out)
    assert payload["protected_manifest_ok"] is True
    assert payload["budget_contract"] == {"max_primary": 1, "max_repair": 0, "max_retry": 0, "max_total": 1}

    # CLI --execute-live without --confirm-human-live-authorization must exit 2
    proc = subprocess.run(
        [sys.executable, str(DIAG_RUNNER_PATH), "--execute-live"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert "--confirm-human-live-authorization" in proc.stdout

    # CLI --execute-live --confirm-human-live-authorization in non-TTY subprocess must exit 2 (0 dispatches)
    proc_nontty = subprocess.run(
        [sys.executable, str(DIAG_RUNNER_PATH), "--execute-live", "--confirm-human-live-authorization"],
        cwd=str(REPO_ROOT),
        input="EXECUTE_SINGLE_P01_DIAGNOSTIC\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_nontty.returncode == 2
    assert "Interactive terminal (TTY)" in proc_nontty.stdout


def test_diag_02_missing_or_synthetic_credentials_fail_before_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing or synthetic GROQ_API_KEY must abort before staging/dispatch."""
    runner = _load_diag_runner()
    for bad_key in ("", "short", "gsk_synthetic_diag_preflight_000000"):
        if bad_key:
            monkeypatch.setenv("GROQ_API_KEY", bad_key)
        else:
            monkeypatch.delenv("GROQ_API_KEY", raising=False)
        with pytest.raises(RuntimeError, match="GROQ_API_KEY"):
            runner.run_single_p01_diagnostic(staging_root=tmp_path / "stage_bad_key")


def test_diag_03_single_dispatch_matching_fp_persistence_redaction_and_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Matching fingerprint permits 1 mocked dispatch, persists DRAFT_GENERATED & JSON, preserves original evidence."""
    secret_key = "gsk_diag_offline_secret_00000000"
    monkeypatch.setenv("GROQ_API_KEY", secret_key)
    runner = _load_diag_runner()

    calls = {"count": 0}

    def _mock_400_handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(
            400,
            json={
                "error": {
                    "message": "Invalid parameter response_format for model openai/gpt-oss-20b.",
                    "type": "invalid_request_error",
                    "code": "invalid_request_param",
                    "param": "response_format",
                }
            },
            headers={"x-request-id": "req_diag_400_xyz"},
            request=request,
        )

    def _diag_factory(pilot_ctx, case):
        http_cli = httpx.Client(transport=httpx.MockTransport(_mock_400_handler))
        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key=secret_key,
            live_enabled=True,
            structured_output_mode="json_object",
            strict_json_schema=False,
            timeout=45.0,
            max_retries=0,
            http_client=http_cli,
            pilot_context=pilot_ctx,
        )

    res = runner.run_single_p01_diagnostic(
        staging_root=tmp_path / "stage_diag",
        out_path=None,  # Default unique staging directory
        provider_factory=_diag_factory,
        allow_live_groq_network=False,
    )

    assert calls["count"] == 1
    assert res["protected_manifest_ok"] is True
    assert res["diagnostic_status"] == "DIAGNOSTIC_COMPLETED_PROVIDER_ERROR"
    assert res["abort_reason"] == "PROVIDER_ERROR:GROQ_BAD_REQUEST"
    out_json = Path(res["result_path"])
    assert out_json.exists()
    assert str(res["staging_dir"]) in str(out_json)

    diag = res["diagnostic"]
    assert diag["slot"] == "P01"
    assert diag["ticket_id"] == "TICKET-LIVE-E2E-005"
    assert diag["budget_breakdown"] == {"total": 1, "primary": 1, "repair": 0, "retry": 0}
    assert diag["pre_dispatch_fingerprint_gate"]["checked"] is True
    assert diag["pre_dispatch_fingerprint_gate"]["rejected"] is False

    inv = diag["invocation"]
    assert inv["http_status"] == 400
    assert inv["sanitized_error_code"] == "GROQ_BAD_REQUEST"
    assert inv["provider_request_id"] == "req_diag_400_xyz"
    assert inv["provider_error_type"] == "invalid_request_error"
    assert inv["provider_error_code"] == "invalid_request_param"
    assert inv["provider_error_param"] == "response_format"
    assert inv["diagnostic_availability_status"] == "EXTRACTED"
    assert inv["external_execution_verified"] is False
    assert inv["scientific_cohort_eligible"] is False

    assert diag["observed_request_fingerprint_sha256"] == diag["expected_request_fingerprint_sha256"]
    assert diag["fingerprint_match"] is True
    assert diag["fingerprint_mismatch_detected"] is False

    staging_db = Path(res["staging_db"])
    conn = sqlite3.connect(f"file:///{staging_db.as_posix()}?mode=ro", uri=True)
    try:
        row = conn.execute(
            "SELECT step_metadata FROM generation_steps WHERE generation_run_id=? AND stage_name='DRAFT_GENERATED'",
            (diag["generation_run_id"],),
        ).fetchone()
        assert row is not None
        tel = json.loads(row[0])["provider_telemetry"]
        assert tel["provider_error_type"] == "invalid_request_error"
        assert tel["provider_error_code"] == "invalid_request_param"
        assert tel["provider_error_param"] == "response_format"
        assert tel["diagnostic_availability_status"] == "EXTRACTED"
        assert tel["provider_request_id"] == "req_diag_400_xyz"
    finally:
        conn.close()

    assert secret_key not in out_json.read_text(encoding="utf-8")
    assert hashlib.sha256(ORIG_LIVE_JSON.read_bytes()).hexdigest() == ORIG_LIVE_JSON_SHA256


def test_diag_04_pre_dispatch_fp_mismatch_and_missing_fp_block_before_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F01: Mismatched or missing fingerprint aborts BEFORE SDK call, transport dispatch, and budget reservation."""
    guard = SharedPilotBudgetGuard(max_dispatches=1, max_primary=1, max_repair=0, max_retry=0)
    guard.reserve_dispatch(invocation_id="inv-1", purpose="SPEC_DRAFT", attempt_number=1)
    with pytest.raises(GroqBudgetExceededError):
        guard.check_available(purpose="SPEC_REPAIR", attempt_number=1)
    with pytest.raises(GroqBudgetExceededError):
        guard.check_available(purpose="SPEC_DRAFT", attempt_number=2)

    monkeypatch.setenv("GROQ_API_KEY", "gsk_diag_offline_secret_00000000")
    runner = _load_diag_runner()
    tampered = tmp_path / "tampered_diag_manifest.json"
    m_data = json.loads(DIAG_MANIFEST_PATH.read_text(encoding="utf-8"))
    m_data["diagnostic_case"]["expected_request_fingerprint_sha256"] = "0" * 64
    tampered.write_text(json.dumps(m_data), encoding="utf-8")
    monkeypatch.setattr(runner, "DIAG_MANIFEST_PATH", tampered)

    sdk_calls = {"count": 0}

    def _counting_factory(pilot_ctx, case):
        def _handler(request: httpx.Request) -> httpx.Response:
            sdk_calls["count"] += 1
            return httpx.Response(400, json={"error": {"code": "x"}}, request=request)

        return GroqProvider(
            model="openai/gpt-oss-20b",
            api_key="gsk_diag_offline_secret_00000000",
            live_enabled=True,
            structured_output_mode="json_object",
            max_retries=0,
            http_client=httpx.Client(transport=httpx.MockTransport(_handler)),
            pilot_context=pilot_ctx,
        )

    res_mm = runner.run_single_p01_diagnostic(
        staging_root=tmp_path / "stage_fp_mm",
        provider_factory=_counting_factory,
        allow_live_groq_network=False,
    )
    assert sdk_calls["count"] == 0
    assert res_mm["diagnostic_status"] == "DIAGNOSTIC_ABORTED_PRE_DISPATCH"
    assert res_mm["diagnostic"]["budget_breakdown"] == {"total": 0, "primary": 0, "repair": 0, "retry": 0}
    assert res_mm["diagnostic"]["pre_dispatch_fingerprint_gate"]["rejected"] is True
    assert "PRE_DISPATCH_FINGERPRINT_MISMATCH" in str(res_mm["abort_reason"])
    assert res_mm["diagnostic"]["fingerprint_match"] is False
    assert res_mm["diagnostic"]["fingerprint_mismatch_detected"] is True

    # Missing/malformed fingerprint must also fail closed before dispatch
    import backend.detection_spec.groq_provider as gp_mod

    monkeypatch.setattr(gp_mod, "compute_request_fingerprint", lambda *a, **kw: "")
    res_missing = runner.run_single_p01_diagnostic(
        staging_root=tmp_path / "stage_fp_missing",
        provider_factory=_counting_factory,
        allow_live_groq_network=False,
    )
    assert sdk_calls["count"] == 0
    assert res_missing["diagnostic_status"] == "DIAGNOSTIC_ABORTED_PRE_DISPATCH"
    assert res_missing["diagnostic"]["budget_breakdown"]["total"] == 0
    assert "PRE_DISPATCH_FINGERPRINT_INVALID" in str(res_missing["abort_reason"])


def test_diag_05_interactive_confirmation_and_immutable_output_and_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F02, F03, F04: Wrong/EOF confirmation, existing --out protection, and incomplete evidence non-zero exit."""
    runner = _load_diag_runner()

    # 1. Interactive confirmation rejects wrong phrase and EOF
    monkeypatch.setattr(runner.sys, "stdin", type("FakeTTY", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("builtins.input", lambda _prompt: "WRONG_PHRASE")
    with pytest.raises(RuntimeError, match="Incorrect interactive confirmation"):
        runner._require_interactive_human_confirmation()

    def _raise_eof(_prompt):
        raise EOFError()

    monkeypatch.setattr("builtins.input", _raise_eof)
    with pytest.raises(RuntimeError, match="EOF"):
        runner._require_interactive_human_confirmation()

    # 2. Existing --out path rejected before dispatch and remains unchanged
    monkeypatch.setenv("GROQ_API_KEY", "gsk_diag_offline_secret_00000000")
    existing_out = tmp_path / "existing_diag.json"
    existing_out.write_text('{"preserved": true}', encoding="utf-8")
    with pytest.raises(FileExistsError, match="already exists"):
        runner.run_single_p01_diagnostic(
            staging_root=tmp_path / "stage_existing_out",
            out_path=existing_out,
            allow_live_groq_network=False,
        )
    assert existing_out.read_text(encoding="utf-8") == '{"preserved": true}'

    # 3. Missing invocation or invalid fingerprint -> DIAGNOSTIC_INCOMPLETE_EVIDENCE & CLI exit code != 0
    assert (
        runner._classify_diagnostic_status(
            pre_dispatch_rejected=False,
            abort_reason=None,
            diag_record={"invocation": None, "budget_breakdown": {"total": 1}},
            iso_events={"blocked_writes": [], "blocked_network": []},
            post_manifest_ok=True,
        )
        == "DIAGNOSTIC_INCOMPLETE_EVIDENCE"
    )
    assert (
        runner._classify_diagnostic_status(
            pre_dispatch_rejected=False,
            abort_reason=None,
            diag_record={
                "invocation": {"invocation_id": "inv-1", "generation_run_id": "run-1", "http_status": 400},
                "generation_run_id": "run-1",
                "observed_request_fingerprint_sha256": "0" * 64,
                "fingerprint_match": False,
                "budget_breakdown": {"total": 1, "primary": 1, "repair": 0, "retry": 0},
            },
            iso_events={"blocked_writes": [], "blocked_network": []},
            post_manifest_ok=True,
        )
        == "DIAGNOSTIC_INCOMPLETE_EVIDENCE"
    )

    # Verify main() returns non-zero (1) on DIAGNOSTIC_INCOMPLETE_EVIDENCE and DIAGNOSTIC_COMPLETED_PROVIDER_ERROR
    monkeypatch.setattr(runner.sys, "argv", ["prog", "--execute-live", "--confirm-human-live-authorization"])
    monkeypatch.setattr("builtins.input", lambda _prompt: "EXECUTE_SINGLE_P01_DIAGNOSTIC")
    monkeypatch.setattr(
        runner,
        "run_single_p01_diagnostic",
        lambda **kw: {"protected_manifest_ok": True, "diagnostic_status": "DIAGNOSTIC_INCOMPLETE_EVIDENCE"},
    )
    assert runner.main() == 1
    monkeypatch.setattr(
        runner,
        "run_single_p01_diagnostic",
        lambda **kw: {"protected_manifest_ok": True, "diagnostic_status": "DIAGNOSTIC_COMPLETED_PROVIDER_ERROR"},
    )
    assert runner.main() == 1
