"""AW09-WP02A.4-B2 — Offline Tests for Strict Schema V3 Completion Token Budget (groq_strict_schema_v3)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
STRICT_V3_DIR = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_strict_schema_v3"
STRICT_V3_RUNNER_PATH = STRICT_V3_DIR / "run_p01_strict_schema_v3.py"
STRICT_V3_MANIFEST_PATH = STRICT_V3_DIR / "strict_schema_v3_manifest.json"
HIST8_MANIFEST_PATH = STRICT_V3_DIR / "HISTORICAL_EVIDENCE_INTEGRITY_MANIFEST.json"

V2_FINGERPRINT = "48d1e44d7d00719b353f2835834e2fc6d6cfc5e0085e733f7f73f368cf420be2"
P01_GROUNDED_ANALYTIC_EVIDENCE_ID = "17b40ce1-c289-57b8-aeff-e7caf1090b2e"


def _load_v3_runner():
    spec = importlib.util.spec_from_file_location("run_p01_strict_schema_v3", STRICT_V3_RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _make_mock_v3_provider(*, pilot_ctx: Any, handler: Any, max_completion_tokens: int = 8192) -> Any:
    from backend.detection_spec.groq_provider import GroqProvider

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    return GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_mock_strict_v3_000000000000",
        live_enabled=True,
        base_url="https://api.groq.com/openai/v1",
        http_client=http_client,
        structured_output_mode="json_schema",
        strict_json_schema=True,
        structured_output_mode_version="groq_strict_schema_v2",
        max_completion_tokens=max_completion_tokens,
        timeout=45.0,
        max_retries=0,
        pilot_context=pilot_ctx,
        prompt_version="historical_v1_v2_v3",
    )


def _p01_grounded_positive_payload() -> Dict[str, Any]:
    return {
        "title": "PowerShell Process Execution Detection",
        "detection_objective": "Detect execution of powershell.exe grounded in P01 indicator and AN0360.",
        "attack_techniques": [],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "service": None,
            "dataset": None,
            "source_evidence_ids": [P01_GROUNDED_ANALYTIC_EVIDENCE_ID],
        },
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_1",
                "field": "Image",
                "operator": "endswith",
                "value": "powershell.exe",
                "evidence_ids": [P01_GROUNDED_ANALYTIC_EVIDENCE_ID],
                "rationale": "Matches executable_name indicator powershell.exe corroborated by AN0360.",
            }
        ],
        "filters": [],
        "condition": "selection",
        "rationale": "Grounded in P01 indicator and AN0360.",
        "evidence_ids": [P01_GROUNDED_ANALYTIC_EVIDENCE_ID],
        "model_confidence": 0.85,
        "limitations": ["Renamed binaries may evade exact suffix match."],
    }


def test_01_02_03_explicit_completion_token_mapping_no_conflict_and_v2_schema_preserved() -> None:
    from backend.detection_spec.groq_provider import GroqConfigurationError, GroqProvider

    captured: List[Dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-v3-t1",
                "model": "openai/gpt-oss-20b",
                "choices": [{"message": {"role": "assistant", "content": json.dumps(_p01_grounded_positive_payload())}}],
            },
            headers={"x-request-id": "req_v3_t1"},
            request=request,
        )

    prov = _make_mock_v3_provider(pilot_ctx=None, handler=_handler, max_completion_tokens=8192)
    prov.generate_with_telemetry(system_prompt="SYS", user_prompt="USR")
    assert len(captured) == 1
    req = captured[0]
    assert req["max_completion_tokens"] == 8192
    assert "max_tokens" not in req
    val_anyof = req["response_format"]["json_schema"]["schema"]["$defs"]["DetectionFilter"]["properties"]["value"]["anyOf"]
    assert [b["type"] for b in val_anyof] == ["string", "number", "boolean", "array"]

    # Conflicting token parameters must fail closed
    with pytest.raises(GroqConfigurationError):
        GroqProvider(model="openai/gpt-oss-20b", max_output_tokens=1024, max_completion_tokens=8192)
    with pytest.raises(GroqConfigurationError):
        GroqProvider(model="openai/gpt-oss-20b", max_completion_tokens=0)


def test_04_05_06_v3_deterministic_fingerprint_and_sensitivity_to_token_budget(tmp_path: Path) -> None:
    from backend.detection_spec.provider_telemetry import compute_request_fingerprint

    manifest = json.loads(STRICT_V3_MANIFEST_PATH.read_text(encoding="utf-8"))
    exp_v3_fp = manifest["diagnostic_case"]["expected_request_fingerprint_sha256"]
    assert exp_v3_fp != V2_FINGERPRINT
    assert len(exp_v3_fp) == 64

    fp_8192 = compute_request_fingerprint(
        provider_vendor="groq",
        requested_model="openai/gpt-oss-20b",
        invocation_purpose="SPEC_DRAFT",
        system_prompt="S",
        user_prompt="U",
        max_completion_tokens=8192,
    )
    fp_4096 = compute_request_fingerprint(
        provider_vendor="groq",
        requested_model="openai/gpt-oss-20b",
        invocation_purpose="SPEC_DRAFT",
        system_prompt="S",
        user_prompt="U",
        max_completion_tokens=4096,
    )
    fp_none = compute_request_fingerprint(
        provider_vendor="groq",
        requested_model="openai/gpt-oss-20b",
        invocation_purpose="SPEC_DRAFT",
        system_prompt="S",
        user_prompt="U",
    )
    assert fp_8192 != fp_4096
    assert fp_8192 != fp_none

    runner = _load_v3_runner()
    observed_fps: List[str] = []
    for idx in range(2):
        def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
            def _handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                assert body["max_completion_tokens"] == 8192
                assert "max_tokens" not in body
                return httpx.Response(
                    status_code=400,
                    json={"error": {"message": "mocked_400", "type": "invalid_request_error", "code": "mock_err"}},
                    headers={"x-request-id": f"req_v3_fp_{idx}"},
                    request=request,
                )
            return _make_mock_v3_provider(pilot_ctx=pilot_ctx, handler=_handler)

        res = runner.run_p01_strict_schema_v3(
            staging_root=tmp_path / f"v3_fp_{idx}",
            out_path=tmp_path / f"v3_fp_{idx}.json",
            provider_factory=_factory,
            allow_live_groq_network=False,
        )
        observed_fps.append(res["diagnostic"]["observed_request_fingerprint_sha256"])
        assert res["diagnostic"]["fingerprint_match"] is True

    assert observed_fps[0] == exp_v3_fp
    assert observed_fps[0] == observed_fps[1]


def test_07_08_09_token_exhaustion_error_and_positive_mock_downstream_no_retry_repair(tmp_path: Path) -> None:
    runner = _load_v3_runner()

    # 7 & 9. Mocked provider token exhaustion error with 0 retry / 0 repair
    dispatches = {"count": 0}
    def _err_factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            dispatches["count"] += 1
            return httpx.Response(
                status_code=400,
                json={
                    "error": {
                        "message": "max completion tokens reached before generating a valid document",
                        "type": "invalid_request_error",
                        "code": "json_validate_failed",
                    }
                },
                headers={"x-request-id": "req_v3_tok_400"},
                request=request,
            )
        return _make_mock_v3_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res_err = runner.run_p01_strict_schema_v3(
        staging_root=tmp_path / "err", out_path=tmp_path / "err.json", provider_factory=_err_factory,
    )
    assert dispatches["count"] == 1
    assert res_err["overall_success"] is False
    assert res_err["diagnostic_status"] == "DIAGNOSTIC_COMPLETED_PROVIDER_ERROR"
    assert res_err["diagnostic"]["invocation"]["provider_error_code"] == "json_validate_failed"
    assert res_err["diagnostic"]["budget_breakdown"] == {"total": 1, "primary": 1, "repair": 0, "retry": 0}

    # 8. Positive mocked downstream validation and compilation
    def _pos_factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                json={
                    "id": "chatcmpl-v3-pos",
                    "model": "openai/gpt-oss-20b",
                    "choices": [{"message": {"role": "assistant", "content": json.dumps(_p01_grounded_positive_payload())}}],
                    "usage": {"prompt_tokens": 200, "completion_tokens": 120, "total_tokens": 320},
                },
                headers={"x-request-id": "req_v3_pos"},
                request=request,
            )
        return _make_mock_v3_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res_pos = runner.run_p01_strict_schema_v3(
        staging_root=tmp_path / "pos", out_path=tmp_path / "pos.json", provider_factory=_pos_factory,
    )
    assert res_pos["overall_success"] is True
    assert res_pos["diagnostic"]["spec_validation_status"] == "VERIFIED"
    assert res_pos["diagnostic"]["compilation_status"] == "SUCCESS"
    assert res_pos["diagnostic"]["rule_validation_status"] == "CONFORMANCE_VERIFIED"
    assert res_pos["actual_external_execution_verified"] is False
    assert res_pos["scientific_cohort_eligible"] is False


def test_10_11_12_v3_preflight_eight_file_history_and_protected_integrity(tmp_path: Path) -> None:
    out_file = tmp_path / "v3_preflight.json"
    env = dict(os.environ)
    env.pop("GROQ_API_KEY", None)
    proc = subprocess.run(
        [
            sys.executable, str(STRICT_V3_RUNNER_PATH),
            "--preflight-only", "--staging-root", str(tmp_path / "pf_stage"), "--out", str(out_file),
        ],
        env=env, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0
    pf = json.loads(out_file.read_text(encoding="utf-8"))
    assert pf["preflight_passed"] is True
    assert pf["preflight_stopped_before_sdk"] is True
    assert pf["external_llm_calls_executed"] == 0
    assert pf["conditions"]["zero_external_dispatches_evidenced"] is True
    assert pf["conditions"]["zero_budget_reservations"] is True
    assert pf["conditions"]["historical_eight_evidence_ok"] is True
    assert pf["conditions"]["protected_manifest_ok"] is True
    assert pf["historical_evidence_matched"] == "8/8"
    assert pf["protected_matched"] == "911/911"

    hist = json.loads(HIST8_MANIFEST_PATH.read_text(encoding="utf-8"))
    count = 0
    for _g, entries in hist["preserved_live_evidence_sets"].items():
        for _fn, info in entries.items():
            count += 1
            raw = Path(info["path"]).read_bytes()
            assert len(raw) == info["bytes"]
            assert hashlib.sha256(raw).hexdigest() == info["sha256"]
    assert count == 8
