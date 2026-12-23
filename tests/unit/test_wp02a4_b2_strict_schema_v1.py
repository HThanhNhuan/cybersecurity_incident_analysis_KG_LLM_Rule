"""AW09-WP02A.4-B2 — Offline Tests (R1 Closure) for Strict JSON Schema V1 (groq_strict_schema_v1)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
STRICT_V1_DIR = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_strict_schema_v1"
STRICT_V1_RUNNER_PATH = STRICT_V1_DIR / "run_p01_strict_schema.py"
STRICT_V1_MANIFEST_PATH = STRICT_V1_DIR / "strict_schema_manifest.json"
HIST_INTEGRITY_MANIFEST_PATH = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_json_generation_resolution/LIVE_EVIDENCE_INTEGRITY_MANIFEST.json"
)

HISTORICAL_FINGERPRINT = "e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c"
EXPECTED_BASE_SYSTEM_PROMPT_SHA256 = "53fb3406984473be9c0949ab490851bbac1e47e3c41cad2d81a7026578db0c9c"
EXPECTED_BASE_USER_PROMPT_SHA256 = "399b3b9a6ab9a5458c2e2acd7e53cbcef08a3a55ea7427b198cba5cfdebfb86a"
P01_GROUNDED_ANALYTIC_EVIDENCE_ID = "17b40ce1-c289-57b8-aeff-e7caf1090b2e"


def _load_runner():
    spec = importlib.util.spec_from_file_location("run_p01_strict_schema", STRICT_V1_RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _make_mock_groq_provider(
    *,
    pilot_ctx: Any,
    handler: Any,
    structured_output_mode: str = "json_schema",
    strict_json_schema: bool = True,
) -> Any:
    from backend.detection_spec.groq_provider import GroqProvider

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    return GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_mock_strict_v1_000000000000",
        live_enabled=True,
        base_url="https://api.groq.com/openai/v1",
        http_client=http_client,
        structured_output_mode=structured_output_mode,
        strict_json_schema=strict_json_schema,
        timeout=45.0,
        max_retries=0,
        pilot_context=pilot_ctx,
        prompt_version="historical_v1_v2_v3",
    )


def _p01_grounded_positive_draft_payload(evidence_id: str = P01_GROUNDED_ANALYTIC_EVIDENCE_ID) -> Dict[str, Any]:
    """Evidence-grounded positive draft matching P01's actual DetectionGenerationContext."""
    return {
        "title": "PowerShell Process Execution Detection",
        "detection_objective": "Detect execution of powershell.exe on Windows endpoints grounded in P01 ticket indicator and AN0360.",
        "attack_techniques": [],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "service": None,
            "dataset": None,
            "source_evidence_ids": [evidence_id],
        },
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_1",
                "field": "Image",
                "operator": "endswith",
                "value": "powershell.exe",
                "evidence_ids": [evidence_id],
                "rationale": "Matches executable_name indicator powershell.exe corroborated by AN0360.",
            }
        ],
        "filters": [],
        "condition": "selection",
        "rationale": "Grounded in P01 executable_name indicator powershell.exe and supporting analytic AN0360.",
        "evidence_ids": [evidence_id],
        "model_confidence": 0.85,
        "limitations": ["Renamed or obfuscated PowerShell binaries may evade exact Image suffix matching."],
    }


def _semantic_unsupported_draft_payload() -> Dict[str, Any]:
    return {
        "title": "Fabricated Process Detection",
        "detection_objective": "Detect fabricated non-existent evidence.",
        "attack_techniques": [
            {
                "attack_id": "T1059",
                "technique_name": "Command and Scripting Interpreter",
                "subtechnique": False,
                "parent_technique_id": None,
                "evidence_ids": ["ev_fabricated_nonexistent_999"],
                "revoked": False,
                "deprecated": False,
            }
        ],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "service": None,
            "dataset": None,
            "source_evidence_ids": ["ev_fabricated_nonexistent_999"],
        },
        "required_fields": ["CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_1",
                "field": "CommandLine",
                "operator": "contains",
                "value": "fabricated_token_xyz",
                "evidence_ids": ["ev_fabricated_nonexistent_999"],
                "rationale": "Fabricated citation.",
            }
        ],
        "filters": [],
        "condition": "selection",
        "rationale": "Uses fabricated evidence ID.",
        "evidence_ids": ["ev_fabricated_nonexistent_999"],
        "model_confidence": 0.5,
        "limitations": ["Fabricated test payload."],
    }


def _complete_passing_diag_record(expected_fp: str) -> Dict[str, Any]:
    return {
        "slot": "P01",
        "configuration_version": "groq_strict_schema_v1",
        "generation_run_id": "run_001",
        "pre_dispatch_fingerprint_gate": {
            "checked": True,
            "rejected": False,
            "observed_fingerprint": expected_fp,
        },
        "expected_request_fingerprint_sha256": expected_fp,
        "observed_request_fingerprint_sha256": expected_fp,
        "fingerprint_match": True,
        "budget_breakdown": {"total": 1, "primary": 1, "repair": 0, "retry": 0},
        "workflow_status": "COMPLETED",
        "local_json_parse_status": "PASSED",
        "local_pydantic_validation_status": "PASSED",
        "spec_validation_status": "VERIFIED",
        "compilation_status": "SUCCESS",
        "rule_validation_status": "CONFORMANCE_VERIFIED",
        "invocation": {
            "invocation_id": "inv_001",
            "generation_run_id": "run_001",
            "invocation_purpose": "SPEC_DRAFT",
            "request_fingerprint_sha256": expected_fp,
            "requested_model": "openai/gpt-oss-20b",
            "runtime_model": "openai/gpt-oss-20b",
            "model_mismatch": False,
            "execution_status": "SUCCEEDED",
            "http_status": 200,
            "attempt_outcomes": [
                {
                    "attempt_number": 1,
                    "outcome": "SUCCEEDED",
                    "transport_dispatched": True,
                    "endpoint_classification": "OFFICIAL_VENDOR_ENDPOINT",
                    "http_status": 200,
                    "provider_request_id": "req_live_001",
                }
            ],
            "actual_request_url": "https://api.groq.com/openai/v1/chat/completions",
            "execution_origin": "ACTUAL_EXTERNAL_TRANSPORT",
            "endpoint_classification": "OFFICIAL_VENDOR_ENDPOINT",
            "effective_transport_mode": "DIRECT_VENDOR_TLS",
            "external_execution_verified": True,
            "invocation_correlated": True,
            "sdk_invocation_count": 1,
            "budget_reservation_count": 1,
            "transport_dispatch_count": 1,
            "transport_response_count": 1,
            "actual_external_dispatch_count": 1,
            "external_response_count": 1,
            "scientific_eligibility": "ELIGIBLE_EXTERNAL_VERIFIED",
            "scientific_cohort_eligible": True,
        },
    }


def test_t01_normalized_schema_structure() -> None:
    from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
    from backend.detection_spec.groq_provider import GroqProvider

    raw = LLMDetectionSpecificationDraft.model_json_schema()
    norm = GroqProvider._normalize_strict_schema_node(raw)
    assert norm["type"] == "object"
    assert set(norm["properties"].keys()) == {
        "title",
        "detection_objective",
        "attack_techniques",
        "log_source",
        "required_fields",
        "selection_conditions",
        "filters",
        "condition",
        "rationale",
        "evidence_ids",
        "model_confidence",
        "limitations",
    }
    assert set(norm["$defs"].keys()) == {
        "AttackTechniqueReference",
        "DetectionFilter",
        "DetectionLogSource",
        "DetectionSelection",
        "SelectionOperator",
    }


def test_t02_all_object_nodes_strict_required_and_no_additional_properties() -> None:
    from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
    from backend.detection_spec.groq_provider import GroqProvider

    norm = GroqProvider._normalize_strict_schema_node(LLMDetectionSpecificationDraft.model_json_schema())
    object_nodes: List[Dict[str, Any]] = []

    def _collect(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" or "properties" in node:
                object_nodes.append(node)
            for v in node.values():
                _collect(v)
        elif isinstance(node, list):
            for item in node:
                _collect(item)

    _collect(norm)
    assert len(object_nodes) == 5
    for obj in object_nodes:
        assert obj.get("additionalProperties") is False
        assert set(obj.get("required") or []) == set((obj.get("properties") or {}).keys())


def test_t03_nullable_defaults_enums_arrays_nested_pydantic_compat() -> None:
    from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft

    payload = _p01_grounded_positive_draft_payload()
    draft = LLMDetectionSpecificationDraft.model_validate(payload)
    assert draft.log_source.service is None
    assert draft.log_source.dataset is None
    assert draft.attack_techniques == []
    assert draft.selection_conditions[0].operator.value == "endswith"
    assert draft.filters == []
    assert draft.model_confidence == 0.85


def test_t04_local_references_resolve_and_acyclic() -> None:
    from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
    from backend.detection_spec.groq_provider import GroqProvider

    norm = GroqProvider._normalize_strict_schema_node(LLMDetectionSpecificationDraft.model_json_schema())
    defs = norm["$defs"]
    refs: List[tuple[str, str]] = []

    def _walk(node: Any, owner: str) -> None:
        if isinstance(node, dict):
            if "$ref" in node:
                refs.append((owner, node["$ref"]))
            for k, v in node.items():
                if k == "$defs" and isinstance(v, dict):
                    for dk, dv in v.items():
                        _walk(dv, dk)
                else:
                    _walk(v, owner)
        elif isinstance(node, list):
            for item in node:
                _walk(item, owner)

    _walk(norm, "$root")
    assert len(refs) == 6
    adj: Dict[str, set[str]] = {k: set() for k in defs}
    adj["$root"] = set()
    for owner, ref in refs:
        assert ref.startswith("#/$defs/")
        target = ref.split("/")[-1]
        assert target in defs
        adj[owner].add(target)

    visiting, visited, cycles = set(), set(), []

    def _dfs(u: str) -> None:
        visiting.add(u)
        for v in adj.get(u, set()):
            if v in visiting:
                cycles.append((u, v))
            elif v not in visited:
                _dfs(v)
        visiting.remove(u)
        visited.add(u)

    _dfs("$root")
    assert cycles == []


def test_t05_t06_t07_request_json_schema_strict_no_duplicate_append_and_base_prompts_unchanged() -> None:
    from backend.detection_spec.groq_provider import GroqProvider

    captured_reqs: List[Dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_reqs.append(body)
        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-t05",
                "model": "openai/gpt-oss-20b",
                "choices": [{"message": {"role": "assistant", "content": json.dumps(_p01_grounded_positive_draft_payload())}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
            },
            headers={"x-request-id": "req_t05"},
            request=request,
        )

    prov = _make_mock_groq_provider(pilot_ctx=None, handler=_handler)
    res = prov.generate_with_telemetry(
        system_prompt="SYS_PROMPT_TEST",
        user_prompt="USER_PROMPT_TEST",
    )
    assert len(captured_reqs) == 1
    req = captured_reqs[0]
    assert req["response_format"]["type"] == "json_schema"
    assert req["response_format"]["json_schema"]["strict"] is True
    assert req["messages"][0]["content"] == "SYS_PROMPT_TEST"
    assert req["messages"][1]["content"] == "USER_PROMPT_TEST"
    assert "Respond strictly with a single valid JSON object conforming to schema:" not in req["messages"][1]["content"]
    assert res.telemetry.structured_output_mode == "json_schema"


def test_t08_fingerprint_deterministic_and_distinct_from_historical(tmp_path: Path) -> None:
    manifest = json.loads(STRICT_V1_MANIFEST_PATH.read_text(encoding="utf-8"))
    expected_fp = manifest["diagnostic_case"]["expected_request_fingerprint_sha256"]
    assert expected_fp != HISTORICAL_FINGERPRINT
    assert len(expected_fp) == 64

    runner = _load_runner()
    observed_fps: List[str] = []

    for idx in range(2):
        def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
            def _handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                assert hashlib.sha256(body["messages"][0]["content"].encode("utf-8")).hexdigest() == EXPECTED_BASE_SYSTEM_PROMPT_SHA256
                assert hashlib.sha256(body["messages"][1]["content"].encode("utf-8")).hexdigest() == EXPECTED_BASE_USER_PROMPT_SHA256
                assert "Respond strictly with a single valid JSON object conforming to schema:" not in body["messages"][1]["content"]
                return httpx.Response(
                    status_code=400,
                    json={"error": {"message": "mocked_400", "type": "invalid_request_error", "code": "mock_err"}},
                    headers={"x-request-id": f"req_t08_{idx}"},
                    request=request,
                )
            return _make_mock_groq_provider(pilot_ctx=pilot_ctx, handler=_handler)

        res = runner.run_p01_strict_schema(
            staging_root=tmp_path / f"s_{idx}",
            out_path=tmp_path / f"out_{idx}.json",
            provider_factory=_factory,
            allow_live_groq_network=False,
        )
        obs = res["diagnostic"]["observed_request_fingerprint_sha256"]
        observed_fps.append(obs)
        assert res["diagnostic"]["fingerprint_match"] is True

    assert observed_fps[0] == expected_fp
    assert observed_fps[0] == observed_fps[1]


def test_t09_mismatch_missing_and_invalid_fingerprint_block_before_dispatch(tmp_path: Path) -> None:
    runner = _load_runner()
    dispatches = {"count": 0}

    # 1. Actual fingerprint mismatch (strict_json_schema=False)
    def _factory_mismatch(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            dispatches["count"] += 1
            raise AssertionError("Transport must not be called on fingerprint mismatch!")
        return _make_mock_groq_provider(pilot_ctx=pilot_ctx, handler=_handler, strict_json_schema=False)

    res_mismatch = runner.run_p01_strict_schema(
        staging_root=tmp_path / "stage_mismatch",
        out_path=tmp_path / "mismatch.json",
        provider_factory=_factory_mismatch,
        allow_live_groq_network=False,
    )
    assert dispatches["count"] == 0
    assert res_mismatch["diagnostic_status"] == "DIAGNOSTIC_ABORTED_PRE_DISPATCH"
    assert res_mismatch["provider_response_status"] == "PROVIDER_PRE_DISPATCH_ABORTED"
    assert res_mismatch["diagnostic"]["pre_dispatch_fingerprint_gate"]["rejected"] is True
    assert res_mismatch["diagnostic"]["budget_breakdown"]["total"] == 0

    # 2. Missing (None) and invalid (non-SHA256) fingerprint inside gate
    for bad_val in (None, "not_a_valid_sha256"):
        state: Dict[str, Any] = {"called": False, "rejected": False, "observed_fingerprint": None, "reason": None}
        import backend.detection_spec.groq_provider as gp_mod

        with patch.object(gp_mod, "compute_request_fingerprint", return_value=bad_val):
            with runner._pre_dispatch_fingerprint_gate("a" * 64, state):
                with pytest.raises(runner.PreDispatchFingerprintError) as exc_info:
                    gp_mod.compute_request_fingerprint()
        assert exc_info.value.error_code == "PRE_DISPATCH_FINGERPRINT_INVALID"
        assert state["rejected"] is True


def test_t10_preflight_only_verifies_p01_fingerprint_without_real_key_or_dispatches(tmp_path: Path) -> None:
    out_file = tmp_path / "preflight.json"
    env = dict(os.environ)
    env.pop("GROQ_API_KEY", None)
    proc = subprocess.run(
        [
            sys.executable,
            str(STRICT_V1_RUNNER_PATH),
            "--preflight-only",
            "--staging-root",
            str(tmp_path / "pf_stage"),
            "--out",
            str(out_file),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["external_llm_calls_executed"] == 0
    assert data["external_execution_verified"] is False
    assert data["scientific_cohort_eligible"] is False
    assert data["preflight_passed"] is True
    assert data["configuration_version"] == "groq_strict_schema_v1"
    assert data["expected_request_fingerprint_sha256"] == data["observed_request_fingerprint_sha256"]
    assert data["conditions"]["locked_strict_schema_config_ok"] is True
    assert data["conditions"]["ticket_identity_ok"] is True
    assert data["conditions"]["fingerprint_gate_checked"] is True
    assert data["conditions"]["fingerprint_match_ok"] is True
    assert data["conditions"]["zero_external_dispatches_evidenced"] is True
    assert data["preflight_stopped_before_sdk"] is True
    assert data["external_dispatch_accounting_limitation"] is None
    assert data["conditions"]["zero_budget_reservations"] is True
    assert data["conditions"]["no_blocked_isolation_events"] is True
    assert data["conditions"]["protected_manifest_ok"] is True
    assert data["conditions"]["historical_evidence_ok"] is True


def test_t11_missing_flags_non_tty_wrong_phrase_eof_and_interrupt_block_dispatch() -> None:
    proc_no_flags = subprocess.run(
        [sys.executable, str(STRICT_V1_RUNNER_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_no_flags.returncode == 2

    proc_no_confirm = subprocess.run(
        [sys.executable, str(STRICT_V1_RUNNER_PATH), "--execute-live"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_no_confirm.returncode == 2

    runner = _load_runner()

    # Non-interactive terminal
    fake_non_tty = io.StringIO("EXECUTE_SINGLE_P01_STRICT_SCHEMA_V1\n")
    with patch.object(sys, "stdin", fake_non_tty):
        with pytest.raises(RuntimeError, match="Interactive terminal"):
            runner._require_interactive_human_confirmation()

    # Interactive TTY with wrong phrase
    with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value="WRONG_PHRASE"):
        with pytest.raises(RuntimeError, match="Incorrect interactive confirmation phrase"):
            runner._require_interactive_human_confirmation()

    # Interactive TTY with EOF
    with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", side_effect=EOFError):
        with pytest.raises(RuntimeError, match="cancelled or EOF"):
            runner._require_interactive_human_confirmation()

    # Interactive TTY with KeyboardInterrupt
    with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", side_effect=KeyboardInterrupt):
        with pytest.raises(RuntimeError, match="cancelled or EOF"):
            runner._require_interactive_human_confirmation()


def test_t12_mocked_http_400_preserves_diagnostics_without_retry_repair_fallback(tmp_path: Path) -> None:
    runner = _load_runner()
    dispatches = {"count": 0}

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            dispatches["count"] += 1
            return httpx.Response(
                status_code=400,
                json={
                    "error": {
                        "message": "Failed to validate JSON.",
                        "type": "invalid_request_error",
                        "code": "json_validate_failed",
                    }
                },
                headers={"x-request-id": "req_t12_400"},
                request=request,
            )
        return _make_mock_groq_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res = runner.run_p01_strict_schema(
        staging_root=tmp_path / "stage",
        out_path=tmp_path / "t12.json",
        provider_factory=_factory,
        allow_live_groq_network=False,
    )
    assert dispatches["count"] == 1
    assert res["diagnostic_status"] == "DIAGNOSTIC_COMPLETED_PROVIDER_ERROR"
    assert res["provider_response_status"] == "PROVIDER_HTTP_ERROR"
    assert res["generation_outcome_status"] == "GENERATION_PROVIDER_ERROR"
    assert res["diagnostic_evidence_completeness"] == "COMPLETE"
    assert res["overall_success"] is False
    inv = res["diagnostic"]["invocation"]
    assert inv["provider_error_code"] == "json_validate_failed"
    assert inv["provider_request_id"] == "req_t12_400"
    assert res["diagnostic"]["budget_breakdown"] == {"total": 1, "primary": 1, "repair": 0, "retry": 0}


def test_t13_mocked_http_200_malformed_json_and_r1_f03_ambiguity_semantics(tmp_path: Path) -> None:
    runner = _load_runner()

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                json={
                    "id": "chatcmpl-t13",
                    "model": "openai/gpt-oss-20b",
                    "choices": [{"message": {"role": "assistant", "content": "{not valid json"}}],
                },
                headers={"x-request-id": "req_t13"},
                request=request,
            )
        return _make_mock_groq_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res = runner.run_p01_strict_schema(
        staging_root=tmp_path / "stage",
        out_path=tmp_path / "t13.json",
        provider_factory=_factory,
        allow_live_groq_network=False,
    )
    assert res["provider_response_status"] == "PROVIDER_HTTP_200"
    assert res["diagnostic"]["local_json_parse_status"] == "FAILED"
    assert res["diagnostic"]["local_pydantic_validation_status"] == "NOT_RUN"
    assert res["generation_outcome_status"] == "GENERATION_LOCAL_PARSE_FAILED"
    assert res["overall_success"] is False

    # R1-F03: ambiguous, missing, and unfamiliar error messages must return NOT_DETERMINABLE (never infer PASSED)
    for msg in (None, "", "Unfamiliar custom wrapper exception", "GroqCloud output failed local schema validation: opaque"):
        lp, lpy = runner._determine_local_parse_and_schema_status(
            {"execution_status": "FAILED", "sanitized_error_code": "GROQ_SCHEMA_VALIDATION_FAILED", "sanitized_error_message": msg}
        )
        assert lp == "NOT_DETERMINABLE"
        assert lpy == "NOT_DETERMINABLE"


def test_t14_mocked_http_200_schema_invalid_json_fails_local_validation(tmp_path: Path) -> None:
    runner = _load_runner()

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                json={
                    "id": "chatcmpl-t14",
                    "model": "openai/gpt-oss-20b",
                    "choices": [{"message": {"role": "assistant", "content": json.dumps({"title": "missing required"})}}],
                },
                headers={"x-request-id": "req_t14"},
                request=request,
            )
        return _make_mock_groq_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res = runner.run_p01_strict_schema(
        staging_root=tmp_path / "stage",
        out_path=tmp_path / "t14.json",
        provider_factory=_factory,
        allow_live_groq_network=False,
    )
    assert res["provider_response_status"] == "PROVIDER_HTTP_200"
    assert res["diagnostic"]["local_json_parse_status"] == "PASSED"
    assert res["diagnostic"]["local_pydantic_validation_status"] == "FAILED"
    assert res["generation_outcome_status"] == "GENERATION_LOCAL_SCHEMA_FAILED"
    assert res["overall_success"] is False


def test_t15_schema_valid_semantically_unsupported_cannot_verify_or_compile(tmp_path: Path) -> None:
    runner = _load_runner()

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                json={
                    "id": "chatcmpl-t15",
                    "model": "openai/gpt-oss-20b",
                    "choices": [{"message": {"role": "assistant", "content": json.dumps(_semantic_unsupported_draft_payload())}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
                },
                headers={"x-request-id": "req_t15"},
                request=request,
            )
        return _make_mock_groq_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res = runner.run_p01_strict_schema(
        staging_root=tmp_path / "stage",
        out_path=tmp_path / "t15.json",
        provider_factory=_factory,
        allow_live_groq_network=False,
    )
    assert res["provider_response_status"] == "PROVIDER_HTTP_200"
    assert res["diagnostic"]["spec_validation_status"] != "VERIFIED"
    assert res["diagnostic"]["compilation_status"] in ("SKIPPED", "NOT_RECORDED")
    assert res["diagnostic"]["rule_validation_status"] in ("SKIPPED", "NOT_RECORDED")
    assert res["generation_outcome_status"] == "GENERATION_SEMANTIC_NOT_VERIFIED"
    assert res["overall_success"] is False


def test_t16_r1_f01_grounded_positive_downstream_path_succeeds_without_external_eligibility(tmp_path: Path) -> None:
    runner = _load_runner()
    dispatches = {"count": 0}

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            dispatches["count"] += 1
            return httpx.Response(
                status_code=200,
                json={
                    "id": "chatcmpl-t16-pos",
                    "model": "openai/gpt-oss-20b",
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(_p01_grounded_positive_draft_payload()),
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 200, "completion_tokens": 120, "total_tokens": 320},
                },
                headers={"x-request-id": "req_t16_pos"},
                request=request,
            )
        return _make_mock_groq_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res = runner.run_p01_strict_schema(
        staging_root=tmp_path / "stage",
        out_path=tmp_path / "t16_positive.json",
        provider_factory=_factory,
        allow_live_groq_network=False,
    )
    assert dispatches["count"] == 1
    assert res["evidence_scope"] == "INTEGRATION_DIAGNOSTIC_ONLY"
    assert res["provider_response_status"] == "PROVIDER_HTTP_200"
    assert res["provider_execution_provenance"] == "MOCKED_NON_EXTERNAL"
    assert res["diagnostic"]["local_json_parse_status"] == "PASSED"
    assert res["diagnostic"]["local_pydantic_validation_status"] == "PASSED"
    assert res["diagnostic"]["spec_validation_status"] == "VERIFIED"
    assert res["diagnostic"]["compilation_status"] == "SUCCESS"
    assert res["diagnostic"]["rule_validation_status"] == "CONFORMANCE_VERIFIED"
    assert res["diagnostic"]["workflow_status"] == "COMPLETED"
    assert res["generation_outcome_status"] == "GENERATION_VERIFIED_AND_COMPILED"
    assert res["diagnostic_status"] == "DIAGNOSTIC_COMPLETED_VERIFIED_AND_COMPILED"
    assert res["diagnostic_evidence_completeness"] == "COMPLETE"
    assert res["overall_success"] is True
    assert res["actual_external_execution_verified"] is False
    assert res["scientific_cohort_eligible"] is False


def test_t17_budget_enforcement_blocks_second_dispatch() -> None:
    from backend.detection_spec.groq_provider import GroqBudgetExceededError, SharedPilotBudgetGuard

    guard = SharedPilotBudgetGuard(max_dispatches=1, max_primary=1, max_repair=0, max_retry=0)
    guard.reserve_dispatch(invocation_id="inv_1", purpose="SPEC_DRAFT", attempt_number=1, actual_transport=True)
    with pytest.raises(GroqBudgetExceededError):
        guard.check_available(purpose="SPEC_DRAFT", attempt_number=1)


def test_t18_existing_output_path_collision_fails_closed(tmp_path: Path) -> None:
    runner = _load_runner()
    existing = tmp_path / "already_exists.json"
    existing.write_text("{}", encoding="utf-8")

    with pytest.raises(FileExistsError):
        runner.run_p01_strict_schema(
            staging_root=tmp_path / "stage",
            out_path=existing,
            provider_factory=lambda *_: None,
            allow_live_groq_network=False,
        )


def test_t19_protected_artifact_mismatch_rejects_runner_and_preflight(tmp_path: Path) -> None:
    runner = _load_runner()
    real_r2 = runner._load_r2_helpers()

    with patch.object(
        real_r2,
        "_verify_protected_manifest",
        return_value={"ok": False, "matched": 910, "total": 911, "mismatches": ["fake_mismatch"]},
    ):
        with patch.object(runner, "_load_r2_helpers", return_value=real_r2):
            with pytest.raises(RuntimeError, match="Protected manifest failed"):
                runner.run_p01_strict_schema(
                    staging_root=tmp_path / "stage_runner",
                    out_path=tmp_path / "runner_fail.json",
                    provider_factory=lambda *_: None,
                    allow_live_groq_network=False,
                )

            rc = runner.run_strict_schema_preflight_only(
                preflight_root=tmp_path / "stage_preflight",
                out_path=tmp_path / "pf_fail.json",
            )
            assert rc == 1
            pf_data = json.loads((tmp_path / "pf_fail.json").read_text(encoding="utf-8"))
            assert pf_data["preflight_passed"] is False
            assert pf_data["conditions"]["protected_manifest_ok"] is False


def test_t20_historical_live_evidence_files_unchanged() -> None:
    manifest = json.loads(HIST_INTEGRITY_MANIFEST_PATH.read_text(encoding="utf-8"))
    for _group, entries in manifest["preserved_live_evidence_sets"].items():
        for _fname, info in entries.items():
            p = Path(info["path"])
            assert p.exists(), f"Missing historical file: {p}"
            raw = p.read_bytes()
            assert len(raw) == info["bytes"]
            assert hashlib.sha256(raw).hexdigest() == info["sha256"]


def test_r1_f02_f05_classifier_negative_predicates_and_synthetic_live_separation() -> None:
    runner = _load_runner()
    fp = json.loads(STRICT_V1_MANIFEST_PATH.read_text(encoding="utf-8"))["diagnostic_case"]["expected_request_fingerprint_sha256"]

    # Synthetic live-success record: external provenance verified, yet scientific_cohort_eligible MUST stay False
    base = _complete_passing_diag_record(fp)
    cls_live = runner._classify_diagnostic_result(
        pre_dispatch_rejected=False,
        abort_reason=None,
        diag_record=base,
        iso_events={"blocked_writes": [], "blocked_network": []},
        post_manifest_ok=True,
        require_external_provenance=True,
        expected_fingerprint=fp,
    )
    assert cls_live["overall_success"] is True
    assert cls_live["provider_execution_provenance"] == "ACTUAL_EXTERNAL_VERIFIED"
    assert cls_live["actual_external_execution_verified"] is True
    assert cls_live["scientific_cohort_eligible"] is False

    # Negative predicates: each must fail closed
    mutations = [
        ("missing_provenance", lambda d: d["invocation"].update({"external_execution_verified": False})),
        ("wrong_runtime_model", lambda d: d["invocation"].update({"runtime_model": "llama-3.3-70b-versatile", "model_mismatch": True})),
        ("wrong_invocation_binding", lambda d: d["invocation"].update({"generation_run_id": "other_run"})),
        ("zero_budget", lambda d: d.update({"budget_breakdown": {"total": 0, "primary": 0, "repair": 0, "retry": 0}})),
        ("workflow_not_completed", lambda d: d.update({"workflow_status": "FAILED"})),
        ("incomplete_downstream", lambda d: d.update({"rule_validation_status": "NOT_RECORDED"})),
        ("non_groq_request_url", lambda d: d["invocation"].update({"actual_request_url": "https://example.invalid/v1"})),
        ("missing_attempt_req_id", lambda d: d["invocation"]["attempt_outcomes"][0].update({"provider_request_id": None})),
        ("bad_sdk_count", lambda d: d["invocation"].update({"sdk_invocation_count": 0})),
        ("bad_transport_resp_count", lambda d: d["invocation"].update({"transport_response_count": 0})),
    ]
    for label, mut in mutations:
        rec = json.loads(json.dumps(base))
        mut(rec)
        cls_bad = runner._classify_diagnostic_result(
            pre_dispatch_rejected=False,
            abort_reason=None,
            diag_record=rec,
            iso_events={"blocked_writes": [], "blocked_network": []},
            post_manifest_ok=True,
            post_hist_ok=True,
            require_external_provenance=True,
            expected_fingerprint=fp,
        )
        assert cls_bad["overall_success"] is False, f"{label} should fail closed"

    # Historical evidence post-check failure must block overall_success
    cls_hist_fail = runner._classify_diagnostic_result(
        pre_dispatch_rejected=False,
        abort_reason=None,
        diag_record=json.loads(json.dumps(base)),
        iso_events={"blocked_writes": [], "blocked_network": []},
        post_manifest_ok=True,
        post_hist_ok=False,
        require_external_provenance=True,
        expected_fingerprint=fp,
    )
    assert cls_hist_fail["overall_success"] is False


def test_final_safety_historical_precheck_abort_and_no_unrestricted_exception_text(tmp_path: Path) -> None:
    runner = _load_runner()

    # 1. Pre-execution historical integrity failure aborts before dispatch
    with patch.object(
        runner,
        "_verify_historical_live_evidence",
        return_value={"ok": False, "matched": 3, "total": 4, "mismatches": ["fake_hist"]},
    ):
        with pytest.raises(RuntimeError, match="Historical live evidence integrity failed"):
            runner.run_p01_strict_schema(
                staging_root=tmp_path / "hist_abort",
                out_path=tmp_path / "hist_abort.json",
                provider_factory=lambda *_: None,
                allow_live_groq_network=False,
            )

    # 2. Unrestricted exception text is never persisted in abort_reason or preflight_error
    real_r2 = runner._load_r2_helpers()
    secret_marker = "UNRESTRICTED_SECRET_PAYLOAD_12345"
    with patch.object(real_r2, "_create_unique_staging_dir", side_effect=ValueError(secret_marker)):
        with patch.object(runner, "_load_r2_helpers", return_value=real_r2):
            with pytest.raises(ValueError):
                runner.run_p01_strict_schema(
                    staging_root=tmp_path / "exc_stage",
                    out_path=tmp_path / "exc_out.json",
                    provider_factory=lambda *_: None,
                    allow_live_groq_network=False,
                )

    with patch.object(real_r2, "_verify_protected_manifest", side_effect=ValueError(secret_marker)):
        with patch.object(runner, "_load_r2_helpers", return_value=real_r2):
            rc = runner.run_strict_schema_preflight_only(
                preflight_root=tmp_path / "pf_exc",
                out_path=tmp_path / "pf_exc.json",
            )
            assert rc == 1
            pf_data = json.loads((tmp_path / "pf_exc.json").read_text(encoding="utf-8"))
            assert pf_data["preflight_error"] == "ValueError"
            assert secret_marker not in json.dumps(pf_data)

    # Unexpected abort reason even with HTTP 200 record
    fp = json.loads(STRICT_V1_MANIFEST_PATH.read_text(encoding="utf-8"))["diagnostic_case"]["expected_request_fingerprint_sha256"]
    base = _complete_passing_diag_record(fp)
    cls_abort = runner._classify_diagnostic_result(
        pre_dispatch_rejected=False,
        abort_reason="UNEXPECTED_ABORT",
        diag_record=json.loads(json.dumps(base)),
        iso_events={"blocked_writes": [], "blocked_network": []},
        post_manifest_ok=True,
        require_external_provenance=True,
        expected_fingerprint=fp,
    )
    assert cls_abort["overall_success"] is False
