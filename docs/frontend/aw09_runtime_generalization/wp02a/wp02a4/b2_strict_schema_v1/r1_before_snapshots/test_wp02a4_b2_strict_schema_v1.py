"""AW09-WP02A.4-B2 — Offline Tests T01–T20 for Strict JSON Schema V1 (groq_strict_schema_v1)."""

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
    )


def _valid_grounded_draft_payload(evidence_ids: List[str]) -> Dict[str, Any]:
    ev = evidence_ids[0]
    return {
        "title": "Suspicious Process Creation Detection",
        "detection_objective": "Detect suspicious process creation behavior grounded in ticket evidence.",
        "attack_techniques": [
            {
                "attack_id": "T1059",
                "technique_name": "Command and Scripting Interpreter",
                "subtechnique": False,
                "parent_technique_id": None,
                "evidence_ids": [ev],
                "revoked": False,
                "deprecated": False,
            }
        ],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "service": None,
            "dataset": None,
            "source_evidence_ids": [ev],
        },
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_1",
                "field": "CommandLine",
                "operator": "contains",
                "value": "powershell",
                "evidence_ids": [ev],
                "rationale": "Grounded command line match.",
            }
        ],
        "filters": [],
        "condition": "selection",
        "rationale": "Grounded in ticket evidence.",
        "evidence_ids": [ev],
        "model_confidence": 0.85,
        "limitations": ["Obfuscated command line arguments may evade exact substring match."],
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

    payload = _valid_grounded_draft_payload(["ev_1"])
    draft = LLMDetectionSpecificationDraft.model_validate(payload)
    assert draft.log_source.service is None
    assert draft.log_source.dataset is None
    assert draft.attack_techniques[0].parent_technique_id is None
    assert draft.selection_conditions[0].operator.value == "contains"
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
                "choices": [{"message": {"role": "assistant", "content": json.dumps(_valid_grounded_draft_payload(["ev_1"]))}}],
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


def test_t09_missing_or_mismatched_fingerprint_blocks_before_dispatch(tmp_path: Path) -> None:
    runner = _load_runner()
    dispatches = {"count": 0}

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            dispatches["count"] += 1
            raise AssertionError("Transport must not be called on fingerprint mismatch!")
        return _make_mock_groq_provider(
            pilot_ctx=pilot_ctx,
            handler=_handler,
            strict_json_schema=False,  # forces mismatch against strict=True manifest
        )

    res = runner.run_p01_strict_schema(
        staging_root=tmp_path / "stage",
        out_path=tmp_path / "mismatch.json",
        provider_factory=_factory,
        allow_live_groq_network=False,
    )
    assert dispatches["count"] == 0
    assert res["diagnostic_status"] == "DIAGNOSTIC_ABORTED_PRE_DISPATCH"
    assert res["provider_response_status"] == "PROVIDER_PRE_DISPATCH_ABORTED"
    assert res["diagnostic"]["pre_dispatch_fingerprint_gate"]["rejected"] is True
    assert res["diagnostic"]["budget_breakdown"]["total"] == 0


def test_t10_preflight_only_requires_no_real_key_and_zero_dispatches(tmp_path: Path) -> None:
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
    assert data["configuration_version"] == "groq_strict_schema_v1"
    assert data["protected_manifest_ok"] is True


def test_t11_missing_flags_or_confirmation_blocks_dispatch() -> None:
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
    with patch("sys.stdin", io.StringIO("WRONG_PHRASE\n")):
        with pytest.raises(RuntimeError):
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
    assert res["overall_success"] is False
    inv = res["diagnostic"]["invocation"]
    assert inv["provider_error_code"] == "json_validate_failed"
    assert inv["provider_request_id"] == "req_t12_400"
    assert res["diagnostic"]["budget_breakdown"] == {"total": 1, "primary": 1, "repair": 0, "retry": 0}


def test_t13_mocked_http_200_malformed_json_fails_local_validation(tmp_path: Path) -> None:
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
    assert res["generation_outcome_status"] == "GENERATION_LOCAL_PARSE_FAILED"
    assert res["overall_success"] is False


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
    assert res["generation_outcome_status"] == "GENERATION_SEMANTIC_NOT_VERIFIED"
    assert res["overall_success"] is False


def test_t16_valid_mocked_response_downstream_path_remains_ineligible_for_external(tmp_path: Path) -> None:
    runner = _load_runner()

    def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            user_txt = body["messages"][1]["content"]
            # Extract a real evidence_id from the assembled context JSON
            import re as _re
            m = _re.findall(r'"evidence_id":\s*"([^"]+)"', user_txt)
            payload = _valid_grounded_draft_payload([m[0]] if m else ["ev_1"])
            return httpx.Response(
                status_code=200,
                json={
                    "id": "chatcmpl-t16",
                    "model": "openai/gpt-oss-20b",
                    "choices": [{"message": {"role": "assistant", "content": json.dumps(payload)}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
                },
                headers={"x-request-id": "req_t16"},
                request=request,
            )
        return _make_mock_groq_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res = runner.run_p01_strict_schema(
        staging_root=tmp_path / "stage",
        out_path=tmp_path / "t16.json",
        provider_factory=_factory,
        allow_live_groq_network=False,
    )
    assert res["provider_response_status"] == "PROVIDER_HTTP_200"
    assert res["actual_external_execution_eligible"] is False
    assert res["diagnostic"]["external_transport_provenance_verified"] is False
    assert res["diagnostic"]["scientific_eligibility"] != "ELIGIBLE_EXTERNAL_VERIFIED"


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


def test_t19_protected_artifact_mismatch_prevents_readiness(tmp_path: Path) -> None:
    runner = _load_runner()
    r2 = runner._load_r2_helpers()
    with patch.object(
        r2,
        "_verify_protected_manifest",
        return_value={"ok": False, "matched": 910, "total": 911, "mismatches": ["fake"]},
    ):
        cls = runner._classify_diagnostic_result(
            pre_dispatch_rejected=False,
            abort_reason=None,
            diag_record={"pre_dispatch_fingerprint_gate": {"checked": True, "rejected": False}},
            iso_events={"blocked_writes": [], "blocked_network": []},
            post_manifest_ok=False,
            require_external_provenance=False,
        )
    assert cls["diagnostic_status"] == "DIAGNOSTIC_INCOMPLETE_EVIDENCE"
    assert cls["overall_success"] is False


def test_t20_historical_live_evidence_files_unchanged() -> None:
    manifest = json.loads(HIST_INTEGRITY_MANIFEST_PATH.read_text(encoding="utf-8"))
    for _group, entries in manifest["preserved_live_evidence_sets"].items():
        for _fname, info in entries.items():
            p = Path(info["path"])
            assert p.exists(), f"Missing historical file: {p}"
            raw = p.read_bytes()
            assert len(raw) == info["bytes"]
            assert hashlib.sha256(raw).hexdigest() == info["sha256"]
