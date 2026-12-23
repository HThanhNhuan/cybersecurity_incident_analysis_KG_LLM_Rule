"""AW09-WP02A.4-B2 — Offline Tests for Strict Schema V2 Numeric Union Compatibility (groq_strict_schema_v2)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

import httpx
import jsonschema
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
STRICT_V2_DIR = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_strict_schema_v2"
STRICT_V2_RUNNER_PATH = STRICT_V2_DIR / "run_p01_strict_schema_v2.py"
STRICT_V2_MANIFEST_PATH = STRICT_V2_DIR / "strict_schema_v2_manifest.json"
HIST6_MANIFEST_PATH = STRICT_V2_DIR / "HISTORICAL_EVIDENCE_INTEGRITY_MANIFEST.json"

V1_FINGERPRINT = "d5bfa0910c44fc556cc4b01d9f313fda8947fae8858ad3b88de117c8315a37fb"
P01_GROUNDED_ANALYTIC_EVIDENCE_ID = "17b40ce1-c289-57b8-aeff-e7caf1090b2e"


def _load_v2_runner():
    spec = importlib.util.spec_from_file_location("run_p01_strict_schema_v2", STRICT_V2_RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _make_mock_v2_provider(*, pilot_ctx: Any, handler: Any, version: str = "groq_strict_schema_v2") -> Any:
    from backend.detection_spec.groq_provider import GroqProvider

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    return GroqProvider(
        model="openai/gpt-oss-20b",
        api_key="gsk_mock_strict_v2_000000000000",
        live_enabled=True,
        base_url="https://api.groq.com/openai/v1",
        http_client=http_client,
        structured_output_mode="json_schema",
        strict_json_schema=True,
        structured_output_mode_version=version,
        timeout=45.0,
        max_retries=0,
        pilot_context=pilot_ctx,
        prompt_version="historical_v1_v2_v3",
    )


def _base_valid_draft(
    *,
    sel_val: Any = "powershell.exe",
    filters: List[Dict[str, Any]] | None = None,
    confidence: Any = 0.85,
) -> Dict[str, Any]:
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
                "value": sel_val,
                "evidence_ids": [P01_GROUNDED_ANALYTIC_EVIDENCE_ID],
                "rationale": "Matches executable_name indicator powershell.exe corroborated by AN0360.",
            }
        ],
        "filters": filters if filters is not None else [],
        "condition": "selection",
        "rationale": "Grounded in P01 indicator and AN0360.",
        "evidence_ids": [P01_GROUNDED_ANALYTIC_EVIDENCE_ID],
        "model_confidence": confidence,
        "limitations": ["Renamed binaries may evade exact suffix match."],
    }


def test_01_02_reproduce_v1_incompatibility_and_enumerate_all_four_overlaps() -> None:
    from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
    from backend.detection_spec.groq_provider import GroqProvider

    v1 = GroqProvider._normalize_strict_schema_node(LLMDetectionSpecificationDraft.model_json_schema())
    overlaps: List[str] = []

    def _walk(node: Any, ptr: str = "") -> None:
        if isinstance(node, dict):
            for kw in ("anyOf", "oneOf"):
                if kw in node and isinstance(node[kw], list):
                    ts = [b.get("type") if isinstance(b, dict) else None for b in node[kw]]
                    if "integer" in ts and "number" in ts:
                        overlaps.append(f"{ptr}/{kw}")
            for k, v in node.items():
                _walk(v, f"{ptr}/{k.replace('~', '~0').replace('/', '~1')}")
        elif isinstance(node, list):
            for i, it in enumerate(node):
                _walk(it, f"{ptr}/{i}")

    _walk(v1)
    assert set(overlaps) == {
        "/$defs/DetectionFilter/properties/value/anyOf",
        "/$defs/DetectionFilter/properties/value/anyOf/4/items/anyOf",
        "/$defs/DetectionSelection/properties/value/anyOf",
        "/$defs/DetectionSelection/properties/value/anyOf/4/items/anyOf",
    }


def test_03_v2_removes_only_redundant_integer_and_leaves_zero_overlaps() -> None:
    from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
    from backend.detection_spec.groq_provider import GroqProvider

    v2 = GroqProvider._normalize_strict_schema_v2_node(LLMDetectionSpecificationDraft.model_json_schema())
    overlaps: List[str] = []

    def _walk(node: Any, ptr: str = "") -> None:
        if isinstance(node, dict):
            for kw in ("anyOf", "oneOf"):
                if kw in node and isinstance(node[kw], list):
                    ts = [b.get("type") if isinstance(b, dict) else None for b in node[kw]]
                    if "integer" in ts and "number" in ts:
                        overlaps.append(f"{ptr}/{kw}")
            for k, v in node.items():
                _walk(v, f"{ptr}/{k.replace('~', '~0').replace('/', '~1')}")
        elif isinstance(node, list):
            for i, it in enumerate(node):
                _walk(it, f"{ptr}/{i}")

    _walk(v2)
    assert overlaps == []
    for cls_name in ("DetectionFilter", "DetectionSelection"):
        val_anyof = v2["$defs"][cls_name]["properties"]["value"]["anyOf"]
        assert [b.get("type") for b in val_anyof] == ["string", "number", "boolean", "array"]
        assert [b.get("type") for b in val_anyof[3]["items"]["anyOf"]] == ["string", "number", "boolean"]


def test_04_05_preserves_integer_only_constrained_numeric_and_oneof() -> None:
    from backend.detection_spec.groq_provider import GroqProvider

    synthetic = {
        "type": "object",
        "properties": {
            "int_only": {"type": "integer"},
            "constrained_num": {"anyOf": [{"type": "integer", "minimum": 0}, {"type": "number"}]},
            "oneof_union": {"oneOf": [{"type": "integer"}, {"type": "number"}]},
            "unconstrained_anyof": {"anyOf": [{"type": "string"}, {"type": "integer"}, {"type": "number"}]},
        },
    }
    v2 = GroqProvider._normalize_strict_schema_v2_node(synthetic)
    assert v2["properties"]["int_only"] == {"type": "integer"}
    assert [b["type"] for b in v2["properties"]["constrained_num"]["anyOf"]] == ["integer", "number"]
    assert [b["type"] for b in v2["properties"]["oneof_union"]["oneOf"]] == ["integer", "number"]
    assert [b["type"] for b in v2["properties"]["unconstrained_anyof"]["anyOf"]] == ["string", "number"]


def test_06_07_semantic_equivalence_jsonschema_and_unchanged_pydantic() -> None:
    from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
    from backend.detection_spec.groq_provider import GroqProvider

    raw = LLMDetectionSpecificationDraft.model_json_schema()
    v1 = GroqProvider._normalize_strict_schema_node(raw)
    v2 = GroqProvider._normalize_strict_schema_v2_node(raw)

    # Representative valid values
    valid_cases = [
        ("int_scalar", _base_valid_draft(sel_val=42)),
        ("neg_int", _base_valid_draft(sel_val=-7)),
        ("float_scalar", _base_valid_draft(sel_val=3.14)),
        ("neg_float", _base_valid_draft(sel_val=-0.5)),
        ("str_scalar", _base_valid_draft(sel_val="cmd.exe")),
        ("bool_scalar", _base_valid_draft(sel_val=True)),
        ("empty_array", _base_valid_draft(sel_val=[])),
        ("mixed_array", _base_valid_draft(sel_val=["a", 1, -2.5, False])),
        ("filter_nested", _base_valid_draft(filters=[{
            "filter_id": "flt_1", "field": "Image", "operator": "in",
            "value": [1, 2.5, "ok", True], "reason": "test", "evidence_ids": [P01_GROUNDED_ANALYTIC_EVIDENCE_ID],
        }])),
        ("conf_null", _base_valid_draft(confidence=None)),
        ("conf_min", _base_valid_draft(confidence=0.0)),
        ("conf_max", _base_valid_draft(confidence=1.0)),
    ]
    for label, payload in valid_cases:
        jsonschema.validate(instance=payload, schema=v1)
        jsonschema.validate(instance=payload, schema=v2)
        LLMDetectionSpecificationDraft.model_validate(payload)

    # Representative invalid values (must reject in both V1 and V2)
    invalid_cases = [
        ("invalid_object_value", _base_valid_draft(sel_val={"nested": 1})),
        ("conf_below_min", _base_valid_draft(confidence=-0.1)),
        ("conf_above_max", _base_valid_draft(confidence=1.1)),
        ("extra_top_key", {**_base_valid_draft(), "unexpected": 1}),
    ]
    for label, payload in invalid_cases:
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(instance=payload, schema=v1)
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(instance=payload, schema=v2)


def test_08_09_10_11_v1_reproducibility_v2_deterministic_distinct_fp_and_request_construction(tmp_path: Path) -> None:
    from backend.detection_spec.detection_spec_models import LLMDetectionSpecificationDraft
    from backend.detection_spec.groq_provider import GroqProvider

    # V1 historical schema unchanged
    v1_prov = GroqProvider(model="openai/gpt-oss-20b", structured_output_mode="json_schema", strict_json_schema=True)
    assert v1_prov.structured_output_mode_version == "groq_structured_v1"
    v1_fmt = v1_prov._build_response_format(LLMDetectionSpecificationDraft.model_json_schema())
    assert len(v1_fmt["json_schema"]["schema"]["$defs"]["DetectionFilter"]["properties"]["value"]["anyOf"]) == 5

    # V2 manifest fingerprint deterministic & distinct from V1
    manifest = json.loads(STRICT_V2_MANIFEST_PATH.read_text(encoding="utf-8"))
    exp_v2_fp = manifest["diagnostic_case"]["expected_request_fingerprint_sha256"]
    assert exp_v2_fp != V1_FINGERPRINT
    assert len(exp_v2_fp) == 64

    runner = _load_v2_runner()
    observed_fps: List[str] = []
    for idx in range(2):
        def _factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
            def _handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                assert body["response_format"]["type"] == "json_schema"
                assert body["response_format"]["json_schema"]["strict"] is True
                val_anyof = body["response_format"]["json_schema"]["schema"]["$defs"]["DetectionFilter"]["properties"]["value"]["anyOf"]
                assert [b["type"] for b in val_anyof] == ["string", "number", "boolean", "array"]
                return httpx.Response(
                    status_code=400,
                    json={"error": {"message": "mocked_400", "type": "invalid_request_error", "code": "mock_err"}},
                    headers={"x-request-id": f"req_v2_fp_{idx}"},
                    request=request,
                )
            return _make_mock_v2_provider(pilot_ctx=pilot_ctx, handler=_handler)

        res = runner.run_p01_strict_schema_v2(
            staging_root=tmp_path / f"v2_fp_{idx}",
            out_path=tmp_path / f"v2_fp_{idx}.json",
            provider_factory=_factory,
            allow_live_groq_network=False,
        )
        observed_fps.append(res["diagnostic"]["observed_request_fingerprint_sha256"])
        assert res["diagnostic"]["fingerprint_match"] is True

    assert observed_fps[0] == exp_v2_fp
    assert observed_fps[0] == observed_fps[1]


def test_12_13_14_v2_runner_positive_negative_semantic_and_provider_rejection(tmp_path: Path) -> None:
    runner = _load_v2_runner()

    # 12. Grounded positive mock downstream path
    def _pos_factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                json={
                    "id": "chatcmpl-v2-pos", "model": "openai/gpt-oss-20b",
                    "choices": [{"message": {"role": "assistant", "content": json.dumps(_base_valid_draft())}}],
                    "usage": {"prompt_tokens": 200, "completion_tokens": 120, "total_tokens": 320},
                },
                headers={"x-request-id": "req_v2_pos"},
                request=request,
            )
        return _make_mock_v2_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res_pos = runner.run_p01_strict_schema_v2(
        staging_root=tmp_path / "pos", out_path=tmp_path / "pos.json", provider_factory=_pos_factory,
    )
    assert res_pos["overall_success"] is True
    assert res_pos["diagnostic"]["spec_validation_status"] == "VERIFIED"
    assert res_pos["diagnostic"]["compilation_status"] == "SUCCESS"
    assert res_pos["diagnostic"]["rule_validation_status"] == "CONFORMANCE_VERIFIED"
    assert res_pos["actual_external_execution_verified"] is False
    assert res_pos["scientific_cohort_eligible"] is False

    # 13. Negative semantic validation path
    bad_sem = _base_valid_draft()
    bad_sem["evidence_ids"] = ["ev_fabricated_999"]
    bad_sem["log_source"]["source_evidence_ids"] = ["ev_fabricated_999"]
    bad_sem["selection_conditions"][0]["evidence_ids"] = ["ev_fabricated_999"]

    def _sem_factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                json={"id": "chatcmpl-v2-sem", "model": "openai/gpt-oss-20b", "choices": [{"message": {"role": "assistant", "content": json.dumps(bad_sem)}}]},
                headers={"x-request-id": "req_v2_sem"},
                request=request,
            )
        return _make_mock_v2_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res_sem = runner.run_p01_strict_schema_v2(
        staging_root=tmp_path / "sem", out_path=tmp_path / "sem.json", provider_factory=_sem_factory,
    )
    assert res_sem["overall_success"] is False
    assert res_sem["generation_outcome_status"] == "GENERATION_SEMANTIC_NOT_VERIFIED"

    # 14. Mocked provider rejection with no retry or repair
    dispatches = {"count": 0}
    def _err_factory(pilot_ctx: Any, case: Dict[str, Any]) -> Any:
        def _handler(request: httpx.Request) -> httpx.Response:
            dispatches["count"] += 1
            return httpx.Response(
                status_code=400,
                json={"error": {"message": "bad_request", "type": "invalid_request_error", "code": "mock_400"}},
                headers={"x-request-id": "req_v2_400"},
                request=request,
            )
        return _make_mock_v2_provider(pilot_ctx=pilot_ctx, handler=_handler)

    res_err = runner.run_p01_strict_schema_v2(
        staging_root=tmp_path / "err", out_path=tmp_path / "err.json", provider_factory=_err_factory,
    )
    assert dispatches["count"] == 1
    assert res_err["overall_success"] is False
    assert res_err["diagnostic"]["budget_breakdown"] == {"total": 1, "primary": 1, "repair": 0, "retry": 0}


def test_15_16_17_18_v2_preflight_six_file_history_and_protected_integrity(tmp_path: Path) -> None:
    out_file = tmp_path / "v2_preflight.json"
    env = dict(os.environ)
    env.pop("GROQ_API_KEY", None)
    proc = subprocess.run(
        [
            sys.executable, str(STRICT_V2_RUNNER_PATH),
            "--preflight-only", "--staging-root", str(tmp_path / "pf_stage"), "--out", str(out_file),
        ],
        env=env, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0
    pf = json.loads(out_file.read_text(encoding="utf-8"))
    assert pf["preflight_passed"] is True
    assert pf["external_llm_calls_executed"] == 0
    assert pf["conditions"]["zero_external_dispatches_evidenced"] is True
    assert pf["conditions"]["zero_budget_reservations"] is True
    assert pf["conditions"]["historical_six_evidence_ok"] is True
    assert pf["conditions"]["protected_manifest_ok"] is True
    assert pf["historical_evidence_matched"] == "6/6"
    assert pf["protected_matched"] == "911/911"

    # Verify all 6 historical evidence files directly
    hist = json.loads(HIST6_MANIFEST_PATH.read_text(encoding="utf-8"))
    count = 0
    for _g, entries in hist["preserved_live_evidence_sets"].items():
        for _fn, info in entries.items():
            count += 1
            raw = Path(info["path"]).read_bytes()
            assert len(raw) == info["bytes"]
            assert hashlib.sha256(raw).hexdigest() == info["sha256"]
    assert count == 6
