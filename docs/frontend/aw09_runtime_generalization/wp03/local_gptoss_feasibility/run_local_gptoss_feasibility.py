"""AW09 — Standalone Local Ollama GPT-OSS 20B Full DetectionSpecification Feasibility Runner.

Manual researcher execution only. Zero Groq credentials, zero remote endpoints,
zero WP03 Groq reservations consumed.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import httpx

ROOT = Path(__file__).resolve().parents[5]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.detection_spec.detection_spec_models import DetectionSpecification, LLMDetectionSpecificationDraft
from scripts.run_wp03_live_campaign import (
    FrozenRequestContextResolver,
    _sha256_json,
    reprocess_captured_provider_response,
)

OLLAMA_BASE_URL = "http://127.0.0.1:11434"
TARGET_MODEL = "gpt-oss:20b"
REQUESTED_OPTIONS = {
    "num_gpu": 0,
    "num_ctx": 16384,
    "num_predict": 8192,
}
TIMEOUT_SECONDS = 1800.0


def main() -> None:
    here = Path(__file__).resolve().parent
    req_path = here / "REQ-R1-09-M3.frozen_feasibility_request.json"
    schema_path = here / "LLMDetectionSpecificationDraft.schema.json"
    out_dir = here / "run_output"
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Load & verify frozen request and context identity
    req_obj = json.loads(req_path.read_text(encoding="utf-8"))
    no_hash = {k: v for k, v in req_obj.items() if k != "canonical_request_sha256"}
    assert _sha256_json(no_hash) == req_obj["canonical_request_sha256"], "REQUEST_HASH_MISMATCH"

    resolver = FrozenRequestContextResolver(ROOT)
    resolver.resolve_and_verify(req_obj)

    schema_obj = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema_obj == LLMDetectionSpecificationDraft.model_json_schema(), "SCHEMA_MISMATCH"

    # 2. Verify local Ollama model identity (local loopback only, trust_env=False)
    with httpx.Client(base_url=OLLAMA_BASE_URL, timeout=30.0, trust_env=False) as info_cli:
        tags_resp = info_cli.get("/api/tags")
        tags_resp.raise_for_status()
        models = tags_resp.json().get("models") or []
        matched = [m for m in models if m.get("name") == TARGET_MODEL]
        assert matched, f"Local Ollama model {TARGET_MODEL!r} not found in /api/tags"
        model_digest = matched[0].get("digest")

    # 3. Single local inference request (retries=0, fallback=false, repair=false)
    payload: Dict[str, Any] = {
        "model": TARGET_MODEL,
        "messages": [
            {"role": "system", "content": req_obj["system_prompt"]},
            {"role": "user", "content": req_obj["user_prompt"]},
        ],
        "stream": False,
        "format": schema_obj,
        "options": REQUESTED_OPTIONS,
    }

    started_utc = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()
    with httpx.Client(base_url=OLLAMA_BASE_URL, timeout=TIMEOUT_SECONDS, trust_env=False) as chat_cli:
        resp = chat_cli.post("/api/chat", json=payload)
        http_status = resp.status_code
        raw_http_text = resp.text
    elapsed_wall_s = round(time.perf_counter() - t0, 3)

    # 4. Persist raw response BEFORE validation
    (out_dir / "raw_ollama_http_response.json").write_text(raw_http_text, encoding="utf-8")

    # Also query /api/ps to capture observed processor allocation if loaded
    observed_ps: Any = "NOT_AVAILABLE"
    try:
        with httpx.Client(base_url=OLLAMA_BASE_URL, timeout=10.0, trust_env=False) as ps_cli:
            ps_r = ps_cli.get("/api/ps")
            if ps_r.status_code == 200:
                observed_ps = ps_r.json()
    except Exception:
        observed_ps = "NOT_AVAILABLE"

    if http_status != 200:
        summary = {
            "status": "LOCAL_PROVIDER_HTTP_ERROR",
            "http_status": http_status,
            "model": TARGET_MODEL,
            "model_digest": model_digest,
            "started_utc": started_utc,
            "elapsed_wall_seconds": elapsed_wall_s,
            "raw_response_file": str(out_dir / "raw_ollama_http_response.json"),
        }
        (out_dir / "local_feasibility_result.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(json.dumps(summary, indent=2))
        sys.exit(1)

    resp_json = json.loads(raw_http_text)
    raw_content = (resp_json.get("message") or {}).get("content")
    eval_count = resp_json.get("eval_count")
    eval_dur_ns = resp_json.get("eval_duration")
    gen_tps = (
        round(float(eval_count) / (float(eval_dur_ns) / 1e9), 4)
        if isinstance(eval_count, int) and isinstance(eval_dur_ns, (int, float)) and eval_dur_ns > 0
        else "NOT_AVAILABLE"
    )

    if isinstance(raw_content, str):
        (out_dir / "raw_model_content.json").write_text(raw_content, encoding="utf-8")

    # 5. Parse JSON, validate LLMDetectionSpecificationDraft, and run A5.5 verification + Sigma compilation
    a55_outcome = reprocess_captured_provider_response(req_obj, raw_content, resolver)
    sigma_comp = (a55_outcome.get("verified_system_output") or {}).get("sigma_compilation")
    if isinstance(sigma_comp, dict) and sigma_comp.get("yaml_content"):
        (out_dir / "compiled_sigma_rule.yml").write_text(sigma_comp["yaml_content"], encoding="utf-8")

    result = {
        "planned_request_id": req_obj["planned_request_id"],
        "case_id": req_obj["case_id"],
        "arm": req_obj["arm"],
        "canonical_request_sha256": req_obj["canonical_request_sha256"],
        "context_sha256": req_obj["context_sha256"],
        "prompt_sha256": req_obj["prompt_sha256"],
        "requested_configuration": {
            "endpoint": f"{OLLAMA_BASE_URL}/api/chat",
            "model": TARGET_MODEL,
            "stream": False,
            "format": "LLMDetectionSpecificationDraft.model_json_schema()",
            "options": REQUESTED_OPTIONS,
            "timeout_seconds": TIMEOUT_SECONDS,
            "retries": 0,
            "fallback": False,
            "repair": False,
        },
        "observed_runtime_telemetry": {
            "http_status": http_status,
            "model": resp_json.get("model"),
            "model_digest": model_digest,
            "observed_ps": observed_ps,
            "done": resp_json.get("done"),
            "done_reason": resp_json.get("done_reason"),
            "prompt_eval_count": resp_json.get("prompt_eval_count"),
            "eval_count": eval_count,
            "load_duration_ns": resp_json.get("load_duration"),
            "prompt_eval_duration_ns": resp_json.get("prompt_eval_duration"),
            "eval_duration_ns": eval_dur_ns,
            "total_duration_ns": resp_json.get("total_duration"),
            "generation_tokens_per_second": gen_tps,
            "wall_clock_seconds": elapsed_wall_s,
            "started_utc": started_utc,
        },
        "a55_pipeline_outcome": a55_outcome,
    }
    (out_dir / "local_feasibility_result.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    print(json.dumps({
        "status": a55_outcome["status"],
        "done_reason": resp_json.get("done_reason"),
        "prompt_eval_count": resp_json.get("prompt_eval_count"),
        "eval_count": eval_count,
        "generation_tokens_per_second": gen_tps,
        "compiler_invoked": a55_outcome["compiler_invoked"],
        "result_path": str(out_dir / "local_feasibility_result.json"),
    }, indent=2))


if __name__ == "__main__":
    main()
