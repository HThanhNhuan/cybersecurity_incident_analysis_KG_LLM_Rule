"""AW09 — Minimal Offline Local Ollama Paired Campaign Runner (Dry-Run Default).

Reuses FrozenRequestContextResolver and reprocess_captured_provider_response.
Independent from Groq WP03 campaign state, manifests, and budgets.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import httpx

from backend.detection_spec.context_models import DetectionGenerationContext
from backend.detection_spec.detection_spec_models import DetectionSpecification, LLMDetectionSpecificationDraft
from backend.detection_spec.grounded_predicate_selection import (
    GroundedPredicateRegistry,
    LLMPredicateSelectionDraft,
    compute_registry_sha256,
    materialize_predicate_selection,
)
from backend.detection_spec.recovery_v2 import reconstruct_generation_context, run_recovery_v2_reprocess
from scripts.run_wp03_live_campaign import (
    FrozenRequestContextResolver,
    _append_wal_record,
    _sha256_json,
    reprocess_captured_provider_response,
)

LOCAL_CAMPAIGN_STATE_PARENT_REL = "docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/campaign_state"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _verify_loopback_endpoint(endpoint: str) -> str:
    parsed = urlparse(endpoint)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError(f"NON_LOOPBACK_LOCAL_ENDPOINT_REJECTED: {endpoint!r}")
    return f"{parsed.scheme}://{parsed.netloc}"


def verify_local_model_digest(
    cli: httpx.Client,
    *,
    model: str,
    pinned_digest: str,
) -> str:
    """Verify exact local Ollama model digest via /api/tags before reservation."""
    tags_resp = cli.get("/api/tags")
    tags_resp.raise_for_status()
    models = tags_resp.json().get("models") or []
    matched = [m for m in models if m.get("name") == model]
    if not matched:
        raise RuntimeError(f"LOCAL_MODEL_NOT_FOUND: {model!r}")
    actual_digest = str(matched[0].get("digest") or "")
    if actual_digest != pinned_digest:
        raise RuntimeError(f"LOCAL_MODEL_DIGEST_MISMATCH: expected={pinned_digest}, actual={actual_digest}")
    return actual_digest


def build_ollama_execution_adapter(
    *,
    base_url: str = "http://127.0.0.1:11434",
    model: str = "gpt-oss:20b",
    pinned_digest: str = "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe",
    num_gpu: int = 0,
    num_ctx: int = 16384,
    num_predict: int = 8192,
    timeout: float = 1800.0,
    http_client: Optional[httpx.Client] = None,
    schema_obj: Optional[Dict[str, Any]] = None,
) -> Callable[[Dict[str, Any], Path, Callable[[Dict[str, Any]], None]], Dict[str, Any]]:
    """Construct single-shot local Ollama /api/chat adapter preserving raw HTTP bytes before parsing."""
    schema_obj = schema_obj or LLMDetectionSpecificationDraft.model_json_schema()

    def _dispatch(
        req_obj: Dict[str, Any],
        req_out_dir: Path,
        on_raw_capture: Callable[[Dict[str, Any]], None],
    ) -> Dict[str, Any]:
        owns_cli = http_client is None
        cli = http_client or httpx.Client(base_url=base_url, timeout=timeout, trust_env=False)
        try:
            payload = {
                "model": model,
                "messages": [
                    {"role": "system", "content": req_obj["system_prompt"]},
                    {"role": "user", "content": req_obj["user_prompt"]},
                ],
                "stream": False,
                "format": schema_obj,
                "options": {
                    "num_gpu": num_gpu,
                    "num_ctx": num_ctx,
                    "num_predict": num_predict,
                },
            }
            t0 = time.perf_counter()
            resp = cli.post("/api/chat", json=payload)
            wall_s = round(time.perf_counter() - t0, 3)
            raw_http_text = resp.text

            # 6.2: Persist exact HTTP response BEFORE attempting response-envelope JSON parsing
            (req_out_dir / "raw_ollama_http_response.json").write_text(raw_http_text, encoding="utf-8")

            observed_ps: Any = "NOT_AVAILABLE"
            try:
                ps_r = cli.get("/api/ps")
                if ps_r.status_code == 200:
                    observed_ps = ps_r.json()
            except Exception:
                observed_ps = "NOT_AVAILABLE"

            raw_cap: Dict[str, Any] = {
                "capture_scope": "LOCAL_OLLAMA_API_CHAT_HTTP_RESPONSE",
                "http_status": resp.status_code,
                "model": model,
                "model_digest": pinned_digest,
                "wall_clock_seconds": wall_s,
                "raw_http_response_path": str(req_out_dir / "raw_ollama_http_response.json"),
            }

            if resp.status_code != 200:
                on_raw_capture(raw_cap)
                raise RuntimeError(f"PROVIDER_HTTP_ERROR_{resp.status_code}")

            try:
                resp_json = json.loads(raw_http_text)
            except json.JSONDecodeError as exc:
                on_raw_capture(raw_cap)
                raise ValueError(f"MALFORMED_HTTP_ENVELOPE: {exc}") from exc

            raw_content = (resp_json.get("message") or {}).get("content")
            eval_count = resp_json.get("eval_count")
            eval_dur_ns = resp_json.get("eval_duration")
            gen_tps: Any = (
                round(float(eval_count) / (float(eval_dur_ns) / 1e9), 4)
                if isinstance(eval_count, int) and isinstance(eval_dur_ns, (int, float)) and eval_dur_ns > 0
                else "NOT_AVAILABLE"
            )

            ps_models = (observed_ps.get("models") or []) if isinstance(observed_ps, dict) else []
            ps_first = ps_models[0] if ps_models else {}
            raw_cap.update({
                "raw_content": raw_content,
                "done": resp_json.get("done"),
                "done_reason": resp_json.get("done_reason"),
                "prompt_eval_count": resp_json.get("prompt_eval_count"),
                "eval_count": eval_count,
                "load_duration_ns": resp_json.get("load_duration"),
                "prompt_eval_duration_ns": resp_json.get("prompt_eval_duration"),
                "eval_duration_ns": eval_dur_ns,
                "total_duration_ns": resp_json.get("total_duration"),
                "generation_tokens_per_second": gen_tps,
            })
            on_raw_capture(raw_cap)

            return {
                "raw_capture": raw_cap,
                "raw_content": raw_content,
                "http_status": resp.status_code,
                "done": resp_json.get("done"),
                "done_reason": resp_json.get("done_reason"),
                "telemetry": {
                    "http_status": resp.status_code,
                    "model": resp_json.get("model") or model,
                    "model_digest": pinned_digest,
                    "quantization": (ps_first.get("details") or {}).get("quantization_level") or "MXFP4",
                    "runner": ps_first.get("runner") or "NOT_AVAILABLE",
                    "observed_context_allocation": ps_first.get("context_length") or "NOT_AVAILABLE",
                    "observed_vram_allocation": ps_first.get("size_vram") if "size_vram" in ps_first else "NOT_AVAILABLE",
                    "done": resp_json.get("done"),
                    "done_reason": resp_json.get("done_reason"),
                    "prompt_tokens": resp_json.get("prompt_eval_count") if resp_json.get("prompt_eval_count") is not None else "NOT_AVAILABLE",
                    "generated_tokens": eval_count if eval_count is not None else "NOT_AVAILABLE",
                    "load_duration_ns": resp_json.get("load_duration") if resp_json.get("load_duration") is not None else "NOT_AVAILABLE",
                    "prompt_evaluation_duration_ns": resp_json.get("prompt_eval_duration") if resp_json.get("prompt_eval_duration") is not None else "NOT_AVAILABLE",
                    "generation_duration_ns": eval_dur_ns if eval_dur_ns is not None else "NOT_AVAILABLE",
                    "total_duration_ns": resp_json.get("total_duration") if resp_json.get("total_duration") is not None else "NOT_AVAILABLE",
                    "generation_tokens_per_second": gen_tps,
                    "wall_clock_seconds": wall_s,
                    "effective_decoding_config": {
                        "num_gpu": num_gpu,
                        "num_ctx": num_ctx,
                        "num_predict": num_predict,
                        "temperature": "NOT_AVAILABLE",
                        "reasoning_effort": "NOT_AVAILABLE",
                    },
                },
            }
        finally:
            if owns_cli:
                cli.close()

    return _dispatch


def _load_local_ledger(
    ledger_path: Path,
    campaign_id: str,
    manifest_sha256: str,
    valid_ids: Set[str],
) -> Tuple[Set[str], Set[str], int]:
    reserved_ids: Set[str] = set()
    completed_ids: Set[str] = set()
    attempt_counter = 0
    if not ledger_path.exists():
        return reserved_ids, completed_ids, attempt_counter

    for idx, line in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if rec.get("campaign_id") != campaign_id or rec.get("campaign_manifest_sha256") != manifest_sha256:
            raise ValueError(f"LOCAL_LEDGER_BINDING_MISMATCH_LINE_{idx}")
        ev = rec.get("event_type")
        rid = str(rec.get("local_request_id") or "")
        if rid not in valid_ids:
            raise ValueError(f"INVALID_LOCAL_REQUEST_ID_LINE_{idx}: {rid!r}")
        if ev == "DISPATCH_RESERVED":
            if rid in reserved_ids:
                raise ValueError(f"DUPLICATE_LOCAL_RESERVATION_LINE_{idx}: {rid}")
            att = rec.get("attempt_index")
            if att != attempt_counter + 1:
                raise ValueError(f"INVALID_LOCAL_ATTEMPT_SEQUENCE_LINE_{idx}")
            reserved_ids.add(rid)
            attempt_counter = att
        elif ev == "RAW_RESPONSE_CAPTURED":
            if rid not in reserved_ids:
                raise ValueError(f"ORPHAN_LOCAL_RAW_CAPTURE_LINE_{idx}: {rid}")
        elif ev in ("FINAL_OUTCOME", "PROVIDER_FAILURE", "POSTPROCESSING_FAILURE"):
            if rid not in reserved_ids:
                raise ValueError(f"ORPHAN_LOCAL_OUTCOME_LINE_{idx}: {rid}")
            completed_ids.add(rid)
        else:
            raise ValueError(f"UNKNOWN_LOCAL_LEDGER_EVENT_LINE_{idx}: {ev!r}")
    return reserved_ids, completed_ids, attempt_counter


def _validate_local_authorization(
    *,
    manifest: Dict[str, Any],
    actual_sha: str,
    seen_ids: Set[str],
    authorization_record: Optional[Dict[str, Any]],
    expected_manifest_sha256: Optional[str],
) -> Tuple[int, Set[str], str]:
    if not isinstance(authorization_record, dict) or authorization_record.get("live_authorization") != "GRANTED":
        raise PermissionError("LOCAL_EXECUTION_BLOCKED: explicit live_authorization=GRANTED required.")
    if authorization_record.get("campaign_id") != manifest.get("campaign_id"):
        raise PermissionError("LOCAL_EXECUTION_BLOCKED: campaign_id mismatch.")
    if expected_manifest_sha256 != actual_sha or authorization_record.get("campaign_manifest_sha256") != actual_sha:
        raise PermissionError("LOCAL_EXECUTION_BLOCKED: manifest SHA-256 mismatch.")
    if not str(authorization_record.get("authorization_timestamp") or "").strip():
        raise PermissionError("LOCAL_EXECUTION_BLOCKED: missing authorization_timestamp.")
    if authorization_record.get("runtime_config") != manifest.get("runtime_config"):
        raise PermissionError("LOCAL_EXECUTION_BLOCKED: runtime_config mismatch.")

    raw_ids = list(authorization_record.get("approved_request_ids") or [])
    if not raw_ids or len(raw_ids) != len(set(raw_ids)):
        raise PermissionError("LOCAL_EXECUTION_BLOCKED: invalid approved_request_ids.")
    approved_ids = set(raw_ids)
    if approved_ids - seen_ids:
        raise PermissionError(f"LOCAL_EXECUTION_BLOCKED: unknown request IDs {sorted(approved_ids - seen_ids)}")

    req_by_id = {str(r["local_request_id"]): r for r in manifest.get("requests") or []}
    case_arms: Dict[str, Set[str]] = {}
    for rid in approved_ids:
        rm = req_by_id[rid]
        case_arms.setdefault(str(rm["case_id"]), set()).add(str(rm["arm"]))
    is_replacement = bool(manifest.get("is_replacement_manifest")) and bool(
        str(authorization_record.get("replacement_for_failed_request_id") or "").strip()
    )
    if not is_replacement:
        incomplete = sorted(cid for cid, arms in case_arms.items() if arms != {"M2", "M3"})
        if incomplete:
            raise PermissionError(f"LOCAL_EXECUTION_BLOCKED: incomplete M2/M3 pairs: {incomplete}")

    cap = int(authorization_record.get("total_authorized_cap") or 0)
    if cap <= 0 or cap != len(approved_ids) or cap > int(manifest.get("max_authorized_dispatches") or 32):
        raise PermissionError(f"LOCAL_EXECUTION_BLOCKED: invalid total_authorized_cap={cap}")

    return cap, approved_ids, _sha256_json(authorization_record)


def _try_parse_raw_candidate(req_obj: Dict[str, Any], raw_content: Optional[str]) -> Optional[Dict[str, Any]]:
    if not isinstance(raw_content, str) or not raw_content.strip():
        return None
    try:
        raw_obj = json.loads(raw_content)
        draft = LLMDetectionSpecificationDraft.model_validate(raw_obj)
        spec = DetectionSpecification.from_draft(
            draft,
            ticket_id=req_obj["case_id"],
            evidence_bundle_id=req_obj["evidence_bundle_id"],
        )
        return spec.model_dump()
    except Exception:
        return None


def _classify_local_provider_error(exc: Exception) -> str:
    if isinstance(exc, httpx.TimeoutException) or "Timeout" in exc.__class__.__name__:
        return "TIMEOUT"
    if isinstance(exc, httpx.TransportError):
        return "TRANSPORT_ERROR"
    msg = str(exc)
    if msg.startswith("PROVIDER_HTTP_ERROR_"):
        return "PROVIDER_HTTP_ERROR"
    if msg.startswith("MALFORMED_HTTP_ENVELOPE:") or isinstance(exc, json.JSONDecodeError):
        return "MALFORMED_RESPONSE"
    return "TRANSPORT_ERROR"


def run_local_campaign(
    manifest_path: Path,
    output_dir: Path,
    *,
    mode: str = "dry-run",
    authorize_local: bool = False,
    expected_manifest_sha256: Optional[str] = None,
    authorization_record: Optional[Dict[str, Any]] = None,
    session_max_dispatches: Optional[int] = None,
    repo_root: Optional[Path] = None,
    campaign_state_dir: Optional[Path] = None,
    allow_isolated_test_state: bool = False,
    http_client: Optional[httpx.Client] = None,
    context_resolver: Optional[FrozenRequestContextResolver] = None,
) -> Dict[str, Any]:
    """Execute dry-run or authorized sequential local Ollama paired campaign."""
    root = repo_root or Path(__file__).resolve().parents[1]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    actual_sha = _sha256_json({k: v for k, v in manifest.items() if k != "campaign_manifest_sha256"})
    if actual_sha != manifest.get("campaign_manifest_sha256"):
        raise ValueError("LOCAL_CAMPAIGN_MANIFEST_HASH_MISMATCH")

    req_list = list(manifest.get("requests") or [])
    seen_ids = {str(r["local_request_id"]) for r in req_list}
    if len(seen_ids) != len(req_list):
        raise ValueError("DUPLICATE_LOCAL_REQUEST_IDS")
    if mode not in ("dry-run", "live"):
        raise ValueError(f"Unsupported mode: {mode!r}")

    campaign_id = str(manifest["campaign_id"])
    output_dir.mkdir(parents=True, exist_ok=True)

    if mode == "dry-run":
        dry_path = output_dir / "local_dry_run_plan.jsonl"
        written = 0
        for entry in req_list:
            req_obj = json.loads((root / entry["source_request_artifact_path"]).read_text(encoding="utf-8"))
            no_hash = {k: v for k, v in req_obj.items() if k != "canonical_request_sha256"}
            if _sha256_json(no_hash) != entry["canonical_request_sha256"]:
                raise ValueError(f"SOURCE_REQUEST_HASH_MISMATCH: {entry['local_request_id']}")
            _append_wal_record(dry_path, {
                "event_type": "LOCAL_DRY_RUN_PLAN",
                "campaign_id": campaign_id,
                "local_request_id": entry["local_request_id"],
                "source_planned_request_id": entry["source_planned_request_id"],
                "case_id": entry["case_id"],
                "arm": entry["arm"],
                "dispatched_to_model": False,
            })
            written += 1
        summary = {
            "campaign_id": campaign_id,
            "campaign_manifest_sha256": actual_sha,
            "mode": "dry-run",
            "dispatched_this_session": 0,
            "records_written_this_session": written,
        }
        (output_dir / "local_campaign_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return summary

    if not authorize_local:
        raise PermissionError("LOCAL_EXECUTION_BLOCKED: --authorize-local required.")

    total_cap, approved_ids, auth_fp = _validate_local_authorization(
        manifest=manifest,
        actual_sha=actual_sha,
        seen_ids=seen_ids,
        authorization_record=authorization_record,
        expected_manifest_sha256=expected_manifest_sha256,
    )

    rc = manifest["runtime_config"]
    base_url = _verify_loopback_endpoint(str(rc["endpoint"]))
    expected_schema_str = (
        "LLMPredicateSelectionDraft.model_json_schema()"
        if manifest.get("pipeline_version") == "grounded_predicate_selection_v1"
        else "LLMDetectionSpecificationDraft.model_json_schema()"
    )
    if rc.get("response_format") != expected_schema_str:
        raise ValueError(f"LOCAL_SCHEMA_IDENTITY_MISMATCH: {rc.get('response_format')!r}")

    canonical_state_dir = root / str(manifest.get("state_dir") or (Path(LOCAL_CAMPAIGN_STATE_PARENT_REL) / campaign_id))
    if campaign_state_dir is not None and not allow_isolated_test_state:
        if campaign_state_dir.resolve() != canonical_state_dir.resolve():
            raise PermissionError("CANONICAL_LOCAL_CAMPAIGN_STATE_REQUIRED")
    state_dir = campaign_state_dir or canonical_state_dir
    state_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = state_dir / "campaign_ledger.jsonl"
    lock_path = state_dir / "campaign_ledger.lock"

    fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    os.close(fd)

    dispatched_now = 0
    consecutive_provider_failures = 0
    max_consec_failures = int(manifest.get("stop_after_consecutive_provider_failures") or 3)
    stopped_early_reason: Optional[str] = None
    try:
        reserved_ids, completed_ids, prev_attempts = _load_local_ledger(ledger_path, campaign_id, actual_sha, seen_ids)
        uncertain_skipped = sorted(reserved_ids - completed_ids)
        remaining_budget = max(0, total_cap - len(reserved_ids & approved_ids))
        session_cap = min(remaining_budget, session_max_dispatches) if session_max_dispatches is not None else remaining_budget

        schema_obj = (
            LLMPredicateSelectionDraft.model_json_schema()
            if manifest.get("pipeline_version") == "grounded_predicate_selection_v1"
            else None
        )
        adapter = build_ollama_execution_adapter(
            base_url=base_url,
            model=str(rc["model"]),
            pinned_digest=str(rc["pinned_model_digest"]),
            num_gpu=int(rc["num_gpu"]),
            num_ctx=int(rc["num_ctx"]),
            num_predict=int(rc["num_predict"]),
            timeout=float(rc["http_timeout_seconds"]),
            http_client=http_client,
            schema_obj=schema_obj,
        )
        resolver = context_resolver or FrozenRequestContextResolver(root)

        for entry in req_list:
            lid = str(entry["local_request_id"])
            if lid not in approved_ids or lid in reserved_ids or lid in completed_ids:
                continue
            if dispatched_now >= session_cap:
                break

            # 6.3: Preflight integrity BEFORE any DISPATCH_RESERVED
            is_v21 = manifest.get("pipeline_version") == "recovery_v2_1"
            is_sel = manifest.get("pipeline_version") == "grounded_predicate_selection_v1"
            req_obj = json.loads((root / entry["source_request_artifact_path"]).read_text(encoding="utf-8"))
            no_hash = {k: v for k, v in req_obj.items() if k != "canonical_request_sha256"}
            if _sha256_json(no_hash) != entry["canonical_request_sha256"]:
                raise ValueError(f"SOURCE_REQUEST_HASH_MISMATCH: {lid}")
            if req_obj["prompt_sha256"] != entry["prompt_sha256"] or req_obj["input_fingerprint"] != entry["input_fingerprint"]:
                raise ValueError(f"SOURCE_FINGERPRINT_MISMATCH: {lid}")
            if is_v21 or is_sel:
                expected_pv = "grounded_predicate_selection_v1" if is_sel else "grounded_telemetry_v1"
                if req_obj.get("prompt_version") != expected_pv:
                    raise ValueError(f"PROMPT_VERSION_MISMATCH: {lid}")
                if _sha256_json(req_obj.get("context_json")) != entry.get("context_sha256"):
                    raise ValueError(f"CONTEXT_HASH_MISMATCH: {lid}")
                elig = req_obj.get("generation_eligibility")
                if elig == "ABSTENTION_CONTROL_ONLY":
                    if not (
                        manifest.get("allow_abstention_controls") is True
                        and authorization_record is not None
                        and authorization_record.get("allow_abstention_controls") is True
                    ):
                        raise PermissionError(f"NOT_GENERATION_ELIGIBLE: {lid} ({elig})")
                elif elig != "GENERATION_ELIGIBLE":
                    raise PermissionError(f"NOT_GENERATION_ELIGIBLE: {lid} ({elig})")
                if not (req_obj.get("token_budget") or {}).get("budget_safe"):
                    raise ValueError(f"TOKEN_BUDGET_UNSAFE: {lid}")
                if is_sel:
                    reg_obj = GroundedPredicateRegistry.model_validate(req_obj["predicate_registry"])
                    calc_reg_sha = compute_registry_sha256(reg_obj)
                    if reg_obj.registry_sha256 != calc_reg_sha or entry.get("registry_sha256") != calc_reg_sha:
                        raise ValueError(f"REGISTRY_INTEGRITY_MISMATCH: {lid}")
                    # Prompt-to-materializer consistency & leakage check
                    for pid in reg_obj.selectable_predicate_ids:
                        if pid not in str(req_obj.get("user_prompt") or ""):
                            raise ValueError(f"PROMPT_REGISTRY_MISMATCH: {pid} absent from prompt")
                    leak_haystack = (str(req_obj.get("system_prompt") or "") + "\n" + str(req_obj.get("user_prompt") or "")).lower()
                    for forbidden in ("test_category", "both_match", "expected_match", "ground_truth", "evaluationlabelstore", "yaml_rule"):
                        if forbidden in leak_haystack:
                            raise ValueError(f"PROMPT_LEAKAGE_DETECTED: {forbidden} in {lid}")
            else:
                resolver.resolve_and_verify(req_obj)

            owns_preflight_cli = http_client is None
            p_cli = http_client or httpx.Client(base_url=base_url, timeout=30.0, trust_env=False)
            try:
                verify_local_model_digest(p_cli, model=str(rc["model"]), pinned_digest=str(rc["pinned_model_digest"]))
            finally:
                if owns_preflight_cli:
                    p_cli.close()

            req_out_dir = output_dir / lid
            if req_out_dir.exists() and any(req_out_dir.iterdir()):
                raise FileExistsError(f"NO_ARTIFACT_OVERWRITE: {req_out_dir} is non-empty")
            req_out_dir.mkdir(parents=True, exist_ok=True)

            # Reserve only after all preflight checks pass
            prev_attempts += 1
            dispatched_now += 1
            reserved_ids.add(lid)
            _append_wal_record(ledger_path, {
                "event_type": "DISPATCH_RESERVED",
                "campaign_id": campaign_id,
                "campaign_manifest_sha256": actual_sha,
                "authorization_fingerprint": auth_fp,
                "local_request_id": lid,
                "source_planned_request_id": entry["source_planned_request_id"],
                "attempt_index": prev_attempts,
                "timestamp_utc": _utc_now_iso(),
            })

            def _on_raw(cap: Dict[str, Any]) -> None:
                (req_out_dir / "raw_provider_response.json").write_text(json.dumps(cap, indent=2), encoding="utf-8")
                _append_wal_record(ledger_path, {
                    "event_type": "RAW_RESPONSE_CAPTURED",
                    "campaign_id": campaign_id,
                    "campaign_manifest_sha256": actual_sha,
                    "local_request_id": lid,
                    "raw_capture_sha256": _sha256_json(cap),
                    "timestamp_utc": _utc_now_iso(),
                })

            try:
                resp = adapter(req_obj, req_out_dir, _on_raw)
            except OSError as io_exc:
                err_rec = {
                    "event_type": "POSTPROCESSING_FAILURE",
                    "campaign_id": campaign_id,
                    "campaign_manifest_sha256": actual_sha,
                    "local_request_id": lid,
                    "status": "ARTIFACT_PERSISTENCE_ERROR",
                    "error_type": io_exc.__class__.__name__,
                    "error_message": str(io_exc),
                    "timestamp_utc": _utc_now_iso(),
                }
                _append_wal_record(ledger_path, err_rec)
                continue
            except Exception as prov_exc:
                err_status = _classify_local_provider_error(prov_exc)
                err_rec = {
                    "event_type": "PROVIDER_FAILURE",
                    "campaign_id": campaign_id,
                    "campaign_manifest_sha256": actual_sha,
                    "local_request_id": lid,
                    "status": err_status,
                    "error_type": prov_exc.__class__.__name__,
                    "error_message": str(prov_exc),
                    "timestamp_utc": _utc_now_iso(),
                }
                _append_wal_record(ledger_path, err_rec)
                (req_out_dir / "provider_failure.json").write_text(json.dumps(err_rec, indent=2), encoding="utf-8")
                consecutive_provider_failures += 1
                if consecutive_provider_failures >= max_consec_failures:
                    stopped_early_reason = "STOPPING_RULE_TRIGGERED_CONSECUTIVE_PROVIDER_FAILURES"
                    break
                continue

            consecutive_provider_failures = 0

            # 6.1: Generation termination gate BEFORE verification & compilation
            done_flag = resp.get("done") is True
            done_reason = resp.get("done_reason")
            raw_content = resp.get("raw_content")

            if not done_flag or done_reason == "length":
                raw_cand = _try_parse_raw_candidate(req_obj, raw_content)
                final_rec = {
                    "event_type": "FINAL_OUTCOME",
                    "campaign_id": campaign_id,
                    "campaign_manifest_sha256": actual_sha,
                    "local_request_id": lid,
                    "source_planned_request_id": entry["source_planned_request_id"],
                    "case_id": entry["case_id"],
                    "arm": entry["arm"],
                    "status": "TOKEN_EXHAUSTION",
                    "done": resp.get("done"),
                    "done_reason": done_reason,
                    "raw_detection_spec_candidate": raw_cand,
                    "verification_result": None,
                    "verified_system_output": None,
                    "compiler_invoked": False,
                    "replay_effectiveness": "NOT_EVALUATED",
                    "telemetry": resp["telemetry"],
                    "timestamp_utc": _utc_now_iso(),
                }
                _append_wal_record(ledger_path, final_rec)
                (req_out_dir / "final_outcome.json").write_text(json.dumps(final_rec, indent=2, default=str), encoding="utf-8")
                continue

            try:
                if is_sel:
                    sel_ctx = reconstruct_generation_context(req_obj["context_json"])
                    reg_obj = GroundedPredicateRegistry.model_validate(req_obj["predicate_registry"])
                    sel_draft = None
                    if isinstance(raw_content, str) and raw_content.strip():
                        try:
                            sel_draft = LLMPredicateSelectionDraft.model_validate(json.loads(raw_content))
                        except Exception:
                            sel_draft = None
                    mat_res = materialize_predicate_selection(
                        selection_draft=sel_draft,
                        registry=reg_obj,
                        ticket=req_obj["ticket"],
                        context=sel_ctx,
                        grounding_result=req_obj["grounding_result"],
                        evidence_bundle_id=req_obj["evidence_bundle_id"],
                        require_incident_applicability=True,
                        logsource_resolution_policy=manifest.get("logsource_resolution_policy"),
                    )
                    final_status = mat_res["status"]
                    a55_res = {
                        "status": final_status,
                        "raw_detection_spec_candidate": mat_res["materialized_spec"],
                        "verification_result": {
                            "raw_selection_response": sel_draft.model_dump() if sel_draft is not None else None,
                            "materialization_errors": mat_res["materialization_errors"],
                            "logsource_resolutions": mat_res.get("logsource_resolutions") or [],
                            **(mat_res["verification_result"] or {}),
                        },
                        "verified_system_output": mat_res["sigma_compilation"] if final_status == "VERIFIED_AND_COMPILED" else None,
                        "compiler_invoked": mat_res["compiler_invoked"],
                    }
                elif is_v21:
                    v21_ctx = reconstruct_generation_context(req_obj["context_json"])
                    cand_spec = None
                    if isinstance(raw_content, str) and raw_content.strip():
                        try:
                            draft_obj = LLMDetectionSpecificationDraft.model_validate(json.loads(raw_content))
                            cand_spec = DetectionSpecification.from_draft(
                                draft_obj,
                                ticket_id=req_obj["case_id"],
                                evidence_bundle_id=req_obj["evidence_bundle_id"],
                            )
                        except Exception:
                            cand_spec = None
                    v21_res = run_recovery_v2_reprocess(
                        ticket=req_obj["ticket"],
                        spec=cand_spec,
                        context=v21_ctx,
                        grounding_result=req_obj["grounding_result"],
                        require_incident_applicability=True,
                    )
                    final_status = v21_res["status"]
                    a55_res = {
                        "status": final_status,
                        "raw_detection_spec_candidate": cand_spec.model_dump() if cand_spec is not None else None,
                        "verification_result": {
                            "pre_revision": v21_res["pre_revision"],
                            "attempted_repairs": v21_res["attempted_repairs"],
                            "rejected_repairs": v21_res["rejected_repairs"],
                            "rolled_back_repairs": v21_res["rolled_back_repairs"],
                            "repairs": v21_res["repairs"],
                            "revised_spec": v21_res["revised_spec"],
                            "post_revision": v21_res["post_revision"],
                            "pysigma_validation": v21_res["pysigma_validation"],
                        },
                        "verified_system_output": v21_res["sigma_compilation"] if final_status == "VERIFIED_AND_COMPILED" else None,
                        "compiler_invoked": v21_res["compiler_invoked"],
                    }
                else:
                    a55_res = reprocess_captured_provider_response(req_obj, raw_content, resolver)
                final_status = a55_res["status"]
                final_rec = {
                    "event_type": "FINAL_OUTCOME",
                    "campaign_id": campaign_id,
                    "campaign_manifest_sha256": actual_sha,
                    "local_request_id": lid,
                    "source_planned_request_id": entry["source_planned_request_id"],
                    "case_id": entry["case_id"],
                    "arm": entry["arm"],
                    "status": final_status,
                    "done": resp.get("done"),
                    "done_reason": done_reason,
                    "raw_detection_spec_candidate": a55_res["raw_detection_spec_candidate"],
                    "verification_result": a55_res["verification_result"],
                    "verified_system_output": a55_res["verified_system_output"] if final_status == "VERIFIED_AND_COMPILED" else None,
                    "compiler_invoked": a55_res["compiler_invoked"],
                    "replay_effectiveness": "NOT_EVALUATED",
                    "telemetry": resp["telemetry"],
                    "timestamp_utc": _utc_now_iso(),
                }
                _append_wal_record(ledger_path, final_rec)
                (req_out_dir / "final_outcome.json").write_text(json.dumps(final_rec, indent=2, default=str), encoding="utf-8")
            except Exception as post_exc:
                post_rec = {
                    "event_type": "POSTPROCESSING_FAILURE",
                    "campaign_id": campaign_id,
                    "campaign_manifest_sha256": actual_sha,
                    "local_request_id": lid,
                    "status": "POSTPROCESSING_ERROR",
                    "error_type": post_exc.__class__.__name__,
                    "error_message": str(post_exc),
                    "timestamp_utc": _utc_now_iso(),
                }
                _append_wal_record(ledger_path, post_rec)
                (req_out_dir / "postprocessing_failure.json").write_text(json.dumps(post_rec, indent=2), encoding="utf-8")
    finally:
        if lock_path.exists():
            lock_path.unlink()

    summary = {
        "campaign_id": campaign_id,
        "campaign_manifest_sha256": actual_sha,
        "mode": "live",
        "total_authorized_cap": total_cap,
        "previously_reserved_attempts": len(reserved_ids) - dispatched_now,
        "dispatched_this_session": dispatched_now,
        "total_reserved_attempts": len(reserved_ids),
        "remaining_authorized_budget": max(0, total_cap - len(reserved_ids & approved_ids)),
        "uncertain_interrupted_skipped": uncertain_skipped,
        "stopped_early_reason": stopped_early_reason,
        "ledger_path": str(ledger_path),
    }
    (output_dir / "local_campaign_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="WP03 Local Ollama Paired Campaign Runner (Dry-Run Default)")
    parser.add_argument("--manifest", type=Path, default=Path("docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_CAMPAIGN_MANIFEST.json"))
    parser.add_argument("--out-dir", type=Path, default=Path("docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/dry_run"))
    parser.add_argument("--mode", choices=["dry-run", "live"], default="dry-run")
    parser.add_argument("--authorize-local", action="store_true")
    parser.add_argument("--authorization-manifest-sha256", type=str, default=None)
    parser.add_argument("--authorization-file", type=Path, default=None)
    parser.add_argument("--session-max-dispatches", type=int, default=None)
    args = parser.parse_args()

    auth_rec = json.loads(args.authorization_file.read_text(encoding="utf-8")) if args.authorization_file else None
    res = run_local_campaign(
        args.manifest,
        args.out_dir,
        mode=args.mode,
        authorize_local=args.authorize_local,
        expected_manifest_sha256=args.authorization_manifest_sha256,
        authorization_record=auth_rec,
        session_max_dispatches=args.session_max_dispatches,
    )
    print("WP03_LOCAL_CAMPAIGN_RUNNER_OK", json.dumps(res))


if __name__ == "__main__":
    main()
