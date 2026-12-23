"""AW09-WP03-B1-P0 — Bounded, Fail-Closed Paired Campaign Runner & Integrated Execution Adapter.

- Defaults strictly to offline dry-run mode (zero external LLM calls, zero credential access).
- Live mode requires BOTH researcher adjudication approval (bound to actual adjudication artifact SHA-256)
  AND explicit live authorization bound to campaign_id, canonical campaign_manifest_sha256,
  complete M2/M3 paired approved_request_ids, cumulative cap, and full frozen provider_config.
- Uses one canonical durable campaign ledger location bound to campaign_id, independent of output_dir.
- Acquires exclusive campaign_ledger.lock BEFORE reading and validating ledger state.
- Captures raw provider response durably (RAW_RESPONSE_CAPTURED) before offline parsing,
  A5.5 integrated verification (IntegrationPreflightServiceC0 + DetectionSpecValidator),
  and Sigma compilation (DeterministicSigmaCompiler + SigmaSchemaValidatorAdapter + PySigmaAdapter).
- Never loads evaluation-only ground truth. Zero retries, zero fallback, zero repair dispatches.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import inspect
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from backend.application.integration.retrieval_runtime_loader import RetrievalRuntimeLoader
from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader
from backend.detection_spec.detection_spec_models import DetectionSpecification, LLMDetectionSpecificationDraft
from backend.detection_spec.integrated_pipeline_a55 import IntegratedOfflinePipelineA55
from backend.detection_spec.integration_preflight_c0 import (
    IntegrationPreflightServiceC0,
    normalize_flat_results_canonical,
)
from backend.fusion.complementary_kg_fusion_r2 import (
    ComplementaryFusionConfigR2,
    ComplementaryKGFusionServiceR2,
    SharedIDFReference,
)
from backend.tickets.enrichment.behavioral_entity_linker import (
    BehavioralEntityLinker,
    run_behavioral_linking_and_v2_traversal,
)
from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
from backend.tickets.ticket_models import IngestionProvenance, NormalizedSecurityTicket, TicketQualityReport


DEFAULT_ADJUDICATION_REL_PATH = (
    "docs/frontend/aw09_runtime_generalization/wp03/b0_final_dispatch_preflight/WP03_B0_ADJUDICATION_RECOMMENDATIONS.json"
)
DEFAULT_CAMPAIGN_STATE_PARENT_REL = "docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/campaign_state"
FROZEN_EFFECTIVE_PROVIDER_CONFIG: Dict[str, Any] = {
    "provider": "groq",
    "base_url": "https://api.groq.com/openai/v1",
    "model": "openai/gpt-oss-20b",
    "effective_timeout_seconds": 45.0,
    "max_completion_tokens": 8192,
    "structured_output_mode": "json_schema",
    "structured_output_mode_version": "groq_structured_v1",
    "strict_json_schema": False,
    "sampling_setting": "provider_default_sampling",
    "automatic_retries": False,
    "automatic_fallback": False,
    "automatic_repair": False,
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def _sha256_file_bytes(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _append_wal_record(ledger_path: Path, rec: Dict[str, Any]) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, sort_keys=True, default=str) + "\n")
        f.flush()
        os.fsync(f.fileno())


class FrozenRequestContextResolver:
    """Reconstructs and fingerprint-verifies exact frozen A5.5 contexts for WP03 requests."""

    def __init__(self, repo_root: Path) -> None:
        self.root = repo_root
        con = sqlite3.connect(f"file:{self.root / 'data/runtime/app_working.db'}?mode=ro", uri=True)
        cols = [r[1] for r in con.execute("PRAGMA table_info(security_tickets)").fetchall()]
        self.db_rows = {
            dict(zip(cols, r))["ticket_id"]: dict(zip(cols, r))
            for r in con.execute("SELECT * FROM security_tickets").fetchall()
        }
        con.close()

        raw_cat = json.loads((self.root / "outputs/retrieval_v1/evidence_catalog_cache.json").read_text(encoding="utf-8"))
        cat_records = raw_cat.get("records", raw_cat) if isinstance(raw_cat, dict) else raw_cat
        self.evidence_catalog = {r["evidence_id"]: r for r in cat_records if r.get("evidence_id")}
        self.idf_ref = SharedIDFReference.from_runtime_catalog(self.root / "outputs/retrieval_v1/evidence_catalog_cache.json")
        self.hybrid = RetrievalRuntimeLoader.load_retrieval_service(repo_root=self.root, allow_dense_unavailable_fallback=True)
        self.svc_v2 = RuntimeGraphLoader.load_v2_graph_service(repo_root=self.root)
        self.linker = BehavioralEntityLinker(runtime_graph=self.svc_v2.graph, repo_root=self.root)
        self.enricher = TicketEnrichmentService()
        self.c0 = IntegrationPreflightServiceC0()
        self.pipe = IntegratedOfflinePipelineA55(c0_service=self.c0, enrichment_service=self.enricher)
        self.f_m2 = ComplementaryKGFusionServiceR2(
            ComplementaryFusionConfigR2(enable_graph_contribution=False), idf_reference=self.idf_ref
        )
        self.f_m3 = ComplementaryKGFusionServiceR2(
            ComplementaryFusionConfigR2(enable_graph_contribution=True), idf_reference=self.idf_ref
        )
        self._cache: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def resolve_and_verify(self, req_obj: Dict[str, Any]) -> Dict[str, Any]:
        cid = str(req_obj["case_id"])
        arm = str(req_obj["arm"])
        if arm not in ("M2", "M3"):
            raise ValueError(f"UNSUPPORTED_ARM_FOR_CONTEXT_RECONSTRUCTION: {arm!r}")
        key = (cid, arm)
        if key not in self._cache:
            row = self.db_rows[cid]
            title = str(row.get("title") or "")
            body = str(row.get("raw_content") or "")
            qg_raw = (
                json.loads(row["quality_gate_result"])
                if isinstance(row.get("quality_gate_result"), str) and row["quality_gate_result"]
                else None
            )
            norm_t = NormalizedSecurityTicket(
                ticket_id=cid,
                title=title,
                description=body,
                source="app_working.db::security_tickets",
                quality=TicketQualityReport(
                    status=str((qg_raw or {}).get("status") or "PASS"),
                    quality_score=float((qg_raw or {}).get("quality_score") or 0.8),
                    completeness_score=float((qg_raw or {}).get("completeness_score") or 0.8),
                    observable_validity_score=float((qg_raw or {}).get("observable_validity_score") or 0.8),
                    content_signal_score=float((qg_raw or {}).get("content_signal_score") or 0.8),
                    provenance_completeness=1.0,
                    quality_gate_passed=True,
                ),
                ingestion_provenance=IngestionProvenance(
                    ingestion_channel="sqlite_security_tickets",
                    ingestion_source="data/runtime/app_working.db",
                    source_record_id=str(row.get("id") or cid),
                    raw_content_hash=str(row.get("raw_hash") or _sha256_str(body)),
                ),
            )
            enriched = self.enricher.enrich(norm_t)
            flat_res, _ = self.hybrid.retrieve(query_text=f"{title} {body}".strip(), top_k=20)
            flat_norm = normalize_flat_results_canonical(flat_res, evidence_catalog=self.evidence_catalog)
            if arm == "M3":
                a52_res = run_behavioral_linking_and_v2_traversal(
                    enriched, repo_root=self.root, linker=self.linker, enrichment_service=self.enricher, graph_service=self.svc_v2
                )
                fusion_res = self.f_m3.fuse(
                    enriched, flat_results=flat_norm, a52_r2_result=a52_res, runtime_graph=self.svc_v2.graph, evidence_catalog=self.evidence_catalog
                )
                grounding_res = self.c0.ground_and_preflight(
                    enriched, fusion_res, a52_r2_result=a52_res, runtime_graph=self.svc_v2.graph, evidence_catalog=self.evidence_catalog, enable_graph_arm=True
                )
                ctx_res = self.pipe.assemble_real_context(
                    enriched, grounding_res, fusion_res, runtime_graph=self.svc_v2.graph, enable_graph_arm=True
                )
            else:
                fusion_res = self.f_m2.fuse(
                    enriched, flat_results=flat_norm, a52_r2_result=None, runtime_graph=None, evidence_catalog=self.evidence_catalog
                )
                grounding_res = self.c0.ground_and_preflight(
                    enriched, fusion_res, evidence_catalog=self.evidence_catalog, enable_graph_arm=False
                )
                ctx_res = self.pipe.assemble_real_context(
                    enriched, grounding_res, fusion_res, runtime_graph=None, enable_graph_arm=False
                )
            prompt_res = self.pipe.serialize_prompt_offline(ctx_res)
            self._cache[key] = {
                "enriched": enriched,
                "grounding_result": grounding_res,
                "context_result": ctx_res,
                "prompt_result": prompt_res,
            }

        resolved = self._cache[key]
        if str(resolved["enriched"].ticket_id) != cid:
            raise ValueError(f"RECONSTRUCTED_TICKET_ID_MISMATCH: {resolved['enriched'].ticket_id} != {cid}")
        if str(resolved["context_result"]["evidence_bundle"].bundle_id) != str(req_obj["evidence_bundle_id"]):
            raise ValueError(
                f"RECONSTRUCTED_EVIDENCE_BUNDLE_MISMATCH: {resolved['context_result']['evidence_bundle'].bundle_id} != {req_obj['evidence_bundle_id']}"
            )
        if str(resolved["context_result"]["context_sha256"]) != str(req_obj["context_sha256"]):
            raise ValueError(
                f"RECONSTRUCTED_CONTEXT_SHA256_MISMATCH: {resolved['context_result']['context_sha256']} != {req_obj['context_sha256']}"
            )
        if str(resolved["prompt_result"]["prompt_sha256"]) != str(req_obj["prompt_sha256"]):
            raise ValueError(
                f"RECONSTRUCTED_PROMPT_SHA256_MISMATCH: {resolved['prompt_result']['prompt_sha256']} != {req_obj['prompt_sha256']}"
            )
        return resolved


def reprocess_captured_provider_response(
    req_obj: Dict[str, Any],
    raw_content: Optional[str],
    context_resolver: FrozenRequestContextResolver,
) -> Dict[str, Any]:
    """Offline parsing, A5.5 integrated verification, and Sigma compilation (zero LLM dispatches)."""
    resolved = context_resolver.resolve_and_verify(req_obj)

    if not isinstance(raw_content, str) or not raw_content.strip():
        return {
            "status": "MALFORMED_RESPONSE",
            "raw_detection_spec_candidate": None,
            "verification_result": None,
            "verified_system_output": None,
            "compiler_invoked": False,
            "replay_effectiveness": "NOT_EVALUATED",
            "parse_error": "Empty raw_content",
        }

    try:
        raw_obj = json.loads(raw_content)
        draft = LLMDetectionSpecificationDraft.model_validate(raw_obj)
        spec = DetectionSpecification.from_draft(
            draft,
            ticket_id=req_obj["case_id"],
            evidence_bundle_id=req_obj["evidence_bundle_id"],
        )
        candidate_dump = spec.model_dump()
    except Exception as exc:
        return {
            "status": "MALFORMED_RESPONSE",
            "raw_detection_spec_candidate": None,
            "verification_result": None,
            "verified_system_output": None,
            "compiler_invoked": False,
            "replay_effectiveness": "NOT_EVALUATED",
            "parse_error": f"{exc.__class__.__name__}: {exc}",
        }

    if not spec.selection_conditions:
        return {
            "status": "MODEL_ABSTENTION",
            "raw_detection_spec_candidate": candidate_dump,
            "verification_result": None,
            "verified_system_output": None,
            "compiler_invoked": False,
            "replay_effectiveness": "NOT_EVALUATED",
        }

    ver_res = context_resolver.pipe.verify_and_compile_controlled_proposal(
        resolved["enriched"],
        resolved["grounding_result"],
        resolved["context_result"],
        spec,
    )
    gate_passed = bool(ver_res.get("gate_passed"))
    sigma_comp = ver_res.get("sigma_compilation")
    if not gate_passed:
        outcome_status = "VERIFICATION_REJECTED"
    elif not isinstance(sigma_comp, dict) or str(sigma_comp.get("compilation_status") or "") != "COMPILED":
        outcome_status = "COMPILATION_FAILED"
    elif str(sigma_comp.get("schema_validation_status") or "") != "PASS":
        outcome_status = "SCHEMA_VALIDATION_FAILED"
    elif str(sigma_comp.get("pysigma_parse_status") or "") != "PASS":
        outcome_status = "PYSIGMA_PARSE_FAILED"
    else:
        outcome_status = "VERIFIED_AND_COMPILED"

    rule_ready = outcome_status == "VERIFIED_AND_COMPILED"
    verified_output = (
        {
            "identity_binding_ok": ver_res["identity_binding_ok"],
            "gate_passed": True,
            "c0_verification": ver_res["c0_verification"],
            "spec_validator": ver_res["spec_validator"],
            "sigma_compilation": sigma_comp,
            "replay_effectiveness": "NOT_EVALUATED",
        }
        if rule_ready
        else None
    )
    return {
        "status": outcome_status,
        "raw_detection_spec_candidate": candidate_dump,
        "verification_result": {
            "identity_binding_ok": ver_res["identity_binding_ok"],
            "gate_passed": gate_passed,
            "compiler_invoked": bool(ver_res.get("compiler_invoked")),
            "c0_verification": ver_res["c0_verification"],
            "spec_validator": ver_res["spec_validator"],
            "sigma_compilation": sigma_comp,
        },
        "verified_system_output": verified_output,
        "compiler_invoked": bool(ver_res.get("compiler_invoked")),
        "replay_effectiveness": "NOT_EVALUATED",
    }


def _normalize_dispatch_fn(
    fn: Callable[..., Dict[str, Any]],
) -> Callable[[Dict[str, Any], Callable[[Dict[str, Any]], None]], Dict[str, Any]]:
    """Normalize provider callback contract before dispatch so TypeError inside provider never retries."""
    sig = inspect.signature(fn)
    accepts_hook = "on_raw_capture" in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )
    if accepts_hook:
        return lambda req, hook: fn(req, on_raw_capture=hook)
    return lambda req, _hook: fn(req)


def build_groq_execution_adapter(
    *,
    model: str = str(FROZEN_EFFECTIVE_PROVIDER_CONFIG["model"]),
    timeout: float = float(FROZEN_EFFECTIVE_PROVIDER_CONFIG["effective_timeout_seconds"]),
    max_completion_tokens: int = int(FROZEN_EFFECTIVE_PROVIDER_CONFIG["max_completion_tokens"]),
    base_url: str = str(FROZEN_EFFECTIVE_PROVIDER_CONFIG["base_url"]),
    structured_output_mode: str = str(FROZEN_EFFECTIVE_PROVIDER_CONFIG["structured_output_mode"]),
    structured_output_mode_version: str = str(FROZEN_EFFECTIVE_PROVIDER_CONFIG["structured_output_mode_version"]),
    strict_json_schema: bool = bool(FROZEN_EFFECTIVE_PROVIDER_CONFIG["strict_json_schema"]),
    reasoning_effort: Optional[str] = None,
    client: Optional[Any] = None,
    http_client: Optional[Any] = None,
    api_key: Optional[str] = None,
    live_enabled: bool = True,
) -> Callable[..., Dict[str, Any]]:
    """Construct single-shot GroqProvider execution adapter with frozen config & full telemetry."""
    from backend.detection_spec.groq_provider import GroqProvider

    effective_cfg = {
        "provider": "groq",
        "base_url": base_url,
        "model": model,
        "effective_timeout_seconds": float(timeout),
        "max_completion_tokens": int(max_completion_tokens),
        "structured_output_mode": structured_output_mode,
        "structured_output_mode_version": structured_output_mode_version,
        "strict_json_schema": bool(strict_json_schema),
        "sampling_setting": "provider_default_sampling",
        "automatic_retries": False,
        "automatic_fallback": False,
        "automatic_repair": False,
    }
    if reasoning_effort is not None:
        effective_cfg["reasoning_effort"] = reasoning_effort

    def _dispatch(
        req_obj: Dict[str, Any],
        *,
        on_raw_capture: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        captured_holder: List[Dict[str, Any]] = []

        def _hook(cap: Dict[str, Any]) -> None:
            captured_holder.append(cap)
            if on_raw_capture is not None:
                on_raw_capture(cap)

        req_mct = (
            int(req_obj["effective_max_completion_tokens"])
            if "effective_max_completion_tokens" in req_obj and req_obj["effective_max_completion_tokens"] is not None
            else int(max_completion_tokens)
        )
        req_effective_cfg = {**effective_cfg, "max_completion_tokens": req_mct}

        provider = GroqProvider(
            model=model,
            api_key=api_key,
            live_enabled=live_enabled,
            base_url=base_url,
            client=client,
            http_client=http_client,
            timeout=timeout,
            max_retries=0,
            max_completion_tokens=req_mct,
            structured_output_mode=structured_output_mode,
            structured_output_mode_version=structured_output_mode_version,
            strict_json_schema=strict_json_schema,
            raw_capture_callback=_hook,
            reasoning_effort=reasoning_effort,
        )

        t0 = time.perf_counter()
        try:
            result = provider.generate_with_telemetry(
                system_prompt=req_obj["system_prompt"],
                user_prompt=req_obj["user_prompt"],
                response_schema=LLMDetectionSpecificationDraft,
                invocation_purpose="SPEC_DRAFT",
            )
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            telem = result.telemetry.model_dump(mode="json") if hasattr(result.telemetry, "model_dump") else {}
            raw_cap = (
                captured_holder[-1]
                if captured_holder
                else (provider.last_raw_response_capture or {"capture_scope": "PARSED_FALLBACK_ONLY", "raw_content": json.dumps(result.output)})
            )
            return {
                "provider_succeeded": True,
                "outcome_classification": "PROVIDER_RESPONSE_RECEIVED",
                "raw_capture": raw_cap,
                "raw_content": raw_cap.get("raw_content"),
                "effective_provider_config": req_effective_cfg,
                "provider_telemetry": telem,
                "usage": raw_cap.get("usage") or {
                    "prompt_tokens": telem.get("prompt_tokens"),
                    "completion_tokens": telem.get("completion_tokens"),
                    "total_tokens": telem.get("total_tokens"),
                },
                "finish_reason": raw_cap.get("finish_reason") or telem.get("finish_reason"),
                "latency_ms": telem.get("latency_ms") or latency_ms,
            }
        except Exception as exc:
            err_cls = _classify_exception(exc)
            telem = exc.telemetry.model_dump(mode="json") if hasattr(getattr(exc, "telemetry", None), "model_dump") else {}
            raw_cap = captured_holder[-1] if captured_holder else provider.last_raw_response_capture
            if raw_cap is not None and err_cls == "MALFORMED_RESPONSE":
                return {
                    "provider_succeeded": False,
                    "outcome_classification": "MALFORMED_RESPONSE",
                    "raw_capture": raw_cap,
                    "raw_content": raw_cap.get("raw_content"),
                    "effective_provider_config": req_effective_cfg,
                    "provider_telemetry": telem,
                    "error_type": exc.__class__.__name__,
                    "error_message": str(exc),
                    "usage": raw_cap.get("usage"),
                    "finish_reason": raw_cap.get("finish_reason"),
                    "latency_ms": raw_cap.get("latency_ms"),
                }
            raise

    return _dispatch


def _load_wal_ledger_state(
    ledger_path: Path,
    campaign_id: str,
    manifest_sha256: str,
    valid_manifest_ids: Set[str],
    allowed_manifest_sha256s: Optional[Set[str]] = None,
) -> Tuple[Set[str], Set[str], Set[str], int, int, Optional[str], int]:
    """Load and strictly validate durable WAL ledger. Reject corrupted or inconsistent ledgers."""
    allowed_shas = set(allowed_manifest_sha256s or set()) | {manifest_sha256}
    reserved_ids: Set[str] = set()
    captured_ids: Set[str] = set()
    completed_ids: Set[str] = set()
    auth_fp_by_req: Dict[str, str] = {}
    observed_external_dispatches = 0
    attempt_counter = 0
    consecutive_transport_failures = 0
    stop_condition: Optional[str] = None

    if not ledger_path.exists():
        return reserved_ids, captured_ids, completed_ids, attempt_counter, consecutive_transport_failures, stop_condition, observed_external_dispatches

    for idx, line in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"CORRUPTED_LEDGER_LINE_{idx}: {exc}") from exc

        if rec.get("campaign_id") != campaign_id or rec.get("campaign_manifest_sha256") not in allowed_shas:
            raise ValueError(f"LEDGER_BINDING_MISMATCH_LINE_{idx}")

        ev_type = rec.get("event_type")
        if ev_type == "CAMPAIGN_STOP_CONDITION":
            stop_condition = str(rec.get("stop_reason") or "STOP_CONDITION_PERSISTED")
            continue

        if rec.get("mode") != "live":
            raise ValueError(f"UNEXPECTED_NON_LIVE_LEDGER_RECORD_LINE_{idx}")

        req_id = str(rec.get("planned_request_id") or "")
        if not req_id or req_id not in valid_manifest_ids:
            raise ValueError(f"INVALID_LEDGER_REQUEST_ID_LINE_{idx}: {req_id!r}")
        rec_auth_fp = str(rec.get("authorization_fingerprint") or "").strip()
        if not rec_auth_fp:
            raise ValueError(f"MISSING_AUTHORIZATION_FINGERPRINT_LINE_{idx}")

        if ev_type == "DISPATCH_RESERVED":
            if req_id in reserved_ids:
                raise ValueError(f"DUPLICATE_RESERVATION_LINE_{idx}: {req_id}")
            att = rec.get("attempt_index")
            if att != attempt_counter + 1:
                raise ValueError(f"INVALID_ATTEMPT_SEQUENCE_LINE_{idx}: expected {attempt_counter + 1}, got {att}")
            reserved_ids.add(req_id)
            auth_fp_by_req[req_id] = rec_auth_fp
            attempt_counter = att
        elif ev_type == "RAW_RESPONSE_CAPTURED":
            if req_id not in reserved_ids:
                raise ValueError(f"ORPHAN_RAW_CAPTURE_LINE_{idx}: {req_id}")
            if auth_fp_by_req.get(req_id) != rec_auth_fp:
                raise ValueError(f"AUTHORIZATION_FINGERPRINT_MISMATCH_LINE_{idx}: {req_id}")
            captured_ids.add(req_id)
        elif ev_type in ("PROVIDER_FAILURE", "FINAL_OUTCOME", "DISPATCH_OUTCOME"):
            if req_id not in reserved_ids:
                raise ValueError(f"ORPHAN_OUTCOME_LINE_{idx}: {req_id}")
            if auth_fp_by_req.get(req_id) != rec_auth_fp:
                raise ValueError(f"AUTHORIZATION_FINGERPRINT_MISMATCH_LINE_{idx}: {req_id}")
            completed_ids.add(req_id)
            telem = rec.get("provider_telemetry") if isinstance(rec.get("provider_telemetry"), dict) else {}
            observed_external_dispatches += int(telem.get("actual_external_dispatch_count") or 0)
            st = rec.get("status")
            if st in ("PROVIDER_AUTH_ERROR", "RATE_LIMIT", "TIMEOUT", "TRANSPORT_ERROR"):
                consecutive_transport_failures += 1
                if st == "PROVIDER_AUTH_ERROR":
                    stop_condition = "PROVIDER_AUTH_ERROR"
                elif st == "RATE_LIMIT":
                    stop_condition = "QUOTA_EXHAUSTED"
                elif consecutive_transport_failures >= 3:
                    stop_condition = "CONSECUTIVE_TRANSPORT_FAILURES"
            elif ev_type in ("FINAL_OUTCOME", "DISPATCH_OUTCOME"):
                consecutive_transport_failures = 0
        else:
            raise ValueError(f"UNKNOWN_LEDGER_EVENT_TYPE_LINE_{idx}: {ev_type!r}")

    return reserved_ids, captured_ids, completed_ids, attempt_counter, consecutive_transport_failures, stop_condition, observed_external_dispatches


def _classify_exception(exc: Exception) -> str:
    name = exc.__class__.__name__
    if "Authentication" in name or "PermissionDenied" in name:
        return "PROVIDER_AUTH_ERROR"
    if "RateLimit" in name or "Quota" in name:
        return "RATE_LIMIT"
    if isinstance(exc, TimeoutError) or "Timeout" in name:
        return "TIMEOUT"
    if "Malformed" in name or isinstance(exc, json.JSONDecodeError):
        return "MALFORMED_RESPONSE"
    return "TRANSPORT_ERROR"


def _validate_dual_approvals(
    *,
    manifest: Dict[str, Any],
    actual_sha: str,
    seen_manifest_ids: Set[str],
    expected_adjudication_sha256: str,
    human_approval_record: Optional[Dict[str, Any]],
    authorization_record: Optional[Dict[str, Any]],
    expected_manifest_sha256: Optional[str],
) -> Tuple[int, Set[str], str]:
    """F05: Enforce complete dual approval bound to adjudication artifact, paired M2/M3 scope, and full provider_config."""
    if not isinstance(human_approval_record, dict) or human_approval_record.get("overall_status") != "APPROVED":
        raise PermissionError("LIVE_DISPATCH_BLOCKED: researcher adjudication approval (overall_status=APPROVED) required.")
    researcher_ref = str(human_approval_record.get("researcher_approval_ref") or "").strip()
    if not researcher_ref:
        raise PermissionError("LIVE_DISPATCH_BLOCKED: missing researcher_approval_ref.")
    if human_approval_record.get("approved_adjudication_artifact_sha256") != expected_adjudication_sha256:
        raise PermissionError("LIVE_DISPATCH_BLOCKED: approved_adjudication_artifact_sha256 mismatch.")
    if str(human_approval_record.get("approved_evaluation_scope") or "").strip() != str(manifest.get("campaign_id") or ""):
        raise PermissionError("LIVE_DISPATCH_BLOCKED: approved_evaluation_scope must match campaign_id.")

    if not isinstance(authorization_record, dict) or authorization_record.get("live_authorization") != "GRANTED":
        raise PermissionError("LIVE_DISPATCH_BLOCKED: explicit live_authorization=GRANTED required.")
    if authorization_record.get("campaign_id") != manifest.get("campaign_id"):
        raise PermissionError("LIVE_DISPATCH_BLOCKED: authorization campaign_id mismatch.")
    if expected_manifest_sha256 != actual_sha or authorization_record.get("campaign_manifest_sha256") != actual_sha:
        raise PermissionError("LIVE_DISPATCH_BLOCKED: authorization manifest SHA-256 mismatch.")
    if authorization_record.get("approved_adjudication_artifact_sha256") != expected_adjudication_sha256:
        raise PermissionError("LIVE_DISPATCH_BLOCKED: authorization adjudication SHA-256 mismatch.")
    if str(authorization_record.get("researcher_approval_ref") or "").strip() != researcher_ref:
        raise PermissionError("LIVE_DISPATCH_BLOCKED: authorization researcher_approval_ref mismatch.")
    if not str(authorization_record.get("authorization_timestamp") or "").strip():
        raise PermissionError("LIVE_DISPATCH_BLOCKED: missing authorization_timestamp.")

    raw_approved = list(authorization_record.get("approved_request_ids") or [])
    if not raw_approved:
        raise PermissionError("LIVE_DISPATCH_BLOCKED: approved_request_ids must be non-empty.")
    if len(raw_approved) != len(set(raw_approved)):
        raise PermissionError("LIVE_DISPATCH_BLOCKED: duplicate entries in approved_request_ids.")
    approved_ids = set(raw_approved)
    invalid_ids = sorted(approved_ids - seen_manifest_ids)
    if invalid_ids:
        raise PermissionError(f"LIVE_DISPATCH_BLOCKED: invalid approved_request_ids: {invalid_ids}")

    # Enforce complete M2/M3 paired cases
    req_by_id = {str(r["planned_request_id"]): r for r in manifest.get("requests") or []}
    case_arms: Dict[str, Set[str]] = {}
    for rid in approved_ids:
        r_meta = req_by_id[rid]
        case_arms.setdefault(str(r_meta["case_id"]), set()).add(str(r_meta["arm"]))
    incomplete_pairs = sorted(cid for cid, arms in case_arms.items() if arms != {"M2", "M3"})
    if incomplete_pairs:
        raise PermissionError(f"LIVE_DISPATCH_BLOCKED: incomplete M2/M3 pairs for cases: {incomplete_pairs}")

    cap = int(authorization_record.get("total_authorized_cap") or 0)
    manifest_cap = int(manifest.get("max_authorized_dispatches") or 32)
    if cap <= 0 or cap > manifest_cap or cap != len(approved_ids):
        raise PermissionError(f"LIVE_DISPATCH_BLOCKED: total_authorized_cap={cap} must equal len(approved_request_ids)={len(approved_ids)} (<= {manifest_cap}).")

    # Full frozen provider_config equality
    auth_cfg = authorization_record.get("provider_config")
    man_cfg = manifest.get("provider_config")
    if not isinstance(auth_cfg, dict) or auth_cfg != man_cfg:
        raise PermissionError("LIVE_DISPATCH_BLOCKED: full frozen provider_config mismatch.")

    if manifest.get("completion_budget_policy") == "PAIR_SPECIFIC" or "parent_manifest_sha256" in manifest:
        if authorization_record.get("parent_manifest_sha256") != manifest.get("parent_manifest_sha256"):
            raise PermissionError("LIVE_DISPATCH_BLOCKED: authorization parent_manifest_sha256 mismatch.")
        if authorization_record.get("completion_budget_policy_fingerprint") != manifest.get("completion_budget_policy_fingerprint"):
            raise PermissionError("LIVE_DISPATCH_BLOCKED: authorization completion_budget_policy_fingerprint mismatch.")
        if authorization_record.get("amendment_approval_ref") != manifest.get("amendment_approval_ref"):
            raise PermissionError("LIVE_DISPATCH_BLOCKED: authorization amendment_approval_ref mismatch.")
        if "protocol_amendment_id" in manifest or "reasoning_effort" in (manifest.get("provider_config") or {}):
            if authorization_record.get("protocol_amendment_id") != manifest.get("protocol_amendment_id"):
                raise PermissionError("LIVE_DISPATCH_BLOCKED: authorization protocol_amendment_id mismatch.")
            if authorization_record.get("reasoning_effort") != (manifest.get("provider_config") or {}).get("reasoning_effort"):
                raise PermissionError("LIVE_DISPATCH_BLOCKED: authorization reasoning_effort mismatch.")

    auth_fp = _sha256_json({"human": human_approval_record, "live": authorization_record})
    return cap, approved_ids, auth_fp


def _resolve_and_validate_manifest_budgets(manifest: Dict[str, Any]) -> Tuple[bool, Dict[str, int]]:
    """A06: Resolve and strictly validate pair-specific completion budgets without 8192 fallback."""
    req_list = list(manifest.get("requests") or [])
    is_amended = manifest.get("completion_budget_policy") == "PAIR_SPECIFIC" or "parent_manifest_sha256" in manifest
    if not is_amended:
        p_cfg = manifest.get("provider_config") or {}
        fixed_mct = int(p_cfg.get("max_completion_tokens") or 8192)
        return False, {str(r["planned_request_id"]): fixed_mct for r in req_list}

    if manifest.get("completion_budget_policy") != "PAIR_SPECIFIC":
        raise ValueError(f"INVALID_AMENDED_COMPLETION_POLICY: {manifest.get('completion_budget_policy')!r}")
    if manifest.get("parent_manifest_sha256") == manifest.get("campaign_manifest_sha256"):
        raise ValueError("AMENDED_MANIFEST_MUST_NOT_REUSE_PARENT_SHA256")
    case_budgets = manifest.get("case_completion_budgets")
    if not isinstance(case_budgets, dict) or not case_budgets:
        raise ValueError("MISSING_CASE_COMPLETION_BUDGETS_IN_AMENDED_MANIFEST")

    eff_reasoning_effort = (manifest.get("provider_config") or {}).get("reasoning_effort")
    budgets_by_req: Dict[str, int] = {}
    pair_arm_budgets: Dict[str, Dict[str, int]] = {}
    for r in req_list:
        rid = str(r["planned_request_id"])
        cid = str(r["case_id"])
        arm = str(r["arm"])
        raw_b = r.get("effective_max_completion_tokens")
        if isinstance(raw_b, bool) or not isinstance(raw_b, int) or raw_b <= 0 or raw_b % 128 != 0:
            raise ValueError(f"INVALID_REQUEST_COMPLETION_BUDGET for {rid}: {raw_b!r}")
        if cid not in case_budgets or case_budgets[cid] != raw_b:
            raise ValueError(f"CASE_REQUEST_BUDGET_MISMATCH for {rid} ({cid}): {raw_b} != {case_budgets.get(cid)}")
        fp_cfg = {**FROZEN_EFFECTIVE_PROVIDER_CONFIG, "max_completion_tokens": raw_b}
        if eff_reasoning_effort is not None:
            fp_cfg["reasoning_effort"] = eff_reasoning_effort
        expected_eff_fp = _sha256_json({
            "canonical_request_sha256": r["canonical_request_sha256"],
            "effective_max_completion_tokens": raw_b,
            "provider_config": fp_cfg,
        })
        if r.get("effective_execution_fingerprint") != expected_eff_fp:
            raise ValueError(f"EFFECTIVE_EXECUTION_FINGERPRINT_MISMATCH for {rid}")
        budgets_by_req[rid] = raw_b
        pair_arm_budgets.setdefault(cid, {})[arm] = raw_b

    for cid, arms in pair_arm_budgets.items():
        if set(arms.keys()) != {"M2", "M3"} or arms["M2"] != arms["M3"]:
            raise ValueError(f"M2_M3_BUDGET_EQUALITY_VIOLATION for {cid}: {arms}")

    return True, budgets_by_req


def run_campaign(
    manifest_path: Path,
    output_dir: Path,
    *,
    mode: str = "dry-run",
    authorize_live: bool = False,
    expected_manifest_sha256: Optional[str] = None,
    human_approval_record: Optional[Dict[str, Any]] = None,
    authorization_record: Optional[Dict[str, Any]] = None,
    session_max_dispatches: Optional[int] = None,
    repo_root: Optional[Path] = None,
    campaign_state_dir: Optional[Path] = None,
    allow_isolated_test_state: bool = False,
    provider_dispatch_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    provider_client: Optional[Any] = None,
    provider_http_client: Optional[Any] = None,
    provider_api_key: Optional[str] = None,
    expected_adjudication_sha256: Optional[str] = None,
    context_resolver: Optional[FrozenRequestContextResolver] = None,
) -> Dict[str, Any]:
    """Execute dry-run or dual-approved live campaign with campaign-wide WAL ledger & A5.5 verification."""
    root = repo_root or Path(__file__).resolve().parents[1]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_body = {k: v for k, v in manifest.items() if k != "campaign_manifest_sha256"}
    actual_sha = _sha256_json(manifest_body)
    manifest_file_bytes_sha256 = _sha256_file_bytes(manifest_path)
    if actual_sha != manifest.get("campaign_manifest_sha256"):
        raise ValueError(f"CAMPAIGN_MANIFEST_HASH_MISMATCH: expected={manifest.get('campaign_manifest_sha256')}, actual={actual_sha}")

    req_list = list(manifest.get("requests") or [])
    seen_manifest_ids: Set[str] = set()
    for re_item in req_list:
        rid = str(re_item.get("planned_request_id") or "")
        if not rid or rid in seen_manifest_ids:
            raise ValueError(f"DUPLICATE_OR_MISSING_MANIFEST_REQUEST_ID: {rid!r}")
        seen_manifest_ids.add(rid)

    if mode not in ("dry-run", "live"):
        raise ValueError(f"Unsupported mode: {mode!r}")

    is_amended, resolved_budgets = _resolve_and_validate_manifest_budgets(manifest)

    campaign_id = str(manifest.get("campaign_id") or "")
    output_dir.mkdir(parents=True, exist_ok=True)

    # Dry-run: zero external calls, zero live ledger mutation, zero credential access
    if mode == "dry-run":
        dry_plan_path = output_dir / "dry_run_plan.jsonl"
        records_written: List[Dict[str, Any]] = []
        for req_entry in req_list:
            req_id = str(req_entry["planned_request_id"])
            req_file = root / req_entry["request_artifact_path"]
            if not req_file.exists():
                raise FileNotFoundError(f"MISSING_REQUEST_ARTIFACT: {req_file}")
            req_obj = json.loads(req_file.read_text(encoding="utf-8"))
            no_hash = {k: v for k, v in req_obj.items() if k != "canonical_request_sha256"}
            if _sha256_json(no_hash) != req_entry["canonical_request_sha256"]:
                raise ValueError(f"REQUEST_HASH_MISMATCH: {req_id}")
            if req_obj["prompt_sha256"] != req_entry["prompt_sha256"]:
                raise ValueError(f"PROMPT_HASH_MISMATCH: {req_id}")
            if req_obj["input_fingerprint"] != req_entry["input_fingerprint"]:
                raise ValueError(f"INPUT_FINGERPRINT_MISMATCH: {req_id}")
            rec = {
                "event_type": "DRY_RUN_PLAN",
                "campaign_id": campaign_id,
                "campaign_manifest_sha256": actual_sha,
                "is_amended_manifest": is_amended,
                "planned_request_id": req_id,
                "case_id": req_obj["case_id"],
                "arm": req_obj["arm"],
                "effective_max_completion_tokens": resolved_budgets[req_id],
                "mode": "dry-run",
                "status": "DRY_RUN_PLANNED",
                "dispatched_to_llm": False,
                "canonical_request_sha256": req_obj["canonical_request_sha256"],
                "prompt_sha256": req_obj["prompt_sha256"],
            }
            _append_wal_record(dry_plan_path, rec)
            records_written.append(rec)

        summary = {
            "campaign_id": campaign_id,
            "campaign_manifest_sha256": actual_sha,
            "manifest_file_bytes_sha256": manifest_file_bytes_sha256,
            "is_amended_manifest": is_amended,
            "mode": "dry-run",
            "total_authorized_cap": int(manifest.get("max_authorized_dispatches") or 32),
            "previously_reserved_attempts": 0,
            "dispatched_this_session": 0,
            "total_reserved_attempts": 0,
            "remaining_authorized_budget": int(manifest.get("max_authorized_dispatches") or 32),
            "uncertain_interrupted_skipped": [],
            "records_written_this_session": len(records_written),
            "ledger_path": str(dry_plan_path),
            "lock_acquired_before_ledger_read": False,
        }
        (output_dir / "campaign_run_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return summary

    # Live mode: validate authorization BEFORE touching credentials or initializing provider
    if not authorize_live:
        raise PermissionError("LIVE_DISPATCH_BLOCKED: --authorize-live not provided.")

    adj_sha = expected_adjudication_sha256 or _sha256_file_bytes(root / DEFAULT_ADJUDICATION_REL_PATH)
    total_cap, approved_ids, auth_fp = _validate_dual_approvals(
        manifest=manifest,
        actual_sha=actual_sha,
        seen_manifest_ids=seen_manifest_ids,
        expected_adjudication_sha256=adj_sha,
        human_approval_record=human_approval_record,
        authorization_record=authorization_record,
        expected_manifest_sha256=expected_manifest_sha256,
    )

    canonical_state_dir = root / DEFAULT_CAMPAIGN_STATE_PARENT_REL / campaign_id
    if campaign_state_dir is not None and not allow_isolated_test_state:
        if campaign_state_dir.resolve() != canonical_state_dir.resolve():
            raise PermissionError(
                f"CANONICAL_CAMPAIGN_STATE_REQUIRED: real campaign must use {canonical_state_dir}, got {campaign_state_dir}"
            )

    active_amend_marker = root / "docs/frontend/aw09_runtime_generalization/wp03/pair_specific_protocol_amendment/ACTIVE_AMENDMENT.json"
    if not is_amended and not allow_isolated_test_state and active_amend_marker.exists():
        raise PermissionError(
            "LIVE_DISPATCH_BLOCKED: original 8192-token manifest is SUPERSEDED_FOR_ACTIVE_EXECUTION by active pair-specific amendment."
        )
    state_dir = campaign_state_dir or canonical_state_dir
    state_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = state_dir / "campaign_ledger.jsonl"
    lock_path = state_dir / "campaign_ledger.lock"

    # F04: Acquire campaign lock BEFORE reading and validating ledger state
    fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    os.close(fd)
    lock_acquired_before_ledger_read = True

    dispatched_now = 0
    records_written: List[Dict[str, Any]] = []
    reserved_ids: Set[str] = set()
    completed_ids: Set[str] = set()
    uncertain_skipped: List[str] = []
    stop_condition: Optional[str] = None
    observed_external_dispatches = 0

    try:
        allowed_shas = {actual_sha}
        if manifest.get("protocol_amendment_id") == "WP03_LOW_REASONING_V1":
            parent_sha = str(manifest.get("parent_manifest_sha256") or "")
            hist_shas = set(manifest.get("allowed_historical_manifest_sha256s") or [])
            if not parent_sha or parent_sha not in hist_shas:
                raise ValueError("UNAUTHORIZED_PROTOCOL_TRANSITION: missing valid parent_manifest_sha256 in allowed_historical_manifest_sha256s.")
            allowed_shas |= hist_shas

        (
            reserved_ids,
            _captured_ids,
            completed_ids,
            prev_attempts,
            consec_failures,
            stop_condition,
            observed_external_dispatches,
        ) = _load_wal_ledger_state(ledger_path, campaign_id, actual_sha, seen_manifest_ids, allowed_manifest_sha256s=allowed_shas)
        uncertain_skipped = sorted(reserved_ids - completed_ids)

        logical_cap = int(manifest.get("max_authorized_dispatches") or 32)
        remaining_logical = max(0, logical_cap - len(reserved_ids))
        remaining_auth = max(0, total_cap - len(reserved_ids & approved_ids))
        remaining_budget = min(remaining_logical, remaining_auth)
        if session_max_dispatches is not None:
            if session_max_dispatches < 0:
                raise ValueError("session_max_dispatches must be >= 0")
            session_cap = min(remaining_budget, session_max_dispatches)
        else:
            session_cap = remaining_budget

        # Initialize provider adapter and context resolver ONLY after auth + lock + ledger integrity pass
        if provider_dispatch_fn is None:
            p_cfg = manifest.get("provider_config") or {}
            default_mct = (
                int(FROZEN_EFFECTIVE_PROVIDER_CONFIG["max_completion_tokens"])
                if is_amended
                else int(p_cfg.get("max_completion_tokens") or FROZEN_EFFECTIVE_PROVIDER_CONFIG["max_completion_tokens"])
            )
            provider_dispatch_fn = build_groq_execution_adapter(
                model=str(p_cfg.get("model") or FROZEN_EFFECTIVE_PROVIDER_CONFIG["model"]),
                timeout=float(p_cfg.get("effective_timeout_seconds") or FROZEN_EFFECTIVE_PROVIDER_CONFIG["effective_timeout_seconds"]),
                max_completion_tokens=default_mct,
                reasoning_effort=p_cfg.get("reasoning_effort"),
                client=provider_client,
                http_client=provider_http_client,
                api_key=provider_api_key,
                live_enabled=True,
            )
        normalized_dispatch_fn = _normalize_dispatch_fn(provider_dispatch_fn)
        resolver = context_resolver or FrozenRequestContextResolver(root)

        for req_entry in req_list:
            req_id = str(req_entry["planned_request_id"])
            if req_id not in approved_ids:
                continue
            if req_id in reserved_ids or req_id in completed_ids:
                continue
            if stop_condition is not None or dispatched_now >= session_cap or consec_failures >= 3:
                break

            req_file = root / req_entry["request_artifact_path"]
            if not req_file.exists():
                raise FileNotFoundError(f"MISSING_REQUEST_ARTIFACT: {req_file}")
            req_obj = json.loads(req_file.read_text(encoding="utf-8"))
            no_hash = {k: v for k, v in req_obj.items() if k != "canonical_request_sha256"}
            if _sha256_json(no_hash) != req_entry["canonical_request_sha256"]:
                raise ValueError(f"REQUEST_HASH_MISMATCH: {req_id}")
            if req_obj["prompt_sha256"] != req_entry["prompt_sha256"]:
                raise ValueError(f"PROMPT_HASH_MISMATCH: {req_id}")
            if req_obj["input_fingerprint"] != req_entry["input_fingerprint"]:
                raise ValueError(f"INPUT_FINGERPRINT_MISMATCH: {req_id}")

            # Verify frozen context identity BEFORE dispatching
            resolver.resolve_and_verify(req_obj)

            # 1. DISPATCH_RESERVED (fsynced before provider invocation)
            eff_budget = resolved_budgets[req_id]
            prev_attempts += 1
            dispatched_now += 1
            reserved_ids.add(req_id)
            wal_res = {
                "event_type": "DISPATCH_RESERVED",
                "campaign_id": campaign_id,
                "campaign_manifest_sha256": actual_sha,
                "authorization_fingerprint": auth_fp,
                "planned_request_id": req_id,
                "effective_max_completion_tokens": eff_budget,
                "canonical_request_sha256": req_obj["canonical_request_sha256"],
                "attempt_index": prev_attempts,
                "timestamp_utc": _utc_now_iso(),
                "reservation_status": "RESERVED",
                "mode": "live",
            }
            _append_wal_record(ledger_path, wal_res)

            raw_captured_written = False

            def _persist_raw_capture(cap: Dict[str, Any]) -> None:
                nonlocal raw_captured_written
                if raw_captured_written:
                    return
                cap_rec = {
                    "event_type": "RAW_RESPONSE_CAPTURED",
                    "campaign_id": campaign_id,
                    "campaign_manifest_sha256": actual_sha,
                    "authorization_fingerprint": auth_fp,
                    "planned_request_id": req_id,
                    "canonical_request_sha256": req_obj["canonical_request_sha256"],
                    "mode": "live",
                    "raw_capture": cap,
                    "timestamp_utc": _utc_now_iso(),
                }
                _append_wal_record(ledger_path, cap_rec)
                raw_captured_written = True

            # 2. Single provider invocation (strictly normalized, zero TypeError retry fallback)
            try:
                req_dispatch_obj = {**req_obj, "effective_max_completion_tokens": eff_budget}
                resp = normalized_dispatch_fn(req_dispatch_obj, _persist_raw_capture)
                if not raw_captured_written and (resp.get("raw_capture") is not None or resp.get("raw_content") is not None):
                    _persist_raw_capture(
                        resp.get("raw_capture")
                        or {"capture_scope": "ADAPTER_RETURNED_CONTENT", "raw_content": resp.get("raw_content")}
                    )

                # 3. Offline parsing + A5.5 integrated verification + Sigma compilation
                raw_content = resp.get("raw_content")
                if raw_content is None and isinstance(resp.get("raw_capture"), dict):
                    raw_content = resp["raw_capture"].get("raw_content")
                offline_res = reprocess_captured_provider_response(req_obj, raw_content, resolver)

                telem_dict = resp.get("provider_telemetry") if isinstance(resp.get("provider_telemetry"), dict) else {}
                observed_external_dispatches += int(telem_dict.get("actual_external_dispatch_count") or 0)
                consec_failures = 0
                final_rec = {
                    "event_type": "FINAL_OUTCOME",
                    "campaign_id": campaign_id,
                    "campaign_manifest_sha256": actual_sha,
                    "authorization_fingerprint": auth_fp,
                    "planned_request_id": req_id,
                    "case_id": req_obj["case_id"],
                    "arm": req_obj["arm"],
                    "effective_max_completion_tokens": eff_budget,
                    "effective_reasoning_effort": (manifest.get("provider_config") or {}).get("reasoning_effort"),
                    "mode": "live",
                    "status": offline_res["status"],
                    "dispatched_to_llm": True,
                    "raw_provider_response": raw_content,
                    "raw_detection_spec_candidate": offline_res["raw_detection_spec_candidate"],
                    "verification_result": offline_res["verification_result"],
                    "verified_system_output": offline_res["verified_system_output"],
                    "compiler_invoked": offline_res["compiler_invoked"],
                    "replay_effectiveness": offline_res["replay_effectiveness"],
                    "effective_provider_config": resp.get("effective_provider_config") or FROZEN_EFFECTIVE_PROVIDER_CONFIG,
                    "provider_telemetry": telem_dict,
                    "usage": resp.get("usage"),
                    "finish_reason": resp.get("finish_reason"),
                    "latency_ms": resp.get("latency_ms"),
                    "canonical_request_sha256": req_obj["canonical_request_sha256"],
                    "timestamp_utc": _utc_now_iso(),
                }
                _append_wal_record(ledger_path, final_rec)
                records_written.append(final_rec)
                (output_dir / f"{req_id}_result.json").write_text(json.dumps(final_rec, indent=2, default=str), encoding="utf-8")
            except Exception as exc:
                consec_failures += 1
                err_cls = _classify_exception(exc)
                telem_dict = exc.telemetry.model_dump(mode="json") if hasattr(getattr(exc, "telemetry", None), "model_dump") else {}
                observed_external_dispatches += int(telem_dict.get("actual_external_dispatch_count") or 0)
                err_rec = {
                    "event_type": "PROVIDER_FAILURE",
                    "campaign_id": campaign_id,
                    "campaign_manifest_sha256": actual_sha,
                    "authorization_fingerprint": auth_fp,
                    "planned_request_id": req_id,
                    "case_id": req_obj["case_id"],
                    "arm": req_obj["arm"],
                    "effective_max_completion_tokens": eff_budget,
                    "effective_reasoning_effort": (manifest.get("provider_config") or {}).get("reasoning_effort"),
                    "mode": "live",
                    "status": err_cls,
                    "error_type": exc.__class__.__name__,
                    "error_message": str(exc),
                    "dispatched_to_llm": True,
                    "provider_telemetry": telem_dict,
                    "canonical_request_sha256": req_obj["canonical_request_sha256"],
                    "timestamp_utc": _utc_now_iso(),
                }
                _append_wal_record(ledger_path, err_rec)
                records_written.append(err_rec)
                if consec_failures >= 3 or err_cls in ("PROVIDER_AUTH_ERROR", "RATE_LIMIT"):
                    if err_cls == "PROVIDER_AUTH_ERROR":
                        stop_condition = "PROVIDER_AUTH_ERROR"
                    elif err_cls == "RATE_LIMIT":
                        stop_condition = "QUOTA_EXHAUSTED"
                    else:
                        stop_condition = "CONSECUTIVE_TRANSPORT_FAILURES"
                    _append_wal_record(
                        ledger_path,
                        {
                            "event_type": "CAMPAIGN_STOP_CONDITION",
                            "campaign_id": campaign_id,
                            "campaign_manifest_sha256": actual_sha,
                            "stop_reason": stop_condition,
                            "timestamp_utc": _utc_now_iso(),
                        },
                    )
                    break
    finally:
        if lock_path.exists():
            lock_path.unlink()

    summary = {
        "campaign_id": campaign_id,
        "campaign_manifest_sha256": actual_sha,
        "manifest_file_bytes_sha256": manifest_file_bytes_sha256,
        "mode": mode,
        "total_authorized_cap": total_cap,
        "previously_reserved_attempts": len(reserved_ids) - dispatched_now,
        "dispatched_this_session": dispatched_now,
        "total_reserved_attempts": len(reserved_ids),
        "observed_external_dispatches": observed_external_dispatches,
        "remaining_authorized_budget": max(0, int(manifest.get("max_authorized_dispatches") or 32) - len(reserved_ids)),
        "uncertain_interrupted_skipped": uncertain_skipped,
        "stop_condition": stop_condition,
        "records_written_this_session": len(records_written),
        "ledger_path": str(ledger_path),
        "output_dir": str(output_dir),
        "lock_acquired_before_ledger_read": lock_acquired_before_ledger_read,
    }
    (output_dir / "campaign_run_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="WP03 Bounded Paired Campaign Runner (Dry-Run Default)")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json"),
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/artifacts/dry_run"),
    )
    parser.add_argument("--mode", choices=["dry-run", "live"], default="dry-run")
    parser.add_argument("--authorize-live", action="store_true")
    parser.add_argument("--authorization-manifest-sha256", type=str, default=None)
    parser.add_argument("--human-approval-file", type=Path, default=None)
    parser.add_argument("--authorization-file", type=Path, default=None)
    parser.add_argument("--session-max-dispatches", type=int, default=None)
    args = parser.parse_args()

    human_rec = json.loads(args.human_approval_file.read_text(encoding="utf-8")) if args.human_approval_file else None
    auth_rec = json.loads(args.authorization_file.read_text(encoding="utf-8")) if args.authorization_file else None
    res = run_campaign(
        args.manifest,
        args.out_dir,
        mode=args.mode,
        authorize_live=args.authorize_live,
        expected_manifest_sha256=args.authorization_manifest_sha256,
        human_approval_record=human_rec,
        authorization_record=auth_rec,
        session_max_dispatches=args.session_max_dispatches,
    )
    print("WP03_CAMPAIGN_RUNNER_OK", json.dumps(res))


if __name__ == "__main__":
    main()
