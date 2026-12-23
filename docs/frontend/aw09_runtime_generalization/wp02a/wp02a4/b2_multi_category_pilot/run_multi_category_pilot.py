"""AW09-WP02A.4-B2 — Multi-Category Live Integration Pilot Runner (Final Safety Gate).

Modes:
- --preflight-only (default):
  Requires no real API key, blocks external network dispatch, never reads .env.
  Verifies 911/911 protected artifacts, 10/10 historical live evidence files,
  7-case manifest + budget caps, locked configuration, and verifies observed canonical
  request fingerprints match REQUEST_FINGERPRINT_MANIFEST.json without overwriting it.
- --prepare-fingerprints:
  Explicitly regenerates REQUEST_FINGERPRINT_MANIFEST.json offline (never run during ordinary preflight).
- --execute-live:
  Human-only interactive execution after explicit reviewer authorization.
  Enforces atomic pre-dispatch global (6) + per-case (1 positive / 0 N01) CompositePilotBudgetGuard,
  fail-closed fingerprint & configuration gate, fatal abort policy, and incremental persistence.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[6]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

OUT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = OUT_DIR / "CURRENT_RUNTIME_CONFIGURATION.json"
CASE_MANIFEST_PATH = OUT_DIR / "PILOT_CASE_MANIFEST.json"
FINGERPRINT_MANIFEST_PATH = OUT_DIR / "REQUEST_FINGERPRINT_MANIFEST.json"
V3_DB_PATH = Path(
    r"C:\Users\Legion\AppData\Local\Temp\wp02a4_b2_strict_schema_v3_live_stage\run_20261204T061101Z_5223f1b3\pilot_app.db"
)
R2_RUNNER_PATH = (
    REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py"
)
HIST10_MANIFEST_PATH = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_strict_schema_v3_live_review/HISTORICAL_EVIDENCE_INTEGRITY_MANIFEST.json"
)

EXPECTED_SLOTS = ("P01", "P02", "P03", "P04", "P05", "P06", "N01")
EXPECTED_POSITIVE_SLOTS = ("P01", "P02", "P03", "P04", "P05", "P06")
APPROVED_GROQ_ENDPOINT = "https://api.groq.com/openai/v1"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

FATAL_ABORT_CLASSIFICATIONS = {
    "INTEGRITY_MISMATCH",
    "FINGERPRINT_MISMATCH",
    "UNAUTHORIZED_ENDPOINT",
    "PROVIDER_CONFIGURATION_REJECTION",
    "CREDENTIAL_EXPOSURE",
    "BUDGET_VIOLATION",
    "MODEL_IDENTITY_MISMATCH",
    "MISSING_OR_INVALID_PROVENANCE",
    "OFFLINE_ISOLATION_VIOLATION",
    "MANIFEST_VALIDATION_FAILED",
}


class _PreflightStop(RuntimeError):
    pass


class PilotFatalAbortError(RuntimeError):
    """Raised when a pilot-wide fatal condition requires immediate abort and SKIPPED_AFTER_ABORT."""

    def __init__(self, classification: str, message: str) -> None:
        self.classification = classification
        super().__init__(f"{classification}: {message}")


class CompositePilotBudgetGuard:
    """Atomic pre-dispatch guard enforcing BOTH global (6) and per-case (1 / 0) SharedPilotBudgetGuards."""

    def __init__(self, *, global_guard: Any, case_guard: Any) -> None:
        self.global_guard = global_guard
        self.case_guard = case_guard
        self._lock = threading.Lock()
        self.last_budget_error: Optional[str] = None
        self.max_dispatches = min(global_guard.max_dispatches, case_guard.max_dispatches)
        self.max_primary = min(global_guard.max_primary, case_guard.max_primary)
        self.max_repair = min(global_guard.max_repair, case_guard.max_repair)
        self.max_retry = min(global_guard.max_retry, case_guard.max_retry)

    @property
    def used_dispatches(self) -> int:
        return self.case_guard.used_dispatches

    @property
    def remaining_dispatches(self) -> int:
        return min(self.global_guard.remaining_dispatches, self.case_guard.remaining_dispatches)

    @property
    def breakdown(self) -> Dict[str, int]:
        return self.case_guard.breakdown

    @property
    def reservation_records(self) -> List[Dict[str, Any]]:
        return self.case_guard.reservation_records

    @property
    def actual_dispatch_records(self) -> List[Dict[str, Any]]:
        return self.case_guard.actual_dispatch_records

    def check_available(self, *, purpose: str = "SPEC_DRAFT", attempt_number: int = 1) -> None:
        with self._lock:
            try:
                self.global_guard.check_available(purpose=purpose, attempt_number=attempt_number)
                self.case_guard.check_available(purpose=purpose, attempt_number=attempt_number)
            except Exception as exc:
                self.last_budget_error = f"{getattr(exc, 'error_code', 'BUDGET_EXCEEDED')}:{exc}"
                raise

    def reserve_dispatch(
        self,
        *,
        invocation_id: str,
        purpose: str = "SPEC_DRAFT",
        attempt_number: int = 1,
        actual_transport: bool = True,
        request_url: Optional[str] = None,
    ) -> int:
        """Atomically verify BOTH guards before reserving either (prevents partial or double reservation)."""
        with self._lock:
            try:
                self.global_guard.check_available(purpose=purpose, attempt_number=attempt_number)
                self.case_guard.check_available(purpose=purpose, attempt_number=attempt_number)
                self.case_guard.reserve_dispatch(
                    invocation_id=invocation_id,
                    purpose=purpose,
                    attempt_number=attempt_number,
                    actual_transport=actual_transport,
                    request_url=request_url,
                )
                return self.global_guard.reserve_dispatch(
                    invocation_id=invocation_id,
                    purpose=purpose,
                    attempt_number=attempt_number,
                    actual_transport=actual_transport,
                    request_url=request_url,
                )
            except Exception as exc:
                self.last_budget_error = f"{getattr(exc, 'error_code', 'BUDGET_EXCEEDED')}:{exc}"
                raise


def _load_r2_helpers():
    spec = importlib.util.spec_from_file_location("run_wp02a4_b2_pilot_r2", R2_RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _verify_ten_historical_files() -> Dict[str, Any]:
    if not HIST10_MANIFEST_PATH.exists():
        return {"ok": False, "matched": 0, "total": 0, "mismatches": ["missing_hist10_manifest"]}
    manifest = json.loads(HIST10_MANIFEST_PATH.read_text(encoding="utf-8"))
    matched = 0
    total = 0
    mismatches: List[str] = []
    for group, entries in (manifest.get("preserved_live_evidence_sets") or {}).items():
        for fname, info in entries.items():
            total += 1
            p = Path(info["path"])
            if not p.exists():
                mismatches.append(f"{group}/{fname}:missing")
                continue
            raw = p.read_bytes()
            if len(raw) != info["bytes"] or hashlib.sha256(raw).hexdigest() != info["sha256"]:
                mismatches.append(f"{group}/{fname}:hash_or_size_mismatch")
            else:
                matched += 1
    return {"ok": (total == 10 and matched == 10 and not mismatches), "matched": matched, "total": total, "mismatches": mismatches}


def _validate_locked_configuration(cfg: Dict[str, Any]) -> None:
    required = {
        "configuration_namespace": "groq_condition_aligned_pilot_v1",
        "provider": "groq",
        "model": "openai/gpt-oss-20b",
        "endpoint": APPROVED_GROQ_ENDPOINT,
        "structured_output_mode": "json_schema",
        "strict_json_schema": True,
        "schema_normalization_version": "groq_strict_schema_v2",
        "max_completion_tokens": 8192,
        "timeout_seconds": 45.0,
        "prompt_version": "condition_aligned_v1",
        "condition_contract_version": "aligned_v1",
        "external_execution_policy": "external_strict",
        "provider_fallback_enabled": False,
        "automatic_retry_enabled": False,
        "max_retries": 0,
        "llm_repair_enabled": False,
        "deterministic_revision_policy": "R1_SINGLE_REVISION",
    }
    for k, expected in required.items():
        if cfg.get(k) != expected:
            raise PilotFatalAbortError("PROVIDER_CONFIGURATION_REJECTION", f"Config '{k}'={cfg.get(k)!r} != {expected!r}")
    bc = cfg.get("budget_contract") or {}
    if (
        bc.get("max_external_dispatches") != 6
        or bc.get("max_primary_calls") != 6
        or bc.get("max_external_calls_per_positive_case") != 1
        or bc.get("max_llm_repair_calls") != 0
        or bc.get("max_retries") != 0
        or bc.get("max_fallback_calls") != 0
        or bc.get("n01_external_calls") != 0
    ):
        raise PilotFatalAbortError("BUDGET_VIOLATION", f"Invalid budget_contract in config: {bc}")


def _validate_case_manifest(case_manifest: Dict[str, Any]) -> None:
    cases = case_manifest.get("cases") or []
    slots = [c.get("slot") for c in cases]
    if tuple(slots) != EXPECTED_SLOTS or len(set(slots)) != 7:
        raise PilotFatalAbortError("MANIFEST_VALIDATION_FAILED", f"Expected exact 7 unique slots {EXPECTED_SLOTS}, got {slots}")
    for c in cases:
        slot = c["slot"]
        max_d = int(c.get("max_external_dispatches", -1))
        if slot == "N01" and max_d != 0:
            raise PilotFatalAbortError("BUDGET_VIOLATION", f"N01 max_external_dispatches must be 0, got {max_d}")
        if slot != "N01" and max_d != 1:
            raise PilotFatalAbortError("BUDGET_VIOLATION", f"{slot} max_external_dispatches must be 1, got {max_d}")


def _validate_fingerprint_manifest(
    fp_doc: Dict[str, Any],
    case_manifest: Dict[str, Any],
    cfg: Dict[str, Any],
) -> Dict[str, Dict[str, Any]]:
    fps = fp_doc.get("fingerprints")
    if not isinstance(fps, dict):
        raise PilotFatalAbortError("FINGERPRINT_MISMATCH", "REQUEST_FINGERPRINT_MANIFEST.json missing 'fingerprints' object.")
    if tuple(sorted(fps.keys())) != tuple(sorted(EXPECTED_POSITIVE_SLOTS)):
        raise PilotFatalAbortError("FINGERPRINT_MISMATCH", f"Fingerprint manifest slots {sorted(fps.keys())} != {sorted(EXPECTED_POSITIVE_SLOTS)}")
    if "N01" in fps:
        raise PilotFatalAbortError("FINGERPRINT_MISMATCH", "N01 must not have a locked dispatch fingerprint.")

    case_by_slot = {c["slot"]: c for c in case_manifest["cases"]}
    for slot in EXPECTED_POSITIVE_SLOTS:
        entry = fps.get(slot) or {}
        fp = entry.get("canonical_request_fingerprint_sha256")
        if not isinstance(fp, str) or not SHA256_HEX_RE.match(fp):
            raise PilotFatalAbortError("FINGERPRINT_MISMATCH", f"Slot {slot} has missing or malformed fingerprint: {fp!r}")
        if entry.get("source_ticket_id") != case_by_slot[slot]["source_ticket_id"]:
            raise PilotFatalAbortError("FINGERPRINT_MISMATCH", f"Slot {slot} ticket_id mismatch in fingerprint manifest.")
        if entry.get("expected_category") != case_by_slot[slot]["expected_category"]:
            raise PilotFatalAbortError("FINGERPRINT_MISMATCH", f"Slot {slot} category mismatch in fingerprint manifest.")
        if (
            entry.get("prompt_version") != cfg["prompt_version"]
            or entry.get("schema_normalization_version") != cfg["schema_normalization_version"]
            or entry.get("max_completion_tokens") != cfg["max_completion_tokens"]
        ):
            raise PilotFatalAbortError("PROVIDER_CONFIGURATION_REJECTION", f"Slot {slot} config version mismatch in fingerprint manifest.")
    return fps


def _load_p01_source_ticket() -> Dict[str, str]:
    conn = sqlite3.connect(f"file:///{V3_DB_PATH.as_posix()}?mode=ro", uri=True)
    row = conn.execute(
        "SELECT ticket_id, title, raw_content, raw_hash FROM security_tickets WHERE ticket_id=?",
        ("TICKET-LIVE-E2E-005",),
    ).fetchone()
    conn.close()
    if row is None:
        raise RuntimeError("P01 source ticket TICKET-LIVE-E2E-005 missing from V3 historical DB.")
    return {"ticket_id": row[0], "title": row[1], "raw_content": row[2], "raw_hash": row[3]}


def _seed_case_ticket(db: Any, case: Dict[str, Any]) -> Any:
    from backend.persistence.models import SecurityTicketRecord
    from backend.tickets.ticket_ingestion_service import TicketIngestionService
    from backend.tickets.ticket_models import RawSecurityTicketInput

    tid = case["source_ticket_id"]
    existing = db.query(SecurityTicketRecord).filter_by(ticket_id=tid).first()
    if existing is not None:
        return existing

    if case["source_type"] == "historical_v3_db_read_only":
        src = _load_p01_source_ticket()
        title, raw_text = src["title"], src["raw_content"]
        if case.get("expected_raw_hash") and src["raw_hash"] != case["expected_raw_hash"]:
            raise PilotFatalAbortError("INTEGRITY_MISMATCH", f"P01 raw_hash mismatch: {src['raw_hash']} != {case['expected_raw_hash']}")
    else:
        title = case["raw_title"]
        raw_text = case["raw_content"]

    norm_tk = TicketIngestionService().ingest(
        RawSecurityTicketInput(source="pilot_harness", raw_text=raw_text, page_title=title)
    )
    q_dict = norm_tk.quality.model_dump(mode="json") if getattr(norm_tk, "quality", None) else {}
    q_decision = str(q_dict.get("decision") or q_dict.get("status") or "").upper()
    raw_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    rec = SecurityTicketRecord(
        id=f"tk-{case['slot'].lower()}-{tid.lower()}",
        ticket_id=tid,
        title=title,
        severity="high",
        status="REJECTED" if q_decision == "REJECT" else "INGESTED",
        raw_content=raw_text,
        raw_hash=raw_hash,
        observables=[o.model_dump(mode="json") for o in (getattr(norm_tk, "observables", None) or [])],
        quality_gate_result=q_dict,
    )
    db.add(rec)
    db.commit()
    return rec


@contextmanager
def _offline_network_guard(*, enabled: bool):
    if not enabled:
        yield
        return
    import httpx

    orig_handle = httpx.HTTPTransport.handle_request

    def _blocked_handle(self, request):  # type: ignore[no-untyped-def]
        raise PilotFatalAbortError(
            "OFFLINE_ISOLATION_VIOLATION",
            f"Real httpx.HTTPTransport blocked in offline mode: {request.url}",
        )

    httpx.HTTPTransport.handle_request = _blocked_handle  # type: ignore[method-assign]
    try:
        yield
    finally:
        httpx.HTTPTransport.handle_request = orig_handle  # type: ignore[method-assign]


@contextmanager
def _fingerprint_gate(
    *,
    stop_before_dispatch: bool = False,
    expected_fp: Optional[str] = None,
    require_expected_fp: bool = False,
    capture: Optional[Dict[str, Any]] = None,
):
    import backend.detection_spec.groq_provider as gp_mod

    orig_fp = gp_mod.compute_request_fingerprint

    def _wrapped(*args: Any, **kwargs: Any) -> str:
        fp = orig_fp(*args, **kwargs)
        if capture is not None:
            capture["observed_fingerprint"] = fp
            up = kwargs.get("user_prompt") or ""
            if "<UNTRUSTED_SECURITY_DATA>" in up:
                s = up.index("<UNTRUSTED_SECURITY_DATA>") + len("<UNTRUSTED_SECURITY_DATA>")
                e = up.index("</UNTRUSTED_SECURITY_DATA>")
                ctx_j = json.loads(up[s:e].strip())
                capture["detection_context"] = ctx_j.get("detection_context") or {}
                capture["evidence_bundle_summary"] = ctx_j.get("evidence_bundle_summary") or {}
                capture["evidence_items_count"] = len(ctx_j.get("evidence_items") or [])
        if stop_before_dispatch:
            raise _PreflightStop("STOP_BEFORE_SDK_DISPATCH")
        if require_expected_fp and (not expected_fp or not SHA256_HEX_RE.match(expected_fp)):
            err = PilotFatalAbortError("FINGERPRINT_MISMATCH", f"Missing or invalid expected_fp: {expected_fp!r}")
            if capture is not None:
                capture["fatal_abort"] = err
            raise err
        if expected_fp is not None and fp != expected_fp:
            err = PilotFatalAbortError("FINGERPRINT_MISMATCH", f"expected={expected_fp}, observed={fp}")
            if capture is not None:
                capture["fatal_abort"] = err
            raise err
        return fp

    gp_mod.compute_request_fingerprint = _wrapped
    try:
        yield
    finally:
        gp_mod.compute_request_fingerprint = orig_fp


def run_offline_preflight(
    *,
    staging_root: Optional[Path] = None,
    write_outputs: bool = True,
    prepare_fingerprints: bool = False,
    fingerprint_manifest_path: Optional[Path] = None,
) -> Dict[str, Any]:
    r2 = _load_r2_helpers()
    pre_pm = r2._verify_protected_manifest()
    pre_hist = _verify_ten_historical_files()
    if not pre_pm["ok"] or not pre_hist["ok"]:
        raise PilotFatalAbortError("INTEGRITY_MISMATCH", "Pre-execution protected or historical integrity check failed.")

    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    case_manifest = json.loads(CASE_MANIFEST_PATH.read_text(encoding="utf-8"))
    _validate_locked_configuration(cfg)
    _validate_case_manifest(case_manifest)

    fp_path = fingerprint_manifest_path or FINGERPRINT_MANIFEST_PATH
    locked_fps: Optional[Dict[str, Dict[str, Any]]] = None
    if not prepare_fingerprints:
        if not fp_path.exists():
            raise PilotFatalAbortError("FINGERPRINT_MISMATCH", f"Missing fingerprint manifest: {fp_path}")
        locked_fps = _validate_fingerprint_manifest(json.loads(fp_path.read_text(encoding="utf-8")), case_manifest, cfg)

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.seed.authoritative_seed_loader import AuthoritativeSeedLoader
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
    from backend.detection_spec.groq_provider import (
        GroqProvider,
        PilotExecutionContext,
        SharedPilotBudgetGuard,
    )
    from backend.detection_spec.prompt_builder import resolve_prompt_version
    from backend.persistence.database import Base
    from backend.persistence.models import EvidenceSnapshotRecord, GenerationRunRecord, GenerationStepRecord

    stage_dir = staging_root or Path(tempfile.mkdtemp(prefix="wp02a4_b2_mc_preflight_"))
    stage_dir.mkdir(parents=True, exist_ok=True)
    db_path = stage_dir / "preflight_staging.db"
    eng = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    db = sessionmaker(bind=eng)()

    case_grounding: List[Dict[str, Any]] = []
    observed_fps: Dict[str, Any] = {}
    global_guard = SharedPilotBudgetGuard(max_dispatches=6, max_primary=6, max_repair=0, max_retry=0)

    try:
        with _offline_network_guard(enabled=True):
            AuthoritativeSeedLoader(db).seed_all()
            ResearchRuntimeFactory.reset_cache()
            rt = ResearchRuntimeFactory.get_research_runtime(REPO_ROOT)

            resolved_prompt_v = resolve_prompt_version(cfg["prompt_version"])
            default_validator = DetectionSpecValidator()
            if default_validator.condition_contract_version != cfg["condition_contract_version"]:
                raise PilotFatalAbortError("PROVIDER_CONFIGURATION_REJECTION", "Validator default condition_contract_version mismatch!")

            for case in case_manifest["cases"]:
                slot = case["slot"]
                rec = _seed_case_ticket(db, case)
                case_guard = SharedPilotBudgetGuard(
                    max_dispatches=1,
                    max_primary=int(case["max_external_dispatches"]),
                    max_repair=0,
                    max_retry=0,
                )
                comp_guard = CompositePilotBudgetGuard(global_guard=global_guard, case_guard=case_guard)
                case_ctx = PilotExecutionContext(pilot_id=f"mc_preflight_{slot}", budget_guard=comp_guard)
                prov = GroqProvider(
                    model=cfg["model"],
                    api_key="gsk_offline_preflight_dummy_key_0000",
                    live_enabled=True,
                    base_url=cfg["endpoint"],
                    structured_output_mode=cfg["structured_output_mode"],
                    strict_json_schema=bool(cfg["strict_json_schema"]),
                    structured_output_mode_version=cfg["schema_normalization_version"],
                    max_completion_tokens=int(cfg["max_completion_tokens"]),
                    timeout=float(cfg["timeout_seconds"]),
                    max_retries=0,
                    prompt_version=resolved_prompt_v,
                    pilot_context=case_ctx,
                    pilot_mode=True,
                )
                if prov.max_retries != 0:
                    raise PilotFatalAbortError("PROVIDER_CONFIGURATION_REJECTION", f"Provider max_retries={prov.max_retries} != 0")

                svc = GenerationWorkflowService(
                    session=db,
                    retriever=rt.retriever,
                    graph_service=rt.graph_service,
                    grounding_adapter=rt.grounding_adapter,
                    llm_provider=prov,
                    revision_policy=cfg["deterministic_revision_policy"],
                    enable_single_turn_llm_repair=False,
                )
                cap: Dict[str, Any] = {}
                with _fingerprint_gate(stop_before_dispatch=True, capture=cap):
                    dto, _ = svc.run_generation(rec.id, mode="LIVE_GENERATION", logical_rule_id=f"LR-PREFLIGHT-{slot}")

                run_id = getattr(dto, "generation_run_id", None) or getattr(dto, "id", None)
                if run_id is None:
                    runs = db.query(GenerationRunRecord).filter_by(ticket_id=rec.id).all()
                    run_id = runs[-1].id if runs else None
                run_rec = db.query(GenerationRunRecord).filter_by(id=run_id).first() if run_id else None
                snap_rec = db.query(EvidenceSnapshotRecord).filter_by(generation_run_id=run_id).first() if run_id else None
                steps = {}
                if run_id:
                    for st in db.query(GenerationStepRecord).filter_by(generation_run_id=run_id).all():
                        steps[st.stage_name] = st.step_metadata if isinstance(st.step_metadata, dict) else json.loads(st.step_metadata or "{}")

                dc = cap.get("detection_context") or {}
                ebs = cap.get("evidence_bundle_summary") or {}
                obs_bundle_id = (snap_rec.bundle_id if snap_rec else None) or ebs.get("bundle_id")
                obs_fp = cap.get("observed_fingerprint")
                is_negative = slot == "N01"
                n01_blocker_detail = json.dumps(
                    {
                        "error_code": getattr(dto, "error_code", None),
                        "run_error_message": getattr(run_rec, "error_message", None) if run_rec else None,
                        "steps": steps,
                    },
                    default=str,
                )

                if is_negative:
                    grounding_ok = (
                        dto.error_code == "APPLICATION_INTEGRATION_BLOCKER"
                        and obs_fp is None
                        and case_guard.used_dispatches == 0
                        and len(case_guard.reservation_records) == 0
                        and ("grounding" in n01_blocker_detail.lower() or "insufficient" in n01_blocker_detail.lower() or "evidence" in n01_blocker_detail.lower())
                    )
                else:
                    req_cats = dc.get("required_log_sources") or []
                    grounding_ok = (
                        obs_fp is not None
                        and case["expected_category"] in req_cats
                        and bool(dc.get("required_fields"))
                        and bool(obs_bundle_id)
                    )
                    if locked_fps is not None:
                        exp_fp = locked_fps[slot]["canonical_request_fingerprint_sha256"]
                        if obs_fp != exp_fp:
                            raise PilotFatalAbortError("FINGERPRINT_MISMATCH", f"Preflight slot {slot} fingerprint mismatch: expected={exp_fp}, observed={obs_fp}")

                case_grounding.append(
                    {
                        "slot": slot,
                        "source_ticket_id": case["source_ticket_id"],
                        "ticket_uuid": rec.id,
                        "raw_hash": rec.raw_hash,
                        "provenance": case["provenance"],
                        "expected_category": case["expected_category"],
                        "observed_required_log_sources": dc.get("required_log_sources"),
                        "observed_eligible_fields": dc.get("required_fields"),
                        "evidence_bundle_id": obs_bundle_id,
                        "evidence_items_count": cap.get("evidence_items_count", 0),
                        "grounding_outcome": "BLOCKED_INSUFFICIENT_GROUNDING" if is_negative and grounding_ok else ("GROUNDED_ELIGIBLE" if grounding_ok else "GROUNDING_CHECK_FAILED"),
                        "blocker_detail": n01_blocker_detail if is_negative else None,
                        "grounding_matches_expectation": grounding_ok,
                        "revision_eligibility": case["revision_eligibility"],
                        "canonical_request_fingerprint_sha256": obs_fp,
                        "fingerprint_verified_against_manifest": (locked_fps is not None and not is_negative and obs_fp == locked_fps[slot]["canonical_request_fingerprint_sha256"]),
                        "per_case_reservations": len(case_guard.reservation_records),
                        "per_case_dispatches": case_guard.used_dispatches,
                    }
                )
                if not is_negative and obs_fp:
                    observed_fps[slot] = {
                        "source_ticket_id": case["source_ticket_id"],
                        "expected_category": case["expected_category"],
                        "canonical_request_fingerprint_sha256": obs_fp,
                        "prompt_version": resolved_prompt_v,
                        "schema_normalization_version": cfg["schema_normalization_version"],
                        "max_completion_tokens": cfg["max_completion_tokens"],
                    }
    finally:
        db.close()
        eng.dispose()

    post_pm = r2._verify_protected_manifest()
    post_hist = _verify_ten_historical_files()
    all_grounding_ok = all(c["grounding_matches_expectation"] for c in case_grounding)

    preflight_res = {
        "work_package": "AW09-WP02A.4-B2",
        "mode": "PREPARE_FINGERPRINTS" if prepare_fingerprints else "OFFLINE_PREFLIGHT_VERIFY",
        "configuration_namespace": cfg["configuration_namespace"],
        "configured_readiness": bool(pre_pm["ok"] and post_pm["ok"] and pre_hist["ok"] and post_hist["ok"] and all_grounding_ok and len(observed_fps) == 6),
        "verified_external_execution": False,
        "external_llm_calls": 0,
        "credential_access": 0,
        "env_accessed": False,
        "allow_live_groq_network": False,
        "historical_and_production_db_writes": 0,
        "staging_db_path": str(db_path),
        "scientific_cohort_eligible": False,
        "evidence_scope": "MULTI_CATEGORY_INTEGRATION_DIAGNOSTIC_ONLY",
        "global_budget_reservations": len(global_guard.reservation_records),
        "global_budget_dispatches": global_guard.used_dispatches,
        "recorded_versions": {
            "prompt_version": cfg["prompt_version"],
            "condition_contract_version": cfg["condition_contract_version"],
            "schema_normalization_version": cfg["schema_normalization_version"],
        },
        "protected_artifacts": post_pm,
        "historical_evidence": post_hist,
        "case_count": len(case_grounding),
        "fingerprints_verified_count": sum(1 for c in case_grounding if c["fingerprint_verified_against_manifest"]) if not prepare_fingerprints else 0,
        "fingerprints_locked_count": len(observed_fps),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }

    if write_outputs:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        (OUT_DIR / "CASE_GROUNDING_PREFLIGHT.json").write_text(json.dumps({"cases": case_grounding}, indent=2), encoding="utf-8")
        if prepare_fingerprints:
            fp_path.write_text(json.dumps({"fingerprints": observed_fps}, indent=2), encoding="utf-8")
        (OUT_DIR / "OFFLINE_PREFLIGHT_RESULT.json").write_text(json.dumps(preflight_res, indent=2), encoding="utf-8")

    return {"preflight": preflight_res, "cases": case_grounding, "fingerprints": observed_fps}


def _persist_incremental(out_path: Optional[Path], payload: Dict[str, Any]) -> None:
    if out_path is None:
        return
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_p = out_path.with_suffix(".tmp")
    tmp_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp_p.replace(out_path)


def run_multi_category_pilot(
    *,
    staging_root: Optional[Path] = None,
    out_path: Optional[Path] = None,
    provider_factory: Optional[Callable[[Any, Dict[str, Any]], Any]] = None,
    allow_live_groq_network: bool = False,
    require_locked_fingerprints: bool = True,
    fingerprint_manifest_path: Optional[Path] = None,
    config_override: Optional[Dict[str, Any]] = None,
    global_max_dispatches: int = 6,
) -> Dict[str, Any]:
    r2 = _load_r2_helpers()
    pre_pm = r2._verify_protected_manifest()
    pre_hist = _verify_ten_historical_files()
    if not pre_pm["ok"] or not pre_hist["ok"]:
        raise PilotFatalAbortError("INTEGRITY_MISMATCH", "Pre-execution integrity verification failed.")

    if not allow_live_groq_network and provider_factory is None:
        raise PilotFatalAbortError(
            "OFFLINE_ISOLATION_VIOLATION",
            "Offline execution requires provider_factory (cannot instantiate unrestricted live provider when allow_live_groq_network=False).",
        )

    if allow_live_groq_network:
        if not require_locked_fingerprints or fingerprint_manifest_path is not None:
            raise PilotFatalAbortError("FINGERPRINT_MISMATCH", "Live execution cannot bypass or override the locked fingerprint manifest.")
        if config_override is not None:
            raise PilotFatalAbortError("PROVIDER_CONFIGURATION_REJECTION", "Live execution cannot override locked configuration.")
        if int(global_max_dispatches) < 1 or int(global_max_dispatches) > 6:
            raise PilotFatalAbortError("BUDGET_VIOLATION", f"Live global_max_dispatches must be in 1..6, got {global_max_dispatches}.")
        pre_live = run_offline_preflight(write_outputs=False, prepare_fingerprints=False)
        if not pre_live["preflight"]["configured_readiness"] or pre_live["preflight"]["fingerprints_verified_count"] != 6:
            raise PilotFatalAbortError("FINGERPRINT_MISMATCH", "Pre-live offline grounding and fingerprint verification failed.")

    cfg = dict(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))
    if config_override:
        cfg.update(config_override)
    case_manifest = json.loads(CASE_MANIFEST_PATH.read_text(encoding="utf-8"))
    _validate_locked_configuration(cfg)
    _validate_case_manifest(case_manifest)

    fp_path = fingerprint_manifest_path or FINGERPRINT_MANIFEST_PATH
    expected_fps: Dict[str, Dict[str, Any]] = {}
    if require_locked_fingerprints:
        if not fp_path.exists():
            raise PilotFatalAbortError("FINGERPRINT_MISMATCH", f"Missing fingerprint manifest: {fp_path}")
        expected_fps = _validate_fingerprint_manifest(json.loads(fp_path.read_text(encoding="utf-8")), case_manifest, cfg)

    if allow_live_groq_network:
        api_key = os.getenv("GROQ_API_KEY", "").strip()
        if not api_key:
            raise PilotFatalAbortError("CREDENTIAL_EXPOSURE", "GROQ_API_KEY missing from process environment.")
    else:
        api_key = "gsk_offline_mock_0000"

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.seed.authoritative_seed_loader import AuthoritativeSeedLoader
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    from backend.detection_spec.groq_provider import (
        GroqBudgetExceededError,
        GroqConfigurationError,
        GroqProvider,
        PilotExecutionContext,
        SharedPilotBudgetGuard,
    )
    from backend.persistence.database import Base
    from backend.persistence.models import (
        DetectionSpecificationRecord,
        DraftRevisionAttemptRecord,
        GenerationRunRecord,
        GenerationStepRecord,
        SigmaRuleRecord,
        ValidationRunRecord,
    )

    stage_dir = staging_root or Path(tempfile.mkdtemp(prefix=f"wp02a4_b2_mc_pilot_{uuid.uuid4().hex[:8]}_"))
    stage_dir.mkdir(parents=True, exist_ok=True)
    db_path = stage_dir / "pilot_staging.db"
    eng = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    db = sessionmaker(bind=eng)()

    global_guard = SharedPilotBudgetGuard(
        max_dispatches=int(global_max_dispatches),
        max_primary=int(global_max_dispatches),
        max_repair=0,
        max_retry=0,
    )
    case_results: List[Dict[str, Any]] = []
    aborted_reason: Optional[str] = None
    fatal_classification: Optional[str] = None
    interrupted = False
    current_in_flight_slot: Optional[str] = None

    def _build_payload() -> Dict[str, Any]:
        counts = {
            "completed": sum(1 for c in case_results if c.get("outcome_classification") == "COMPLETED_RULE_READY"),
            "rejected": sum(1 for c in case_results if str(c.get("outcome_classification", "")).startswith("REJECTED_")),
            "failed": sum(1 for c in case_results if str(c.get("outcome_classification", "")).startswith("FAILED_") or c.get("outcome_classification") == "FATAL_ABORTED"),
            "skipped": sum(1 for c in case_results if c.get("outcome_classification") == "SKIPPED_AFTER_ABORT"),
            "not_executed": sum(1 for c in case_results if c.get("outcome_classification") in ("BLOCKED_NEGATIVE_CONTROL", "NOT_EXECUTED_INTERRUPTED")),
        }
        return {
            "work_package": "AW09-WP02A.4-B2",
            "configuration_namespace": cfg["configuration_namespace"],
            "staging_db_path": str(db_path),
            "allow_live_groq_network": allow_live_groq_network,
            "scientific_cohort_eligible": False,
            "evidence_scope": "MULTI_CATEGORY_INTEGRATION_DIAGNOSTIC_ONLY",
            "aborted": aborted_reason is not None or interrupted,
            "fatal_abort_classification": fatal_classification,
            "abort_reason": aborted_reason,
            "interrupted": interrupted,
            "global_budget": {
                "max_dispatches": global_guard.max_dispatches,
                "reservations": len(global_guard.reservation_records),
                "actual_transport_dispatches": len(global_guard.actual_dispatch_records),
                "actual_dispatches": global_guard.used_dispatches,
                "breakdown": global_guard.breakdown,
            },
            "summary_counts": counts,
            "cases": case_results,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }

    try:
        with _offline_network_guard(enabled=(not allow_live_groq_network)):
            AuthoritativeSeedLoader(db).seed_all()
            ResearchRuntimeFactory.reset_cache()
            rt = ResearchRuntimeFactory.get_research_runtime(REPO_ROOT)

            all_cases = case_manifest["cases"]
            for idx, case in enumerate(all_cases):
                slot = case["slot"]
                if aborted_reason is not None:
                    case_results.append(
                        {
                            "slot": slot,
                            "source_ticket_id": case["source_ticket_id"],
                            "outcome_classification": "SKIPPED_AFTER_ABORT",
                            "abort_reason": aborted_reason,
                            "fatal_abort_classification": fatal_classification,
                            "rule_id": None,
                            "scientific_cohort_eligible": False,
                        }
                    )
                    _persist_incremental(out_path, _build_payload())
                    continue

                rec = _seed_case_ticket(db, case)
                case_guard = SharedPilotBudgetGuard(
                    max_dispatches=1,
                    max_primary=int(case["max_external_dispatches"]),
                    max_repair=0,
                    max_retry=0,
                )
                comp_guard = CompositePilotBudgetGuard(global_guard=global_guard, case_guard=case_guard)
                case_ctx = PilotExecutionContext(pilot_id=f"mc_case_{slot}", budget_guard=comp_guard)

                try:
                    prov = (
                        provider_factory(case_ctx, case)
                        if provider_factory is not None
                        else GroqProvider(
                            model=cfg["model"],
                            api_key=api_key,
                            live_enabled=True,
                            base_url=cfg["endpoint"],
                            structured_output_mode=cfg["structured_output_mode"],
                            strict_json_schema=bool(cfg["strict_json_schema"]),
                            structured_output_mode_version=cfg["schema_normalization_version"],
                            max_completion_tokens=int(cfg["max_completion_tokens"]),
                            timeout=float(cfg["timeout_seconds"]),
                            max_retries=0,
                            prompt_version=cfg["prompt_version"],
                            pilot_context=case_ctx,
                            pilot_mode=True,
                        )
                    )
                except GroqConfigurationError as cfg_err:
                    fatal_classification = "PROVIDER_CONFIGURATION_REJECTION"
                    aborted_reason = f"{cfg_err.error_code}:{type(cfg_err).__name__}"
                    case_results.append(
                        {
                            "slot": slot,
                            "source_ticket_id": case["source_ticket_id"],
                            "outcome_classification": "FATAL_ABORTED",
                            "fatal_abort_classification": fatal_classification,
                            "abort_reason": aborted_reason,
                            "rule_id": None,
                            "scientific_cohort_eligible": False,
                        }
                    )
                    _persist_incremental(out_path, _build_payload())
                    continue

                # Pre-dispatch provider config validation
                if getattr(prov, "max_retries", None) != 0:
                    fatal_classification = "PROVIDER_CONFIGURATION_REJECTION"
                    aborted_reason = f"max_retries={getattr(prov, 'max_retries', None)} != 0"
                elif str(getattr(prov, "base_url", "")).rstrip("/") != APPROVED_GROQ_ENDPOINT.rstrip("/"):
                    fatal_classification = "UNAUTHORIZED_ENDPOINT"
                    aborted_reason = f"unauthorized_endpoint={getattr(prov, 'base_url', None)!r}"
                elif getattr(prov, "model", None) != cfg["model"]:
                    fatal_classification = "PROVIDER_CONFIGURATION_REJECTION"
                    aborted_reason = f"model={getattr(prov, 'model', None)!r} != {cfg['model']!r}"

                if aborted_reason is not None:
                    case_results.append(
                        {
                            "slot": slot,
                            "source_ticket_id": case["source_ticket_id"],
                            "outcome_classification": "FATAL_ABORTED",
                            "fatal_abort_classification": fatal_classification,
                            "abort_reason": aborted_reason,
                            "rule_id": None,
                            "scientific_cohort_eligible": False,
                        }
                    )
                    _persist_incremental(out_path, _build_payload())
                    continue

                svc = GenerationWorkflowService(
                    session=db,
                    retriever=rt.retriever,
                    graph_service=rt.graph_service,
                    grounding_adapter=rt.grounding_adapter,
                    llm_provider=prov,
                    revision_policy=cfg["deterministic_revision_policy"],
                    enable_single_turn_llm_repair=False,
                )

                cap: Dict[str, Any] = {}
                exp_fp = (expected_fps.get(slot) or {}).get("canonical_request_fingerprint_sha256")
                caught_fatal: Optional[PilotFatalAbortError] = None
                caught_err: Optional[str] = None
                dto = None

                with _fingerprint_gate(
                    stop_before_dispatch=False,
                    expected_fp=exp_fp,
                    require_expected_fp=(require_locked_fingerprints and slot != "N01"),
                    capture=cap,
                ):
                    current_in_flight_slot = slot
                    try:
                        dto, _ = svc.run_generation(rec.id, mode="LIVE_GENERATION", logical_rule_id=f"LR-MC-{slot}")
                    except PilotFatalAbortError as pf_err:
                        caught_fatal = pf_err
                    except GroqBudgetExceededError as b_err:
                        caught_fatal = PilotFatalAbortError("BUDGET_VIOLATION", f"{b_err.error_code}:{b_err}")
                    except Exception as exc:
                        caught_err = f"{type(exc).__name__}:{exc}"

                run_id = (getattr(dto, "generation_run_id", None) or getattr(dto, "id", None)) if dto is not None else None
                if run_id is None:
                    runs = db.query(GenerationRunRecord).filter_by(ticket_id=rec.id).all()
                    run_id = runs[-1].id if runs else None

                run_rec = db.query(GenerationRunRecord).filter_by(id=run_id).first() if run_id else None
                steps: Dict[str, Any] = {}
                if run_id:
                    for st in db.query(GenerationStepRecord).filter_by(generation_run_id=run_id).all():
                        steps[st.stage_name] = st.step_metadata if isinstance(st.step_metadata, dict) else json.loads(st.step_metadata or "{}")

                spec_rec = db.query(DetectionSpecificationRecord).filter_by(generation_run_id=run_id).first() if run_id else None
                rule_rec = db.query(SigmaRuleRecord).filter_by(generation_run_id=run_id).first() if run_id else None
                val_rec = db.query(ValidationRunRecord).filter_by(rule_id=rule_rec.id).first() if rule_rec else None
                rev_rows = db.query(DraftRevisionAttemptRecord).filter_by(generation_run_id=run_id).all() if run_id else []

                draft_meta = steps.get("DRAFT_GENERATED") or {}
                spec_meta = steps.get("SPEC_VERIFIED") or {}
                comp_meta = steps.get("RULE_COMPILED") or {}
                inv_meta = draft_meta.get("provider_telemetry") or {}

                # Detect fatal conditions captured at pre-dispatch gates or inside persisted provider telemetry
                if caught_fatal is None and cap.get("fatal_abort") is not None:
                    caught_fatal = cap["fatal_abort"]
                if caught_fatal is None and comp_guard.last_budget_error is not None:
                    caught_fatal = PilotFatalAbortError("BUDGET_VIOLATION", comp_guard.last_budget_error)
                http_st = inv_meta.get("http_status") if inv_meta.get("http_status") is not None else inv_meta.get("http_status_code")
                err_cat = str(inv_meta.get("error_category") or "").upper()
                inv_err_code = str(inv_meta.get("error_code") or "").upper()
                inv_err_msg = str(inv_meta.get("sanitized_error_message") or inv_meta.get("error_message") or "").lower()
                if caught_fatal is None:
                    err_code = str(getattr(dto, "error_code", "") or "")
                    err_msg = str(getattr(dto, "error_message", "") or "")
                    if "FINGERPRINT_MISMATCH" in err_msg or "FINGERPRINT_MISMATCH" in err_code:
                        caught_fatal = PilotFatalAbortError("FINGERPRINT_MISMATCH", err_msg or err_code)
                    elif "BUDGET_EXCEEDED" in err_msg or "BUDGET_EXCEEDED" in err_code:
                        caught_fatal = PilotFatalAbortError("BUDGET_VIOLATION", err_msg or err_code)
                    elif http_st in (401, 403) or err_cat == "AUTHENTICATION" or "AUTHENTICATION" in inv_err_code:
                        caught_fatal = PilotFatalAbortError("PROVIDER_CONFIGURATION_REJECTION", f"Authentication rejected (HTTP {http_st}, {inv_err_code})")
                    elif (
                        http_st == 400
                        and inv_err_code != "JSON_VALIDATE_FAILED"
                        and "json_validate_failed" not in inv_err_msg
                        and ("response_format" in inv_err_msg or "schema" in inv_err_msg or "INVALID_RESPONSE_FORMAT" in inv_err_code or "INVALID_REQUEST" in inv_err_code)
                    ):
                        caught_fatal = PilotFatalAbortError("PROVIDER_CONFIGURATION_REJECTION", f"Provider rejected response_format/schema config (HTTP 400, {inv_err_code})")
                    elif inv_meta.get("model_mismatch") is True or (
                        http_st == 200 and inv_meta.get("runtime_model") and inv_meta.get("runtime_model") != cfg["model"]
                    ):
                        caught_fatal = PilotFatalAbortError("MODEL_IDENTITY_MISMATCH", f"runtime_model={inv_meta.get('runtime_model')!r}")
                    elif allow_live_groq_network and http_st == 200 and (
                        not inv_meta.get("provider_request_id") or not inv_meta.get("external_execution_verified")
                    ):
                        caught_fatal = PilotFatalAbortError("MISSING_OR_INVALID_PROVENANCE", "HTTP 200 missing provider_request_id or external_execution_verified.")

                if caught_fatal is not None:
                    fatal_classification = caught_fatal.classification
                    aborted_reason = str(caught_fatal)

                # Determine case-level outcome classification
                wf_status = run_rec.status if run_rec else (dto.status if dto else "FAILED")
                wf_stage = run_rec.current_stage if run_rec else "NOT_RECORDED"
                wf_err = run_rec.error_code if run_rec else (dto.error_code if dto else caught_err)
                final_spec_status = spec_rec.validation_status if spec_rec else spec_meta.get("validation_status", "NOT_RECORDED")
                comp_status = comp_meta.get("compilation_status") or comp_meta.get("status") or ("COMPILED" if rule_rec is not None else "NOT_RECORDED")
                conf_status = val_rec.conformance_status if val_rec else "NOT_RECORDED"

                if caught_fatal is not None:
                    outcome_cls = "FATAL_ABORTED"
                elif slot == "N01" and wf_err == "APPLICATION_INTEGRATION_BLOCKER":
                    outcome_cls = "BLOCKED_NEGATIVE_CONTROL"
                elif rule_rec is not None and wf_stage == "RULE_READY" and conf_status == "CONFORMANCE_VERIFIED":
                    outcome_cls = "COMPLETED_RULE_READY"
                elif final_spec_status in ("NEEDS_REVISION", "REJECTED"):
                    outcome_cls = "REJECTED_SEMANTIC"
                elif wf_err == "COMPILATION_FAILED" or comp_status in ("FAILED", "INVALID_SPECIFICATION", "UNSUPPORTED"):
                    outcome_cls = "REJECTED_COMPILER"
                elif "TIMEOUT" in str(inv_meta.get("error_category", "")).upper() or "TIMEOUT" in str(wf_err or "").upper():
                    outcome_cls = "FAILED_TIMEOUT"
                elif wf_err == "LLM_DRAFT_FAILED":
                    outcome_cls = "FAILED_PROVIDER_OR_SCHEMA"
                else:
                    outcome_cls = f"FAILED_{wf_err or 'UNKNOWN'}"

                if draft_meta.get("draft"):
                    json_parse_st = "PASSED"
                    pydantic_val_st = "PASSED"
                elif http_st is None:
                    json_parse_st = "NOT_EXECUTED_NO_RESPONSE"
                    pydantic_val_st = "NOT_EXECUTED_NO_RESPONSE"
                elif http_st != 200:
                    json_parse_st = "NOT_EXECUTED_HTTP_REJECTED"
                    pydantic_val_st = "NOT_EXECUTED_HTTP_REJECTED"
                else:
                    is_json_err = (
                        "JSON" in err_cat
                        or "PARSE" in err_cat
                        or "JSON" in inv_err_code
                        or "json" in inv_err_msg
                        or wf_err == "LLM_DRAFT_FAILED"
                    )
                    json_parse_st = "FAILED" if is_json_err else "PASSED"
                    pydantic_val_st = "NOT_EXECUTED_JSON_PARSE_FAILED" if is_json_err else "FAILED"

                provider_att_ids = [
                    a.get("attempt_id")
                    for a in (inv_meta.get("attempt_outcomes") or [])
                    if isinstance(a, dict) and a.get("attempt_id")
                ] or ([inv_meta["invocation_id"]] if inv_meta.get("invocation_id") else [])

                case_results.append(
                    {
                        "slot": slot,
                        "source_ticket_id": case["source_ticket_id"],
                        "ticket_uuid": rec.id,
                        "raw_input_hash": rec.raw_hash,
                        "expected_category": case["expected_category"],
                        "staging_db_path": str(db_path),
                        "generation_run_id": run_id,
                        "specification_id": spec_rec.id if spec_rec else None,
                        "invocation_id": inv_meta.get("invocation_id") or "NOT_RECORDED",
                        "provider_attempt_ids": provider_att_ids,
                        "deterministic_revision_attempt_ids": [r.id for r in rev_rows],
                        "provider_request_id": inv_meta.get("provider_request_id") or "NOT_RECORDED",
                        "actual_endpoint": inv_meta.get("effective_endpoint") or "NOT_RECORDED",
                        "transport_provenance": inv_meta.get("vendor_execution_provenance") or "NOT_RECORDED",
                        "actual_external_execution_verified": bool(inv_meta.get("external_execution_verified", False)) and allow_live_groq_network,
                        "requested_model": inv_meta.get("requested_model") or "NOT_RECORDED",
                        "runtime_model": inv_meta.get("runtime_model") or "NOT_RECORDED",
                        "model_mismatch": inv_meta.get("model_mismatch"),
                        "expected_request_fingerprint_sha256": exp_fp,
                        "observed_request_fingerprint_sha256": cap.get("observed_fingerprint"),
                        "persisted_request_fingerprint_sha256": inv_meta.get("request_fingerprint_sha256") or "NOT_RECORDED",
                        "http_status": http_st,
                        "sanitized_error_classification": inv_meta.get("error_category") or ("NONE" if wf_err is None else wf_err),
                        "json_parse_status": json_parse_st,
                        "pydantic_validation_status": pydantic_val_st,
                        "constraints_c1_to_c10": spec_meta.get("applied_constraints") or "NOT_RECORDED",
                        "revision_status": rev_rows[-1].status if rev_rows else "NONE",
                        "revision_transformations": [(r.payload or {}).get("transformations", []) for r in rev_rows],
                        "revision_original_draft_sha256": [r.original_draft_sha256 for r in rev_rows],
                        "final_spec_status": final_spec_status,
                        "sigma_compilation_status": comp_status,
                        "sigma_conformance_status": conf_status,
                        "final_workflow_status": wf_status,
                        "final_workflow_stage": wf_stage,
                        "error_code": wf_err,
                        "rule_id": rule_rec.id if rule_rec else None,
                        "kg_lineage": spec_meta.get("evidence_lineage") or "NOT_RECORDED",
                        "per_case_reservations": len(case_guard.reservation_records),
                        "per_case_actual_transport_dispatches": len(case_guard.actual_dispatch_records),
                        "responses_received": 1 if http_st is not None else 0,
                        "actual_external_dispatch_count": case_guard.used_dispatches if allow_live_groq_network else 0,
                        "mock_dispatch_count": case_guard.used_dispatches if not allow_live_groq_network else 0,
                        "token_usage": inv_meta.get("token_usage") or "NOT_RECORDED",
                        "outcome_classification": outcome_cls,
                        "fatal_abort_classification": caught_fatal.classification if caught_fatal else None,
                        "scientific_cohort_eligible": False,
                        "evidence_scope": "MULTI_CATEGORY_INTEGRATION_DIAGNOSTIC_ONLY",
                    }
                )
                current_in_flight_slot = None
                _persist_incremental(out_path, _build_payload())
    except KeyboardInterrupt:
        interrupted = True
        aborted_reason = aborted_reason or "KEYBOARD_INTERRUPT"
        done_slots = {c["slot"] for c in case_results}
        for case in case_manifest["cases"]:
            if case["slot"] not in done_slots:
                is_inflight = case["slot"] == current_in_flight_slot
                case_results.append(
                    {
                        "slot": case["slot"],
                        "source_ticket_id": case["source_ticket_id"],
                        "outcome_classification": "FAILED_INTERRUPTED_IN_FLIGHT" if is_inflight else "NOT_EXECUTED_INTERRUPTED",
                        "rule_id": None,
                        "scientific_cohort_eligible": False,
                    }
                )
        _persist_incremental(out_path, _build_payload())
    finally:
        db.close()
        eng.dispose()

    post_pm = r2._verify_protected_manifest()
    post_hist = _verify_ten_historical_files()
    if not post_pm["ok"] or not post_hist["ok"]:
        fatal_classification = fatal_classification or "INTEGRITY_MISMATCH"
        aborted_reason = aborted_reason or "POST_EXECUTION_INTEGRITY_MISMATCH"

    payload = _build_payload()
    payload["protected_artifacts"] = post_pm
    payload["historical_evidence"] = post_hist
    _persist_incremental(out_path, payload)
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="AW09-WP02A.4-B2 Multi-Category Pilot Runner")
    parser.add_argument("--preflight-only", action="store_true", help="Verify config, grounding, and locked fingerprints offline.")
    parser.add_argument("--prepare-fingerprints", action="store_true", help="Explicitly regenerate REQUEST_FINGERPRINT_MANIFEST.json offline.")
    parser.add_argument("--execute-live", action="store_true", help="Human-only live execution (requires explicit env + interactive confirm).")
    args = parser.parse_args()

    if args.execute_live:
        if os.getenv("SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM") != "YES_EXECUTE_MULTI_CATEGORY_PILOT":
            raise SystemExit("Refusing live execution: SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM not set.")
        confirm = input("Type EXECUTE_6_CASE_PILOT to proceed: ").strip()
        if confirm != "EXECUTE_6_CASE_PILOT":
            raise SystemExit("Aborted by human operator.")
        run_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run_out = OUT_DIR / "live_runs" / f"run_{run_ts}_{uuid.uuid4().hex[:6]}" / "LIVE_MULTI_CATEGORY_PILOT_RESULT.json"
        res = run_multi_category_pilot(out_path=run_out, allow_live_groq_network=True, require_locked_fingerprints=True)
        return 1 if res.get("aborted") else 0

    if args.prepare_fingerprints:
        res = run_offline_preflight(write_outputs=True, prepare_fingerprints=True)
        print(json.dumps(res["preflight"], indent=2))
        return 0 if res["preflight"]["configured_readiness"] else 1

    res = run_offline_preflight(write_outputs=True, prepare_fingerprints=False)
    print(json.dumps(res["preflight"], indent=2))
    return 0 if res["preflight"]["configured_readiness"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
