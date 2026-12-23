"""AW09-WP02A.4-B2-PREFLIGHT-R1 Corrected Single-Process Executable Pilot Runner.

Implements B2-F01 through B2-F07:
- Stop-condition enforcement on BOTH propagated exceptions AND failed DTOs / persisted Stage 8 telemetry.
- Canonical KG vs Flat treatment verification from persisted GenerationRunRecord & EvidenceSnapshotRecord.
- Negative control N01 placed first with 0-dispatch enforcement and immediate abort on violation.
- Invocation-level evidence schema preserving None / 'NOT_RECORDED' (no fabricated IDs/statuses).
- Unique non-overwriting staging directory + sqlite3.Connection.backup snapshot + active write & network guards.
- Canonical TicketIngestionService ingestion path for fresh synthetic tickets.
"""

from __future__ import annotations

import argparse
import builtins
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[6]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_STAGING_ROOT = Path(r"C:\Temp\wp02a4_b2_pilot_runs")
DEFAULT_PREFLIGHT_ROOT = Path(r"C:\Temp\wp02a4_b2_preflight_r1")
MANIFEST_PATH = Path(__file__).resolve().parent / "wp02a4_b2_pilot_manifest_r1.json"
PROTECTED_MANIFEST_PATH = Path(__file__).resolve().parent / "wp02a4_b2_preflight_r1_protected_before.json"
B1_R1_RUNNER = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/isolated_test_runner.py"

SECRET_SCAN_RE = re.compile(r"(?:gsk_[0-9A-Za-z_\-]{10,}|AIza[0-9A-Za-z_\-]{10,}|sk-[A-Za-z0-9_\-]{10,})")

PROTECTED_PREFIXES = (
    "data",
    "outputs",
    "docs/research",
    "docs/experiments",
    "app44c_sup_v3_freeze_package",
    "scratch/thesis_reference",
    "AW08_C03_FINAL_CLOSURE_REVIEW.zip",
    "docs/frontend/aw09_runtime_generalization/wp01",
    "docs/frontend/aw09_runtime_generalization/wp02a/design",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a0",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a1",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a3",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b0",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b1",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b1_r1",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight",
    ".env",
)

FATAL_PROVIDER_ERROR_CODES = {
    "GROQ_AUTHENTICATION_FAILED",
    "GROQ_PERMISSION_OR_MODEL_DENIED",
    "GROQ_QUOTA_EXHAUSTED",
    "GROQ_BAD_REQUEST",
    "GROQ_INVALID_STRUCTURED_OUTPUT_MODE",
    "GROQ_KEY_MISSING",
    "GROQ_MODEL_MISSING",
    "GROQ_LIVE_DISABLED",
    "PILOT_DISPATCH_BUDGET_EXCEEDED",
    "PILOT_PRIMARY_BUDGET_EXCEEDED",
    "PILOT_REPAIR_BUDGET_EXCEEDED",
    "PILOT_RETRY_BUDGET_EXCEEDED",
    "PILOT_BUDGET_GUARD_MISSING",
    "PILOT_MODE_REJECTS_INJECTED_CLIENT",
    "PILOT_ENDPOINT_NOT_APPROVED",
    "LLM_CONFIGURATION_ERROR",
    "CONFLICTING_LLM_POLICY_FLAGS",
    "CONFLICTING_LLM_PROVIDER_FLAGS",
}


class PilotIsolationViolationError(RuntimeError):
    """Raised when an active write or network isolation boundary is violated."""


def _is_protected_path(candidate: Any) -> Optional[str]:
    if candidate is None or isinstance(candidate, int):
        return None
    try:
        resolved = Path(candidate).resolve().as_posix().lower()
    except Exception:
        return None
    repo_prefix = REPO_ROOT.resolve().as_posix().lower().rstrip("/")
    for rel in PROTECTED_PREFIXES:
        target = f"{repo_prefix}/{rel.lower()}"
        if resolved == target or resolved.startswith(target + "/"):
            return rel
    return None


@contextlib.contextmanager
def active_isolation_guards(*, allow_groq_https: bool) -> Iterator[Dict[str, List[str]]]:
    """Enforce active write protection on protected paths and restrict network destinations."""
    events: Dict[str, List[str]] = {"blocked_writes": [], "blocked_network": []}

    orig_open = builtins.open
    orig_io_open = io.open
    orig_path_open = Path.open
    orig_sock_connect = socket.socket.connect

    def _check_write(file_arg: Any, mode: str) -> None:
        if any(m in mode for m in ("w", "a", "x", "+")):
            hit = _is_protected_path(file_arg)
            if hit is not None:
                msg = f"ACTIVE_WRITE_BLOCKED: mode={mode} path={hit}"
                events["blocked_writes"].append(msg)
                raise PilotIsolationViolationError(msg)

    def _guarded_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        _check_write(file, str(mode))
        return orig_open(file, mode, *args, **kwargs)

    def _guarded_io_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        _check_write(file, str(mode))
        return orig_io_open(file, mode, *args, **kwargs)

    def _guarded_path_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        _check_write(self, str(mode))
        return orig_path_open(self, mode, *args, **kwargs)

    def _guarded_connect(self: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) and address else str(address)
        port = address[1] if isinstance(address, tuple) and len(address) > 1 else None
        h_low = str(host).lower()
        is_loopback = h_low in ("127.0.0.1", "localhost", "::1")
        is_groq = allow_groq_https and h_low == "api.groq.com" and port == 443
        if not is_loopback and not is_groq:
            # Also permit already-resolved IP if it came from api.groq.com during live run?
            # In Python socket.connect receives resolved IP after getaddrinfo; allow resolved api.groq.com IPs only when allow_groq_https=True
            allowed_ips = set()
            if allow_groq_https:
                try:
                    for info in socket.getaddrinfo("api.groq.com", 443):
                        allowed_ips.add(info[4][0].lower())
                except Exception:
                    pass
            if h_low not in allowed_ips:
                msg = f"UNEXPECTED_NETWORK_DESTINATION: ({host}, {port})"
                events["blocked_network"].append(msg)
                raise PilotIsolationViolationError(msg)
        return orig_sock_connect(self, address)

    builtins.open = _guarded_open  # type: ignore[assignment]
    io.open = _guarded_io_open  # type: ignore[assignment]
    Path.open = _guarded_path_open  # type: ignore[assignment]
    socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
    try:
        yield events
    finally:
        builtins.open = orig_open
        io.open = orig_io_open
        Path.open = orig_path_open
        socket.socket.connect = orig_sock_connect


def _verify_protected_manifest() -> Dict[str, Any]:
    spec = importlib.util.spec_from_file_location("b1_r1_runner", B1_R1_RUNNER)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod.verify_manifest(PROTECTED_MANIFEST_PATH)


def _scan_secrets(text: str) -> List[str]:
    return SECRET_SCAN_RE.findall(text or "")


def _snapshot_sqlite_db(src_db: Path, dst_db: Path) -> None:
    if not src_db.exists() or not src_db.is_file():
        raise FileNotFoundError(f"Source SQLite database missing: {src_db}")
    if dst_db.exists():
        raise FileExistsError(f"Refusing to overwrite existing staging database: {dst_db}")
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(f"file:{src_db.as_posix()}?mode=ro", uri=True)
    try:
        dst_conn = sqlite3.connect(str(dst_db))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()


def _create_unique_staging_dir(base_root: Path) -> tuple[Path, Path, Path]:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = base_root / f"run_{stamp}_{uuid.uuid4().hex[:8]}"
    if run_dir.exists():
        raise FileExistsError(f"Staging directory already exists: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)
    staging_db = run_dir / "pilot_app.db"
    staging_outputs = run_dir / "outputs"
    staging_outputs.mkdir(parents=True, exist_ok=False)
    _snapshot_sqlite_db(REPO_ROOT / "data/app.db", staging_db)
    return run_dir, staging_db, staging_outputs


def _apply_locked_env(staging_db: Path, staging_outputs: Path) -> Dict[str, str]:
    locked = {
        "LLM_PROVIDER": "groq",
        "LLM_EXECUTION_POLICY": "external_strict",
        "GROQ_LIVE_ENABLED": "true",
        "GROQ_MODEL": "openai/gpt-oss-20b",
        "GROQ_BASE_URL": "https://api.groq.com/openai/v1",
        "GROQ_STRUCTURED_OUTPUT_MODE": "json_object",
        "GROQ_STRUCTURED_OUTPUT_STRICT": "false",
        "GROQ_TIMEOUT_SECONDS": "45",
        "GEMINI_LIVE_ENABLED": "false",
        "OPENAI_LIVE_ENABLED": "false",
        "CONTROLLED_LLM_ENABLED": "false",
        "WEBHOOK_ENABLED": "false",
        "APP_DATABASE_URL": f"sqlite:///{staging_db.as_posix()}",
        "APP_PILOT_OUTPUT_DIR": str(staging_outputs),
        "SIGMAGEN_ISOLATED_OUTPUT_DIR": str(staging_outputs),
    }
    for k, v in locked.items():
        os.environ[k] = v
    return locked


def _ingest_fresh_ticket(db: Any, *, ticket_id: str, title: str, raw_text: str) -> Any:
    from backend.persistence.models import SecurityTicketRecord
    from backend.tickets.ticket_ingestion_service import TicketIngestionService
    from backend.tickets.ticket_models import RawSecurityTicketInput

    ing_svc = TicketIngestionService()
    norm_tk = ing_svc.ingest(
        RawSecurityTicketInput(
            source="pilot_harness",
            raw_text=raw_text,
            page_title=title,
        )
    )
    q_dict = norm_tk.quality.model_dump(mode="json") if getattr(norm_tk, "quality", None) else {}
    q_decision = str(q_dict.get("decision") or q_dict.get("status") or "").upper()
    tk_status = "REJECTED" if q_decision == "REJECT" else "INGESTED"
    prov_obj = getattr(norm_tk, "ingestion_provenance", None)
    raw_hash = (
        getattr(prov_obj, "raw_content_sha256", None)
        or hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    )
    rec = SecurityTicketRecord(
        id=f"tk-{ticket_id.lower()}",
        ticket_id=ticket_id,
        title=title,
        severity="high",
        status=tk_status,
        raw_content=raw_text,
        raw_hash=raw_hash,
        observables=[o.model_dump(mode="json") for o in (getattr(norm_tk, "observables", None) or [])],
        quality_gate_result=q_dict,
    )
    db.add(rec)
    db.commit()
    return rec


def run_preflight_only(preflight_root: Path, out_path: Optional[Path] = None) -> int:
    run_dir, staging_db, staging_outputs = _create_unique_staging_dir(preflight_root)
    locked = _apply_locked_env(staging_db, staging_outputs)
    target_out = out_path or (run_dir / "sanitized_preflight_result.json")

    had_real_key = bool(os.getenv("GROQ_API_KEY", "").strip())
    if not had_real_key:
        os.environ["GROQ_API_KEY"] = "gsk_synthetic_preflight_only_000000"

    try:
        with active_isolation_guards(allow_groq_https=False) as iso_events:
            from backend.api.routes.system import get_capabilities
            from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory

            readiness = LLMRuntimeFactory.probe_readiness_detail()
            caps = get_capabilities().model_dump(mode="json")
            manifest_res = _verify_protected_manifest()
    finally:
        if not had_real_key:
            os.environ.pop("GROQ_API_KEY", None)

    sanitized_cfg = {k: v for k, v in locked.items() if "KEY" not in k}
    sanitized_cfg["GROQ_API_KEY_PRESENT_IN_PROCESS_ENV"] = had_real_key
    result = {
        "mode": "preflight_only",
        "external_llm_calls_executed": 0,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "staging_dir": str(run_dir),
        "staging_db": str(staging_db),
        "staging_outputs": str(staging_outputs),
        "locked_config_sanitized": sanitized_cfg,
        "readiness_detail": readiness,
        "capabilities_live_generation": caps["live_generation"],
        "isolation_events": iso_events,
        "protected_manifest_ok": manifest_res["ok"],
        "protected_matched": f"{manifest_res['matched']}/{manifest_res['total']}",
    }
    serialized = json.dumps(result, indent=2)
    assert not _scan_secrets(serialized), "Secret pattern detected in preflight output!"
    target_out.parent.mkdir(parents=True, exist_ok=True)
    target_out.write_text(serialized, encoding="utf-8")
    print(serialized)
    return 0 if manifest_res["ok"] and readiness["readiness_state"] == "configured_unverified" else 1


def run_pilot_cases(
    *,
    staging_root: Path,
    out_path: Optional[Path] = None,
    provider_factory: Optional[Callable[[Any, Any], Any]] = None,
    allow_live_groq_network: bool = True,
) -> Dict[str, Any]:
    """Execute the locked pilot case sequence in a unique staging dir.

    provider_factory is used in offline runner tests to inject controlled/mocked providers;
    live execution builds GroqProvider(..., pilot_context=pilot_ctx, pilot_mode=True).
    """
    pre_manifest = _verify_protected_manifest()
    if not pre_manifest["ok"]:
        raise RuntimeError(f"Protected manifest failed pre-execution verification: {pre_manifest}")

    run_dir, staging_db, staging_outputs = _create_unique_staging_dir(staging_root)
    locked = _apply_locked_env(staging_db, staging_outputs)
    target_out = out_path or (run_dir / "pilot_execution_result.json")

    if provider_factory is None and not os.getenv("GROQ_API_KEY", "").strip():
        raise RuntimeError("GROQ_API_KEY must be supplied in process environment for live pilot execution.")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    from backend.detection_spec.groq_provider import (
        GroqProvider,
        PilotExecutionContext,
        SharedPilotBudgetGuard,
    )
    from backend.persistence.database import Base
    from backend.persistence.models import (
        EvidenceSnapshotRecord,
        GenerationRunRecord,
        GenerationStepRecord,
        SecurityTicketRecord,
        SigmaRuleRecord,
    )

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    engine = create_engine(f"sqlite:///{staging_db.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine)
    db = SessionLocal()

    pilot_ctx = PilotExecutionContext(
        pilot_id="aw09_wp02a4_b2_pilot",
        budget_guard=SharedPilotBudgetGuard(max_dispatches=10, max_primary=6, max_repair=2, max_retry=2),
    )

    outcomes: List[Dict[str, Any]] = []
    aborted_reason: Optional[str] = None
    iso_events: Dict[str, List[str]] = {"blocked_writes": [], "blocked_network": []}

    try:
        # Verify actual DB path bound to SQLAlchemy session
        bound_url = str(db.bind.url) if db.bind is not None else ""
        if staging_db.as_posix() not in bound_url:
            raise RuntimeError(f"Staging DB mismatch: expected {staging_db.as_posix()}, got {bound_url}")

        with active_isolation_guards(allow_groq_https=allow_live_groq_network) as guards:
            iso_events = guards
            ResearchRuntimeFactory.reset_cache()
            runtime = ResearchRuntimeFactory.get_research_runtime(REPO_ROOT)

            fresh_tickets = {
                "PILOT-B2-P02-FILE": r"File created on disk: C:\Users\Public\payload.dll dropped by rundll32.exe during host execution.",
                "PILOT-B2-P03-REG": r"Registry key modified at HKLM\Software\Microsoft\Windows\CurrentVersion\Run with persistence payload.",
                "PILOT-B2-P04-DNS": "DNS query lookup resolved update-check.example.net via nslookup from workstation.",
                "PILOT-B2-N01-NEG": "Routine system maintenance check completed; no suspicious indicators observed.",
            }

            p01_kg_exposed = False
            p05_flat_clean = False

            for case in manifest["pilot_cases"]:
                slot = case["slot"]
                case_ref = case["case_ref"]
                if aborted_reason:
                    outcomes.append({"slot": slot, "case_ref": case_ref, "status": "SKIPPED_AFTER_ABORT", "reason": aborted_reason})
                    continue

                if case_ref in fresh_tickets:
                    tk = db.query(SecurityTicketRecord).filter_by(ticket_id=case_ref).first()
                    if tk is None:
                        tk = _ingest_fresh_ticket(
                            db,
                            ticket_id=case_ref,
                            title=f"Pilot {slot} ({case['category']})",
                            raw_text=fresh_tickets[case_ref],
                        )
                    target_ticket_id = tk.id
                else:
                    tk = db.query(SecurityTicketRecord).filter_by(ticket_id=case_ref).first()
                    if tk is None:
                        raise RuntimeError(f"Authoritative ticket '{case_ref}' missing from staging DB snapshot.")
                    target_ticket_id = tk.id

                budget_before = pilot_ctx.budget_guard.breakdown
                provider = (
                    provider_factory(pilot_ctx, case)
                    if provider_factory is not None
                    else GroqProvider(
                        model="openai/gpt-oss-20b",
                        api_key=os.getenv("GROQ_API_KEY", "").strip(),
                        live_enabled=True,
                        base_url="https://api.groq.com/openai/v1",
                        structured_output_mode="json_object",
                        strict_json_schema=False,
                        timeout=45.0,
                        pilot_context=pilot_ctx,
                        pilot_mode=True,
                    )
                )

                svc = GenerationWorkflowService(
                    session=db,
                    retriever=runtime.retriever,
                    graph_service=None if case["kg_mode"] == "FLAT_RETRIEVAL" else runtime.graph_service,
                    grounding_adapter=runtime.grounding_adapter,
                    llm_provider=provider,
                    enable_single_turn_llm_repair=bool(case["enable_single_turn_llm_repair"]),
                )

                caught_exc: Optional[Exception] = None
                dto = None
                rule_dto = None
                try:
                    dto, rule_dto = svc.run_generation(
                        target_ticket_id,
                        mode="LIVE_GENERATION",
                        logical_rule_id=f"LR-PILOT-B2-{slot}",
                    )
                except Exception as exc:
                    caught_exc = exc

                budget_after = pilot_ctx.budget_guard.breakdown
                budget_delta = {k: budget_after[k] - budget_before[k] for k in budget_after}

                run_rec = db.query(GenerationRunRecord).filter_by(id=dto.id).first() if dto else None
                steps = db.query(GenerationStepRecord).filter_by(generation_run_id=dto.id).all() if dto else []
                snap = db.query(EvidenceSnapshotRecord).filter_by(generation_run_id=dto.id).first() if dto else None
                rule_rec = db.query(SigmaRuleRecord).filter_by(logical_rule_id=f"LR-PILOT-B2-{slot}").first()

                spec_step = next(
                    (s.step_metadata or {} for s in steps if isinstance((s.step_metadata or {}).get("provider_telemetry"), dict)),
                    {},
                )
                tel = spec_step.get("provider_telemetry") if isinstance(spec_step.get("provider_telemetry"), dict) else {}
                rep_tel = spec_step.get("repair_provider_telemetry") if isinstance(spec_step.get("repair_provider_telemetry"), dict) else None
                snap_sum = snap.summary_json if snap and isinstance(snap.summary_json, dict) else {}

                ver_step = next((s.step_metadata or {} for s in steps if s.stage_name == "SPEC_VERIFIED"), {})
                comp_step = next((s.step_metadata or {} for s in steps if s.stage_name == "RULE_COMPILED"), {})
                val_step = next((s.step_metadata or {} for s in steps if s.stage_name == "RULE_VALIDATED"), {})

                case_record = {
                    "slot": slot,
                    "case_ref": case_ref,
                    "ticket_id": tk.ticket_id,
                    "ticket_content_hash": tk.raw_hash,
                    "generation_run_id": dto.id if dto else None,
                    "requested_retrieval_mode": case["kg_mode"],
                    "effective_generation_architecture": run_rec.generation_architecture if run_rec else "NOT_RECORDED",
                    "effective_kg_mode": snap_sum.get("kg_mode") or "NOT_RECORDED",
                    "requested_model": tel.get("requested_model"),
                    "runtime_model": tel.get("runtime_model"),
                    "provider_vendor": tel.get("provider_vendor"),
                    "invocation_id": tel.get("invocation_id"),
                    "invocation_correlated": tel.get("invocation_correlated"),
                    "request_fingerprint_sha256": tel.get("request_fingerprint_sha256"),
                    "transport_dispatch_count": tel.get("transport_dispatch_count"),
                    "transport_response_count": tel.get("transport_response_count"),
                    "http_status": tel.get("http_status"),
                    "sanitized_error_code": tel.get("sanitized_error_code") or (dto.error_code if dto else None),
                    "sanitized_error_message": tel.get("sanitized_error_message") or (dto.safe_error_message if dto else None),
                    "external_execution_verified": tel.get("external_execution_verified"),
                    "scientific_cohort_eligible": tel.get("scientific_cohort_eligible"),
                    "evidence_lineage": {
                        "kg_candidate_count": snap_sum.get("kg_candidate_count"),
                        "selected_evidence_ids_by_origin": snap_sum.get("selected_evidence_ids_by_origin"),
                        "selected_graph_triples_count": snap_sum.get("selected_graph_triples_count"),
                    },
                    "spec_validation_status": ver_step.get("validation_status") or "NOT_RECORDED",
                    "original_outcome": tel.get("execution_status") or (dto.status if dto else "EXCEPTION"),
                    "repair_outcome": spec_step.get("repair_outcome") or ("NOT_ATTEMPTED" if not rep_tel else rep_tel.get("execution_status")),
                    "rule_id": rule_rec.id if rule_rec else None,
                    "compilation_status": comp_step.get("compilation_status") or ("COMPILED" if rule_rec else "NOT_RECORDED"),
                    "rule_validation_status": val_step.get("validation_status") or "NOT_RECORDED",
                    "budget_before": budget_before,
                    "budget_after": budget_after,
                    "budget_delta": budget_delta,
                    "status": dto.status if dto else "EXCEPTION",
                    "workflow_status": dto.status if dto else "EXCEPTION",
                    "exception_class": type(caught_exc).__name__ if caught_exc else None,
                }
                outcomes.append(case_record)

                # B2-F03: Negative control N01 enforcement
                if slot == "N01":
                    if budget_delta["total"] > 0 or (tel.get("transport_dispatch_count") or 0) > 0:
                        aborted_reason = "NEGATIVE_CONTROL_VIOLATION: N01 triggered external dispatch"
                        continue

                # B2-F02: Verify effective KG/Flat mode
                if slot == "P01" and case_record["effective_kg_mode"] == "EXECUTED":
                    p01_kg_exposed = bool((snap_sum.get("selected_graph_triples_count") or 0) > 0)
                if slot == "P05":
                    sel_orig = snap_sum.get("selected_evidence_ids_by_origin") or {}
                    kg_leak = bool(sel_orig.get("kg_only") or sel_orig.get("kg_assisted") or (snap_sum.get("selected_graph_triples_count") or 0) > 0)
                    p05_flat_clean = (
                        case_record["effective_generation_architecture"] == "FLAT_RETRIEVAL_NO_KG"
                        and case_record["effective_kg_mode"] == "NOT_AVAILABLE_FLAT_RETRIEVAL"
                        and not kg_leak
                    )
                    if not p05_flat_clean:
                        aborted_reason = "FLAT_MODE_KG_LEAKAGE_DETECTED"

                # B2-F01: Enforce stop conditions on BOTH exceptions AND failed DTOs / persisted telemetry
                err_code = str(case_record["sanitized_error_code"] or "")
                if caught_exc is not None or err_code in FATAL_PROVIDER_ERROR_CODES:
                    aborted_reason = f"FATAL_PROVIDER_CONDITION:{err_code or type(caught_exc).__name__}"
                elif tel.get("model_mismatch") is True:
                    aborted_reason = "RUNTIME_MODEL_MISMATCH"
                elif slot != "N01" and tel and tel.get("external_execution_verified") is not True:
                    aborted_reason = f"UNVERIFIED_EXTERNAL_PROVENANCE:{slot}"

                post_step_manifest = _verify_protected_manifest()
                if not post_step_manifest["ok"]:
                    aborted_reason = "PROTECTED_ARTIFACT_MODIFIED"

            treatment_contrast_status = (
                "ESTABLISHED_PAIR" if (p01_kg_exposed and p05_flat_clean) else "NOT_ESTABLISHED"
            )
    except Exception as outer_exc:
        aborted_reason = aborted_reason or f"RUNNER_ABORT:{type(outer_exc).__name__}:{outer_exc}"
        treatment_contrast_status = "NOT_ESTABLISHED"
    finally:
        db.close()
        engine.dispose()

    post_manifest = _verify_protected_manifest()
    summary = {
        "mode": "pilot_execution",
        "pilot_id": pilot_ctx.pilot_id,
        "staging_dir": str(run_dir),
        "staging_db": str(staging_db),
        "staging_outputs": str(staging_outputs),
        "locked_config_sanitized": {k: v for k, v in locked.items() if "KEY" not in k},
        "aborted_reason": aborted_reason,
        "treatment_contrast_status": treatment_contrast_status,
        "budget_breakdown": pilot_ctx.budget_guard.breakdown,
        "isolation_events": iso_events,
        "outcomes": outcomes,
        "protected_manifest_ok": post_manifest["ok"],
        "protected_matched": f"{post_manifest['matched']}/{post_manifest['total']}",
    }
    serialized = json.dumps(summary, indent=2, default=str)
    if _scan_secrets(serialized):
        raise RuntimeError("ABORT: Credential pattern detected in pilot output!")
    target_out.parent.mkdir(parents=True, exist_ok=True)
    target_out.write_text(serialized, encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="AW09-WP02A.4-B2-R1 Executable Pilot Runner")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--preflight-only", action="store_true")
    group.add_argument("--execute-live", action="store_true")
    parser.add_argument("--staging-root", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    if args.preflight_only:
        return run_preflight_only(args.staging_root or DEFAULT_PREFLIGHT_ROOT, args.out)
    res = run_pilot_cases(staging_root=args.staging_root or DEFAULT_STAGING_ROOT, out_path=args.out)
    print(json.dumps(res, indent=2, default=str))
    return 0 if res["protected_manifest_ok"] and not res["aborted_reason"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
