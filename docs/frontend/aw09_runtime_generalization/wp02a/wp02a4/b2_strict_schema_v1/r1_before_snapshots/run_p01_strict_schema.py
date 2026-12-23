"""AW09-WP02A.4-B2 — Strict Schema V1 Single-Dispatch P01 Diagnostic Runner.

Versioned configuration: groq_strict_schema_v1
- GROQ_STRUCTURED_OUTPUT_MODE = "json_schema"
- GROQ_STRUCTURED_OUTPUT_STRICT = "true"
- Pre-dispatch canonical request fingerprint gate before SDK/transport dispatch & budget reservation.
- Independent classification of provider HTTP success, external transport provenance, runtime model identity,
  invocation/attempt correlation, local JSON parse, local Pydantic schema validation, semantic verification,
  Sigma compilation, rule validation, and scientific eligibility (F05).
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional

REPO_ROOT = Path(__file__).resolve().parents[6]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

STRICT_V1_DIR = Path(__file__).resolve().parent
STRICT_V1_MANIFEST_PATH = STRICT_V1_DIR / "strict_schema_manifest.json"
R2_RUNNER_PATH = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py"
)

DEFAULT_STRICT_V1_STAGING_ROOT = Path(r"C:\Temp\wp02a4_b2_strict_v1_stage")
DEFAULT_STRICT_V1_PREFLIGHT_ROOT = Path(r"C:\Temp\wp02a4_b2_strict_v1_preflight")
CONFIRMATION_PHRASE = "EXECUTE_SINGLE_P01_STRICT_SCHEMA_V1"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class PreDispatchFingerprintError(RuntimeError):
    """Raised before SDK/transport dispatch when canonical request fingerprint is missing or mismatched."""

    def __init__(self, message: str, *, error_code: str, observed_fingerprint: Optional[str] = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.observed_fingerprint = observed_fingerprint


def _load_r2_helpers():
    spec = importlib.util.spec_from_file_location("run_wp02a4_b2_pilot_r2", R2_RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _require_interactive_human_confirmation() -> None:
    """Require an interactive terminal and exact confirmation phrase."""
    if sys.stdin is None or not sys.stdin.isatty():
        raise RuntimeError("ABORT: Interactive terminal (TTY) is required for live diagnostic execution.")
    try:
        entered = input(f"Type {CONFIRMATION_PHRASE} to authorize 1 P01 strict-schema diagnostic dispatch: ")
    except (EOFError, KeyboardInterrupt) as exc:
        raise RuntimeError("ABORT: Interactive confirmation cancelled or EOF received.") from exc
    if entered != CONFIRMATION_PHRASE:
        raise RuntimeError("ABORT: Incorrect interactive confirmation phrase.")


@contextlib.contextmanager
def _pre_dispatch_fingerprint_gate(
    expected_fp: str,
    state: Dict[str, Any],
) -> Iterator[None]:
    """Enforce canonical request fingerprint match before SDK/budget dispatch."""
    import backend.detection_spec.groq_provider as gp_mod

    orig_compute = gp_mod.compute_request_fingerprint

    def _gated_compute_request_fingerprint(*args: Any, **kwargs: Any) -> str:
        observed_fp = orig_compute(*args, **kwargs)
        state["called"] = True
        state["observed_fingerprint"] = observed_fp
        if not isinstance(observed_fp, str) or not SHA256_HEX_RE.match(observed_fp):
            state["rejected"] = True
            state["reason"] = f"PRE_DISPATCH_FINGERPRINT_INVALID:{observed_fp!r}"
            raise PreDispatchFingerprintError(
                state["reason"],
                error_code="PRE_DISPATCH_FINGERPRINT_INVALID",
                observed_fingerprint=observed_fp if isinstance(observed_fp, str) else None,
            )
        if observed_fp != expected_fp:
            state["rejected"] = True
            state["reason"] = f"PRE_DISPATCH_FINGERPRINT_MISMATCH:expected={expected_fp},observed={observed_fp}"
            raise PreDispatchFingerprintError(
                state["reason"],
                error_code="PRE_DISPATCH_FINGERPRINT_MISMATCH",
                observed_fingerprint=observed_fp,
            )
        state["rejected"] = False
        return observed_fp

    gp_mod.compute_request_fingerprint = _gated_compute_request_fingerprint  # type: ignore[assignment]
    try:
        yield
    finally:
        gp_mod.compute_request_fingerprint = orig_compute  # type: ignore[assignment]


def _extract_diagnostic_invocation(tel: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not isinstance(tel, dict):
        return None
    return {
        "invocation_id": tel.get("invocation_id"),
        "invocation_purpose": tel.get("invocation_purpose"),
        "generation_run_id": tel.get("generation_run_id"),
        "provider_vendor": tel.get("provider_vendor"),
        "requested_model": tel.get("requested_model"),
        "runtime_model": tel.get("runtime_model"),
        "model_mismatch": tel.get("model_mismatch"),
        "structured_output_mode": tel.get("structured_output_mode"),
        "structured_output_mode_version": tel.get("structured_output_mode_version"),
        "request_fingerprint_sha256": tel.get("request_fingerprint_sha256"),
        "fingerprint_scope": tel.get("fingerprint_scope"),
        "provider_request_id": tel.get("provider_request_id"),
        "actual_request_url": tel.get("actual_request_url"),
        "endpoint_classification": tel.get("endpoint_classification"),
        "effective_transport_mode": tel.get("effective_transport_mode"),
        "execution_origin": tel.get("execution_origin"),
        "invocation_correlated": tel.get("invocation_correlated"),
        "sdk_invocation_count": tel.get("sdk_invocation_count"),
        "budget_reservation_count": tel.get("budget_reservation_count"),
        "transport_dispatch_count": tel.get("transport_dispatch_count"),
        "transport_response_count": tel.get("transport_response_count"),
        "actual_external_dispatch_count": tel.get("actual_external_dispatch_count"),
        "external_response_count": tel.get("external_response_count"),
        "http_status": tel.get("http_status"),
        "execution_status": tel.get("execution_status"),
        "error_category": tel.get("error_category"),
        "sanitized_error_code": tel.get("sanitized_error_code"),
        "sanitized_error_message": tel.get("sanitized_error_message"),
        "provider_error_type": tel.get("provider_error_type"),
        "provider_error_code": tel.get("provider_error_code"),
        "provider_error_param": tel.get("provider_error_param"),
        "diagnostic_availability_status": tel.get("diagnostic_availability_status"),
        "attempt_outcomes": tel.get("attempt_outcomes") or [],
        "external_execution_verified": tel.get("external_execution_verified"),
        "scientific_eligibility": tel.get("scientific_eligibility"),
        "scientific_cohort_eligible": tel.get("scientific_cohort_eligible"),
    }


def _classify_diagnostic_result(
    *,
    pre_dispatch_rejected: bool,
    abort_reason: Optional[str],
    diag_record: Optional[Dict[str, Any]],
    iso_events: Dict[str, Any],
    post_manifest_ok: bool,
    require_external_provenance: bool,
) -> Dict[str, Any]:
    """Fail-closed F05 classification separating provider HTTP status and downstream generation outcome."""
    base_fail: Dict[str, Any] = {
        "diagnostic_status": "DIAGNOSTIC_INCOMPLETE_EVIDENCE",
        "provider_response_status": "PROVIDER_NOT_DISPATCHED",
        "generation_outcome_status": "GENERATION_ABORTED_OR_INCOMPLETE",
        "actual_external_execution_eligible": False,
        "overall_success": False,
    }
    if pre_dispatch_rejected:
        return {
            **base_fail,
            "diagnostic_status": "DIAGNOSTIC_ABORTED_PRE_DISPATCH",
            "provider_response_status": "PROVIDER_PRE_DISPATCH_ABORTED",
        }
    if not post_manifest_ok or iso_events.get("blocked_writes") or iso_events.get("blocked_network"):
        return base_fail
    if not isinstance(diag_record, dict):
        if abort_reason:
            return {**base_fail, "diagnostic_status": "DIAGNOSTIC_ABORTED_PRE_DISPATCH"}
        return base_fail

    gate = diag_record.get("pre_dispatch_fingerprint_gate") or {}
    if gate.get("checked") is not True or gate.get("rejected") is not False:
        return base_fail

    obs_fp = diag_record.get("observed_request_fingerprint_sha256")
    if not isinstance(obs_fp, str) or not SHA256_HEX_RE.match(obs_fp) or diag_record.get("fingerprint_match") is not True:
        return base_fail

    budget = diag_record.get("budget_breakdown") or {}
    if (
        int(budget.get("total") or 0) > 1
        or int(budget.get("primary") or 0) > 1
        or int(budget.get("repair") or 0) > 0
        or int(budget.get("retry") or 0) > 0
    ):
        return base_fail

    inv = diag_record.get("invocation")
    if not isinstance(inv, dict):
        return base_fail

    inv_id = inv.get("invocation_id")
    run_id = diag_record.get("generation_run_id")
    inv_run_id = inv.get("generation_run_id")
    if (
        not isinstance(inv_id, str)
        or not inv_id.strip()
        or not isinstance(run_id, str)
        or not run_id.strip()
        or inv_run_id != run_id
    ):
        return base_fail

    # Provider error path (e.g., HTTP 400/422/500)
    if inv.get("sanitized_error_code") or inv.get("execution_status") == "FAILED" or (inv.get("http_status") or 0) >= 400:
        err_code = inv.get("sanitized_error_code") or ""
        if err_code == "GROQ_MALFORMED_RESPONSE" or (
            err_code == "GROQ_SCHEMA_VALIDATION_FAILED" and diag_record.get("local_json_parse_status") == "FAILED"
        ):
            gen_outcome = "GENERATION_LOCAL_PARSE_FAILED"
        elif err_code == "GROQ_SCHEMA_VALIDATION_FAILED":
            gen_outcome = "GENERATION_LOCAL_SCHEMA_FAILED"
        else:
            gen_outcome = "GENERATION_PROVIDER_ERROR"
        provider_status = "PROVIDER_HTTP_200" if inv.get("http_status") == 200 else "PROVIDER_HTTP_ERROR"
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_PROVIDER_ERROR",
            "provider_response_status": provider_status,
            "generation_outcome_status": gen_outcome,
            "actual_external_execution_eligible": False,
            "overall_success": False,
        }

    # Provider HTTP 200 path: require strict correlation, dispatch count, model match, and downstream stages
    if inv.get("execution_status") != "SUCCEEDED" or inv.get("http_status") != 200:
        return base_fail

    if inv.get("model_mismatch") is not False:
        return {
            **base_fail,
            "provider_response_status": "PROVIDER_HTTP_200",
        }

    if require_external_provenance:
        if (
            inv.get("invocation_correlated") is not True
            or inv.get("external_execution_verified") is not True
            or int(inv.get("actual_external_dispatch_count") or 0) != 1
            or not inv.get("runtime_model")
        ):
            return {
                **base_fail,
                "provider_response_status": "PROVIDER_HTTP_200",
            }

    local_parse = diag_record.get("local_json_parse_status")
    local_pydantic = diag_record.get("local_pydantic_validation_status")
    spec_val = diag_record.get("spec_validation_status")
    comp_val = diag_record.get("compilation_status")
    rule_val = diag_record.get("rule_validation_status")
    ext_eligible = bool(inv.get("external_execution_verified") is True and inv.get("scientific_cohort_eligible") is True)

    if local_parse != "PASSED":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "generation_outcome_status": "GENERATION_LOCAL_PARSE_FAILED",
            "actual_external_execution_eligible": ext_eligible,
            "overall_success": False,
        }
    if local_pydantic != "PASSED":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "generation_outcome_status": "GENERATION_LOCAL_SCHEMA_FAILED",
            "actual_external_execution_eligible": ext_eligible,
            "overall_success": False,
        }
    if spec_val != "VERIFIED":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "generation_outcome_status": "GENERATION_SEMANTIC_NOT_VERIFIED",
            "actual_external_execution_eligible": ext_eligible,
            "overall_success": False,
        }
    if comp_val != "SUCCEEDED":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "generation_outcome_status": "GENERATION_COMPILATION_FAILED",
            "actual_external_execution_eligible": ext_eligible,
            "overall_success": False,
        }
    if rule_val not in ("VALID", "PASSED"):
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "generation_outcome_status": "GENERATION_RULE_VALIDATION_FAILED",
            "actual_external_execution_eligible": ext_eligible,
            "overall_success": False,
        }

    return {
        "diagnostic_status": "DIAGNOSTIC_COMPLETED_VERIFIED_AND_COMPILED",
        "provider_response_status": "PROVIDER_HTTP_200",
        "generation_outcome_status": "GENERATION_VERIFIED_AND_COMPILED",
        "actual_external_execution_eligible": ext_eligible,
        "overall_success": True,
    }


def run_strict_schema_preflight_only(preflight_root: Path, out_path: Optional[Path] = None) -> int:
    r2 = _load_r2_helpers()
    manifest = json.loads(STRICT_V1_MANIFEST_PATH.read_text(encoding="utf-8"))
    run_dir, staging_db, staging_outputs = r2._create_unique_staging_dir(preflight_root)
    locked = r2._apply_locked_env(staging_db, staging_outputs, manifest["locked_configuration"])
    target_out = out_path or (run_dir / "sanitized_strict_schema_preflight.json")
    r2._validate_non_overlapping_root(target_out, "strict_v1_preflight_out_path")
    if target_out.exists():
        raise FileExistsError(f"ABORT: Strict schema preflight output already exists: {target_out}")

    had_real_key = bool(os.getenv("GROQ_API_KEY", "").strip())
    if not had_real_key:
        os.environ["GROQ_API_KEY"] = "gsk_synthetic_strict_v1_preflight_000000"

    try:
        with r2.active_isolation_guards(allow_groq_https=False, allowed_sqlite_db=staging_db) as iso_events:
            from backend.api.routes.system import get_capabilities
            from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory

            readiness = LLMRuntimeFactory.probe_readiness_detail()
            caps = get_capabilities().model_dump(mode="json")
            manifest_res = r2._verify_protected_manifest()
    finally:
        if not had_real_key:
            os.environ.pop("GROQ_API_KEY", None)

    result = {
        "mode": "strict_schema_preflight_only",
        "configuration_version": manifest["configuration_version"],
        "external_llm_calls_executed": 0,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "result_path": str(target_out),
        "staging_dir": str(run_dir),
        "staging_db": str(staging_db),
        "staging_outputs": str(staging_outputs),
        "locked_config_sanitized": {
            **{k: v for k, v in locked.items() if "KEY" not in k},
            "GROQ_API_KEY_PRESENT_IN_PROCESS_ENV": had_real_key,
        },
        "budget_contract": manifest["budget_contract"],
        "diagnostic_case": manifest["diagnostic_case"],
        "readiness_detail": readiness,
        "capabilities_live_generation": caps["live_generation"],
        "isolation_events": iso_events,
        "protected_manifest_ok": manifest_res["ok"],
        "protected_matched": f"{manifest_res['matched']}/{manifest_res['total']}",
    }
    serialized = json.dumps(result, indent=2)
    if r2._scan_secrets(serialized):
        raise RuntimeError("Secret pattern detected in strict schema preflight output!")
    target_out.parent.mkdir(parents=True, exist_ok=True)
    target_out.write_text(serialized, encoding="utf-8")
    print(serialized)
    return 0 if manifest_res["ok"] and readiness["readiness_state"] == "configured_unverified" else 1


def run_p01_strict_schema(
    *,
    staging_root: Path,
    out_path: Optional[Path] = None,
    provider_factory: Optional[Callable[[Any, Dict[str, Any]], Any]] = None,
    allow_live_groq_network: bool = False,
) -> Dict[str, Any]:
    """Execute at most one P01 primary request (0 repair, 0 retry) under groq_strict_schema_v1."""
    r2 = _load_r2_helpers()
    pre_manifest = r2._verify_protected_manifest()
    if not pre_manifest["ok"]:
        raise RuntimeError(f"Protected manifest failed pre-execution verification: {pre_manifest}")

    manifest = json.loads(STRICT_V1_MANIFEST_PATH.read_text(encoding="utf-8"))
    case = manifest["diagnostic_case"]
    budget_cfg = manifest["budget_contract"]
    if (
        int(budget_cfg["max_primary"]) != 1
        or int(budget_cfg["max_repair"]) != 0
        or int(budget_cfg["max_retry"]) != 0
        or int(budget_cfg["max_total"]) != 1
    ):
        raise RuntimeError(f"Diagnostic budget contract violation in manifest: {budget_cfg}")

    if provider_factory is None:
        api_key = os.getenv("GROQ_API_KEY", "").strip()
        if not api_key or len(api_key) < 12 or api_key.startswith("gsk_synthetic"):
            raise RuntimeError("Valid GROQ_API_KEY must be supplied in process environment before dispatch.")

    run_dir, staging_db, staging_outputs = r2._create_unique_staging_dir(staging_root)
    target_out = out_path or (run_dir / "strict_schema_p01_result.json")
    r2._validate_non_overlapping_root(target_out, "strict_v1_out_path")
    if target_out.exists():
        raise FileExistsError(f"ABORT: Output path already exists and will not be overwritten: {target_out}")

    locked = r2._apply_locked_env(staging_db, staging_outputs, manifest["locked_configuration"])

    iso_events: Dict[str, Any] = {"blocked_writes": [], "blocked_network": []}
    db = None
    engine = None
    diag_record: Optional[Dict[str, Any]] = None
    abort_reason: Optional[str] = None
    pre_fp_state: Dict[str, Any] = {"called": False, "rejected": False, "observed_fingerprint": None, "reason": None}

    try:
        with r2.active_isolation_guards(
            allow_groq_https=allow_live_groq_network,
            allowed_sqlite_db=staging_db,
        ) as iso_events:
            from sqlalchemy import create_engine
            from sqlalchemy.orm import sessionmaker
            from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
            from backend.application.services.generation_workflow_service import GenerationWorkflowService
            from backend.detection_spec.groq_provider import GroqProvider, PilotExecutionContext, SharedPilotBudgetGuard
            from backend.persistence.database import Base
            from backend.persistence.models import GenerationRunRecord, GenerationStepRecord, SecurityTicketRecord

            engine = create_engine(f"sqlite:///{staging_db.as_posix()}", connect_args={"check_same_thread": False})
            Base.metadata.create_all(bind=engine)
            db = sessionmaker(bind=engine)()

            db_path_str = db.bind.url.database if db.bind is not None else None
            if not db_path_str or Path(db_path_str).resolve() != staging_db.resolve():
                raise RuntimeError(f"Resolved DB mismatch: expected {staging_db.resolve()}, got {db_path_str}")

            ResearchRuntimeFactory.reset_cache()
            runtime = ResearchRuntimeFactory.get_research_runtime(REPO_ROOT)

            tk = db.query(SecurityTicketRecord).filter_by(ticket_id=case["source_ticket_id"]).first()
            if tk is None:
                raise RuntimeError(f"Authoritative ticket '{case['source_ticket_id']}' missing from staging DB.")
            if tk.id != case["source_ticket_uuid"]:
                raise RuntimeError(f"Ticket UUID mismatch: expected {case['source_ticket_uuid']}, got {tk.id}")
            if tk.raw_hash != case["authoritative_raw_hash"]:
                raise RuntimeError(f"Ticket raw_hash mismatch for {case['source_ticket_id']}")

            budget_guard = SharedPilotBudgetGuard(
                max_dispatches=1,
                max_primary=1,
                max_repair=0,
                max_retry=0,
            )
            pilot_ctx = PilotExecutionContext(
                pilot_id="aw09_wp02a4_b2_strict_schema_v1",
                budget_guard=budget_guard,
            )

            provider = (
                provider_factory(pilot_ctx, case)
                if provider_factory is not None
                else GroqProvider(
                    model=locked["GROQ_MODEL"],
                    api_key=os.getenv("GROQ_API_KEY", "").strip(),
                    live_enabled=True,
                    base_url=locked["GROQ_BASE_URL"],
                    structured_output_mode=locked["GROQ_STRUCTURED_OUTPUT_MODE"],
                    strict_json_schema=(locked["GROQ_STRUCTURED_OUTPUT_STRICT"].strip().lower() == "true"),
                    timeout=float(locked["GROQ_TIMEOUT_SECONDS"]),
                    max_retries=0,
                    pilot_context=pilot_ctx,
                    pilot_mode=True,
                )
            )

            svc = GenerationWorkflowService(
                session=db,
                retriever=runtime.retriever,
                graph_service=runtime.graph_service,
                grounding_adapter=runtime.grounding_adapter,
                llm_provider=provider,
                enable_single_turn_llm_repair=False,
            )

            pre_run_ids = {r[0] for r in db.query(GenerationRunRecord.id).filter_by(ticket_id=tk.id).all()}
            expected_fp = case["expected_request_fingerprint_sha256"]
            caught_exc: Optional[Exception] = None
            dto = None
            with _pre_dispatch_fingerprint_gate(expected_fp, pre_fp_state):
                try:
                    dto, _ = svc.run_generation(
                        tk.id,
                        mode="LIVE_GENERATION",
                        logical_rule_id="LR-STRICT-V1-P01-01",
                    )
                except Exception as exc:
                    caught_exc = exc

            run_rec = None
            if dto is not None:
                run_rec = db.query(GenerationRunRecord).filter_by(id=dto.id).first()
            else:
                new_runs = [
                    r for r in db.query(GenerationRunRecord).filter_by(ticket_id=tk.id).all() if r.id not in pre_run_ids
                ]
                if len(new_runs) == 1:
                    run_rec = new_runs[0]

            run_id = run_rec.id if run_rec else (dto.id if dto else None)
            steps = db.query(GenerationStepRecord).filter_by(generation_run_id=run_id).all() if run_id else []
            draft_step = next(
                (
                    s.step_metadata or {}
                    for s in steps
                    if s.stage_name == "DRAFT_GENERATED"
                    or isinstance((s.step_metadata or {}).get("provider_telemetry"), dict)
                ),
                {},
            )
            ver_step = next((s.step_metadata or {} for s in steps if s.stage_name == "SPEC_VERIFIED"), {})
            comp_step = next((s.step_metadata or {} for s in steps if s.stage_name == "RULE_COMPILED"), {})
            val_step = next((s.step_metadata or {} for s in steps if s.stage_name == "RULE_VALIDATED"), {})

            inv = _extract_diagnostic_invocation(draft_step.get("provider_telemetry"))
            observed_fp = inv.get("request_fingerprint_sha256") if inv else pre_fp_state.get("observed_fingerprint")
            fp_match = bool(isinstance(observed_fp, str) and observed_fp == expected_fp)

            san_err = (inv or {}).get("sanitized_error_code")
            san_msg = (inv or {}).get("sanitized_error_message") or ""
            if inv and inv.get("execution_status") == "SUCCEEDED":
                local_parse_status = "PASSED"
                local_pydantic_status = "PASSED"
            elif san_err == "GROQ_MALFORMED_RESPONSE":
                local_parse_status = "FAILED"
                local_pydantic_status = "NOT_RUN"
            elif san_err == "GROQ_SCHEMA_VALIDATION_FAILED":
                if any(tok in san_msg for tok in ("Expecting ", "Unterminated ", "Extra data", "Invalid control character")):
                    local_parse_status = "FAILED"
                    local_pydantic_status = "NOT_RUN"
                else:
                    local_parse_status = "PASSED"
                    local_pydantic_status = "FAILED"
            else:
                local_parse_status = "NOT_RUN"
                local_pydantic_status = "NOT_RUN"

            diag_record = {
                "slot": "P01",
                "configuration_version": manifest["configuration_version"],
                "ticket_id": tk.ticket_id,
                "ticket_uuid": tk.id,
                "ticket_content_hash": tk.raw_hash,
                "generation_run_id": run_id,
                "invocation": inv,
                "pre_dispatch_fingerprint_gate": {
                    "checked": pre_fp_state["called"],
                    "rejected": pre_fp_state["rejected"],
                    "observed_fingerprint": pre_fp_state["observed_fingerprint"],
                    "rejection_reason": pre_fp_state["reason"],
                },
                "expected_request_fingerprint_sha256": expected_fp,
                "observed_request_fingerprint_sha256": observed_fp,
                "fingerprint_match": fp_match,
                "fingerprint_mismatch_detected": bool(observed_fp is not None and not fp_match),
                "budget_breakdown": budget_guard.breakdown,
                "workflow_status": dto.status if dto else "EXCEPTION",
                "dto_error_code": dto.error_code if dto else None,
                "exception_class": type(caught_exc).__name__ if caught_exc else None,
                "local_json_parse_status": local_parse_status,
                "local_pydantic_validation_status": local_pydantic_status,
                "spec_validation_status": ver_step.get("validation_status") or "NOT_RECORDED",
                "compilation_status": comp_step.get("compilation_status") or "NOT_RECORDED",
                "rule_validation_status": val_step.get("validation_status") or "NOT_RECORDED",
                "external_transport_provenance_verified": bool((inv or {}).get("external_execution_verified") is True),
                "runtime_model_identity": (inv or {}).get("runtime_model"),
                "runtime_model_match": bool((inv or {}).get("model_mismatch") is False),
                "invocation_and_attempt_correlated": bool((inv or {}).get("invocation_correlated") is True),
                "scientific_eligibility": (inv or {}).get("scientific_eligibility") or "NOT_ELIGIBLE",
            }
            if pre_fp_state["rejected"]:
                abort_reason = pre_fp_state["reason"]
            elif caught_exc is not None:
                abort_reason = f"DIAGNOSTIC_EXCEPTION:{type(caught_exc).__name__}"
            elif inv and inv.get("sanitized_error_code"):
                abort_reason = f"PROVIDER_ERROR:{inv['sanitized_error_code']}"
    except Exception as outer_exc:
        abort_reason = f"RUNNER_ABORT:{type(outer_exc).__name__}:{outer_exc}"
    finally:
        if db is not None:
            db.close()
        if engine is not None:
            engine.dispose()

    post_manifest = r2._verify_protected_manifest()
    if not post_manifest["ok"]:
        abort_reason = abort_reason or "PROTECTED_ARTIFACT_MODIFIED"

    classification = _classify_diagnostic_result(
        pre_dispatch_rejected=bool(pre_fp_state["rejected"]),
        abort_reason=abort_reason,
        diag_record=diag_record,
        iso_events=iso_events,
        post_manifest_ok=bool(post_manifest["ok"]),
        require_external_provenance=(provider_factory is None),
    )

    summary = {
        "mode": "single_dispatch_strict_schema_v1",
        "configuration_version": manifest["configuration_version"],
        "evidence_scope": "INTEGRATION_DIAGNOSTIC_ONLY",
        "diagnostic_status": classification["diagnostic_status"],
        "provider_response_status": classification["provider_response_status"],
        "generation_outcome_status": classification["generation_outcome_status"],
        "actual_external_execution_eligible": classification["actual_external_execution_eligible"],
        "overall_success": classification["overall_success"],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "result_path": str(target_out),
        "staging_dir": str(run_dir),
        "staging_db": str(staging_db),
        "staging_outputs": str(staging_outputs),
        "locked_config_sanitized": {k: v for k, v in locked.items() if "KEY" not in k},
        "budget_contract": budget_cfg,
        "abort_reason": abort_reason,
        "diagnostic": diag_record,
        "isolation_events": iso_events,
        "protected_manifest_ok": post_manifest["ok"],
        "protected_matched": f"{post_manifest['matched']}/{post_manifest['total']}",
    }
    serialized = json.dumps(summary, indent=2, default=str)
    if r2._scan_secrets(serialized):
        raise RuntimeError("ABORT: Credential pattern detected in diagnostic output!")
    target_out.parent.mkdir(parents=True, exist_ok=True)
    target_out.write_text(serialized, encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="AW09-WP02A.4-B2 Strict Schema V1 Single-Dispatch P01 Runner")
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--execute-live", action="store_true")
    parser.add_argument("--confirm-human-live-authorization", action="store_true")
    parser.add_argument("--staging-root", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    if args.preflight_only:
        return run_strict_schema_preflight_only(args.staging_root or DEFAULT_STRICT_V1_PREFLIGHT_ROOT, args.out)
    if not args.execute_live:
        print("ABORT: Specify --preflight-only or (--execute-live --confirm-human-live-authorization).")
        return 2
    if not args.confirm_human_live_authorization:
        print("ABORT: --execute-live requires explicit --confirm-human-live-authorization.")
        return 2
    try:
        _require_interactive_human_confirmation()
    except RuntimeError as conf_err:
        print(str(conf_err))
        return 2

    res = run_p01_strict_schema(
        staging_root=args.staging_root or DEFAULT_STRICT_V1_STAGING_ROOT,
        out_path=args.out,
        allow_live_groq_network=True,
    )
    print(json.dumps(res, indent=2, default=str))
    return 0 if res["protected_manifest_ok"] and res["overall_success"] is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
