"""AW09-WP02A.4-B2 — Strict Schema V1 Single-Dispatch P01 Diagnostic Runner (R1 Closure).

Versioned configuration: groq_strict_schema_v1
- GROQ_STRUCTURED_OUTPUT_MODE = "json_schema"
- GROQ_STRUCTURED_OUTPUT_STRICT = "true"
- R1-F01: Authoritative step status & downstream verification extraction (SPEC_VERIFIED, RULE_COMPILED, RULE_VALIDATED, COMPLETED).
- R1-F02: Complete fail-closed classification separating provider HTTP response, execution provenance, downstream outcome, and evidence completeness.
- R1-F03: Fail-closed parse vs Pydantic schema failure semantics (NOT_DETERMINABLE when ambiguous/missing/unfamiliar).
- R1-F04: Offline preflight verifies actual locked P01 request construction, canonical fingerprint, historical evidence, and protected artifacts.
- R1-F05: Separates external transport provenance from diagnostic-level scientific_cohort_eligible (always False).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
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
HIST_INTEGRITY_MANIFEST_PATH = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_json_generation_resolution/LIVE_EVIDENCE_INTEGRITY_MANIFEST.json"
)
R2_RUNNER_PATH = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py"
)

DEFAULT_STRICT_V1_STAGING_ROOT = Path(r"C:\Temp\wp02a4_b2_strict_v1_stage")
DEFAULT_STRICT_V1_PREFLIGHT_ROOT = Path(r"C:\Temp\wp02a4_b2_strict_v1_preflight")
CONFIRMATION_PHRASE = "EXECUTE_SINGLE_P01_STRICT_SCHEMA_V1"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_JSON_DECODE_MARKERS = (
    "Expecting ",
    "Unterminated ",
    "Extra data",
    "Invalid control character",
    "JSONDecodeError",
)
_PYDANTIC_VALIDATION_MARKERS = (
    "validation error for ",
    "validation errors for ",
    "Field required",
    "Input should be ",
    "Extra inputs are not permitted",
)


class PreDispatchFingerprintError(RuntimeError):
    """Raised before SDK/transport dispatch when canonical request fingerprint is missing or mismatched."""

    def __init__(self, message: str, *, error_code: str, observed_fingerprint: Optional[str] = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.observed_fingerprint = observed_fingerprint


class _PreflightFingerprintVerifiedStop(RuntimeError):
    """Internal non-error signal used during offline preflight to halt immediately after fingerprint verification."""


def _load_r2_helpers():
    spec = importlib.util.spec_from_file_location("run_wp02a4_b2_pilot_r2", R2_RUNNER_PATH)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _verify_historical_live_evidence() -> Dict[str, Any]:
    """Verify all 4 preserved historical live evidence files against LIVE_EVIDENCE_INTEGRITY_MANIFEST.json."""
    if not HIST_INTEGRITY_MANIFEST_PATH.exists():
        return {"ok": False, "matched": 0, "total": 0, "mismatches": ["missing_historical_manifest"]}
    manifest = json.loads(HIST_INTEGRITY_MANIFEST_PATH.read_text(encoding="utf-8"))
    matched = 0
    total = 0
    mismatches = []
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
    return {
        "ok": (total == 4 and matched == 4 and not mismatches),
        "matched": matched,
        "total": total,
        "mismatches": mismatches,
    }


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
    *,
    stop_after_match: bool = False,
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
        if stop_after_match:
            state["stopped_before_sdk"] = True
            raise _PreflightFingerprintVerifiedStop("OFFLINE_PREFLIGHT_FINGERPRINT_VERIFIED")
        return observed_fp

    gp_mod.compute_request_fingerprint = _gated_compute_request_fingerprint  # type: ignore[assignment]
    try:
        yield
    finally:
        gp_mod.compute_request_fingerprint = orig_compute  # type: ignore[assignment]


def _determine_local_parse_and_schema_status(inv: Optional[Dict[str, Any]]) -> tuple[str, str]:
    """R1-F03: Classify local JSON parse vs Pydantic schema validation without assuming PASSED on unfamiliar errors."""
    if not isinstance(inv, dict):
        return "NOT_RUN", "NOT_RUN"
    if inv.get("execution_status") == "SUCCEEDED":
        return "PASSED", "PASSED"
    san_err = inv.get("sanitized_error_code")
    san_msg = inv.get("sanitized_error_message")
    if san_err == "GROQ_MALFORMED_RESPONSE":
        return "FAILED", "NOT_RUN"
    if san_err == "GROQ_SCHEMA_VALIDATION_FAILED":
        if isinstance(san_msg, str) and san_msg.strip():
            if any(tok in san_msg for tok in _JSON_DECODE_MARKERS):
                return "FAILED", "NOT_RUN"
            if any(tok in san_msg for tok in _PYDANTIC_VALIDATION_MARKERS):
                return "PASSED", "FAILED"
        return "NOT_DETERMINABLE", "NOT_DETERMINABLE"
    return "NOT_RUN", "NOT_RUN"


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
    post_hist_ok: bool = True,
    require_external_provenance: bool,
    expected_model: str = "openai/gpt-oss-20b",
    expected_fingerprint: Optional[str] = None,
) -> Dict[str, Any]:
    """Fail-closed R1-F02/R1-F05 classification separating HTTP response, provenance, downstream outcome, and completeness."""
    base_fail: Dict[str, Any] = {
        "diagnostic_status": "DIAGNOSTIC_INCOMPLETE_EVIDENCE",
        "provider_response_status": "PROVIDER_NOT_DISPATCHED",
        "provider_execution_provenance": "UNVERIFIED_OR_FAILED",
        "generation_outcome_status": "GENERATION_ABORTED_OR_INCOMPLETE",
        "diagnostic_evidence_completeness": "INCOMPLETE",
        "actual_external_execution_verified": False,
        "scientific_cohort_eligible": False,
        "overall_success": False,
    }
    if pre_dispatch_rejected:
        return {
            **base_fail,
            "diagnostic_status": "DIAGNOSTIC_ABORTED_PRE_DISPATCH",
            "provider_response_status": "PROVIDER_PRE_DISPATCH_ABORTED",
        }
    if not post_manifest_ok or not post_hist_ok or iso_events.get("blocked_writes") or iso_events.get("blocked_network"):
        return base_fail
    if not isinstance(diag_record, dict):
        if abort_reason:
            return {**base_fail, "diagnostic_status": "DIAGNOSTIC_ABORTED_PRE_DISPATCH"}
        return base_fail

    gate = diag_record.get("pre_dispatch_fingerprint_gate") or {}
    if gate.get("checked") is not True or gate.get("rejected") is not False:
        return base_fail

    exp_fp = expected_fingerprint or diag_record.get("expected_request_fingerprint_sha256")
    gate_fp = gate.get("observed_fingerprint")
    obs_fp = diag_record.get("observed_request_fingerprint_sha256")
    if (
        not isinstance(exp_fp, str)
        or not SHA256_HEX_RE.match(exp_fp)
        or gate_fp != exp_fp
        or obs_fp != exp_fp
        or diag_record.get("fingerprint_match") is not True
    ):
        return base_fail

    budget = diag_record.get("budget_breakdown") or {}
    b_total = int(budget.get("total") if budget.get("total") is not None else -1)
    b_primary = int(budget.get("primary") if budget.get("primary") is not None else -1)
    b_repair = int(budget.get("repair") if budget.get("repair") is not None else -1)
    b_retry = int(budget.get("retry") if budget.get("retry") is not None else -1)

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
        or inv.get("invocation_purpose") != "SPEC_DRAFT"
        or inv.get("request_fingerprint_sha256") != exp_fp
    ):
        return base_fail

    if b_total > 1 or b_primary > 1 or b_repair != 0 or b_retry != 0 or b_total < 0 or b_primary < 0:
        return base_fail

    if inv.get("execution_origin") == "ACTUAL_EXTERNAL_TRANSPORT" and inv.get("external_execution_verified") is True:
        prov_class = "ACTUAL_EXTERNAL_VERIFIED"
    elif inv.get("execution_origin") == "MOCK_TRANSPORT" or not require_external_provenance:
        prov_class = "MOCKED_NON_EXTERNAL"
    else:
        prov_class = "UNVERIFIED_OR_FAILED"

    ext_verified_bool = bool(
        inv.get("external_execution_verified") is True
        and inv.get("execution_origin") == "ACTUAL_EXTERNAL_TRANSPORT"
        and inv.get("endpoint_classification") == "OFFICIAL_VENDOR_ENDPOINT"
        and inv.get("effective_transport_mode") == "DIRECT_VENDOR_TLS"
    )

    # Provider error or local parse/schema failure path
    if inv.get("sanitized_error_code") or inv.get("execution_status") == "FAILED" or (inv.get("http_status") or 0) >= 400:
        if b_total != 1 or b_primary != 1:
            return base_fail
        err_code = inv.get("sanitized_error_code") or ""
        local_parse = diag_record.get("local_json_parse_status")
        local_pydantic = diag_record.get("local_pydantic_validation_status")
        if err_code == "GROQ_MALFORMED_RESPONSE" or (
            err_code == "GROQ_SCHEMA_VALIDATION_FAILED" and local_parse == "FAILED"
        ):
            gen_outcome = "GENERATION_LOCAL_PARSE_FAILED"
        elif err_code == "GROQ_SCHEMA_VALIDATION_FAILED" and local_pydantic == "FAILED":
            gen_outcome = "GENERATION_LOCAL_SCHEMA_FAILED"
        elif err_code == "GROQ_SCHEMA_VALIDATION_FAILED":
            gen_outcome = "GENERATION_LOCAL_PARSE_OR_SCHEMA_NOT_DETERMINABLE"
        else:
            gen_outcome = "GENERATION_PROVIDER_ERROR"
        provider_status = "PROVIDER_HTTP_200" if inv.get("http_status") == 200 else "PROVIDER_HTTP_ERROR"
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_PROVIDER_ERROR",
            "provider_response_status": provider_status,
            "provider_execution_provenance": prov_class,
            "generation_outcome_status": gen_outcome,
            "diagnostic_evidence_completeness": "COMPLETE",
            "actual_external_execution_verified": False,
            "scientific_cohort_eligible": False,
            "overall_success": False,
        }

    # Unexpected abort reason blocks success even if HTTP 200 was observed
    if abort_reason:
        return {
            **base_fail,
            "provider_response_status": "PROVIDER_HTTP_200" if inv.get("http_status") == 200 else "PROVIDER_HTTP_ERROR",
            "provider_execution_provenance": prov_class,
        }

    if inv.get("execution_status") != "SUCCEEDED" or inv.get("http_status") != 200:
        return base_fail

    if b_total != 1 or b_primary != 1:
        return {**base_fail, "provider_response_status": "PROVIDER_HTTP_200", "provider_execution_provenance": prov_class}

    attempts = inv.get("attempt_outcomes") or []
    if len(attempts) != 1 or attempts[0].get("attempt_number") != 1 or attempts[0].get("outcome") != "SUCCEEDED":
        return {**base_fail, "provider_response_status": "PROVIDER_HTTP_200", "provider_execution_provenance": prov_class}

    if (
        inv.get("requested_model") != expected_model
        or inv.get("runtime_model") != expected_model
        or inv.get("model_mismatch") is not False
    ):
        return {**base_fail, "provider_response_status": "PROVIDER_HTTP_200", "provider_execution_provenance": prov_class}

    if require_external_provenance:
        req_url = inv.get("actual_request_url")
        att0 = attempts[0]
        att_req_id = att0.get("provider_request_id")
        if (
            not ext_verified_bool
            or inv.get("invocation_correlated") is not True
            or not isinstance(req_url, str)
            or not req_url.startswith("https://api.groq.com/")
            or int(inv.get("sdk_invocation_count") or 0) != 1
            or int(inv.get("budget_reservation_count") or 0) != 1
            or int(inv.get("transport_dispatch_count") or 0) != 1
            or int(inv.get("transport_response_count") or 0) != 1
            or int(inv.get("actual_external_dispatch_count") or 0) != 1
            or int(inv.get("external_response_count") or 0) != 1
            or att0.get("transport_dispatched") is not True
            or att0.get("endpoint_classification") != "OFFICIAL_VENDOR_ENDPOINT"
            or att0.get("http_status") != 200
            or not isinstance(att_req_id, str)
            or not att_req_id.strip()
        ):
            return {
                **base_fail,
                "provider_response_status": "PROVIDER_HTTP_200",
                "provider_execution_provenance": "UNVERIFIED_OR_FAILED",
            }

    local_parse = diag_record.get("local_json_parse_status")
    local_pydantic = diag_record.get("local_pydantic_validation_status")
    spec_val = diag_record.get("spec_validation_status")
    comp_val = diag_record.get("compilation_status")
    rule_val = diag_record.get("rule_validation_status")
    wf_status = diag_record.get("workflow_status")

    if any(x in (None, "NOT_RECORDED", "NOT_RUN") for x in (local_parse, local_pydantic, spec_val, comp_val, rule_val, wf_status)):
        return {**base_fail, "provider_response_status": "PROVIDER_HTTP_200", "provider_execution_provenance": prov_class}

    if local_parse != "PASSED":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "provider_execution_provenance": prov_class,
            "generation_outcome_status": "GENERATION_LOCAL_PARSE_FAILED",
            "diagnostic_evidence_completeness": "COMPLETE",
            "actual_external_execution_verified": ext_verified_bool,
            "scientific_cohort_eligible": False,
            "overall_success": False,
        }
    if local_pydantic != "PASSED":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "provider_execution_provenance": prov_class,
            "generation_outcome_status": "GENERATION_LOCAL_SCHEMA_FAILED",
            "diagnostic_evidence_completeness": "COMPLETE",
            "actual_external_execution_verified": ext_verified_bool,
            "scientific_cohort_eligible": False,
            "overall_success": False,
        }
    if spec_val != "VERIFIED":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "provider_execution_provenance": prov_class,
            "generation_outcome_status": "GENERATION_SEMANTIC_NOT_VERIFIED",
            "diagnostic_evidence_completeness": "COMPLETE",
            "actual_external_execution_verified": ext_verified_bool,
            "scientific_cohort_eligible": False,
            "overall_success": False,
        }
    if comp_val != "SUCCESS":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "provider_execution_provenance": prov_class,
            "generation_outcome_status": "GENERATION_COMPILATION_FAILED",
            "diagnostic_evidence_completeness": "COMPLETE",
            "actual_external_execution_verified": ext_verified_bool,
            "scientific_cohort_eligible": False,
            "overall_success": False,
        }
    if rule_val != "CONFORMANCE_VERIFIED":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "provider_execution_provenance": prov_class,
            "generation_outcome_status": "GENERATION_RULE_VALIDATION_FAILED",
            "diagnostic_evidence_completeness": "COMPLETE",
            "actual_external_execution_verified": ext_verified_bool,
            "scientific_cohort_eligible": False,
            "overall_success": False,
        }
    if wf_status != "COMPLETED":
        return {
            "diagnostic_status": "DIAGNOSTIC_COMPLETED_HTTP_200_DOWNSTREAM_FAILED",
            "provider_response_status": "PROVIDER_HTTP_200",
            "provider_execution_provenance": prov_class,
            "generation_outcome_status": "GENERATION_WORKFLOW_NOT_COMPLETED",
            "diagnostic_evidence_completeness": "COMPLETE",
            "actual_external_execution_verified": ext_verified_bool,
            "scientific_cohort_eligible": False,
            "overall_success": False,
        }

    return {
        "diagnostic_status": "DIAGNOSTIC_COMPLETED_VERIFIED_AND_COMPILED",
        "provider_response_status": "PROVIDER_HTTP_200",
        "provider_execution_provenance": prov_class,
        "generation_outcome_status": "GENERATION_VERIFIED_AND_COMPILED",
        "diagnostic_evidence_completeness": "COMPLETE",
        "actual_external_execution_verified": ext_verified_bool,
        "scientific_cohort_eligible": False,
        "overall_success": True,
    }


def run_strict_schema_preflight_only(preflight_root: Path, out_path: Optional[Path] = None) -> int:
    """R1-F04: Offline preflight verifying readiness, protected artifacts, historical evidence, and actual P01 fingerprint."""
    r2 = _load_r2_helpers()
    manifest = json.loads(STRICT_V1_MANIFEST_PATH.read_text(encoding="utf-8"))
    case = manifest["diagnostic_case"]
    locked_cfg = manifest["locked_configuration"]
    run_dir, staging_db, staging_outputs = r2._create_unique_staging_dir(preflight_root)
    locked = r2._apply_locked_env(staging_db, staging_outputs, locked_cfg)
    target_out = out_path or (run_dir / "sanitized_strict_schema_preflight.json")
    r2._validate_non_overlapping_root(target_out, "strict_v1_preflight_out_path")
    if target_out.exists():
        raise FileExistsError(f"ABORT: Strict schema preflight output already exists: {target_out}")

    had_real_key = bool(os.getenv("GROQ_API_KEY", "").strip())
    if not had_real_key:
        os.environ["GROQ_API_KEY"] = "gsk_synthetic_strict_v1_preflight_000000"

    fp_gate_state: Dict[str, Any] = {"called": False, "rejected": False, "observed_fingerprint": None, "reason": None, "stopped_before_sdk": False}
    ticket_checks: Dict[str, Any] = {"ticket_found": False, "uuid_match": False, "raw_hash_match": False}
    budget_breakdown: Dict[str, Any] = {"total": 0, "primary": 0, "repair": 0, "retry": 0}
    iso_events: Dict[str, Any] = {"blocked_writes": [], "blocked_network": []}
    readiness: Dict[str, Any] = {}
    caps: Dict[str, Any] = {}
    manifest_res: Dict[str, Any] = {"ok": False, "matched": 0, "total": 0}
    hist_res = _verify_historical_live_evidence()
    preflight_error: Optional[str] = None
    preflight_stopped_before_sdk = False

    try:
        with r2.active_isolation_guards(allow_groq_https=False, allowed_sqlite_db=staging_db) as iso_events:
            from sqlalchemy import create_engine
            from sqlalchemy.orm import sessionmaker
            from backend.api.routes.system import get_capabilities
            from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory
            from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
            from backend.application.services.generation_workflow_service import GenerationWorkflowService
            from backend.detection_spec.groq_provider import GroqProvider, PilotExecutionContext, SharedPilotBudgetGuard
            from backend.persistence.database import Base
            from backend.persistence.models import SecurityTicketRecord

            readiness = LLMRuntimeFactory.probe_readiness_detail()
            caps = get_capabilities().model_dump(mode="json")
            manifest_res = r2._verify_protected_manifest()

            engine = create_engine(f"sqlite:///{staging_db.as_posix()}", connect_args={"check_same_thread": False})
            Base.metadata.create_all(bind=engine)
            db = sessionmaker(bind=engine)()
            try:
                ResearchRuntimeFactory.reset_cache()
                runtime = ResearchRuntimeFactory.get_research_runtime(REPO_ROOT)
                tk = db.query(SecurityTicketRecord).filter_by(ticket_id=case["source_ticket_id"]).first()
                if tk is not None:
                    ticket_checks["ticket_found"] = True
                    ticket_checks["uuid_match"] = tk.id == case["source_ticket_uuid"]
                    ticket_checks["raw_hash_match"] = tk.raw_hash == case["authoritative_raw_hash"]

                    budget_guard = SharedPilotBudgetGuard(max_dispatches=1, max_primary=1, max_repair=0, max_retry=0)
                    pilot_ctx = PilotExecutionContext(pilot_id="aw09_wp02a4_b2_strict_schema_v1_preflight", budget_guard=budget_guard)
                    provider = GroqProvider(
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
                        prompt_version="historical_v1_v2_v3",
                    )
                    svc = GenerationWorkflowService(
                        session=db,
                        retriever=runtime.retriever,
                        graph_service=runtime.graph_service,
                        grounding_adapter=runtime.grounding_adapter,
                        llm_provider=provider,
                        enable_single_turn_llm_repair=False,
                    )
                    expected_fp = case["expected_request_fingerprint_sha256"]
                    with _pre_dispatch_fingerprint_gate(expected_fp, fp_gate_state, stop_after_match=True):
                        try:
                            svc.run_generation(tk.id, mode="LIVE_GENERATION", logical_rule_id="LR-PREFLIGHT-CHECK")
                        except _PreflightFingerprintVerifiedStop:
                            pass
                    preflight_stopped_before_sdk = bool(fp_gate_state.get("stopped_before_sdk"))
                    budget_breakdown = budget_guard.breakdown
            finally:
                db.close()
                engine.dispose()
    except Exception as exc:
        preflight_error = type(exc).__name__
    finally:
        if not had_real_key:
            os.environ.pop("GROQ_API_KEY", None)

    obs_fp = fp_gate_state.get("observed_fingerprint")
    exp_fp = case["expected_request_fingerprint_sha256"]
    zero_dispatches_evidenced = bool(
        preflight_stopped_before_sdk
        and int(budget_breakdown.get("total") or 0) == 0
        and len(iso_events.get("blocked_network") or []) == 0
    )
    conditions = {
        "locked_strict_schema_config_ok": (
            locked.get("GROQ_STRUCTURED_OUTPUT_MODE") == "json_schema"
            and locked.get("GROQ_STRUCTURED_OUTPUT_STRICT") == "true"
            and locked.get("GROQ_MODEL") == "openai/gpt-oss-20b"
            and locked.get("LLM_EXECUTION_POLICY") == "external_strict"
        ),
        "ticket_identity_ok": all(ticket_checks.values()),
        "fingerprint_gate_checked": bool(fp_gate_state.get("called")),
        "fingerprint_match_ok": bool(isinstance(obs_fp, str) and obs_fp == exp_fp and fp_gate_state.get("rejected") is False),
        "zero_external_dispatches_evidenced": zero_dispatches_evidenced,
        "zero_budget_reservations": int(budget_breakdown.get("total") or 0) == 0,
        "no_blocked_isolation_events": not iso_events.get("blocked_writes") and not iso_events.get("blocked_network"),
        "protected_manifest_ok": bool(manifest_res.get("ok")),
        "historical_evidence_ok": bool(hist_res.get("ok")),
        "readiness_configured_unverified": readiness.get("readiness_state") == "configured_unverified",
        "no_preflight_exception": preflight_error is None,
    }
    preflight_passed = all(conditions.values())

    result = {
        "mode": "strict_schema_preflight_only",
        "configuration_version": manifest["configuration_version"],
        "external_llm_calls_executed": 0 if zero_dispatches_evidenced else None,
        "external_dispatch_accounting_limitation": (
            None if zero_dispatches_evidenced else "UNABLE_TO_INDEPENDENTLY_ESTABLISH_ZERO_EXTERNAL_DISPATCHES"
        ),
        "preflight_stopped_before_sdk": preflight_stopped_before_sdk,
        "external_execution_verified": False,
        "scientific_cohort_eligible": False,
        "preflight_passed": preflight_passed,
        "conditions": conditions,
        "preflight_error": preflight_error,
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
        "budget_breakdown": budget_breakdown,
        "ticket_checks": ticket_checks,
        "expected_request_fingerprint_sha256": exp_fp,
        "observed_request_fingerprint_sha256": obs_fp,
        "readiness_detail": readiness,
        "capabilities_live_generation": (caps.get("live_generation") if isinstance(caps, dict) else None),
        "isolation_events": iso_events,
        "protected_manifest_ok": manifest_res.get("ok"),
        "protected_matched": f"{manifest_res.get('matched')}/{manifest_res.get('total')}",
        "historical_evidence_ok": hist_res.get("ok"),
        "historical_evidence_matched": f"{hist_res.get('matched')}/{hist_res.get('total')}",
    }
    serialized = json.dumps(result, indent=2)
    if r2._scan_secrets(serialized):
        raise RuntimeError("Secret pattern detected in strict schema preflight output!")
    target_out.parent.mkdir(parents=True, exist_ok=True)
    with target_out.open("x", encoding="utf-8") as fh:
        fh.write(serialized)
    print(serialized)
    return 0 if preflight_passed else 1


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
        raise RuntimeError("Protected manifest failed pre-execution verification.")
    pre_hist = _verify_historical_live_evidence()
    if not pre_hist["ok"]:
        raise RuntimeError("Historical live evidence integrity failed pre-execution verification.")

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
                    prompt_version="historical_v1_v2_v3",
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
            by_stage = {s.stage_name: s for s in steps}

            draft_rec = by_stage.get("DRAFT_GENERATED") or next(
                (s for s in steps if isinstance((s.step_metadata or {}).get("provider_telemetry"), dict)),
                None,
            )
            draft_step = (draft_rec.step_metadata or {}) if draft_rec else {}
            ver_rec = by_stage.get("SPEC_VERIFIED")
            ver_step = (ver_rec.step_metadata or {}) if ver_rec else {}
            comp_rec = by_stage.get("RULE_COMPILED")
            comp_step = (comp_rec.step_metadata or {}) if comp_rec else {}
            val_rec = by_stage.get("RULE_VALIDATED")
            val_step = (val_rec.step_metadata or {}) if val_rec else {}

            inv = _extract_diagnostic_invocation(draft_step.get("provider_telemetry"))
            observed_fp = inv.get("request_fingerprint_sha256") if inv else pre_fp_state.get("observed_fingerprint")
            fp_match = bool(isinstance(observed_fp, str) and observed_fp == expected_fp)

            local_parse_status, local_pydantic_status = _determine_local_parse_and_schema_status(inv)

            spec_validation_status = ver_step.get("validation_status") or (ver_rec.status if ver_rec else "NOT_RECORDED")
            compilation_status = comp_rec.status if comp_rec else "NOT_RECORDED"
            rule_validation_status = val_step.get("conformance_status") or (val_rec.status if val_rec else "NOT_RECORDED")
            workflow_status = (run_rec.status if run_rec else None) or (dto.status if dto else "EXCEPTION")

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
                "workflow_status": workflow_status,
                "dto_error_code": dto.error_code if dto else None,
                "exception_class": type(caught_exc).__name__ if caught_exc else None,
                "local_json_parse_status": local_parse_status,
                "local_pydantic_validation_status": local_pydantic_status,
                "spec_validation_status": spec_validation_status,
                "compilation_status": compilation_status,
                "rule_validation_status": rule_validation_status,
                "rule_id": comp_step.get("rule_id"),
                "external_transport_provenance_verified": bool((inv or {}).get("external_execution_verified") is True),
                "runtime_model_identity": (inv or {}).get("runtime_model"),
                "runtime_model_match": bool((inv or {}).get("model_mismatch") is False),
                "invocation_and_attempt_correlated": bool((inv or {}).get("invocation_correlated") is True),
                "provider_telemetry_scientific_eligibility": (inv or {}).get("scientific_eligibility") or "NOT_ELIGIBLE",
                "provider_telemetry_scientific_cohort_eligible": bool((inv or {}).get("scientific_cohort_eligible") is True),
            }
            if pre_fp_state["rejected"]:
                abort_reason = pre_fp_state["reason"]
            elif caught_exc is not None:
                abort_reason = f"DIAGNOSTIC_EXCEPTION:{type(caught_exc).__name__}"
            elif inv and inv.get("sanitized_error_code"):
                abort_reason = f"PROVIDER_ERROR:{inv['sanitized_error_code']}"
    except Exception as outer_exc:
        abort_reason = f"RUNNER_ABORT:{type(outer_exc).__name__}"
    finally:
        if db is not None:
            db.close()
        if engine is not None:
            engine.dispose()

    post_manifest = r2._verify_protected_manifest()
    if not post_manifest["ok"]:
        abort_reason = abort_reason or "PROTECTED_ARTIFACT_MODIFIED"

    post_hist = _verify_historical_live_evidence()
    if not post_hist["ok"]:
        abort_reason = abort_reason or "HISTORICAL_LIVE_EVIDENCE_MODIFIED"

    classification = _classify_diagnostic_result(
        pre_dispatch_rejected=bool(pre_fp_state["rejected"]),
        abort_reason=abort_reason,
        diag_record=diag_record,
        iso_events=iso_events,
        post_manifest_ok=bool(post_manifest["ok"]),
        post_hist_ok=bool(post_hist["ok"]),
        require_external_provenance=(provider_factory is None),
        expected_model=locked["GROQ_MODEL"],
        expected_fingerprint=case["expected_request_fingerprint_sha256"],
    )

    summary = {
        "mode": "single_dispatch_strict_schema_v1",
        "configuration_version": manifest["configuration_version"],
        "evidence_scope": "INTEGRATION_DIAGNOSTIC_ONLY",
        "diagnostic_status": classification["diagnostic_status"],
        "provider_response_status": classification["provider_response_status"],
        "provider_execution_provenance": classification["provider_execution_provenance"],
        "generation_outcome_status": classification["generation_outcome_status"],
        "diagnostic_evidence_completeness": classification["diagnostic_evidence_completeness"],
        "actual_external_execution_verified": classification["actual_external_execution_verified"],
        "scientific_cohort_eligible": classification["scientific_cohort_eligible"],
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
        "historical_evidence_ok": post_hist["ok"],
        "historical_evidence_matched": f"{post_hist['matched']}/{post_hist['total']}",
    }
    serialized = json.dumps(summary, indent=2, default=str)
    if r2._scan_secrets(serialized):
        raise RuntimeError("ABORT: Credential pattern detected in diagnostic output!")
    target_out.parent.mkdir(parents=True, exist_ok=True)
    with target_out.open("x", encoding="utf-8") as fh:
        fh.write(serialized)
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
