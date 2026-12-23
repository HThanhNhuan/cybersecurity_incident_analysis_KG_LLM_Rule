"""AW09-WP02A.4-B2 — Quota-Aware Single-Case Continuation Runner (P02–P06 Only).

Preserves the original pilot (run_20261204T085930Z_c3607b), P01, N01, and all original HTTP 429
outcomes. Reuses reviewed pilot components from run_multi_category_pilot.py without modifying them.

Modes (mutually exclusive):
- --init-ledger: One-time initialization of persistent continuation budget ledger.
- --preflight-only: Offline integrity, grounding, and fingerprint verification (0 dispatches, 0 keys).
- --status: Inspect persistent ledger and separate original vs continuation denominators (0 dispatches).
- --execute-live --case-slot <P02|P03|P04|P05|P06>: Human-only single-case execution.

Exit codes:
- 0: Verified RULE_READY (or successful non-live command)
- 1: Case-level generation/semantic/compiler/timeout failure
- 2: HTTP 429 rate-limit rejection
- 3: Fatal provider authentication/configuration rejection (401/403/400)
- 4: Integrity, budget, ledger, or human-authorization violation
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.util
import json
import msvcrt
import os
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[7]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

CONT_DIR = Path(__file__).resolve().parent
PILOT_DIR = CONT_DIR.parent
ORIGINAL_PILOT_RUNNER = PILOT_DIR / "run_multi_category_pilot.py"
ORIGINAL_LIVE_JSON = (
    PILOT_DIR
    / "live_runs/run_20261204T085930Z_c3607b/LIVE_MULTI_CATEGORY_PILOT_RESULT.json"
)
ORIGINAL_LIVE_JSON_SHA256 = "50a353cb276631c830fc22e0d1c3d66441e26e2415e3a2c54c45769cb4c91448"
ORIGINAL_LIVE_JSON_BYTES = 51815
ORIGINAL_STAGING_DB = Path(
    r"C:\Users\Legion\AppData\Local\Temp\wp02a4_b2_mc_pilot_5e74229d_4w6mhzs8\pilot_staging.db"
)
ORIGINAL_STAGING_DB_SHA256 = "b33aaac80b330f2977f8a2593eea6ff0be61627ac22cd38f27e0b4f5b5d5cbb6"
ORIGINAL_STAGING_DB_BYTES = 1232896

DEFAULT_LEDGER_PATH = CONT_DIR / "continuation_budget_ledger.json"
CAMPAIGN_ID = "aw09_wp02a4_b2_continuation"
ORIGINAL_PILOT_RUN_ID = "run_20261204T085930Z_c3607b"
ELIGIBLE_CONTINUATION_SLOTS = ("P02", "P03", "P04", "P05", "P06")
MAX_CONTINUATION_DISPATCHES = 5
VALID_RESERVATION_STATUSES = {
    "RESERVED_IN_FLIGHT",
    "COMPLETED_HTTP_200",
    "COMPLETED_HTTP_429",
    "FAILED_FATAL",
    "FAILED_ERROR",
    "FAILED_TIMEOUT",
}
REQUIRED_RESERVATION_KEYS = {
    "slot",
    "continuation_run_id",
    "invocation_id",
    "status",
    "reserved_at_utc",
    "actual_transport_dispatched",
    "response_received",
    "outcome_classification",
}

_AUTH_SEAL_KEY = os.urandom(32)


class ContinuationFatalError(RuntimeError):
    """Fail-closed continuation error with explicit exit code mapping."""

    def __init__(self, code: str, message: str, *, exit_code: int = 4) -> None:
        self.code = code
        self.exit_code = exit_code
        super().__init__(f"{code}: {message}")


class HumanAuthorizationContext:
    """Process-sealed human authorization bound to a single slot and invocation."""

    def __init__(
        self,
        *,
        slot: str,
        invocation_nonce: str,
        confirmed_case_token: str,
        confirmed_quota_ready: bool,
        authorized_at_utc: str,
        seal_hmac: str,
    ) -> None:
        self.slot = slot
        self.invocation_nonce = invocation_nonce
        self.confirmed_case_token = confirmed_case_token
        self.confirmed_quota_ready = confirmed_quota_ready
        self.authorized_at_utc = authorized_at_utc
        self.seal_hmac = seal_hmac

    @classmethod
    def issue_from_interactive_confirmation(cls, case_slot: str) -> "HumanAuthorizationContext":
        if case_slot not in ELIGIBLE_CONTINUATION_SLOTS:
            raise ContinuationFatalError("INELIGIBLE_CASE_SLOT", f"Slot '{case_slot}' not in {ELIGIBLE_CONTINUATION_SLOTS}.")
        if os.getenv("SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM") != "YES_EXECUTE_MULTI_CATEGORY_PILOT":
            raise ContinuationFatalError("HUMAN_AUTHORIZATION_REQUIRED", "SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM not set.")
        if os.getenv("SIGMAGEN_QUOTA_READY_CONFIRM") != "YES_QUOTA_AVAILABLE":
            raise ContinuationFatalError("HUMAN_AUTHORIZATION_REQUIRED", "SIGMAGEN_QUOTA_READY_CONFIRM not set.")

        q_confirm = input("Confirm Groq 8000 TPM quota window is available (type QUOTA_READY): ").strip()
        if q_confirm != "QUOTA_READY":
            raise ContinuationFatalError("HUMAN_AUTHORIZATION_REQUIRED", "Quota readiness confirmation mismatch.")

        expected_token = f"EXECUTE_{case_slot}"
        c_confirm = input(f"Type {expected_token} to proceed: ").strip()
        if c_confirm != expected_token:
            raise ContinuationFatalError("HUMAN_AUTHORIZATION_REQUIRED", f"Case confirmation mismatch (expected {expected_token}).")

        nonce = uuid.uuid4().hex
        ts = datetime.now(timezone.utc).isoformat()
        msg = f"{case_slot}|{nonce}|{expected_token}|True|{ts}".encode("utf-8")
        seal = hmac.new(_AUTH_SEAL_KEY, msg, hashlib.sha256).hexdigest()
        return cls(
            slot=case_slot,
            invocation_nonce=nonce,
            confirmed_case_token=expected_token,
            confirmed_quota_ready=True,
            authorized_at_utc=ts,
            seal_hmac=seal,
        )


def _verify_human_authorization(auth_ctx: Optional[HumanAuthorizationContext], *, expected_slot: str) -> None:
    if auth_ctx is None or not isinstance(auth_ctx, HumanAuthorizationContext):
        raise ContinuationFatalError("HUMAN_AUTHORIZATION_REQUIRED", "Missing validated HumanAuthorizationContext.")
    if auth_ctx.slot != expected_slot or auth_ctx.confirmed_case_token != f"EXECUTE_{expected_slot}":
        raise ContinuationFatalError("HUMAN_AUTHORIZATION_REQUIRED", f"Authorization slot mismatch for '{expected_slot}'.")
    if not auth_ctx.confirmed_quota_ready:
        raise ContinuationFatalError("HUMAN_AUTHORIZATION_REQUIRED", "Quota readiness not confirmed.")
    msg = f"{auth_ctx.slot}|{auth_ctx.invocation_nonce}|{auth_ctx.confirmed_case_token}|True|{auth_ctx.authorized_at_utc}".encode("utf-8")
    expected_seal = hmac.new(_AUTH_SEAL_KEY, msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(auth_ctx.seal_hmac, expected_seal):
        raise ContinuationFatalError("HUMAN_AUTHORIZATION_REQUIRED", "Invalid or unsealed HumanAuthorizationContext.")


def _load_pilot_runner():
    spec = importlib.util.spec_from_file_location("run_multi_category_pilot", ORIGINAL_PILOT_RUNNER)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _compute_sha256_payload(data: Dict[str, Any], exclude_key: str) -> str:
    body = {k: v for k, v in data.items() if k != exclude_key}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _verify_original_live_evidence() -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    for label, path, exp_bytes, exp_sha in (
        ("original_live_result_json", ORIGINAL_LIVE_JSON, ORIGINAL_LIVE_JSON_BYTES, ORIGINAL_LIVE_JSON_SHA256),
        ("original_staging_db", ORIGINAL_STAGING_DB, ORIGINAL_STAGING_DB_BYTES, ORIGINAL_STAGING_DB_SHA256),
    ):
        if not path.exists():
            results[label] = {"ok": False, "reason": "missing", "path": str(path)}
            continue
        raw = path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        ok = len(raw) == exp_bytes and sha == exp_sha
        results[label] = {
            "ok": ok,
            "path": str(path),
            "bytes": len(raw),
            "expected_bytes": exp_bytes,
            "sha256": sha,
            "expected_sha256": exp_sha,
        }
    all_ok = all(v["ok"] for v in results.values())
    return {"ok": all_ok, "files": results}


def _snapshot_locked_runtime_files(pilot_dir: Path) -> Dict[str, str]:
    locked_names = (
        "run_multi_category_pilot.py",
        "PILOT_CASE_MANIFEST.json",
        "CURRENT_RUNTIME_CONFIGURATION.json",
        "REQUEST_FINGERPRINT_MANIFEST.json",
    )
    snap: Dict[str, str] = {}
    for name in locked_names:
        p = pilot_dir / name
        snap[name] = hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else "MISSING"
    return snap


def _verify_full_integrity(pilot_dir: Path, baseline_locked_hashes: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    pm_pilot = _load_pilot_runner()
    r2 = pm_pilot._load_r2_helpers()
    pre_pm = r2._verify_protected_manifest()
    pre_hist = pm_pilot._verify_ten_historical_files()
    orig_ev = _verify_original_live_evidence()
    locked_now = _snapshot_locked_runtime_files(pilot_dir)
    locked_ok = all(v != "MISSING" for v in locked_now.values())
    if baseline_locked_hashes is not None:
        locked_ok = locked_ok and (locked_now == baseline_locked_hashes)
    return {
        "ok": bool(pre_pm["ok"] and pre_hist["ok"] and orig_ev["ok"] and locked_ok),
        "protected_artifacts": pre_pm,
        "historical_evidence": pre_hist,
        "original_live_evidence": orig_ev,
        "locked_runtime_files_ok": locked_ok,
        "locked_runtime_hashes": locked_now,
    }


class PersistentContinuationLedger:
    """Durable, file-locked, checksum-verified 5-dispatch continuation budget ledger with init marker."""

    def __init__(self, ledger_path: Path = DEFAULT_LEDGER_PATH) -> None:
        self.ledger_path = ledger_path
        self.marker_path = ledger_path.with_suffix(".campaign_marker.json")
        self.lock_path = ledger_path.with_suffix(".lock")
        self._thread_lock = threading.Lock()

    @contextmanager
    def _file_lock(self):
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with self._thread_lock:
            fh = open(self.lock_path, "a+b")
            try:
                deadline = time.monotonic() + 5.0
                while True:
                    try:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise ContinuationFatalError("LEDGER_LOCK_TIMEOUT", "Could not acquire continuation ledger lock.")
                        time.sleep(0.02)
                yield
            finally:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
                fh.close()

    def _has_existing_campaign_evidence(self) -> bool:
        runs_dir = self.ledger_path.parent / "continuation_runs"
        if runs_dir.exists() and any(runs_dir.glob("run_*")):
            return True
        return False

    def initialize(self) -> Dict[str, Any]:
        with self._file_lock():
            if self.ledger_path.exists():
                raise ContinuationFatalError("LEDGER_ALREADY_EXISTS", f"Refusing to overwrite existing ledger: {self.ledger_path}")
            if self.marker_path.exists():
                raise ContinuationFatalError(
                    "CAMPAIGN_ALREADY_INITIALIZED_LEDGER_MISSING",
                    f"Campaign marker exists ({self.marker_path}) while ledger is missing; manual reviewer recovery required.",
                )
            if self._has_existing_campaign_evidence():
                raise ContinuationFatalError(
                    "CAMPAIGN_EVIDENCE_EXISTS_LEDGER_MISSING",
                    "Existing continuation run evidence detected while ledger is missing; refusing budget reinitialization.",
                )

            now = datetime.now(timezone.utc).isoformat()
            marker: Dict[str, Any] = {
                "campaign_id": CAMPAIGN_ID,
                "original_pilot_run_id": ORIGINAL_PILOT_RUN_ID,
                "max_dispatches": MAX_CONTINUATION_DISPATCHES,
                "eligible_slots": list(ELIGIBLE_CONTINUATION_SLOTS),
                "initialized_at_utc": now,
            }
            marker["marker_sha256"] = _compute_sha256_payload(marker, "marker_sha256")
            tmp_m = self.marker_path.with_suffix(".marker.tmp")
            tmp_m.write_text(json.dumps(marker, indent=2), encoding="utf-8")
            os.replace(tmp_m, self.marker_path)

            data: Dict[str, Any] = {
                "campaign_id": CAMPAIGN_ID,
                "original_pilot_run_id": ORIGINAL_PILOT_RUN_ID,
                "max_dispatches": MAX_CONTINUATION_DISPATCHES,
                "eligible_slots": list(ELIGIBLE_CONTINUATION_SLOTS),
                "used_dispatches": 0,
                "campaign_halted": False,
                "halt_reason": None,
                "reserved_slots": {},
                "created_at_utc": now,
            }
            self._write_locked(data)
            return data

    def _validate_marker_locked(self) -> None:
        if not self.marker_path.exists():
            raise ContinuationFatalError("CAMPAIGN_MARKER_MISSING", f"Campaign initialization marker missing: {self.marker_path}")
        try:
            m = json.loads(self.marker_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ContinuationFatalError("CAMPAIGN_MARKER_CORRUPTED", f"Invalid marker JSON: {type(exc).__name__}") from exc
        if not isinstance(m, dict) or m.get("marker_sha256") != _compute_sha256_payload(m, "marker_sha256"):
            raise ContinuationFatalError("CAMPAIGN_MARKER_CORRUPTED", "Campaign marker SHA-256 mismatch.")
        if (
            m.get("campaign_id") != CAMPAIGN_ID
            or m.get("original_pilot_run_id") != ORIGINAL_PILOT_RUN_ID
            or m.get("max_dispatches") != MAX_CONTINUATION_DISPATCHES
            or m.get("eligible_slots") != list(ELIGIBLE_CONTINUATION_SLOTS)
        ):
            raise ContinuationFatalError("CAMPAIGN_MARKER_INCONSISTENT", "Campaign marker identity mismatch.")

    def _read_locked(self) -> Dict[str, Any]:
        if not self.ledger_path.exists():
            if self.marker_path.exists():
                raise ContinuationFatalError(
                    "CAMPAIGN_ALREADY_INITIALIZED_LEDGER_MISSING",
                    f"Ledger missing while campaign marker exists ({self.marker_path}); manual reviewer recovery required.",
                )
            raise ContinuationFatalError("LEDGER_MISSING", f"Continuation ledger missing: {self.ledger_path}")
        self._validate_marker_locked()
        try:
            data = json.loads(self.ledger_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ContinuationFatalError("LEDGER_CORRUPTED", f"Invalid JSON in ledger: {type(exc).__name__}") from exc
        if not isinstance(data, dict):
            raise ContinuationFatalError("LEDGER_CORRUPTED", "Ledger root is not a JSON object.")
        if data.get("ledger_sha256") != _compute_sha256_payload(data, "ledger_sha256"):
            raise ContinuationFatalError("LEDGER_CORRUPTED", "Ledger SHA-256 integrity mismatch.")
        if (
            data.get("campaign_id") != CAMPAIGN_ID
            or data.get("original_pilot_run_id") != ORIGINAL_PILOT_RUN_ID
            or data.get("eligible_slots") != list(ELIGIBLE_CONTINUATION_SLOTS)
            or data.get("max_dispatches") != MAX_CONTINUATION_DISPATCHES
        ):
            raise ContinuationFatalError("LEDGER_INCONSISTENT", "Ledger campaign identity or slot scope mismatch.")
        used = data.get("used_dispatches")
        reserved = data.get("reserved_slots")
        if not isinstance(used, int) or used < 0 or used > MAX_CONTINUATION_DISPATCHES or not isinstance(reserved, dict):
            raise ContinuationFatalError("LEDGER_INCONSISTENT", "Invalid used_dispatches or reserved_slots.")
        if used != len(reserved):
            raise ContinuationFatalError("LEDGER_INCONSISTENT", f"used_dispatches ({used}) != len(reserved_slots) ({len(reserved)})")
        for s, entry in reserved.items():
            if s not in ELIGIBLE_CONTINUATION_SLOTS:
                raise ContinuationFatalError("LEDGER_INCONSISTENT", f"Ineligible slot in ledger: {s}")
            if not isinstance(entry, dict) or not REQUIRED_RESERVATION_KEYS.issubset(entry.keys()):
                raise ContinuationFatalError("LEDGER_INCONSISTENT", f"Malformed reservation entry for slot '{s}'.")
            if entry.get("slot") != s or entry.get("status") not in VALID_RESERVATION_STATUSES:
                raise ContinuationFatalError("LEDGER_INCONSISTENT", f"Invalid reservation status/slot for '{s}'.")
        return data

    def _write_locked(self, data: Dict[str, Any]) -> None:
        data["ledger_sha256"] = _compute_sha256_payload(data, "ledger_sha256")
        tmp = self.ledger_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, self.ledger_path)

    def read(self) -> Dict[str, Any]:
        with self._file_lock():
            return self._read_locked()

    def check_slot_available(self, slot: str) -> Dict[str, Any]:
        if slot not in ELIGIBLE_CONTINUATION_SLOTS:
            raise ContinuationFatalError("INELIGIBLE_CASE_SLOT", f"Slot '{slot}' not in {ELIGIBLE_CONTINUATION_SLOTS}.")
        with self._file_lock():
            data = self._read_locked()
            if data.get("campaign_halted"):
                raise ContinuationFatalError(
                    "CAMPAIGN_HALTED_FATAL_PROVIDER_REJECTION",
                    f"Campaign halted due to fatal provider rejection: {data.get('halt_reason')}",
                )
            if data["used_dispatches"] >= MAX_CONTINUATION_DISPATCHES:
                raise ContinuationFatalError("CONTINUATION_BUDGET_EXHAUSTED", "All 5 continuation dispatches already used.")
            if slot in data["reserved_slots"]:
                existing = data["reserved_slots"][slot]
                raise ContinuationFatalError(
                    "DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED",
                    f"Slot '{slot}' already has ledger state '{existing.get('status')}' (cannot rerun or reuse).",
                )
            return data

    def reserve_slot(self, slot: str, *, run_id: str, invocation_id: str) -> Dict[str, Any]:
        if slot not in ELIGIBLE_CONTINUATION_SLOTS:
            raise ContinuationFatalError("INELIGIBLE_CASE_SLOT", f"Slot '{slot}' not in {ELIGIBLE_CONTINUATION_SLOTS}.")
        with self._file_lock():
            data = self._read_locked()
            if data.get("campaign_halted"):
                raise ContinuationFatalError(
                    "CAMPAIGN_HALTED_FATAL_PROVIDER_REJECTION",
                    f"Campaign halted due to fatal provider rejection: {data.get('halt_reason')}",
                )
            if data["used_dispatches"] >= MAX_CONTINUATION_DISPATCHES:
                raise ContinuationFatalError("CONTINUATION_BUDGET_EXHAUSTED", "All 5 continuation dispatches already used.")
            if slot in data["reserved_slots"]:
                existing = data["reserved_slots"][slot]
                raise ContinuationFatalError(
                    "DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED",
                    f"Slot '{slot}' already has ledger state '{existing.get('status')}'.",
                )
            data["used_dispatches"] += 1
            data["reserved_slots"][slot] = {
                "slot": slot,
                "continuation_run_id": run_id,
                "invocation_id": invocation_id,
                "status": "RESERVED_IN_FLIGHT",
                "reserved_at_utc": datetime.now(timezone.utc).isoformat(),
                "completed_at_utc": None,
                "actual_transport_dispatched": False,
                "response_received": False,
                "http_status": None,
                "provider_request_id": None,
                "outcome_classification": "IN_FLIGHT",
            }
            self._write_locked(data)
            return data

    def reconcile_slot(
        self,
        slot: str,
        *,
        status: str,
        actual_transport_dispatched: bool,
        response_received: bool,
        http_status: Optional[int],
        provider_request_id: Optional[str],
        outcome_classification: str,
        halt_campaign_reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._file_lock():
            data = self._read_locked()
            if slot not in data["reserved_slots"]:
                raise ContinuationFatalError("LEDGER_INCONSISTENT", f"Cannot reconcile unreserved slot '{slot}'.")
            entry = data["reserved_slots"][slot]
            entry["status"] = status
            entry["actual_transport_dispatched"] = actual_transport_dispatched
            entry["response_received"] = response_received
            entry["http_status"] = http_status
            entry["provider_request_id"] = provider_request_id
            entry["outcome_classification"] = outcome_classification
            entry["completed_at_utc"] = datetime.now(timezone.utc).isoformat()
            if halt_campaign_reason:
                data["campaign_halted"] = True
                data["halt_reason"] = halt_campaign_reason
            self._write_locked(data)
            return data


class LedgerBackedBudgetGuard:
    """Pre-dispatch guard wired into GroqProvider that persists reservations to PersistentContinuationLedger."""

    def __init__(self, *, ledger: PersistentContinuationLedger, slot: str, run_id: str) -> None:
        self.ledger = ledger
        self.slot = slot
        self.run_id = run_id
        self.max_dispatches = 1
        self.max_primary = 1
        self.max_repair = 0
        self.max_retry = 0
        self.reservation_records: List[Dict[str, Any]] = []
        self.actual_dispatch_records: List[Dict[str, Any]] = []
        self.last_budget_error: Optional[str] = None
        self._dispatched_for_this_run = False

    @property
    def used_dispatches(self) -> int:
        return len(self.actual_dispatch_records)

    @property
    def remaining_dispatches(self) -> int:
        return 0 if self._dispatched_for_this_run else 1

    @property
    def breakdown(self) -> Dict[str, int]:
        return {"total": self.used_dispatches, "primary": self.used_dispatches, "repair": 0, "retry": 0}

    def check_available(self, *, purpose: str = "SPEC_DRAFT", attempt_number: int = 1) -> None:
        from backend.detection_spec.groq_provider import GroqBudgetExceededError

        if attempt_number > 1 or purpose != "SPEC_DRAFT":
            self.last_budget_error = f"PILOT_POLICY_VIOLATION: purpose={purpose}, attempt={attempt_number}"
            raise GroqBudgetExceededError(self.last_budget_error, error_code="PILOT_RETRY_BUDGET_EXCEEDED")
        if self._dispatched_for_this_run:
            self.last_budget_error = f"DUPLICATE_DISPATCH_BLOCKED: slot={self.slot}"
            raise GroqBudgetExceededError(self.last_budget_error, error_code="PILOT_DISPATCH_BUDGET_EXCEEDED")
        try:
            self.ledger.check_slot_available(self.slot)
        except ContinuationFatalError as exc:
            self.last_budget_error = str(exc)
            raise GroqBudgetExceededError(self.last_budget_error, error_code="PILOT_DISPATCH_BUDGET_EXCEEDED") from exc

    def reserve_dispatch(
        self,
        *,
        invocation_id: str,
        purpose: str = "SPEC_DRAFT",
        attempt_number: int = 1,
        actual_transport: bool = True,
        request_url: Optional[str] = None,
    ) -> int:
        from backend.detection_spec.groq_provider import GroqBudgetExceededError

        self.check_available(purpose=purpose, attempt_number=attempt_number)
        try:
            self.ledger.reserve_slot(self.slot, run_id=self.run_id, invocation_id=invocation_id)
        except ContinuationFatalError as exc:
            self.last_budget_error = str(exc)
            raise GroqBudgetExceededError(self.last_budget_error, error_code="PILOT_DISPATCH_BUDGET_EXCEEDED") from exc

        rec = {
            "slot": self.slot,
            "invocation_id": invocation_id,
            "purpose": purpose,
            "attempt_number": attempt_number,
            "request_url": request_url,
            "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        self.reservation_records.append(rec)
        if actual_transport:
            self._dispatched_for_this_run = True
            self.actual_dispatch_records.append(rec)
        return self.used_dispatches


def run_continuation_preflight(
    *,
    ledger_path: Path = DEFAULT_LEDGER_PATH,
    write_outputs: bool = True,
) -> Dict[str, Any]:
    integrity = _verify_full_integrity(PILOT_DIR)
    if not integrity["original_live_evidence"]["ok"]:
        raise ContinuationFatalError("ORIGINAL_EVIDENCE_INTEGRITY_FAILED", "Original live pilot evidence integrity check failed.")
    if not integrity["ok"]:
        raise ContinuationFatalError("INTEGRITY_MISMATCH", "Protected, historical, or locked runtime file integrity failed.")

    pm_pilot = _load_pilot_runner()
    pf = pm_pilot.run_offline_preflight(write_outputs=False, prepare_fingerprints=False)
    if not pf["preflight"]["configured_readiness"] or pf["preflight"]["fingerprints_verified_count"] != 6:
        raise ContinuationFatalError("PREFLIGHT_FAILED", "Pilot offline grounding/fingerprint preflight failed.")

    ledger_state = PersistentContinuationLedger(ledger_path).read() if ledger_path.exists() else None
    remaining_cases = [c for c in pf["cases"] if c["slot"] in ELIGIBLE_CONTINUATION_SLOTS]

    res = {
        "work_package": "AW09-WP02A.4-B2",
        "mode": "CONTINUATION_OFFLINE_PREFLIGHT",
        "configured_readiness": True,
        "verified_external_execution": False,
        "external_llm_calls": 0,
        "credential_access": 0,
        "scientific_cohort_eligible": False,
        "evidence_scope": "MULTI_CATEGORY_INTEGRATION_DIAGNOSTIC_ONLY",
        "protected_artifacts": integrity["protected_artifacts"],
        "historical_evidence": integrity["historical_evidence"],
        "original_live_evidence": integrity["original_live_evidence"],
        "locked_runtime_files_ok": integrity["locked_runtime_files_ok"],
        "ledger_initialized": ledger_state is not None,
        "ledger_used_dispatches": ledger_state["used_dispatches"] if ledger_state else 0,
        "ledger_remaining_dispatches": (MAX_CONTINUATION_DISPATCHES - ledger_state["used_dispatches"]) if ledger_state else MAX_CONTINUATION_DISPATCHES,
        "campaign_halted": bool(ledger_state.get("campaign_halted")) if ledger_state else False,
        "eligible_continuation_cases": remaining_cases,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    if write_outputs:
        CONT_DIR.mkdir(parents=True, exist_ok=True)
        (CONT_DIR / "CONTINUATION_OFFLINE_PREFLIGHT_RESULT.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        (CONT_DIR / "ORIGINAL_EVIDENCE_INTEGRITY_MANIFEST.json").write_text(
            json.dumps(integrity["original_live_evidence"], indent=2), encoding="utf-8"
        )
    return res


def get_continuation_status(*, ledger_path: Path = DEFAULT_LEDGER_PATH) -> Dict[str, Any]:
    ledger_data = PersistentContinuationLedger(ledger_path).read()
    reserved = ledger_data["reserved_slots"]
    slot_status = {}
    for s in ELIGIBLE_CONTINUATION_SLOTS:
        if s in reserved:
            slot_status[s] = reserved[s]
        else:
            slot_status[s] = {"slot": s, "status": "NOT_EXECUTED", "outcome_classification": "NOT_EXECUTED"}
    return {
        "campaign_id": ledger_data["campaign_id"],
        "campaign_halted": bool(ledger_data.get("campaign_halted")),
        "halt_reason": ledger_data.get("halt_reason"),
        "original_pilot_denominator": {
            "total_positive": 6,
            "http_200_rule_ready": 1,
            "http_429_quota_exhausted": 5,
            "n01_negative_control": "BLOCKED_NEGATIVE_CONTROL",
        },
        "continuation_denominator": {
            "eligible_slots": list(ELIGIBLE_CONTINUATION_SLOTS),
            "max_dispatches": MAX_CONTINUATION_DISPATCHES,
            "used_dispatches": ledger_data["used_dispatches"],
            "remaining_dispatches": MAX_CONTINUATION_DISPATCHES - ledger_data["used_dispatches"],
        },
        "slots": slot_status,
        "scientific_cohort_eligible": False,
    }


def _classify_outcome(
    *,
    case_slot: str,
    http_st: Optional[int],
    tel: Dict[str, Any],
    ao: List[Dict[str, Any]],
    draft_meta: Dict[str, Any],
    run_rec: Any,
    spec_rec: Any,
    rule_rec: Any,
    val_rec: Any,
    comp_meta: Dict[str, Any],
    wf_err: Optional[str],
    caught_err: Optional[str],
    cfg: Dict[str, Any],
    exp_fp: str,
    cap: Dict[str, Any],
    allow_live_groq_network: bool,
) -> tuple[str, str, int, Optional[str]]:
    final_spec_status = spec_rec.validation_status if spec_rec else "NOT_RECORDED"
    comp_status = comp_meta.get("compilation_status") or comp_meta.get("status") or ("COMPILED" if rule_rec is not None else "NOT_RECORDED")
    conf_status = val_rec.conformance_status if val_rec else "NOT_RECORDED"
    err_cat = str(tel.get("error_category") or "").upper()
    inv_err_code = str(tel.get("sanitized_error_code") or "").upper()
    inv_err_msg = str(tel.get("sanitized_error_message") or "").lower()

    if http_st in (401, 403):
        return "FAILED_FATAL_AUTH", "FAILED_FATAL", 3, f"HTTP {http_st} authentication rejection on {case_slot}"
    if http_st == 400:
        return "FAILED_FATAL_CONFIG", "FAILED_FATAL", 3, f"HTTP 400 provider configuration/schema rejection on {case_slot}"
    if http_st == 429:
        return "HTTP_429_QUOTA_EXHAUSTED", "COMPLETED_HTTP_429", 2, None
    if http_st is None and ("TIMEOUT" in err_cat or "TIMEOUT" in str(wf_err or "").upper() or "TIMEOUT" in str(caught_err or "").upper()):
        return "FAILED_TIMEOUT_OR_UNCERTAIN", "FAILED_TIMEOUT", 1, None
    if http_st is None:
        return "FAILED_TIMEOUT_OR_UNCERTAIN", "FAILED_TIMEOUT", 1, None
    if http_st == 200 and not draft_meta.get("draft"):
        return "REJECTED_JSON_GENERATION", "COMPLETED_HTTP_200", 1, None
    if wf_err == "DETECTION_SPEC_NOT_VERIFIED" or final_spec_status in ("NEEDS_REVISION", "REJECTED"):
        return "REJECTED_SEMANTIC", "COMPLETED_HTTP_200", 1, None
    if wf_err == "COMPILATION_FAILED" or comp_status in ("FAILED", "INVALID_SPECIFICATION", "UNSUPPORTED"):
        return "REJECTED_COMPILER", "COMPLETED_HTTP_200", 1, None

    # Complete live/persisted RULE_READY verification
    model_ok = tel.get("requested_model") == cfg["model"] and tel.get("runtime_model") == cfg["model"]
    fp_ok = exp_fp == cap.get("observed_fingerprint") == tel.get("request_fingerprint_sha256")
    ids_ok = bool(tel.get("invocation_id")) and bool(tel.get("provider_request_id"))
    persisted_ok = (
        run_rec is not None
        and getattr(run_rec, "status", None) == "COMPLETED"
        and getattr(run_rec, "current_stage", None) == "RULE_READY"
        and final_spec_status == "VERIFIED"
        and rule_rec is not None
        and bool(getattr(rule_rec, "id", None))
        and bool(getattr(rule_rec, "artifact_sha256", None))
        and conf_status == "CONFORMANCE_VERIFIED"
    )
    prov_ok = (not allow_live_groq_network) or (
        tel.get("external_execution_verified") is True
        and tel.get("vendor_execution_provenance") == "VENDOR_RESPONSE_CORROBORATED"
        and tel.get("execution_origin") == "ACTUAL_EXTERNAL_TRANSPORT"
        and tel.get("endpoint_classification") == "OFFICIAL_VENDOR_ENDPOINT"
        and tel.get("provider_trusted_external") is True
        and tel.get("provider_vendor") == "groq"
    )
    if http_st == 200 and model_ok and fp_ok and ids_ok and persisted_ok and prov_ok:
        return "COMPLETED_RULE_READY", "COMPLETED_HTTP_200", 0, None

    return f"FAILED_{wf_err or 'VERIFICATION_INCOMPLETE'}", "FAILED_ERROR", 1, None


def execute_single_continuation_case(
    *,
    case_slot: str,
    ledger_path: Path = DEFAULT_LEDGER_PATH,
    staging_root: Optional[Path] = None,
    out_dir: Optional[Path] = None,
    provider_factory: Optional[Callable[[Any, Dict[str, Any]], Any]] = None,
    allow_live_groq_network: bool = False,
    human_auth: Optional[HumanAuthorizationContext] = None,
) -> Dict[str, Any]:
    if case_slot not in ELIGIBLE_CONTINUATION_SLOTS:
        raise ContinuationFatalError("INELIGIBLE_CASE_SLOT", f"Only {ELIGIBLE_CONTINUATION_SLOTS} are eligible; got {case_slot!r}.")

    if allow_live_groq_network:
        _verify_human_authorization(human_auth, expected_slot=case_slot)
        if provider_factory is not None:
            raise ContinuationFatalError("UNSAFE_LIVE_OVERRIDE", "Live execution cannot accept injected provider_factory.")
        if ledger_path.resolve() != DEFAULT_LEDGER_PATH.resolve():
            raise ContinuationFatalError("UNSAFE_LIVE_OVERRIDE", "Live execution cannot use an alternate campaign ledger.")
        if staging_root is not None or out_dir is not None:
            raise ContinuationFatalError("UNSAFE_LIVE_OVERRIDE", "Live execution cannot accept custom staging_root or out_dir.")
    elif provider_factory is None:
        raise ContinuationFatalError("OFFLINE_ISOLATION_VIOLATION", "Offline mode requires provider_factory.")

    ledger = PersistentContinuationLedger(ledger_path)
    ledger.check_slot_available(case_slot)

    baseline_locked = _snapshot_locked_runtime_files(PILOT_DIR)
    run_continuation_preflight(ledger_path=ledger_path, write_outputs=False)

    pm_pilot = _load_pilot_runner()
    cfg = json.loads((PILOT_DIR / "CURRENT_RUNTIME_CONFIGURATION.json").read_text(encoding="utf-8"))
    case_manifest = json.loads((PILOT_DIR / "PILOT_CASE_MANIFEST.json").read_text(encoding="utf-8"))
    fp_manifest = json.loads((PILOT_DIR / "REQUEST_FINGERPRINT_MANIFEST.json").read_text(encoding="utf-8"))["fingerprints"]

    case = [c for c in case_manifest["cases"] if c["slot"] == case_slot][0]
    exp_fp = fp_manifest[case_slot]["canonical_request_fingerprint_sha256"]

    if allow_live_groq_network:
        api_key = os.getenv("GROQ_API_KEY", "").strip()
        if not api_key:
            raise ContinuationFatalError("CREDENTIAL_MISSING", "GROQ_API_KEY missing from process environment.")
    else:
        api_key = "gsk_offline_mock_cont_0000"

    run_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    cont_run_id = f"cont_{case_slot}_{run_ts}_{uuid.uuid4().hex[:6]}"
    run_out_dir = (out_dir or (CONT_DIR / "continuation_runs" / f"run_{run_ts}_{case_slot}_{uuid.uuid4().hex[:6]}")).resolve()
    run_out_dir.mkdir(parents=True, exist_ok=True)
    out_file = (run_out_dir / f"CONTINUATION_{case_slot}_RESULT.json").resolve()

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.seed.authoritative_seed_loader import AuthoritativeSeedLoader
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    from backend.detection_spec.groq_provider import GroqProvider, PilotExecutionContext
    from backend.persistence.database import Base
    from backend.persistence.models import (
        DetectionSpecificationRecord,
        DraftRevisionAttemptRecord,
        GenerationRunRecord,
        GenerationStepRecord,
        SigmaRuleRecord,
        ValidationRunRecord,
    )

    stage_dir = (staging_root or Path(tempfile.mkdtemp(prefix=f"wp02a4_b2_cont_{case_slot}_"))).resolve()
    stage_dir.mkdir(parents=True, exist_ok=True)
    db_path = (stage_dir / f"continuation_{case_slot}.db").resolve()
    eng = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    db = sessionmaker(bind=eng)()

    guard = LedgerBackedBudgetGuard(ledger=ledger, slot=case_slot, run_id=cont_run_id)
    pilot_ctx = PilotExecutionContext(pilot_id=cont_run_id, budget_guard=guard)

    try:
        with pm_pilot._offline_network_guard(enabled=(not allow_live_groq_network)):
            AuthoritativeSeedLoader(db).seed_all()
            ResearchRuntimeFactory.reset_cache()
            rt = ResearchRuntimeFactory.get_research_runtime(REPO_ROOT)
            rec = pm_pilot._seed_case_ticket(db, case)

            prov = (
                provider_factory(pilot_ctx, case)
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
                    pilot_context=pilot_ctx,
                    pilot_mode=True,
                )
            )
            if getattr(prov, "max_retries", None) != 0:
                raise ContinuationFatalError("PROVIDER_CONFIGURATION_REJECTION", f"max_retries={getattr(prov, 'max_retries', None)} != 0", exit_code=3)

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
            caught_err: Optional[str] = None
            dto = None
            with pm_pilot._fingerprint_gate(stop_before_dispatch=False, expected_fp=exp_fp, require_expected_fp=True, capture=cap):
                try:
                    dto, _ = svc.run_generation(rec.id, mode="LIVE_GENERATION", logical_rule_id=f"LR-CONT-{case_slot}")
                except Exception as exc:
                    caught_err = f"{type(exc).__name__}:{exc}"

            if cap.get("fatal_abort") is not None:
                raise ContinuationFatalError("FINGERPRINT_MISMATCH", str(cap["fatal_abort"]))
            if guard.last_budget_error is not None:
                raise ContinuationFatalError("BUDGET_VIOLATION", guard.last_budget_error)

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
            tel = draft_meta.get("provider_telemetry") or {}
            http_st = tel.get("http_status")
            ao = tel.get("attempt_outcomes") or []
            wf_err = run_rec.error_code if run_rec else (dto.error_code if dto else caught_err)
            final_spec_status = spec_rec.validation_status if spec_rec else spec_meta.get("validation_status", "NOT_RECORDED")
            comp_status = comp_meta.get("compilation_status") or comp_meta.get("status") or ("COMPILED" if rule_rec is not None else "NOT_RECORDED")
            conf_status = val_rec.conformance_status if val_rec else "NOT_RECORDED"

            outcome_cls, ledger_st, exit_code, halt_reason = _classify_outcome(
                case_slot=case_slot,
                http_st=http_st,
                tel=tel,
                ao=ao,
                draft_meta=draft_meta,
                run_rec=run_rec,
                spec_rec=spec_rec,
                rule_rec=rule_rec,
                val_rec=val_rec,
                comp_meta=comp_meta,
                wf_err=wf_err,
                caught_err=caught_err,
                cfg=cfg,
                exp_fp=exp_fp,
                cap=cap,
                allow_live_groq_network=allow_live_groq_network,
            )

            confirmed_transport = bool(guard.used_dispatches > 0 and http_st is not None)
            if guard.reservation_records:
                ledger.reconcile_slot(
                    case_slot,
                    status=ledger_st,
                    actual_transport_dispatched=confirmed_transport,
                    response_received=(http_st is not None),
                    http_status=http_st,
                    provider_request_id=tel.get("provider_request_id"),
                    outcome_classification=outcome_cls,
                    halt_campaign_reason=halt_reason,
                )

            err_cat = str(tel.get("error_category") or "").upper()
            inv_err_code = str(tel.get("sanitized_error_code") or "").upper()
            inv_err_msg = str(tel.get("sanitized_error_message") or "").lower()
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

            provider_att_id = (
                next((a.get("attempt_id") for a in ao if isinstance(a, dict) and a.get("attempt_id")), None)
                or "NOT_RECORDED"
            )
            actual_tokens = (
                {"prompt_tokens": tel.get("prompt_tokens"), "completion_tokens": tel.get("completion_tokens"), "total_tokens": tel.get("total_tokens")}
                if tel.get("total_tokens") is not None
                else "NOT_RECORDED"
            )
            post_integrity = _verify_full_integrity(PILOT_DIR, baseline_locked_hashes=baseline_locked)

            result = {
                "work_package": "AW09-WP02A.4-B2",
                "phase": "QUOTA_AWARE_SINGLE_CASE_CONTINUATION",
                "execution_mode": "LIVE_EXTERNAL" if allow_live_groq_network else "OFFLINE_MOCK",
                "continuation_run_id": cont_run_id,
                "original_pilot_run_id": ORIGINAL_PILOT_RUN_ID,
                "selected_slot": case_slot,
                "source_ticket_id": case["source_ticket_id"],
                "original_raw_input_hash": rec.raw_hash,
                "staging_db_path": str(db_path),
                "continuation_output_dir": str(run_out_dir),
                "output_file": str(out_file),
                "expected_request_fingerprint_sha256": exp_fp,
                "observed_request_fingerprint_sha256": cap.get("observed_fingerprint") or "NOT_RECORDED",
                "persisted_request_fingerprint_sha256": tel.get("request_fingerprint_sha256") or "NOT_RECORDED",
                "generation_run_id": run_id,
                "persisted_generation_status": getattr(run_rec, "status", None) or "NOT_RECORDED",
                "persisted_current_stage": getattr(run_rec, "current_stage", None) or "NOT_RECORDED",
                "invocation_id": tel.get("invocation_id") or "NOT_RECORDED",
                "actual_provider_attempt_id": provider_att_id,
                "attempt_number": ao[0].get("attempt_number") if ao else "NOT_RECORDED",
                "provider_request_id": tel.get("provider_request_id") or "NOT_RECORDED",
                "http_status": http_st,
                "transport_provenance": tel.get("vendor_execution_provenance") or "NOT_RECORDED",
                "requested_model": tel.get("requested_model") or "NOT_RECORDED",
                "runtime_model": tel.get("runtime_model") or "NOT_RECORDED",
                "actual_external_execution_verified": bool(tel.get("external_execution_verified", False)) and allow_live_groq_network,
                "json_parse_status": json_parse_st,
                "pydantic_validation_status": pydantic_val_st,
                "final_spec_status": final_spec_status,
                "deterministic_revision_attempt_ids": [r.id for r in rev_rows],
                "sigma_compilation_status": comp_status,
                "sigma_conformance_status": conf_status,
                "rule_id": rule_rec.id if rule_rec else None,
                "rule_artifact_sha256": rule_rec.artifact_sha256 if rule_rec else None,
                "kg_lineage": spec_meta.get("evidence_lineage") or "NOT_RECORDED",
                "actual_token_usage": actual_tokens,
                "rate_limit_metadata": {
                    "sanitized_error_code": tel.get("sanitized_error_code"),
                    "sanitized_error_message": tel.get("sanitized_error_message"),
                    "retry_after_seconds": ao[0].get("retry_after_seconds") if ao else None,
                },
                "reservations": len(guard.reservation_records),
                "confirmed_transport_dispatched": confirmed_transport,
                "actual_external_dispatches": guard.used_dispatches if (allow_live_groq_network and http_st is not None) else 0,
                "mock_dispatches": guard.used_dispatches if (not allow_live_groq_network) else 0,
                "responses_received": 1 if http_st is not None else 0,
                "outcome_classification": outcome_cls,
                "recommended_exit_code": exit_code,
                "post_execution_integrity": {
                    "ok": post_integrity["ok"],
                    "protected_artifacts_ok": post_integrity["protected_artifacts"]["ok"],
                    "historical_evidence_ok": post_integrity["historical_evidence"]["ok"],
                    "original_live_evidence_ok": post_integrity["original_live_evidence"]["ok"],
                    "locked_runtime_files_ok": post_integrity["locked_runtime_files_ok"],
                },
                "evidence_scope": "MULTI_CATEGORY_INTEGRATION_DIAGNOSTIC_ONLY",
                "scientific_cohort_eligible": False,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
            out_file.write_text(json.dumps(result, indent=2), encoding="utf-8")

            if not post_integrity["ok"]:
                raise ContinuationFatalError("POST_EXECUTION_INTEGRITY_FAILED", "Post-execution integrity verification failed.", exit_code=4)
            if http_st in (401, 403):
                raise ContinuationFatalError("PROVIDER_AUTH_REJECTION", f"HTTP {http_st} authentication rejection.", exit_code=3)
            if http_st == 400:
                raise ContinuationFatalError("PROVIDER_CONFIGURATION_REJECTION", "HTTP 400 provider configuration/schema rejection.", exit_code=3)
            return result
    finally:
        db.close()
        eng.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description="AW09-WP02A.4-B2 Quota-Aware Single-Case Continuation")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--init-ledger", action="store_true", help="One-time initialization of persistent 5-dispatch continuation ledger.")
    mode.add_argument("--preflight-only", action="store_true", help="Run offline preflight without external dispatches.")
    mode.add_argument("--status", action="store_true", help="Inspect persistent continuation ledger status.")
    mode.add_argument("--execute-live", action="store_true", help="Human-only live single-case execution.")
    parser.add_argument("--case-slot", type=str, default=None, help="Single eligible slot for --execute-live: P02, P03, P04, P05, or P06.")
    args = parser.parse_args()

    try:
        if args.init_ledger:
            if args.case_slot is not None:
                raise ContinuationFatalError("INVALID_CLI_COMBINATION", "--case-slot is only valid with --execute-live.")
            data = PersistentContinuationLedger().initialize()
            print(json.dumps(data, indent=2))
            return 0

        if args.status:
            if args.case_slot is not None:
                raise ContinuationFatalError("INVALID_CLI_COMBINATION", "--case-slot is only valid with --execute-live.")
            print(json.dumps(get_continuation_status(), indent=2))
            return 0

        if args.preflight_only:
            if args.case_slot is not None:
                raise ContinuationFatalError("INVALID_CLI_COMBINATION", "--case-slot is only valid with --execute-live.")
            res = run_continuation_preflight(write_outputs=True)
            print(json.dumps(res, indent=2))
            return 0

        if not args.case_slot or args.case_slot not in ELIGIBLE_CONTINUATION_SLOTS:
            raise ContinuationFatalError("INELIGIBLE_CASE_SLOT", f"Invalid or missing --case-slot. Must be one of {ELIGIBLE_CONTINUATION_SLOTS}.")
        auth_ctx = HumanAuthorizationContext.issue_from_interactive_confirmation(args.case_slot)
        res = execute_single_continuation_case(
            case_slot=args.case_slot,
            allow_live_groq_network=True,
            human_auth=auth_ctx,
        )
        print(
            json.dumps(
                {
                    k: res[k]
                    for k in (
                        "selected_slot",
                        "http_status",
                        "outcome_classification",
                        "rule_id",
                        "staging_db_path",
                        "output_file",
                        "post_execution_integrity",
                    )
                },
                indent=2,
            )
        )
        return int(res.get("recommended_exit_code", 1))
    except ContinuationFatalError as exc:
        print(json.dumps({"error_code": exc.code, "message": str(exc), "exit_code": exc.exit_code}, indent=2), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
