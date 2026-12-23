"""AW09-WP02A.4-B2-PREFLIGHT-R2 Hardened Single-Process Pilot Runner.

Implements R1-F01 through R1-F08:
- Canonical ticket resolution from manifest with pre-dispatch UUID & raw_hash verification.
- WP02A.2 lineage & prompt-exposure verification (DISCOVERED/SELECTED/INCLUDED/SERIALIZED/CITED/VERIFIED).
- Case-scoped N01 zero-dispatch guard before transport + strict post-N01 isolation & integrity gate.
- Independent primary, repair, and retry telemetry enforcement; fails closed on missing telemetry.
- Complete separate primary & repair invocation records; never infers COMPILED from rule existence.
- Active isolation guards (builtins.open, io.open, Path.open, os.open, delete/rename/replace,
  shutil, sqlite3.connect, socket.connect & connect_ex) activated BEFORE backend imports.
- Live network disabled by default (allow_live_groq_network=False); human CLI live execution
  requires explicit --execute-live --confirm-human-live-authorization.

Note: Process-level Python monkeypatch guards are defense-in-depth for controlled single-process
runs and do NOT constitute an OS-level security sandbox.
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

DEFAULT_STAGING_ROOT = Path(r"C:\Temp\wp02a4_b2_pilot_runs_r2")
DEFAULT_PREFLIGHT_ROOT = Path(r"C:\Temp\wp02a4_b2_preflight_r2")
MANIFEST_PATH = Path(__file__).resolve().parent / "wp02a4_b2_pilot_manifest_r2.json"
PROTECTED_MANIFEST_PATH = Path(__file__).resolve().parent / "wp02a4_b2_preflight_r2_protected_before.json"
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
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r1",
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
    """Raised when an active write, SQLite, or network isolation boundary is violated."""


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


def _validate_non_overlapping_root(root_path: Path, label: str) -> None:
    resolved = root_path.resolve().as_posix().lower().rstrip("/")
    repo_prefix = REPO_ROOT.resolve().as_posix().lower().rstrip("/")
    if _is_protected_path(root_path) is not None:
        raise PilotIsolationViolationError(f"{label} overlaps protected path: {root_path}")
    for rel in PROTECTED_PREFIXES:
        target = f"{repo_prefix}/{rel.lower()}"
        if target == resolved or target.startswith(resolved + "/"):
            raise PilotIsolationViolationError(f"{label} encloses protected path '{rel}': {root_path}")


@contextlib.contextmanager
def active_isolation_guards(
    *,
    allow_groq_https: bool,
    allowed_sqlite_db: Optional[Path] = None,
) -> Iterator[Dict[str, List[str]]]:
    """Enforce active write/SQLite/filesystem/network guards before backend imports."""
    events: Dict[str, List[str]] = {"blocked_writes": [], "blocked_network": []}

    orig_open = builtins.open
    orig_io_open = io.open
    orig_path_open = Path.open
    orig_os_open = os.open
    orig_os_remove = os.remove
    orig_os_unlink = os.unlink
    orig_os_rename = os.rename
    orig_os_replace = os.replace
    orig_path_unlink = Path.unlink
    orig_path_rename = Path.rename
    orig_path_replace = Path.replace
    orig_shutil_copy = shutil.copy
    orig_shutil_copy2 = shutil.copy2
    orig_shutil_move = shutil.move
    orig_shutil_rmtree = shutil.rmtree
    orig_sqlite_connect = sqlite3.connect
    orig_sock_connect = socket.socket.connect
    orig_sock_connect_ex = socket.socket.connect_ex

    def _block_write(op: str, target: Any) -> None:
        hit = _is_protected_path(target)
        if hit is not None:
            msg = f"ACTIVE_WRITE_BLOCKED:{op} -> {hit}"
            events["blocked_writes"].append(msg)
            raise PilotIsolationViolationError(msg)

    def _check_mode_write(op: str, file_arg: Any, mode: str) -> None:
        if any(m in mode for m in ("w", "a", "x", "+")):
            _block_write(op, file_arg)

    def _guarded_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        _check_mode_write("open", file, str(mode))
        return orig_open(file, mode, *args, **kwargs)

    def _guarded_io_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        _check_mode_write("io.open", file, str(mode))
        return orig_io_open(file, mode, *args, **kwargs)

    def _guarded_path_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        _check_mode_write("Path.open", self, str(mode))
        return orig_path_open(self, mode, *args, **kwargs)

    def _guarded_os_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC
        if flags & write_flags:
            _block_write("os.open", path)
        return orig_os_open(path, flags, *args, **kwargs)

    def _guarded_remove(path: Any, *args: Any, **kwargs: Any) -> Any:
        _block_write("os.remove", path)
        return orig_os_remove(path, *args, **kwargs)

    def _guarded_unlink(path: Any, *args: Any, **kwargs: Any) -> Any:
        _block_write("os.unlink", path)
        return orig_os_unlink(path, *args, **kwargs)

    def _guarded_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        _block_write("os.rename(src)", src)
        _block_write("os.rename(dst)", dst)
        return orig_os_rename(src, dst, *args, **kwargs)

    def _guarded_replace(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        _block_write("os.replace(src)", src)
        _block_write("os.replace(dst)", dst)
        return orig_os_replace(src, dst, *args, **kwargs)

    def _guarded_path_unlink(self: Path, *args: Any, **kwargs: Any) -> Any:
        _block_write("Path.unlink", self)
        return orig_path_unlink(self, *args, **kwargs)

    def _guarded_path_rename(self: Path, target: Any) -> Path:
        _block_write("Path.rename(src)", self)
        _block_write("Path.rename(dst)", target)
        return orig_path_rename(self, target)

    def _guarded_path_replace(self: Path, target: Any) -> Path:
        _block_write("Path.replace(src)", self)
        _block_write("Path.replace(dst)", target)
        return orig_path_replace(self, target)

    def _guarded_copy(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        _block_write("shutil.copy", dst)
        return orig_shutil_copy(src, dst, *args, **kwargs)

    def _guarded_copy2(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        _block_write("shutil.copy2", dst)
        return orig_shutil_copy2(src, dst, *args, **kwargs)

    def _guarded_move(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
        _block_write("shutil.move(src)", src)
        _block_write("shutil.move(dst)", dst)
        return orig_shutil_move(src, dst, *args, **kwargs)

    def _guarded_rmtree(path: Any, *args: Any, **kwargs: Any) -> Any:
        _block_write("shutil.rmtree", path)
        return orig_shutil_rmtree(path, *args, **kwargs)

    def _guarded_sqlite_connect(database: Any, *args: Any, **kwargs: Any) -> sqlite3.Connection:
        db_str = str(database)
        is_uri_ro = db_str.startswith("file:") and "mode=ro" in db_str
        if db_str != ":memory:" and not is_uri_ro:
            clean_path = db_str[5:].split("?", 1)[0] if db_str.startswith("file:") else db_str
            if _is_protected_path(clean_path) is not None:
                _block_write("sqlite3.connect", clean_path)
            if allowed_sqlite_db is not None:
                try:
                    if Path(clean_path).resolve() != allowed_sqlite_db.resolve():
                        msg = f"ACTIVE_SQLITE_BLOCKED:{clean_path}"
                        events["blocked_writes"].append(msg)
                        raise PilotIsolationViolationError(msg)
                except PilotIsolationViolationError:
                    raise
                except Exception:
                    pass
        return orig_sqlite_connect(database, *args, **kwargs)

    def _check_network_dest(address: Any) -> None:
        host = address[0] if isinstance(address, tuple) and address else str(address)
        port = address[1] if isinstance(address, tuple) and len(address) > 1 else None
        h_low = str(host).lower()
        is_loopback = h_low in ("127.0.0.1", "localhost", "::1")
        if is_loopback:
            return
        if allow_groq_https and port == 443:
            if h_low == "api.groq.com":
                return
            allowed_ips = set()
            try:
                for info in socket.getaddrinfo("api.groq.com", 443):
                    allowed_ips.add(info[4][0].lower())
            except Exception:
                pass
            if h_low in allowed_ips:
                return
        msg = f"UNEXPECTED_NETWORK_DESTINATION: ({host}, {port})"
        events["blocked_network"].append(msg)
        raise PilotIsolationViolationError(msg)

    def _guarded_connect(self: socket.socket, address: Any) -> Any:
        _check_network_dest(address)
        return orig_sock_connect(self, address)

    def _guarded_connect_ex(self: socket.socket, address: Any) -> int:
        _check_network_dest(address)
        return orig_sock_connect_ex(self, address)

    builtins.open = _guarded_open  # type: ignore[assignment]
    io.open = _guarded_io_open  # type: ignore[assignment]
    Path.open = _guarded_path_open  # type: ignore[assignment]
    os.open = _guarded_os_open  # type: ignore[assignment]
    os.remove = _guarded_remove  # type: ignore[assignment]
    os.unlink = _guarded_unlink  # type: ignore[assignment]
    os.rename = _guarded_rename  # type: ignore[assignment]
    os.replace = _guarded_replace  # type: ignore[assignment]
    Path.unlink = _guarded_path_unlink  # type: ignore[assignment]
    Path.rename = _guarded_path_rename  # type: ignore[assignment]
    Path.replace = _guarded_path_replace  # type: ignore[assignment]
    shutil.copy = _guarded_copy  # type: ignore[assignment]
    shutil.copy2 = _guarded_copy2  # type: ignore[assignment]
    shutil.move = _guarded_move  # type: ignore[assignment]
    shutil.rmtree = _guarded_rmtree  # type: ignore[assignment]
    sqlite3.connect = _guarded_sqlite_connect  # type: ignore[assignment]
    socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
    socket.socket.connect_ex = _guarded_connect_ex  # type: ignore[method-assign]
    try:
        yield events
    finally:
        builtins.open = orig_open
        io.open = orig_io_open
        Path.open = orig_path_open
        os.open = orig_os_open
        os.remove = orig_os_remove
        os.unlink = orig_os_unlink
        os.rename = orig_os_rename
        os.replace = orig_os_replace
        Path.unlink = orig_path_unlink
        Path.rename = orig_path_rename
        Path.replace = orig_path_replace
        shutil.copy = orig_shutil_copy
        shutil.copy2 = orig_shutil_copy2
        shutil.move = orig_shutil_move
        shutil.rmtree = orig_shutil_rmtree
        sqlite3.connect = orig_sqlite_connect
        socket.socket.connect = orig_sock_connect
        socket.socket.connect_ex = orig_sock_connect_ex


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
    _validate_non_overlapping_root(base_root, "staging_root")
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


def _apply_locked_env(staging_db: Path, staging_outputs: Path, manifest_cfg: Dict[str, Any]) -> Dict[str, str]:
    base_url = str(manifest_cfg["GROQ_BASE_URL"]).strip()
    if base_url != "https://api.groq.com/openai/v1":
        raise ValueError(f"Invalid GROQ_BASE_URL in manifest: {base_url!r}")
    locked = {
        "LLM_PROVIDER": str(manifest_cfg["LLM_PROVIDER"]),
        "LLM_EXECUTION_POLICY": str(manifest_cfg["LLM_EXECUTION_POLICY"]),
        "GROQ_LIVE_ENABLED": str(manifest_cfg["GROQ_LIVE_ENABLED"]),
        "GROQ_MODEL": str(manifest_cfg["GROQ_MODEL"]),
        "GROQ_BASE_URL": base_url,
        "GROQ_STRUCTURED_OUTPUT_MODE": str(manifest_cfg["GROQ_STRUCTURED_OUTPUT_MODE"]),
        "GROQ_STRUCTURED_OUTPUT_STRICT": str(manifest_cfg["GROQ_STRUCTURED_OUTPUT_STRICT"]),
        "GROQ_TIMEOUT_SECONDS": str(manifest_cfg["GROQ_TIMEOUT_SECONDS"]),
        "GEMINI_LIVE_ENABLED": str(manifest_cfg["GEMINI_LIVE_ENABLED"]),
        "OPENAI_LIVE_ENABLED": str(manifest_cfg["OPENAI_LIVE_ENABLED"]),
        "CONTROLLED_LLM_ENABLED": str(manifest_cfg["CONTROLLED_LLM_ENABLED"]),
        "WEBHOOK_ENABLED": str(manifest_cfg["WEBHOOK_ENABLED"]),
        "APP_DATABASE_URL": f"sqlite:///{staging_db.as_posix()}",
        "APP_PILOT_OUTPUT_DIR": str(staging_outputs),
        "SIGMAGEN_ISOLATED_OUTPUT_DIR": str(staging_outputs),
    }
    for k, v in locked.items():
        os.environ[k] = v
    return locked


def _extract_invocation_record(tel: Optional[Dict[str, Any]], *, fallback_purpose: str) -> Optional[Dict[str, Any]]:
    if not isinstance(tel, dict) or not tel:
        return None
    return {
        "invocation_id": tel.get("invocation_id"),
        "invocation_purpose": tel.get("invocation_purpose") or fallback_purpose,
        "generation_run_id": tel.get("generation_run_id"),
        "provider_vendor": tel.get("provider_vendor"),
        "requested_model": tel.get("requested_model"),
        "runtime_model": tel.get("runtime_model"),
        "model_mismatch": tel.get("model_mismatch"),
        "request_fingerprint_sha256": tel.get("request_fingerprint_sha256"),
        "fingerprint_scope": tel.get("fingerprint_scope"),
        "provider_request_id": tel.get("provider_request_id"),
        "actual_request_url": tel.get("actual_request_url"),
        "endpoint_classification": tel.get("endpoint_classification"),
        "effective_transport_mode": tel.get("effective_transport_mode"),
        "invocation_correlated": tel.get("invocation_correlated"),
        "sdk_invocation_count": tel.get("sdk_invocation_count"),
        "budget_reservation_count": tel.get("budget_reservation_count"),
        "transport_dispatch_count": tel.get("transport_dispatch_count"),
        "transport_response_count": tel.get("transport_response_count"),
        "actual_external_dispatch_count": tel.get("actual_external_dispatch_count"),
        "external_response_count": tel.get("external_response_count"),
        "http_status": tel.get("http_status"),
        "attempt_outcomes": tel.get("attempt_outcomes") or [],
        "latency_ms": tel.get("latency_ms"),
        "prompt_tokens": tel.get("prompt_tokens"),
        "completion_tokens": tel.get("completion_tokens"),
        "total_tokens": tel.get("total_tokens"),
        "execution_status": tel.get("execution_status"),
        "error_category": tel.get("error_category"),
        "sanitized_error_code": tel.get("sanitized_error_code"),
        "sanitized_error_message": tel.get("sanitized_error_message"),
        "external_execution_verified": tel.get("external_execution_verified"),
        "scientific_eligibility": tel.get("scientific_eligibility"),
        "scientific_cohort_eligible": tel.get("scientific_cohort_eligible"),
    }


def _extract_single_prompt_exposure(
    prompt_ver: Any,
    *,
    invocation: Optional[Dict[str, Any]],
    run_id: Optional[str],
    recorded_triple_count: Any = None,
) -> Dict[str, Any]:
    """Project authoritative prompt_exposure_verification without inferring verification from injection count alone."""
    inv_id = invocation.get("invocation_id") if isinstance(invocation, dict) else None
    if not isinstance(prompt_ver, dict):
        return {
            "status": "MISSING",
            "verification_status": "NOT_RECORDED",
            "error_code": None,
            "kg_triples_injected_count": recorded_triple_count,
            "kg_prompt_injection_status": "NOT_RECORDED",
            "serialized_ids_by_origin": "NOT_RECORDED",
            "serialized_kg_verified": "NOT_RECORDED",
            "invocation_bound": False,
            "generation_run_id": run_id,
            "invocation_id": inv_id,
        }

    v_status = str(prompt_ver.get("verification_status") or "UNKNOWN")
    err_code = prompt_ver.get("error_code")
    triple_count = prompt_ver.get("kg_triples_injected_count")
    if triple_count is None:
        triple_count = recorded_triple_count
    ser_by_orig = prompt_ver.get("serialized_ids_by_origin")
    kg_ser_ids: List[str] = []
    if isinstance(ser_by_orig, dict):
        kg_ser_ids = list(ser_by_orig.get("KG_ONLY") or []) + list(ser_by_orig.get("DUAL_ORIGIN") or [])
    has_kg_payload = (
        isinstance(triple_count, int) and not isinstance(triple_count, bool) and triple_count > 0
    ) or bool(kg_ser_ids)

    inv_id_valid = isinstance(inv_id, str) and bool(inv_id.strip())
    run_id_valid = isinstance(run_id, str) and bool(run_id.strip())
    inv_run_id = invocation.get("generation_run_id") if isinstance(invocation, dict) else None
    inv_run_id_valid = isinstance(inv_run_id, str) and bool(inv_run_id.strip())
    inv_bound = bool(
        isinstance(invocation, dict)
        and inv_id_valid
        and run_id_valid
        and inv_run_id_valid
        and inv_run_id == run_id
        and v_status != "FAILED_INVOCATION_MISMATCH"
        and err_code != "INVOCATION_CORRELATION_MISMATCH"
    )

    verified_ok = (v_status == "VERIFIED") and (err_code is None) and inv_bound and has_kg_payload
    return {
        "status": v_status,
        "verification_status": v_status,
        "error_code": err_code,
        "kg_triples_injected_count": triple_count,
        "kg_prompt_injection_status": prompt_ver.get("kg_prompt_injection_status"),
        "serialized_ids_by_origin": ser_by_orig if isinstance(ser_by_orig, dict) else "NOT_RECORDED",
        "serialized_kg_verified": bool(verified_ok),
        "invocation_bound": inv_bound,
        "generation_run_id": run_id,
        "invocation_id": inv_id,
    }


def _evaluate_flat_cleanliness(
    *,
    snap_sum: Optional[Dict[str, Any]],
    primary_exposure: Optional[Dict[str, Any]],
    effective_generation_architecture: Any,
    effective_kg_mode: Any,
) -> tuple[bool, str, Optional[str]]:
    """Fail-closed Flat-arm cleanliness check distinguishing verified zero leakage, leakage, and missing/unverified lineage."""
    if not isinstance(snap_sum, dict) or not isinstance(snap_sum.get("selected_evidence_ids_by_origin"), dict):
        return False, "MISSING_LINEAGE", "FLAT_MODE_MISSING_LINEAGE"
    sel_graph_cnt = snap_sum.get("selected_graph_triples_count")
    if not isinstance(sel_graph_cnt, int) or isinstance(sel_graph_cnt, bool):
        return False, "MISSING_LINEAGE", "FLAT_MODE_MISSING_LINEAGE"

    if not isinstance(primary_exposure, dict) or primary_exposure.get("status") == "MISSING":
        return False, "MISSING_LINEAGE", "FLAT_MODE_MISSING_LINEAGE"
    ser_orig = primary_exposure.get("serialized_ids_by_origin")
    inj_cnt = primary_exposure.get("kg_triples_injected_count")
    if not isinstance(ser_orig, dict) or not isinstance(inj_cnt, int) or isinstance(inj_cnt, bool):
        return False, "MISSING_LINEAGE", "FLAT_MODE_MISSING_LINEAGE"

    if (
        primary_exposure.get("status") != "VERIFIED"
        or primary_exposure.get("error_code") is not None
        or primary_exposure.get("invocation_bound") is not True
    ):
        return False, "UNVERIFIED_EXPOSURE", "FLAT_MODE_UNVERIFIED_EXPOSURE"

    sel_orig = snap_sum["selected_evidence_ids_by_origin"]
    ser_kg_leak = bool(ser_orig.get("KG_ONLY") or ser_orig.get("DUAL_ORIGIN"))
    kg_leak = bool(
        sel_orig.get("kg_only")
        or sel_orig.get("kg_assisted")
        or sel_graph_cnt > 0
        or inj_cnt > 0
        or ser_kg_leak
    )
    if (
        kg_leak
        or effective_generation_architecture != "FLAT_RETRIEVAL_NO_KG"
        or effective_kg_mode != "NOT_AVAILABLE_FLAT_RETRIEVAL"
    ):
        return False, "KG_LEAKAGE_DETECTED", "FLAT_MODE_KG_LEAKAGE_DETECTED"

    return True, "VERIFIED_ZERO_KG_LEAKAGE", None


def _check_invocation_fatal(inv: Dict[str, Any], *, expect_verified: bool) -> Optional[str]:
    err_code = str(inv.get("sanitized_error_code") or "")
    if err_code in FATAL_PROVIDER_ERROR_CODES:
        return f"FATAL_PROVIDER_CONDITION:{err_code}"
    if inv.get("model_mismatch") is True:
        return "RUNTIME_MODEL_MISMATCH"
    if expect_verified and inv.get("external_execution_verified") is not True:
        return "UNVERIFIED_EXTERNAL_PROVENANCE"
    return None


def _ingest_fresh_ticket(db: Any, *, ticket_id: str, title: str, raw_text: str) -> Any:
    from backend.persistence.models import SecurityTicketRecord
    from backend.tickets.ticket_ingestion_service import TicketIngestionService
    from backend.tickets.ticket_models import RawSecurityTicketInput

    norm_tk = TicketIngestionService().ingest(
        RawSecurityTicketInput(source="pilot_harness", raw_text=raw_text, page_title=title)
    )
    q_dict = norm_tk.quality.model_dump(mode="json") if getattr(norm_tk, "quality", None) else {}
    q_decision = str(q_dict.get("decision") or q_dict.get("status") or "").upper()
    tk_status = "REJECTED" if q_decision == "REJECT" else "INGESTED"
    prov_obj = getattr(norm_tk, "ingestion_provenance", None)
    raw_hash = getattr(prov_obj, "raw_content_sha256", None) or hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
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
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    run_dir, staging_db, staging_outputs = _create_unique_staging_dir(preflight_root)
    locked = _apply_locked_env(staging_db, staging_outputs, manifest["locked_configuration"])
    target_out = out_path or (run_dir / "sanitized_preflight_result_r2.json")
    _validate_non_overlapping_root(target_out, "preflight_out_path")

    had_real_key = bool(os.getenv("GROQ_API_KEY", "").strip())
    if not had_real_key:
        os.environ["GROQ_API_KEY"] = "gsk_synthetic_preflight_only_000000"

    try:
        with active_isolation_guards(allow_groq_https=False, allowed_sqlite_db=staging_db) as iso_events:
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
        "budget_contract": manifest["budget_contract"],
        "readiness_detail": readiness,
        "capabilities_live_generation": caps["live_generation"],
        "isolation_events": iso_events,
        "protected_manifest_ok": manifest_res["ok"],
        "protected_matched": f"{manifest_res['matched']}/{manifest_res['total']}",
    }
    serialized = json.dumps(result, indent=2)
    if _scan_secrets(serialized):
        raise RuntimeError("Secret pattern detected in preflight output!")
    target_out.parent.mkdir(parents=True, exist_ok=True)
    target_out.write_text(serialized, encoding="utf-8")
    print(serialized)
    return 0 if manifest_res["ok"] and readiness["readiness_state"] == "configured_unverified" else 1


def run_pilot_cases(
    *,
    staging_root: Path,
    out_path: Optional[Path] = None,
    provider_factory: Optional[Callable[[Any, Any], Any]] = None,
    allow_live_groq_network: bool = False,
) -> Dict[str, Any]:
    """Execute the locked pilot sequence in a unique staging dir.

    allow_live_groq_network defaults to False (fail-closed offline default).
    """
    pre_manifest = _verify_protected_manifest()
    if not pre_manifest["ok"]:
        raise RuntimeError(f"Protected manifest failed pre-execution verification: {pre_manifest}")

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    run_dir, staging_db, staging_outputs = _create_unique_staging_dir(staging_root)
    locked = _apply_locked_env(staging_db, staging_outputs, manifest["locked_configuration"])
    target_out = out_path or (run_dir / "pilot_execution_result_r2.json")
    _validate_non_overlapping_root(target_out, "pilot_out_path")

    if provider_factory is None and not os.getenv("GROQ_API_KEY", "").strip():
        raise RuntimeError("GROQ_API_KEY must be supplied in process environment for live pilot execution.")

    outcomes: List[Dict[str, Any]] = []
    aborted_reason: Optional[str] = None
    iso_events: Dict[str, List[str]] = {"blocked_writes": [], "blocked_network": []}
    treatment_contrast: Dict[str, Any] = {
        "configured_treatment": "NOT_RECORDED",
        "verified_exposure_contrast": "NOT_ESTABLISHED",
        "completed_external_pair": False,
        "p01_ticket_hash": None,
        "p05_ticket_hash": None,
        "p01_kg_exposure_verified": False,
        "p05_flat_clean": False,
    }

    budget_cfg = manifest["budget_contract"]
    db = None
    engine = None

    try:
        # Activate isolation guards BEFORE backend imports/runtime init (R1-F06)
        with active_isolation_guards(allow_groq_https=allow_live_groq_network, allowed_sqlite_db=staging_db) as guards:
            iso_events = guards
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

            engine = create_engine(f"sqlite:///{staging_db.as_posix()}", connect_args={"check_same_thread": False})
            Base.metadata.create_all(bind=engine)
            db = sessionmaker(bind=engine)()

            # Verify exact resolved database path (R1-F06)
            db_path_str = db.bind.url.database if db.bind is not None else None
            if not db_path_str or Path(db_path_str).resolve() != staging_db.resolve():
                raise RuntimeError(f"Resolved DB mismatch: expected {staging_db.resolve()}, got {db_path_str}")

            ResearchRuntimeFactory.reset_cache()
            runtime = ResearchRuntimeFactory.get_research_runtime(REPO_ROOT)

            pilot_ctx = PilotExecutionContext(
                pilot_id="aw09_wp02a4_b2_pilot_r2",
                budget_guard=SharedPilotBudgetGuard(
                    max_dispatches=int(budget_cfg["max_total"]),
                    max_primary=int(budget_cfg["max_primary"]),
                    max_repair=int(budget_cfg["max_repair"]),
                    max_retry=int(budget_cfg["max_retry"]),
                ),
            )

            fresh_tickets = {
                "PILOT-B2-P02-FILE": r"File created on disk: C:\Users\Public\payload.dll dropped by rundll32.exe during host execution.",
                "PILOT-B2-P03-REG": r"Registry key modified at HKLM\Software\Microsoft\Windows\CurrentVersion\Run with persistence payload.",
                "PILOT-B2-P04-DNS": "DNS query lookup resolved update-check.example.net via nslookup from workstation.",
                "PILOT-B2-N01-NEG": "Routine system maintenance check completed; no suspicious indicators observed.",
            }

            p01_hash: Optional[str] = None
            p05_hash: Optional[str] = None
            p01_verified_ext = False
            p05_verified_ext = False

            for case in manifest["pilot_cases"]:
                slot = case["slot"]
                src_tid = case["source_ticket_id"]
                if aborted_reason:
                    outcomes.append({"slot": slot, "source_ticket_id": src_tid, "status": "SKIPPED_AFTER_ABORT", "reason": aborted_reason})
                    continue

                if case["source_type"] == "fresh_ingested":
                    tk = db.query(SecurityTicketRecord).filter_by(ticket_id=src_tid).first()
                    if tk is None:
                        tk = _ingest_fresh_ticket(
                            db,
                            ticket_id=src_tid,
                            title=f"Pilot {slot} ({case['category']})",
                            raw_text=fresh_tickets[src_tid],
                        )
                else:
                    tk = db.query(SecurityTicketRecord).filter_by(ticket_id=src_tid).first()
                    if tk is None:
                        raise RuntimeError(f"Authoritative manifest ticket '{src_tid}' missing from staging DB.")
                    if case.get("source_ticket_uuid") and tk.id != case["source_ticket_uuid"]:
                        raise RuntimeError(f"Ticket UUID mismatch for {src_tid}: expected {case['source_ticket_uuid']}, got {tk.id}")
                    if case.get("authoritative_raw_hash") and tk.raw_hash != case["authoritative_raw_hash"]:
                        raise RuntimeError(f"Ticket raw_hash mismatch for {src_tid}")

                if slot == "P01":
                    p01_hash = tk.raw_hash
                    treatment_contrast["p01_ticket_hash"] = p01_hash
                elif slot == "P05":
                    p05_hash = tk.raw_hash
                    treatment_contrast["p05_ticket_hash"] = p05_hash
                    if p01_hash is not None and p05_hash != p01_hash:
                        raise RuntimeError(f"P01/P05 ticket hash mismatch: {p01_hash} vs {p05_hash}")

                pre_run_ids = {r[0] for r in db.query(GenerationRunRecord.id).filter_by(ticket_id=tk.id).all()}
                budget_before = pilot_ctx.budget_guard.breakdown

                # N01 uses a case-scoped zero-dispatch guard before transport (R1-F03)
                effective_ctx = (
                    PilotExecutionContext(
                        pilot_id="n01_zero_dispatch_guard",
                        budget_guard=SharedPilotBudgetGuard(max_dispatches=1, max_primary=0, max_repair=0, max_retry=0),
                    )
                    if slot == "N01"
                    else pilot_ctx
                )

                provider = (
                    provider_factory(effective_ctx, case)
                    if provider_factory is not None
                    else GroqProvider(
                        model=locked["GROQ_MODEL"],
                        api_key=os.getenv("GROQ_API_KEY", "").strip(),
                        live_enabled=True,
                        base_url=locked["GROQ_BASE_URL"],
                        structured_output_mode=locked["GROQ_STRUCTURED_OUTPUT_MODE"],
                        strict_json_schema=False,
                        timeout=float(locked["GROQ_TIMEOUT_SECONDS"]),
                        pilot_context=effective_ctx,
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
                try:
                    dto, _ = svc.run_generation(
                        tk.id,
                        mode="LIVE_GENERATION",
                        logical_rule_id=f"LR-PILOT-B2R2-{slot}",
                    )
                except Exception as exc:
                    caught_exc = exc

                budget_after = pilot_ctx.budget_guard.breakdown
                n01_guard_after = effective_ctx.budget_guard.breakdown if slot == "N01" else None
                budget_delta = {k: budget_after[k] - budget_before[k] for k in budget_after}

                # Correlate persisted run via dto.id or newly created run ID for this ticket (never latest-row heuristic)
                run_rec = None
                if dto is not None:
                    run_rec = db.query(GenerationRunRecord).filter_by(id=dto.id).first()
                else:
                    new_runs = [
                        r for r in db.query(GenerationRunRecord).filter_by(ticket_id=tk.id).all()
                        if r.id not in pre_run_ids
                    ]
                    if len(new_runs) == 1:
                        run_rec = new_runs[0]

                run_id = run_rec.id if run_rec else (dto.id if dto else None)
                steps = db.query(GenerationStepRecord).filter_by(generation_run_id=run_id).all() if run_id else []
                snap = db.query(EvidenceSnapshotRecord).filter_by(generation_run_id=run_id).first() if run_id else None
                rule_rec = db.query(SigmaRuleRecord).filter_by(logical_rule_id=f"LR-PILOT-B2R2-{slot}").first()

                spec_step = next(
                    (
                        s.step_metadata or {}
                        for s in steps
                        if s.stage_name == "DRAFT_GENERATED"
                        or isinstance((s.step_metadata or {}).get("provider_telemetry"), dict)
                    ),
                    {},
                )
                primary_inv = _extract_invocation_record(spec_step.get("provider_telemetry"), fallback_purpose="SPEC_DRAFT")
                repair_inv = _extract_invocation_record(spec_step.get("repair_provider_telemetry"), fallback_purpose="SPEC_REPAIR")

                ver_step = next((s.step_metadata or {} for s in steps if s.stage_name == "SPEC_VERIFIED"), {})
                comp_step = next((s.step_metadata or {} for s in steps if s.stage_name == "RULE_COMPILED"), {})
                val_step = next((s.step_metadata or {} for s in steps if s.stage_name == "RULE_VALIDATED"), {})
                snap_sum = snap.summary_json if snap and isinstance(snap.summary_json, dict) else None

                primary_exposure = _extract_single_prompt_exposure(
                    spec_step.get("prompt_exposure_verification"),
                    invocation=primary_inv,
                    run_id=run_id,
                    recorded_triple_count=spec_step.get("kg_triples_injected_count"),
                )
                repair_exposure = (
                    _extract_single_prompt_exposure(
                        spec_step.get("repair_prompt_exposure_verification"),
                        invocation=repair_inv,
                        run_id=run_id,
                    )
                    if spec_step.get("repair_prompt_exposure_verification") is not None or repair_inv is not None
                    else None
                )

                # R1-F02: Lineage stages (DISCOVERED, SELECTED, INCLUDED, SERIALIZED, CITED, VERIFIED)
                lineage_record = {
                    "discovered": snap_sum.get("kg_discovered_evidence_ids", "NOT_RECORDED") if snap_sum else "NOT_RECORDED",
                    "selected": snap_sum.get("selected_evidence_ids_by_origin", "NOT_RECORDED") if snap_sum else "NOT_RECORDED",
                    "included": (
                        primary_exposure["serialized_ids_by_origin"]
                        if primary_exposure["serialized_ids_by_origin"] != "NOT_RECORDED"
                        else spec_step.get("context_selected_evidence_ids", "NOT_RECORDED")
                    ),
                    "serialized_kg_verified": primary_exposure["serialized_kg_verified"],
                    "prompt_exposure_status": primary_exposure["status"],
                    "kg_triples_injected_count": primary_exposure["kg_triples_injected_count"],
                    "cited": ver_step.get("cited_evidence_ids") or spec_step.get("cited_evidence_ids_by_origin") or "NOT_RECORDED",
                    "verified": ver_step.get("verified_evidence_ids", "NOT_RECORDED") if ver_step else "NOT_RECORDED",
                    "selected_graph_triples_count": snap_sum.get("selected_graph_triples_count") if snap_sum else None,
                }

                case_record = {
                    "slot": slot,
                    "source_ticket_id": src_tid,
                    "ticket_uuid": tk.id,
                    "ticket_content_hash": tk.raw_hash,
                    "generation_run_id": run_id,
                    "requested_retrieval_mode": case["kg_mode"],
                    "effective_generation_architecture": run_rec.generation_architecture if run_rec else "NOT_RECORDED",
                    "effective_kg_mode": snap_sum.get("kg_mode") if snap_sum else "NOT_RECORDED",
                    "primary_invocation": primary_inv,
                    "repair_invocation": repair_inv,
                    "primary_prompt_exposure": primary_exposure,
                    "repair_prompt_exposure": repair_exposure,
                    "evidence_lineage": lineage_record,
                    "original_validation_status": ver_step.get("original_validation_status") or ver_step.get("validation_status") or "NOT_RECORDED",
                    "repair_outcome": spec_step.get("repair_outcome") or ("NOT_ATTEMPTED" if repair_inv is None else repair_inv.get("execution_status")),
                    "rule_id": rule_rec.id if rule_rec else None,
                    "compilation_status": comp_step.get("compilation_status") or "NOT_RECORDED",
                    "rule_validation_status": val_step.get("validation_status") or "NOT_RECORDED",
                    "budget_before": budget_before,
                    "budget_after": budget_after,
                    "budget_delta": budget_delta,
                    "status": dto.status if dto else "EXCEPTION",
                    "dto_error_code": dto.error_code if dto else None,
                    "exception_class": type(caught_exc).__name__ if caught_exc else None,
                }
                outcomes.append(case_record)

                # Mandatory isolation & integrity checks after every case (never bypassed)
                if iso_events["blocked_writes"] or iso_events["blocked_network"]:
                    aborted_reason = "ISOLATION_VIOLATION_DETECTED"
                post_step_manifest = _verify_protected_manifest()
                if not post_step_manifest["ok"]:
                    aborted_reason = aborted_reason or "PROTECTED_ARTIFACT_MODIFIED"

                if aborted_reason:
                    pass
                elif slot == "N01":
                    # R1-F03: Require zero dispatches AND expected insufficient-grounding blocker
                    n01_used = (n01_guard_after or {}).get("total", 0)
                    if n01_used > 0 or budget_delta["total"] > 0 or (primary_inv and (primary_inv.get("transport_dispatch_count") or 0) > 0):
                        aborted_reason = "NEGATIVE_CONTROL_VIOLATION:N01_DISPATCHED"
                    elif caught_exc is not None or dto is None:
                        aborted_reason = f"NEGATIVE_CONTROL_UNEXPECTED_EXCEPTION:{type(caught_exc).__name__ if caught_exc else 'NO_DTO'}"
                    elif dto.error_code != case.get("expected_error_code"):
                        aborted_reason = f"NEGATIVE_CONTROL_UNEXPECTED_ERROR_CODE:{dto.error_code}"
                else:
                    # R1-F04: Inspect primary, repair, missing telemetry, and caught exceptions
                    if caught_exc is not None:
                        aborted_reason = f"FATAL_WORKFLOW_EXCEPTION:{type(caught_exc).__name__}"
                    elif (budget_delta["total"] > 0) and primary_inv is None:
                        aborted_reason = "MISSING_PRIMARY_INVOCATION_TELEMETRY"
                    elif spec_step.get("repair_attempted") is True and repair_inv is None:
                        aborted_reason = "MISSING_REPAIR_INVOCATION_TELEMETRY"
                    else:
                        if primary_inv is not None:
                            aborted_reason = _check_invocation_fatal(primary_inv, expect_verified=True)
                        if not aborted_reason and repair_inv is not None:
                            aborted_reason = _check_invocation_fatal(repair_inv, expect_verified=True)
                        if not aborted_reason and dto is not None and str(dto.error_code or "") in FATAL_PROVIDER_ERROR_CODES:
                            aborted_reason = f"FATAL_PROVIDER_CONDITION:{dto.error_code}"

                    # R1-F02: Verify KG/Flat exposure without treating missing lineage as zero leakage
                    if slot == "P01":
                        p01_verified_ext = bool(primary_inv and primary_inv.get("external_execution_verified") is True)
                        treatment_contrast["p01_kg_exposure_verified"] = bool(
                            case_record["effective_generation_architecture"] == "KG_ASSISTED"
                            and case_record["effective_kg_mode"] == "EXECUTED"
                            and primary_exposure["serialized_kg_verified"] is True
                        )
                    elif slot == "P05":
                        p05_verified_ext = bool(primary_inv and primary_inv.get("external_execution_verified") is True)
                        flat_clean, flat_status, flat_abort = _evaluate_flat_cleanliness(
                            snap_sum=snap_sum,
                            primary_exposure=primary_exposure,
                            effective_generation_architecture=case_record["effective_generation_architecture"],
                            effective_kg_mode=case_record["effective_kg_mode"],
                        )
                        treatment_contrast["p05_flat_clean"] = flat_clean
                        treatment_contrast["p05_flat_status"] = flat_status
                        if flat_abort:
                            aborted_reason = aborted_reason or flat_abort

            treatment_contrast["configured_treatment"] = (
                "KG_ASSISTED_VS_FLAT_RETRIEVAL" if (p01_hash and p05_hash and p01_hash == p05_hash) else "NOT_RECORDED"
            )
            treatment_contrast["verified_exposure_contrast"] = (
                "VERIFIED_EXPOSURE_CONTRAST"
                if (treatment_contrast["p01_kg_exposure_verified"] and treatment_contrast["p05_flat_clean"])
                else "NOT_ESTABLISHED"
            )
            treatment_contrast["completed_external_pair"] = bool(
                p01_verified_ext and p05_verified_ext and treatment_contrast["p05_flat_clean"]
            )
    except Exception as outer_exc:
        aborted_reason = aborted_reason or f"RUNNER_ABORT:{type(outer_exc).__name__}:{outer_exc}"
    finally:
        if db is not None:
            db.close()
        if engine is not None:
            engine.dispose()

    post_manifest = _verify_protected_manifest()
    if not post_manifest["ok"]:
        aborted_reason = aborted_reason or "PROTECTED_ARTIFACT_MODIFIED"

    summary = {
        "mode": "pilot_execution",
        "evidence_scope": "INTEGRATION_PILOT_NOT_HELD_OUT_EVALUATION",
        "pilot_id": "aw09_wp02a4_b2_pilot_r2",
        "staging_dir": str(run_dir),
        "staging_db": str(staging_db),
        "staging_outputs": str(staging_outputs),
        "locked_config_sanitized": {k: v for k, v in locked.items() if "KEY" not in k},
        "aborted_reason": aborted_reason,
        "treatment_contrast": treatment_contrast,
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
    parser = argparse.ArgumentParser(description="AW09-WP02A.4-B2-R2 Hardened Pilot Runner")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--preflight-only", action="store_true")
    group.add_argument("--execute-live", action="store_true")
    parser.add_argument("--confirm-human-live-authorization", action="store_true")
    parser.add_argument("--staging-root", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    if args.preflight_only:
        return run_preflight_only(args.staging_root or DEFAULT_PREFLIGHT_ROOT, args.out)
    if not args.confirm_human_live_authorization:
        print("ABORT: --execute-live requires explicit --confirm-human-live-authorization.")
        return 2
    res = run_pilot_cases(
        staging_root=args.staging_root or DEFAULT_STAGING_ROOT,
        out_path=args.out,
        allow_live_groq_network=True,
    )
    print(json.dumps(res, indent=2, default=str))
    return 0 if res["protected_manifest_ok"] and not res["aborted_reason"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
