"""AW09-WP02A.2-B1-R1 Strict Isolated Regression & Verification Runner (R1-01).

Provides fail-closed isolation before and during test execution:
1. Disposable SQLite DB copy in OS temp dir bound via APP_DATABASE_URL.
2. Disposable temporary output/cache directories and workspace .env suppression.
3. Filesystem write-protection hooks blocking writes/deletes/SQLite writes to data/**,
   outputs/**, historical research/experiment artifacts, frozen packages, and B0/B1 archives.
4. Non-loopback TCP socket blocking to stop unexpected external network dispatches.
5. Mandatory pre-flight negative controls (write-block + network-block) and before/after
   SHA-256 manifest verification across all 1,290 protected files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


REPO_ROOT = Path(__file__).resolve().parents[6]
DEFAULT_BEFORE_MANIFEST = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/wp02a2_b1_r1_protected_before.json"
)
PYTHON_EXE = REPO_ROOT / ".venv/Scripts/python.exe"

PROTECTED_PREFIXES_REL = [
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
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/AW09_WP02A2_B0_INVESTIGATION_REPORT.md",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/AW09_WP02A2_B0_PROTECTED_INTEGRITY_REPORT.md",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/AW09_WP02A2_B0_PROPOSED_ACCEPTANCE_CRITERIA.json",
    "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/AW09_WP02A2_B0_REVIEW.zip",
    ".env",
]


def _build_sitecustomize_source(
    *,
    repo_root: Path,
    event_log_path: Path,
    protected_abs_paths: List[str],
    allow_writes_within: List[str],
) -> str:
    cfg = {
        "repo_root": repo_root.resolve().as_posix().lower(),
        "event_log_path": event_log_path.resolve().as_posix(),
        "protected_prefixes": [p.lower() for p in protected_abs_paths],
        "allow_writes_within": [p.lower() for p in allow_writes_within],
    }
    return f'''"""Auto-generated B1-R1 isolation guard injected at Python startup."""
from __future__ import annotations

import builtins
import io
import json
import os
import pathlib
import shutil
import socket
import sqlite3
import sys
from datetime import datetime, timezone

_GUARD_CFG = {json.dumps(cfg)}
_PROTECTED = tuple(_GUARD_CFG["protected_prefixes"])
_ALLOWED_TMP = tuple(_GUARD_CFG["allow_writes_within"])
_EVENT_LOG = _GUARD_CFG["event_log_path"]

_ORIG_OPEN = builtins.open
_ORIG_IO_OPEN = io.open
_ORIG_OS_OPEN = os.open
_ORIG_OS_REMOVE = os.remove
_ORIG_OS_UNLINK = os.unlink
_ORIG_OS_RENAME = os.rename
_ORIG_OS_REPLACE = os.replace
_ORIG_OS_RMDIR = os.rmdir
_ORIG_OS_MKDIR = os.mkdir
_ORIG_OS_MAKEDIRS = os.makedirs
_ORIG_SHUTIL_COPYFILE = shutil.copyfile
_ORIG_SHUTIL_COPY = shutil.copy
_ORIG_SHUTIL_COPY2 = shutil.copy2
_ORIG_SHUTIL_MOVE = shutil.move
_ORIG_SHUTIL_RMTREE = shutil.rmtree
_ORIG_SQLITE_CONNECT = sqlite3.connect
_ORIG_SOCKET_CONNECT = socket.socket.connect
_ORIG_SOCKET_CONNECT_EX = socket.socket.connect_ex
_ORIG_CREATE_CONN = socket.create_connection


def _log_blocked(kind: str, target: str, detail: str) -> None:
    try:
        rec = {{
            "ts": datetime.now(timezone.utc).isoformat(),
            "kind": kind,
            "target": target,
            "detail": detail,
        }}
        with _ORIG_OPEN(_EVENT_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\\n")
    except Exception:
        pass


def _norm_path(p) -> str:
    if isinstance(p, int):
        return ""
    try:
        s = os.fspath(p)
    except Exception:
        s = str(p)
    if isinstance(s, bytes):
        s = s.decode("utf-8", errors="replace")
    if s.startswith("file:"):
        s = s[5:].split("?", 1)[0]
    try:
        return os.path.abspath(s).replace("\\\\", "/").lower()
    except Exception:
        return str(s).replace("\\\\", "/").lower()


def _is_protected(p) -> bool:
    np = _norm_path(p)
    if not np:
        return False
    for allow in _ALLOWED_TMP:
        if np == allow or np.startswith(allow + "/"):
            return False
    for pref in _PROTECTED:
        if np == pref or np.startswith(pref + "/") or np.startswith(pref + "-"):
            return True
    return False


def _guard_write_path(op_name: str, p) -> None:
    if _is_protected(p):
        target = _norm_path(p)
        _log_blocked("PROTECTED_WRITE_BLOCKED", target, f"op={{op_name}}")
        raise PermissionError(f"B1_R1_PROTECTED_WRITE_BLOCKED: {{op_name}} -> {{target}}")


def _mode_writes(mode: str) -> bool:
    return any(ch in str(mode) for ch in ("w", "a", "x", "+"))


def _guarded_open(file, mode="r", *args, **kwargs):
    if _mode_writes(mode):
        _guard_write_path(f"open(mode={{mode}})", file)
    return _ORIG_OPEN(file, mode, *args, **kwargs)


def _guarded_io_open(file, mode="r", *args, **kwargs):
    if _mode_writes(mode):
        _guard_write_path(f"io.open(mode={{mode}})", file)
    return _ORIG_IO_OPEN(file, mode, *args, **kwargs)


def _guarded_os_open(path, flags, *args, **kwargs):
    write_mask = (
        getattr(os, "O_WRONLY", 1)
        | getattr(os, "O_RDWR", 2)
        | getattr(os, "O_APPEND", 8)
        | getattr(os, "O_CREAT", 256)
        | getattr(os, "O_TRUNC", 512)
    )
    if flags & write_mask:
        _guard_write_path("os.open", path)
    return _ORIG_OS_OPEN(path, flags, *args, **kwargs)


def _guarded_remove(path, *args, **kwargs):
    _guard_write_path("os.remove", path)
    return _ORIG_OS_REMOVE(path, *args, **kwargs)


def _guarded_unlink(path, *args, **kwargs):
    _guard_write_path("os.unlink", path)
    return _ORIG_OS_UNLINK(path, *args, **kwargs)


def _guarded_rename(src, dst, *args, **kwargs):
    _guard_write_path("os.rename(src)", src)
    _guard_write_path("os.rename(dst)", dst)
    return _ORIG_OS_RENAME(src, dst, *args, **kwargs)


def _guarded_replace(src, dst, *args, **kwargs):
    _guard_write_path("os.replace(src)", src)
    _guard_write_path("os.replace(dst)", dst)
    return _ORIG_OS_REPLACE(src, dst, *args, **kwargs)


def _guarded_rmdir(path, *args, **kwargs):
    _guard_write_path("os.rmdir", path)
    return _ORIG_OS_RMDIR(path, *args, **kwargs)


def _guarded_mkdir(path, *args, **kwargs):
    _guard_write_path("os.mkdir", path)
    return _ORIG_OS_MKDIR(path, *args, **kwargs)


def _guarded_makedirs(name, *args, **kwargs):
    _guard_write_path("os.makedirs", name)
    return _ORIG_OS_MAKEDIRS(name, *args, **kwargs)


def _guarded_copyfile(src, dst, *args, **kwargs):
    _guard_write_path("shutil.copyfile", dst)
    return _ORIG_SHUTIL_COPYFILE(src, dst, *args, **kwargs)


def _guarded_copy(src, dst, *args, **kwargs):
    _guard_write_path("shutil.copy", dst)
    return _ORIG_SHUTIL_COPY(src, dst, *args, **kwargs)


def _guarded_copy2(src, dst, *args, **kwargs):
    _guard_write_path("shutil.copy2", dst)
    return _ORIG_SHUTIL_COPY2(src, dst, *args, **kwargs)


def _guarded_move(src, dst, *args, **kwargs):
    _guard_write_path("shutil.move(src)", src)
    _guard_write_path("shutil.move(dst)", dst)
    return _ORIG_SHUTIL_MOVE(src, dst, *args, **kwargs)


def _guarded_rmtree(path, *args, **kwargs):
    _guard_write_path("shutil.rmtree", path)
    return _ORIG_SHUTIL_RMTREE(path, *args, **kwargs)


def _guarded_sqlite_connect(database, *args, **kwargs):
    db_str = str(database)
    uri = bool(kwargs.get("uri", False))
    is_ro_uri = uri and ("mode=ro" in db_str)
    if db_str != ":memory:" and not is_ro_uri and _is_protected(db_str):
        _log_blocked("PROTECTED_SQLITE_WRITE_BLOCKED", _norm_path(db_str), "sqlite3.connect without mode=ro")
        raise PermissionError(f"B1_R1_PROTECTED_SQLITE_WRITE_BLOCKED: {{db_str}}")
    return _ORIG_SQLITE_CONNECT(database, *args, **kwargs)


def _is_loopback_addr(address) -> bool:
    if not isinstance(address, (tuple, list)) or not address:
        return True  # AF_UNIX or non-IP family
    host = str(address[0]).strip().lower()
    return host in ("127.0.0.1", "::1", "localhost", "")


def _guarded_socket_connect(self, address):
    if getattr(self, "family", None) in (socket.AF_INET, getattr(socket, "AF_INET6", socket.AF_INET)):
        if not _is_loopback_addr(address):
            _log_blocked("EXTERNAL_NETWORK_BLOCKED", str(address), "socket.connect")
            raise PermissionError(f"B1_R1_EXTERNAL_NETWORK_BLOCKED: {{address}}")
    return _ORIG_SOCKET_CONNECT(self, address)


def _guarded_socket_connect_ex(self, address):
    if getattr(self, "family", None) in (socket.AF_INET, getattr(socket, "AF_INET6", socket.AF_INET)):
        if not _is_loopback_addr(address):
            _log_blocked("EXTERNAL_NETWORK_BLOCKED", str(address), "socket.connect_ex")
            raise PermissionError(f"B1_R1_EXTERNAL_NETWORK_BLOCKED: {{address}}")
    return _ORIG_SOCKET_CONNECT_EX(self, address)


def _guarded_create_connection(address, *args, **kwargs):
    if not _is_loopback_addr(address):
        _log_blocked("EXTERNAL_NETWORK_BLOCKED", str(address), "socket.create_connection")
        raise PermissionError(f"B1_R1_EXTERNAL_NETWORK_BLOCKED: {{address}}")
    return _ORIG_CREATE_CONN(address, *args, **kwargs)


builtins.open = _guarded_open
io.open = _guarded_io_open
os.open = _guarded_os_open
os.remove = _guarded_remove
os.unlink = _guarded_unlink
os.rename = _guarded_rename
os.replace = _guarded_replace
os.rmdir = _guarded_rmdir
os.mkdir = _guarded_mkdir
os.makedirs = _guarded_makedirs
shutil.copyfile = _guarded_copyfile
shutil.copy = _guarded_copy
shutil.copy2 = _guarded_copy2
shutil.move = _guarded_move
shutil.rmtree = _guarded_rmtree
sqlite3.connect = _guarded_sqlite_connect
socket.socket.connect = _guarded_socket_connect
socket.socket.connect_ex = _guarded_socket_connect_ex
socket.create_connection = _guarded_create_connection

try:
    import dotenv  # type: ignore

    def _blocked_load_dotenv(*args, **kwargs):
        _log_blocked("DOTENV_SUPPRESSED", str(kwargs.get("dotenv_path") or args[:1]), "load_dotenv neutralized")
        return False

    def _blocked_dotenv_values(*args, **kwargs):
        _log_blocked("DOTENV_SUPPRESSED", str(kwargs.get("dotenv_path") or args[:1]), "dotenv_values neutralized")
        return {{}}

    dotenv.load_dotenv = _blocked_load_dotenv
    dotenv.dotenv_values = _blocked_dotenv_values
except ImportError:
    pass
'''


def verify_manifest(manifest_path: Path) -> Dict[str, Any]:
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = data.get("files", data)
    matched = 0
    modified = []
    missing = []
    for rel, meta in sorted(files.items()):
        exp_sha = meta["sha256"] if isinstance(meta, dict) else meta
        p = REPO_ROOT / rel
        if not p.exists():
            missing.append(rel)
            continue
        cur_sha = hashlib.sha256(p.read_bytes()).hexdigest()
        if cur_sha == exp_sha:
            matched += 1
        else:
            modified.append({"path": rel, "expected": exp_sha, "actual": cur_sha})
    return {
        "total": len(files),
        "matched": matched,
        "modified": modified,
        "missing": missing,
        "ok": matched == len(files) and not modified and not missing,
    }


def _prepare_isolated_env(
    tmp_root: Path,
    extra_pythonpath: Optional[List[Path]] = None,
) -> Dict[str, Any]:
    harness_dir = tmp_root / "harness"
    data_dir = tmp_root / "data"
    out_dir = tmp_root / "outputs"
    work_tmp = tmp_root / "tmp"
    harness_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    work_tmp.mkdir(parents=True, exist_ok=True)

    disposable_db = data_dir / "app.db"
    shutil.copyfile(REPO_ROOT / "data/app.db", disposable_db)

    event_log_path = tmp_root / "blocked_events.jsonl"
    event_log_path.write_text("", encoding="utf-8")

    protected_abs = [(REPO_ROOT / rel).resolve().as_posix() for rel in PROTECTED_PREFIXES_REL]
    site_src = _build_sitecustomize_source(
        repo_root=REPO_ROOT,
        event_log_path=event_log_path,
        protected_abs_paths=protected_abs,
        allow_writes_within=[tmp_root.resolve().as_posix()],
    )
    (harness_dir / "sitecustomize.py").write_text(site_src, encoding="utf-8")

    env = os.environ.copy()
    for secret_k in ("GEMINI_API_KEY", "OPENAI_API_KEY", "GOOGLE_API_KEY"):
        env[secret_k] = ""
    env.update({
        "APP_DATABASE_URL": f"sqlite:///{disposable_db.resolve().as_posix()}",
        "LLM_GENERATION_ENABLED": "false",
        "LLM_EXECUTION_POLICY": "auto",
        "LLM_PROVIDER": "",
        "CONTROLLED_LLM_ENABLED": "false",
        "OPENAI_LIVE_ENABLED": "false",
        "ALLOW_CONTROLLED_ABLATION_PROVIDER": "false",
        "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1",
        "SIGMAGEN_ISOLATED_RUNNER": "1",
        "SIGMAGEN_ISOLATED_OUTPUT_DIR": out_dir.resolve().as_posix(),
        "TMP": work_tmp.resolve().as_posix(),
        "TEMP": work_tmp.resolve().as_posix(),
        "TMPDIR": work_tmp.resolve().as_posix(),
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    pp_parts = [str(harness_dir)]
    if extra_pythonpath:
        pp_parts.extend(str(p) for p in extra_pythonpath)
    pp_parts.append(str(REPO_ROOT))
    if env.get("PYTHONPATH"):
        pp_parts.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(pp_parts)

    return {
        "tmp_root": tmp_root,
        "disposable_db": disposable_db,
        "event_log_path": event_log_path,
        "env": env,
    }


def run_negative_control_self_tests(ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Run mandatory pre-flight write-blocking & network-blocking negative controls."""
    script = """
import os, pathlib, socket, sqlite3
results = {}
# 1. Protected DB raw open write attempt
try:
    with open("data/app.db", "ab") as f:
        f.write(b"tamper")
    results["nc_raw_db_open"] = "FAILED_TO_BLOCK"
except PermissionError as e:
    results["nc_raw_db_open"] = f"BLOCKED:{e}"

# 2. Protected sqlite3 writable connection attempt
try:
    conn = sqlite3.connect("data/app.db")
    conn.close()
    results["nc_sqlite_writable"] = "FAILED_TO_BLOCK"
except PermissionError as e:
    results["nc_sqlite_writable"] = f"BLOCKED:{e}"

# 3. Protected outputs write attempt
try:
    pathlib.Path("outputs/kg_v1_runtime/runtime_manifest.json").write_text("tamper", encoding="utf-8")
    results["nc_outputs_write"] = "FAILED_TO_BLOCK"
except PermissionError as e:
    results["nc_outputs_write"] = f"BLOCKED:{e}"

# 4. External network connect attempt
try:
    s = socket.create_connection(("generativelanguage.googleapis.com", 443), timeout=1)
    s.close()
    results["nc_external_network"] = "FAILED_TO_BLOCK"
except PermissionError as e:
    results["nc_external_network"] = f"BLOCKED:{e}"

# 5. Disposable DB write MUST succeed without touching data/app.db
db_url = os.environ["APP_DATABASE_URL"].split("///", 1)[1]
c2 = sqlite3.connect(db_url)
c2.execute("SELECT COUNT(*) FROM security_tickets").fetchone()
c2.close()
results["disposable_db_accessible"] = True

# 6. dotenv suppression check
import dotenv
results["dotenv_suppressed"] = (dotenv.load_dotenv() is False)
print(__import__("json").dumps(results))
"""
    proc = subprocess.run(
        [str(PYTHON_EXE), "-c", script],
        cwd=str(REPO_ROOT),
        env=ctx["env"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Isolation self-test crashed (rc={proc.returncode}): {proc.stderr}")
    parsed = json.loads(proc.stdout.strip().splitlines()[-1])
    ok = (
        str(parsed.get("nc_raw_db_open", "")).startswith("BLOCKED:")
        and str(parsed.get("nc_sqlite_writable", "")).startswith("BLOCKED:")
        and str(parsed.get("nc_outputs_write", "")).startswith("BLOCKED:")
        and str(parsed.get("nc_external_network", "")).startswith("BLOCKED:")
        and parsed.get("disposable_db_accessible") is True
        and parsed.get("dotenv_suppressed") is True
    )
    if not ok:
        raise RuntimeError(f"ABORT: Isolation self-test failed: {parsed}")
    return {"passed": True, "details": parsed}


def run_isolated_pytest(
    *,
    pytest_args: List[str],
    log_path: Optional[Path] = None,
    manifest_path: Path = DEFAULT_BEFORE_MANIFEST,
    cwd: Optional[Path] = None,
    extra_pythonpath: Optional[List[Path]] = None,
) -> Dict[str, Any]:
    pre_check = verify_manifest(manifest_path)
    if not pre_check["ok"]:
        raise RuntimeError(f"ABORT: Protected manifest already dirty before isolated run: {pre_check}")

    with tempfile.TemporaryDirectory(prefix="sigmagen_b1_r1_") as tmp_dir_str:
        tmp_root = Path(tmp_dir_str)
        ctx = _prepare_isolated_env(tmp_root, extra_pythonpath=extra_pythonpath)
        nc_res = run_negative_control_self_tests(ctx)

        run_cwd = cwd or REPO_ROOT
        cmd = [str(PYTHON_EXE), "-m", "pytest", "-p", "no:cacheprovider", *pytest_args]
        proc = subprocess.run(
            cmd,
            cwd=str(run_cwd),
            env=ctx["env"],
            capture_output=True,
            text=True,
        )
        combined_output = proc.stdout + ("\n--- STDERR ---\n" + proc.stderr if proc.stderr.strip() else "")
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text(combined_output, encoding="utf-8")

        events = []
        for ln in ctx["event_log_path"].read_text(encoding="utf-8").splitlines():
            if ln.strip():
                events.append(json.loads(ln))

        post_check = verify_manifest(manifest_path)
        if not post_check["ok"]:
            raise RuntimeError(f"ABORT: Protected manifest mutated during isolated run: {post_check}")

        # Separate intentional self-test events from suite execution events (self-test emits first 5 records)
        suite_events = events[5:] if len(events) >= 5 else events
        blocked_writes = [e for e in suite_events if "WRITE" in e.get("kind", "")]
        blocked_net = [e for e in suite_events if "NETWORK" in e.get("kind", "")]
        dotenv_events = [e for e in suite_events if e.get("kind") == "DOTENV_SUPPRESSED"]

        return {
            "command": " ".join(["pytest", *pytest_args]),
            "cwd": str(run_cwd),
            "exit_code": proc.returncode,
            "self_test_passed": nc_res["passed"],
            "self_test_details": nc_res["details"],
            "pre_manifest_ok": pre_check["ok"],
            "post_manifest_ok": post_check["ok"],
            "protected_matched_count": post_check["matched"],
            "protected_total_count": post_check["total"],
            "suite_blocked_write_attempts": blocked_writes,
            "suite_blocked_network_attempts": blocked_net,
            "suite_dotenv_suppressed_count": len(dotenv_events),
            "log_path": log_path.as_posix() if log_path else None,
            "tail": [ln for ln in combined_output.splitlines() if ln.strip()][-10:],
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="AW09-WP02A.2-B1-R1 Isolated Test Runner")
    parser.add_argument("--self-test-only", action="store_true", help="Verify write/network blocking controls and exit.")
    parser.add_argument("--log", type=str, default=None, help="Optional file path to save raw output log.")
    parser.add_argument("--json-out", type=str, default=None, help="Optional JSON summary file path.")
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER, help="Arguments passed after '--' to pytest.")
    args = parser.parse_args()

    if args.self_test_only:
        pre_check = verify_manifest(DEFAULT_BEFORE_MANIFEST)
        if not pre_check["ok"]:
            print(json.dumps({"ok": False, "pre_check": pre_check}, indent=2))
            return 2
        with tempfile.TemporaryDirectory(prefix="sigmagen_b1_r1_selftest_") as tmp_dir_str:
            tmp_root = Path(tmp_dir_str)
            ctx = _prepare_isolated_env(tmp_root)
            nc = run_negative_control_self_tests(ctx)
            events = [json.loads(ln) for ln in ctx["event_log_path"].read_text(encoding="utf-8").splitlines() if ln.strip()]
            post_check = verify_manifest(DEFAULT_BEFORE_MANIFEST)
            out = {
                "ok": nc["passed"] and post_check["ok"],
                "self_test": nc,
                "blocked_events_recorded": events,
                "protected_matched": f"{post_check['matched']}/{post_check['total']}",
            }
            if args.json_out:
                Path(args.json_out).write_text(json.dumps(out, indent=2), encoding="utf-8")
            print(json.dumps(out, indent=2))
            return 0 if out["ok"] else 2

    p_args = [a for a in args.pytest_args if a != "--"]
    if not p_args:
        parser.error("Provide pytest arguments after '--' or use --self-test-only.")
    res = run_isolated_pytest(
        pytest_args=p_args,
        log_path=Path(args.log) if args.log else None,
    )
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k != "self_test_details"}, indent=2))
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
