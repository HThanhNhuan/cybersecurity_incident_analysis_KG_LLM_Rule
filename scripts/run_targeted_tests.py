"""Bounded Pytest Execution Harness for SigmaGen.

Enforces:
- Hard process-level timeout (default 300s).
- Subprocess process-tree termination on timeout (`taskkill /F /T /PID` on Windows).
- Offline safety environment variables (`LLM_PROVIDER=mock`, `GEMINI_LIVE_ENABLED=false`, `OPENAI_LIVE_ENABLED=false`).
- Captures test results and exit codes deterministically.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path


def run_bounded_pytest(
    test_args: list[str],
    timeout_seconds: int = 300,
    cwd: Path | None = None,
) -> int:
    """Run pytest with a hard process-level timeout and process tree termination."""
    if cwd is None:
        cwd = Path(__file__).resolve().parent.parent

    # Find virtualenv pytest
    venv_pytest = cwd / ".venv" / "Scripts" / "pytest.exe"
    if not venv_pytest.exists():
        venv_pytest = cwd / ".venv" / "bin" / "pytest"
    
    executable = str(venv_pytest) if venv_pytest.exists() else "pytest"

    cmd = [executable, "-v", "--tb=short"] + test_args

    # Guarantee offline mock environment
    env = os.environ.copy()
    env["LLM_PROVIDER"] = "mock"
    env["GEMINI_LIVE_ENABLED"] = "false"
    env["OPENAI_LIVE_ENABLED"] = "false"
    env["PYTHONPATH"] = str(cwd)

    print(f"[RUNNER] Executing: {' '.join(cmd)}")
    print(f"[RUNNER] Timeout budget: {timeout_seconds}s | Working directory: {cwd}")
    start_time = time.monotonic()

    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    timed_out = False
    output_lines = []

    try:
        stdout, _ = proc.communicate(timeout=timeout_seconds)
        elapsed = time.monotonic() - start_time
        print(stdout)
        print(f"[RUNNER] Finished in {elapsed:.2f}s with exit code {proc.returncode}")
        return proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        elapsed = time.monotonic() - start_time
        print(f"\n[RUNNER TIMEOUT] Process exceeded {timeout_seconds}s deadline! Terminating process tree...")

        # Terminate process tree
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                check=False,
            )
        else:
            proc.kill()

        try:
            remaining_out, _ = proc.communicate(timeout=5)
            if remaining_out:
                print(remaining_out)
        except Exception:
            pass

        print(f"[RUNNER TIMEOUT] Process tree {proc.pid} killed after {elapsed:.2f}s.")
        return 124


def main() -> int:
    parser = argparse.ArgumentParser(description="Bounded Pytest Runner for SigmaGen")
    parser.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="Maximum total test execution timeout in seconds (default: 300)",
    )
    parser.add_argument(
        "pytest_args",
        nargs="*",
        default=["tests/api/test_api_rules.py"],
        help="Arguments to pass to pytest",
    )

    args = parser.parse_args()
    return run_bounded_pytest(args.pytest_args, timeout_seconds=args.timeout)


if __name__ == "__main__":
    sys.exit(main())
