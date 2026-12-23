"""AW09-WP02A.4-B2-PREFLIGHT-R2 Isolated Test Runner Wrapper."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[6]
B1_R1_RUNNER = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/isolated_test_runner.py"
R2_BEFORE_MANIFEST = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/wp02a4_b2_preflight_r2_protected_before.json"


def _load_runner():
    spec = importlib.util.spec_from_file_location("b1_r1_isolated_test_runner", B1_R1_RUNNER)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {B1_R1_RUNNER}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    extra_protected = [
        "docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0",
        "docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b1",
        "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b0",
        "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b1",
        "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b1_r1",
        "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight",
        "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r1",
    ]
    for p in extra_protected:
        if p not in mod.PROTECTED_PREFIXES_REL:
            mod.PROTECTED_PREFIXES_REL.append(p)
    return mod


def main() -> int:
    parser = argparse.ArgumentParser(description="AW09-WP02A.4-B2-PREFLIGHT-R2 Isolated Test Runner")
    parser.add_argument("--log", type=str, default=None)
    parser.add_argument("--json-out", type=str, default=None)
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    p_args = [a for a in args.pytest_args if a != "--"]
    if not p_args:
        parser.error("Provide pytest arguments after '--'.")

    os.environ.setdefault("NO_PROXY", "127.0.0.1,localhost")
    os.environ.setdefault("no_proxy", "127.0.0.1,localhost")

    runner = _load_runner()
    res = runner.run_isolated_pytest(
        pytest_args=p_args,
        manifest_path=R2_BEFORE_MANIFEST,
        log_path=Path(args.log) if args.log else None,
    )
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k != "self_test_details"}, indent=2))
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
