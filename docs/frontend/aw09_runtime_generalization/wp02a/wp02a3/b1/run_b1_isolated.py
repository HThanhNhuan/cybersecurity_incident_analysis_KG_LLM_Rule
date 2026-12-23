"""Thin AW09-WP02A.3-B1 wrapper over the approved B1-R1 isolated test runner.

Reuses B1-R1's fail-closed isolation (disposable SQLite DB, .env suppression,
write-protection hooks, non-loopback network block, and mandatory negative controls)
while validating against B1's pre-edit 752-file protected manifest (which includes
wp02a3/b0/** in addition to data/**, outputs/**, and earlier packages).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[6]
B1_R1_RUNNER = (
    REPO_ROOT
    / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/isolated_test_runner.py"
)
B1_BEFORE_MANIFEST = Path(__file__).resolve().parent / "wp02a3_b1_protected_before.json"


def _load_b1_r1_module():
    spec = importlib.util.spec_from_file_location("b1_r1_isolated_test_runner", B1_R1_RUNNER)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load isolated runner at {B1_R1_RUNNER}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["b1_r1_isolated_test_runner"] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    parser = argparse.ArgumentParser(description="AW09-WP02A.3-B1 Isolated Pytest Wrapper")
    parser.add_argument("--log", type=str, default=None)
    parser.add_argument("--json-out", type=str, default=None)
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    p_args = [a for a in args.pytest_args if a != "--"]
    if not p_args:
        parser.error("Provide pytest arguments after '--'.")

    runner = _load_b1_r1_module()
    res = runner.run_isolated_pytest(
        pytest_args=p_args,
        log_path=Path(args.log) if args.log else None,
        manifest_path=B1_BEFORE_MANIFEST,
    )
    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k != "self_test_details"}, indent=2))
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
