"""TASK 05B Standalone Runner with Pre-Execution Freeze & Integrity (P74).

Covers all 16 tickets x {D-A_BP, D-G_BP} = 32 cells.
- `--mode prepare`: Freezes TASK05B_FROZEN_INPUT_MANIFEST.json before generation.
- `--mode execute`: Requires --authorize-task05b and --expected-manifest-sha256,
  refuses overwrite of an existing frozen run, performs substantive reproducibility
  checks, and keeps evaluation disabled.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.services.task05a1_final_bpegdg import (
    TASK05A1_FINAL_VERSION,
    run_task05a1_final_verified_generation,
)
from scripts.run_task03j_e1_benchmark import build_all_48_task03j_e1_cells

OUT_DIR = ROOT / "docs" / "research_refinement" / "task05b_final_evaluation"
MANIFEST_PATH = OUT_DIR / "TASK05B_FROZEN_INPUT_MANIFEST.json"
E2_MANIFEST_PATH = (
    ROOT / "docs" / "research_refinement" / "task03j_e2_execution_closure" / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json"
)


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sha256_json(obj: Any) -> str:
    return _sha256_bytes(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8"))


def _sha256_file(p: Path) -> str:
    return _sha256_bytes(p.read_bytes())


def _source_hashes() -> Dict[str, str]:
    paths = [
        "backend/services/task05a1_final_bpegdg.py",
        "backend/services/task05a1_bpegdg.py",
        "backend/services/task05a_bpegdg.py",
        "backend/services/task03g_evaluator.py",
        "backend/services/task03j_e_brgdg.py",
        "backend/detection_spec/gsel_v2.py",
        "scripts/run_task05b_final_benchmark.py",
    ]
    return {p: _sha256_file(ROOT / p) for p in paths}


def prepare_task05b_manifest() -> Dict[str, Any]:
    """Freeze exact 32-cell generation input manifest before any Task 05B generation."""
    if any(OUT_DIR.glob("run_*")):
        raise RuntimeError("TASK05B_BLOCKED: Refusing to replace manifest after an existing frozen run.")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cells = [c for c in build_all_48_task03j_e1_cells() if c["config"] in ("M2_A", "M3")]
    cfg_map = {"M2_A": "D-A_BP", "M3": "D-G_BP"}
    e2_manifest_sha = _sha256_file(E2_MANIFEST_PATH)

    frozen_cells: List[Dict[str, Any]] = []
    seen_ids: set = set()
    for c in cells:
        bp_cfg = cfg_map[c["config"]]
        cid = c["ticket"]["case_id"]
        assert (bp_cfg, cid) not in seen_ids, f"Duplicate cell identity: {(bp_cfg, cid)}"
        seen_ids.add((bp_cfg, cid))
        frozen_cells.append({
            "config": bp_cfg,
            "source_e2_config": c["config"],
            "case_id": c["ticket"]["case_id"],
            "case_role": c["case_role"],
            "ticket_sha256": _sha256_json(c["ticket"]),
            "observations_sha256": _sha256_json(c["fus"].get("observed_facts") or []),
            "reference_bundle_sha256": _sha256_json(c["fus"].get("reference_guidance") or []),
        })

    manifest = {
        "version": TASK05A1_FINAL_VERSION,
        "evaluation_phase_enabled": False,
        "preserved_e2_manifest_sha256": e2_manifest_sha,
        "source_hashes": _source_hashes(),
        "cell_count": len(frozen_cells),
        "cells": frozen_cells,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    m_sha = _sha256_file(MANIFEST_PATH)
    return {"mode": "prepare", "manifest_path": str(MANIFEST_PATH), "manifest_sha256": m_sha, "cell_count": len(frozen_cells)}


def execute_task05b_generation(*, expected_manifest_sha256: str, authorize: bool) -> Dict[str, Any]:
    if not authorize:
        raise RuntimeError("TASK05B_BLOCKED: --authorize-task05b is required.")
    if not MANIFEST_PATH.exists():
        raise RuntimeError("TASK05B_BLOCKED: Missing frozen manifest. Run --mode prepare first.")
    actual_sha = _sha256_file(MANIFEST_PATH)
    if actual_sha != expected_manifest_sha256:
        raise RuntimeError(f"TASK05B_BLOCKED: Manifest SHA-256 mismatch ({actual_sha} != {expected_manifest_sha256}).")

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if _sha256_file(E2_MANIFEST_PATH) != manifest.get("preserved_e2_manifest_sha256"):
        raise RuntimeError("TASK05B_BLOCKED: Preserved E2 manifest hash mismatch.")
    if len(manifest.get("cells") or []) != 32:
        raise RuntimeError(f"TASK05B_BLOCKED: Expected 32 cells, got {len(manifest.get('cells') or [])}.")
    unique_ids = {(mc["config"], mc["case_id"]) for mc in manifest["cells"]}
    if len(unique_ids) != 32 or {mc["config"] for mc in manifest["cells"]} != {"D-A_BP", "D-G_BP"}:
        raise RuntimeError("TASK05B_BLOCKED: Invalid 32-cell configuration membership.")
    for rel, exp in manifest["source_hashes"].items():
        if _sha256_file(ROOT / rel) != exp:
            raise RuntimeError(f"TASK05B_BLOCKED: Source hash mismatch for {rel}.")

    cells = {
        (c["config"], c["ticket"]["case_id"]): c
        for c in build_all_48_task03j_e1_cells()
        if c["config"] in ("M2_A", "M3")
    }
    for mc in manifest["cells"]:
        c = cells[(mc["source_e2_config"], mc["case_id"])]
        if (
            _sha256_json(c["ticket"]) != mc["ticket_sha256"]
            or _sha256_json(c["fus"].get("observed_facts") or []) != mc["observations_sha256"]
            or _sha256_json(c["fus"].get("reference_guidance") or []) != mc["reference_bundle_sha256"]
        ):
            raise RuntimeError(f"TASK05B_BLOCKED: Pre-execution input hash mismatch for {mc['config']}/{mc['case_id']}.")

    run_dir = OUT_DIR / f"run_{actual_sha[:12]}"
    if run_dir.exists():
        raise RuntimeError(f"TASK05B_BLOCKED: Refusing to overwrite existing frozen run at {run_dir}.")
    run_dir.mkdir(parents=True, exist_ok=False)

    rows: List[Dict[str, Any]] = []
    for mc in manifest["cells"]:
        c = cells[(mc["source_e2_config"], mc["case_id"])]

        obs = c["fus"].get("observed_facts") or []
        refs = c["fus"].get("reference_guidance") or []
        r1 = run_task05a1_final_verified_generation(ticket=c["ticket"], observed_facts=obs, reference_records=refs)
        r2 = run_task05a1_final_verified_generation(ticket=c["ticket"], observed_facts=obs, reference_records=refs)
        if _sha256_json(r1) != _sha256_json(r2):
            raise RuntimeError(f"TASK05B_BLOCKED: Substantive non-determinism on {mc['config']}/{mc['case_id']}.")

        cp = run_dir / f"{mc['config']}__{mc['case_id']}.json"
        cp.write_text(json.dumps(r1, indent=2, ensure_ascii=False), encoding="utf-8")
        rows.append({"config": mc["config"], "case_id": mc["case_id"], "overall_status": r1["overall_status"], "artifact_sha256": _sha256_file(cp)})

    summary = {"mode": "execute", "manifest_sha256": actual_sha, "evaluation_phase_enabled": False, "cell_count": len(rows), "cells": rows}
    (run_dir / "TASK05B_GENERATION_SUMMARY.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


def main() -> None:
    p = argparse.ArgumentParser(description="Task 05B Standalone Runner (P74)")
    p.add_argument("--mode", required=True, choices=["prepare", "execute"])
    p.add_argument("--expected-manifest-sha256", default="")
    p.add_argument("--authorize-task05b", action="store_true", default=False)
    args = p.parse_args()
    if args.mode == "prepare":
        print(json.dumps(prepare_task05b_manifest(), indent=2))
    else:
        if not args.expected_manifest_sha256:
            raise SystemExit("--expected-manifest-sha256 is required for execute mode.")
        print(json.dumps(execute_task05b_generation(expected_manifest_sha256=args.expected_manifest_sha256, authorize=args.authorize_task05b), indent=2))


if __name__ == "__main__":
    main()
