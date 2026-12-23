"""TASK 05B Standalone Offline Runner (Prepared ONLY — NOT executed in TASK 05A.1).

Covers all 16 tickets x {D-A_BP, D-G_BP} = 32 cells with generation-only path,
dry-run mode, explicit authorization guard, frozen input/source manifest,
deterministic reproducibility checks, and separate disabled evaluation phase.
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

from backend.services.task05a1_bpegdg import (
    TASK05A1_VERSION,
    run_task05a1_verified_generation,
)
from scripts.run_task03j_e1_benchmark import build_all_48_task03j_e1_cells

OUT_DIR = ROOT / "docs" / "research_refinement" / "task05b_v11_offline_evaluation"


def run_task05b_v11(*, dry_run: bool = True, authorize_generation: bool = False) -> Dict[str, Any]:
    if not dry_run and not authorize_generation:
        raise RuntimeError("TASK05B_BLOCKED: --authorize-task05b is required for non-dry-run generation.")

    cells = [c for c in build_all_48_task03j_e1_cells() if c["config"] in ("M2_A", "M3")]
    cfg_map = {"M2_A": "D-A_BP", "M3": "D-G_BP"}
    src_hash = hashlib.sha256((ROOT / "backend/services/task05a1_bpegdg.py").read_bytes()).hexdigest()

    if dry_run:
        return {
            "mode": "dry_run",
            "version": TASK05A1_VERSION,
            "task05a1_source_sha256": src_hash,
            "planned_cells": len(cells),
            "configurations": ["D-A_BP", "D-G_BP"],
            "evaluation_phase_enabled": False,
        }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cells_dir = OUT_DIR / "per_cell_artifacts"
    cells_dir.mkdir(parents=True, exist_ok=True)

    summary_rows: List[Dict[str, Any]] = []
    for c in cells:
        bp_cfg = cfg_map[c["config"]]
        ticket = c["ticket"]
        obs = c["fus"].get("observed_facts") or []
        refs = c["fus"].get("reference_guidance") or []

        r1 = run_task05a1_verified_generation(ticket=ticket, observed_facts=obs, reference_records=refs)
        r2 = run_task05a1_verified_generation(ticket=ticket, observed_facts=obs, reference_records=refs)
        deterministic_ok = (r1["overall_status"] == r2["overall_status"]) and (r1.get("sigma_yaml") == r2.get("sigma_yaml"))
        if not deterministic_ok:
            raise RuntimeError(f"Non-deterministic generation detected for {bp_cfg}/{ticket['case_id']}")

        art_path = cells_dir / f"{bp_cfg}__{ticket['case_id']}.json"
        art_path.write_text(json.dumps(r1, indent=2, ensure_ascii=False), encoding="utf-8")
        summary_rows.append({
            "config": bp_cfg,
            "case_id": ticket["case_id"],
            "case_role": c["case_role"],
            "overall_status": r1["overall_status"],
            "feasibility_status": r1["feasibility"]["feasibility_status"],
            "c0_v4_accepted": r1["c0_v4_accepted"],
            "legacy_c0_compatible": r1["legacy_c0_compatible"],
            "compiled_sigma": r1["sigma_yaml"] is not None,
            "artifact_sha256": hashlib.sha256(art_path.read_bytes()).hexdigest(),
        })

    manifest = {
        "version": TASK05A1_VERSION,
        "task05a1_source_sha256": src_hash,
        "evaluation_phase_enabled": False,
        "cell_count": len(summary_rows),
        "cells": summary_rows,
    }
    (OUT_DIR / "TASK05B_FROZEN_GENERATION_MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    p = argparse.ArgumentParser(description="Task 05B Standalone Offline Runner (v1.1)")
    p.add_argument("--dry-run", action="store_true", default=False)
    p.add_argument("--authorize-task05b", action="store_true", default=False)
    args = p.parse_args()
    print(json.dumps(run_task05b_v11(dry_run=args.dry_run, authorize_generation=args.authorize_task05b), indent=2))


if __name__ == "__main__":
    main()
