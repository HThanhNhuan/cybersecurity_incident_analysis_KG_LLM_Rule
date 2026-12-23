"""TASK 05B Offline Evaluation Runner (Prepared ONLY — NOT executed in TASK 05A).

Evaluates all 16 existing tickets (15 positive + 1 negative control) across
task05_behavior_preserving_v1 without LLM calls and without reading evaluation
events during generation.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.services.task05a_bpegdg import (
    TASK05A_VERSION,
    admit_evidence_grounded_candidates_v3,
    assess_task05a_feasibility,
    extract_typed_behavioral_claims_v3,
    map_claims_to_predicates_v3,
)
from scripts.run_task03j_e1_benchmark import build_all_48_task03j_e1_cells

OUT_DIR = ROOT / "docs" / "research_refinement" / "task05b_offline_evaluation"


def run_task05b_offline() -> Dict[str, Any]:
    """Run Task 05A prototype deterministically over frozen M2_A and M3 inputs."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cells = [c for c in build_all_48_task03j_e1_cells() if c["config"] in ("M2_A", "M3")]
    results: List[Dict[str, Any]] = []
    for c in cells:
        ticket = c["ticket"]
        obs = c["fus"].get("observed_facts") or []
        refs = c["fus"].get("reference_guidance") or []
        rep = extract_typed_behavioral_claims_v3(ticket=ticket, observed_facts=obs)
        cands = admit_evidence_grounded_candidates_v3(ticket=ticket, rep=rep, observed_facts=obs, reference_records=refs)
        maps = map_claims_to_predicates_v3(rep=rep, candidates=cands)
        feas = assess_task05a_feasibility(rep=rep, candidates=cands, mappings=maps)
        results.append({
            "version": TASK05A_VERSION,
            "config": c["config"],
            "case_id": ticket["case_id"],
            "case_role": c["case_role"],
            "claim_count": len(rep.claims),
            "admitted_candidates": sum(1 for x in cands if x.admitted),
            "observed_supported_candidates": sum(1 for x in cands if x.admitted and x.provenance_class == "OBSERVED_SUPPORTED"),
            "jointly_supported_candidates": sum(1 for x in cands if x.admitted and x.provenance_class == "JOINTLY_SUPPORTED"),
            "feasibility_status": feas["feasibility_status"],
            "witness_branch_count": len(feas.get("witness_branches") or []),
        })
    summary = {"version": TASK05A_VERSION, "cell_count": len(results), "cells": results}
    (OUT_DIR / "TASK05B_SUMMARY.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    raise SystemExit("TASK 05B execution requires explicit researcher authorization.")
