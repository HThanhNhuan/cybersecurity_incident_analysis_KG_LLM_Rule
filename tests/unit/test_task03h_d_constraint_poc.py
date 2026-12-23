"""Regression tests for isolated Task 03H-D Constraint-Guided Selection POC & frozen integrity."""

from __future__ import annotations

import hashlib
from pathlib import Path

from backend.services.task03h_constraint_poc import build_explicit_constraint_representation
from scripts.run_task03h_revision_benchmark import build_all_48_task03h_plan

ROOT = Path(r"c:\CT502H\thesis-cti")


def test_constraint_poc_distinguishes_syn07_m3_feasible_vs_pub04_infeasible():
    plan = build_all_48_task03h_plan()
    by_key = {f"{pc['case_id']}__{pc['config']}": pc for pc in plan["plan_cells"]}

    # SYN07 M3: obs-syn07_gen_01 infeasible, obs-syn07_gen_02 feasible -> registry_level_feasible=True
    c7 = by_key["syn_07_startup_folder_drop__M3"]["cell"]
    poc7 = build_explicit_constraint_representation(gsel_bundle=c7["gb"], alias_maps=c7["alias_maps"])
    assert poc7["registry_level_feasible"] is True
    assert "obs-syn07_gen_02" in poc7["feasible_observation_ids"]
    assert "obs-syn07_gen_01" in poc7["infeasible_observation_ids"]

    # PUB04 M3: no CommandLine/Target predicate -> registry_level_feasible=False
    c4 = by_key["pub_04_otrf_psh_httplistener__M3"]["cell"]
    poc4 = build_explicit_constraint_representation(gsel_bundle=c4["gb"], alias_maps=c4["alias_maps"])
    assert poc4["registry_level_feasible"] is False
    assert poc4["feasible_observation_ids"] == []


def test_task03h_c_frozen_manifest_preserved():
    mpath = ROOT / "docs/research_refinement/task03h_c_release/TASK03H_REVISION_EXECUTION_MANIFEST.json"
    assert hashlib.sha256(mpath.read_bytes()).hexdigest() == "0ab1cf1e54923ef200153a0164b784d162475fd4b68ed33067ae36db8b55375f"
