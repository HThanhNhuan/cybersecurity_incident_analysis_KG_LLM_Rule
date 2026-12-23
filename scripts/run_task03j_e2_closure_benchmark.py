"""Task 03J-E2 Execution Integration Closure Runner (P47-P49).

Preserves all frozen E1 (`35e357a10498...`), prior E2 (`da560f4e5e5e...`), and historical
releases untouched. Implements self-contained E2 pre-dispatch validation (P47),
connected technical-failure resume safeguards (P48), E1-to-E2 Batch 01 response
migration with provenance preservation (P49), and E2-labelled finalization.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.services.task03j_e2_brgdg import TASK03J_E2_VERSION
import scripts.run_task03j_e1_benchmark as e1_runner
import scripts.run_task03j_e2_benchmark as e2_base
from scripts.run_task03_experiment import (
    BAL_GT_PATH,
    BENIGN_EVENTS_PATH,
    CASES_DIR,
    OUT_DIR,
    RUNTIME_CONFIG,
    _call_ollama_once,
    _sha256_bytes,
    _sha256_file,
    replay_task03_rule,
    verify_ollama_model_digest,
)
from scripts.run_task03c_full_benchmark import ALL_16_CASES, CONFIGS, CONTROL_CASES
from scripts.run_task03g_improved_benchmark import _cache_response_path

RELEASE_DIR = OUT_DIR / "task03j_e2_execution_closure"
RUNS_ROOT = OUT_DIR / "task03j_e2_closure_runs"
REQ_DIR = RELEASE_DIR / "requests"
REG_DIR = RELEASE_DIR / "registries"
ALIAS_DIR = RELEASE_DIR / "alias_maps"
REQ_BUNDLE_DIR = RELEASE_DIR / "requirements"
MANIFEST_PATH = RELEASE_DIR / "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json"
BATCH_PLAN_PATH = RELEASE_DIR / "TASK03J_E2_CLOSURE_FROZEN_BATCH_PLAN.json"

E1_MANIFEST_PATH = OUT_DIR / "task03j_e1_execution_closure" / "TASK03J_E1_EXECUTION_MANIFEST.json"
E1_RUN_DIR = OUT_DIR / "task03j_e1_runs" / "35e357a10498"

MAX_BATCH_LIVE_REQUESTS = 10
TECHNICAL_FAILURE_OUTCOMES = {
    "IMPLEMENTATION_FAILURE",
    "TRANSPORT_FAILURE",
    "RESPONSE_CONTRACT_FAILURE",
    "",
}


def collect_task03j_e2_closure_hashes() -> Dict[str, str]:
    """P47: Exact E2 dependency, dataset, and runner hashes."""
    files = [
        ROOT / "backend" / "services" / "task03j_e2_brgdg.py",
        ROOT / "backend" / "services" / "task03j_e1_brgdg.py",
        ROOT / "backend" / "services" / "task03j_e_brgdg.py",
        ROOT / "backend" / "services" / "task03j_a_brgdg.py",
        ROOT / "backend" / "services" / "task03i_c_methodology.py",
        ROOT / "backend" / "services" / "task03g_evaluator.py",
        ROOT / "scripts" / "run_task03j_e2_closure_benchmark.py",
        ROOT / "scripts" / "run_task03j_e2_benchmark.py",
        ROOT / "scripts" / "run_task03j_e1_benchmark.py",
        ROOT / "scripts" / "run_task03_experiment.py",
        BAL_GT_PATH,
        BENIGN_EVENTS_PATH,
    ]
    hashes = {str(p.relative_to(ROOT)).replace("\\", "/"): _sha256_file(p) for p in files}
    for cid in ALL_16_CASES:
        ev_p = CASES_DIR / cid / "evaluation_events.jsonl"
        if ev_p.exists():
            hashes[str(ev_p.relative_to(ROOT)).replace("\\", "/")] = _sha256_file(ev_p)
    return hashes


def validate_all_cells_pre_dispatch_e2(
    *,
    manifest_path: Path,
    expected_manifest_sha256: str,
    cells: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """P47: Self-contained E2 pre-dispatch validator checking E2 hashes & all 192 frozen artifacts."""
    if not manifest_path.exists():
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest missing at {manifest_path}")
    actual_sha = _sha256_file(manifest_path)
    if actual_sha != expected_manifest_sha256:
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Manifest SHA-256 mismatch: {actual_sha} != {expected_manifest_sha256}")

    frozen = json.loads(manifest_path.read_text(encoding="utf-8"))
    if frozen.get("methodology_version") != TASK03J_E2_VERSION:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Methodology version mismatch.")
    if frozen.get("runtime_config") != RUNTIME_CONFIG:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Runtime configuration mismatch.")
    if frozen.get("input_hashes") != collect_task03j_e2_closure_hashes():
        raise RuntimeError("PRE_DISPATCH_BLOCKED: E2 input/module/dataset hashes changed since manifest freeze.")

    for dname, dpath in (("requests", REQ_DIR), ("registries", REG_DIR), ("alias_maps", ALIAS_DIR), ("requirements", REQ_BUNDLE_DIR)):
        if not dpath.is_dir():
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Missing frozen {dname}/ directory.")

    expected_identity_set = {(cid, cfg) for cid in ALL_16_CASES for cfg in CONFIGS}
    expected_file_set = {f"{cid}__{cfg}.json" for cid, cfg in expected_identity_set}
    for dname, dpath in (("requests", REQ_DIR), ("registries", REG_DIR), ("alias_maps", ALIAS_DIR), ("requirements", REQ_BUNDLE_DIR)):
        if {p.name for p in dpath.glob("*.json")} != expected_file_set:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Incomplete or unexpected file set in {dname}/")

    m_cells = frozen.get("cells") or []
    if len(cells) != 48 or len(m_cells) != 48:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Expected 48 cells.")

    seen_keys = set()
    seen_new_live: Dict[str, tuple[int, str, str]] = {}
    action_counts = {"NEW_LIVE_REQUEST": 0, "REUSED_IDENTICAL_BATCH_RESPONSE": 0, "DETERMINISTIC_PREFLIGHT_ABSTENTION": 0}
    batch_new_counts: Dict[str, int] = {}

    for idx, (c, mc) in enumerate(zip(cells, m_cells)):
        key = (c["case_id"], c["config"])
        key_str = f"{c['case_id']}__{c['config']}"
        if key in seen_keys:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Duplicate cell {key}")
        seen_keys.add(key)
        if (mc["case_id"], mc["config"]) != key:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Identity mismatch at {idx}")
        if c["request_sha256"] != mc["request_payload_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Request hash mismatch on {key}")
        if _sha256_bytes(c["reg_bytes"]) != mc["canonical_registry_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Rebuilt registry hash mismatch on {key}")
        if _sha256_bytes(c["alias_bytes"]) != mc["alias_map_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Rebuilt alias_map hash mismatch on {key}")
        if _sha256_bytes(c["req_bundle_bytes"]) != mc["requirement_bundle_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Rebuilt requirement bundle hash mismatch on {key}")
        if _sha256_file(REQ_DIR / f"{key_str}.json") != mc["request_payload_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen request file hash mismatch on {key}")
        if _sha256_file(REG_DIR / f"{key_str}.json") != mc["canonical_registry_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen registry file hash mismatch on {key}")
        if _sha256_file(ALIAS_DIR / f"{key_str}.json") != mc["alias_map_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen alias_map file hash mismatch on {key}")
        if _sha256_file(REQ_BUNDLE_DIR / f"{key_str}.json") != mc["requirement_bundle_sha256"]:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Frozen requirement bundle hash mismatch on {key}")

        fus_ref_ids = [str(r.get("evidence_id") or "") for r in c["fus"].get("reference_guidance") or []]
        ref_alias_map = c["alias_maps"].get("reference_alias_to_id") or {}
        if list(ref_alias_map.values()) != fus_ref_ids:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Reference alias map mismatch on {key}")
        if not c["budget"].get("budget_safe"):
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Context budget exceeded on {key}")

        act = mc.get("dispatch_action")
        if act not in action_counts:
            raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Unknown dispatch_action {act!r}")
        if act == "NEW_LIVE_REQUEST":
            seen_new_live[key_str] = (idx, mc["request_payload_sha256"], mc["alias_map_sha256"])
            bid = mc.get("batch_id") or ""
            batch_new_counts[bid] = batch_new_counts.get(bid, 0) + 1
            if batch_new_counts[bid] > MAX_BATCH_LIVE_REQUESTS:
                raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Batch {bid} exceeds {MAX_BATCH_LIVE_REQUESTS} live requests")
        elif act == "REUSED_IDENTICAL_BATCH_RESPONSE":
            src = mc.get("reuses_identical_input_from")
            if not src or src not in seen_new_live:
                raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Invalid reuse source {src!r} for {key}")
            sidx, srsha, sasha = seen_new_live[src]
            if sidx >= idx or srsha != mc["request_payload_sha256"] or sasha != mc["alias_map_sha256"]:
                raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Reuse order/hash mismatch for {key}")
        action_counts[act] += 1

    if seen_keys != expected_identity_set:
        raise RuntimeError("PRE_DISPATCH_BLOCKED: Incomplete 16x3 identity set.")
    if (
        action_counts["NEW_LIVE_REQUEST"] != frozen.get("planned_new_live_requests")
        or action_counts["REUSED_IDENTICAL_BATCH_RESPONSE"] != frozen.get("planned_reused_identical_batch")
        or action_counts["DETERMINISTIC_PREFLIGHT_ABSTENTION"] != frozen.get("planned_deterministic_preflight_abstentions")
    ):
        raise RuntimeError(f"PRE_DISPATCH_BLOCKED: Dispatch count mismatch: {action_counts}")
    return frozen


def validate_response_record_e2(resp_rec: Dict[str, Any], *, manifest_sha256: str, request_sha256: str, alias_map_sha256: str) -> bool:
    if not (
        isinstance(resp_rec, dict)
        and resp_rec.get("manifest_sha256") == manifest_sha256
        and resp_rec.get("request_sha256") == request_sha256
        and resp_rec.get("alias_map_sha256") == alias_map_sha256
        and resp_rec.get("model_digest") == RUNTIME_CONFIG["pinned_model_digest"]
        and resp_rec.get("runtime_config") == RUNTIME_CONFIG
        and resp_rec.get("transport_status") == "OK"
    ):
        return False
    expected_csha = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
    return resp_rec.get("response_content_sha256") == expected_csha


def validate_checkpoint_e2(cdata: Dict[str, Any], *, manifest_sha256: str, cell: Dict[str, Any], mc: Dict[str, Any], resp_dir: Path) -> bool:
    if not isinstance(cdata, dict) or cdata.get("manifest_sha256") != manifest_sha256:
        return False
    if cdata.get("methodology_version") != TASK03J_E2_VERSION:
        return False
    if cdata.get("case_id") != cell["case_id"] or cdata.get("config") != cell["config"]:
        return False
    if cdata.get("request_sha256") != mc["request_payload_sha256"]:
        return False
    if cdata.get("canonical_registry_sha256") != mc["canonical_registry_sha256"]:
        return False
    if cdata.get("alias_map_sha256") != mc["alias_map_sha256"]:
        return False
    if cdata.get("requirement_bundle_sha256") != mc["requirement_bundle_sha256"]:
        return False
    inf_src = cdata.get("inference_source")
    if mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
        return inf_src == "DETERMINISTIC_PREFLIGHT_ABSTENTION"
    if inf_src not in ("NEW_LIVE_REQUEST", "RESUMED_SAVED_RESPONSE", "REUSED_IDENTICAL_BATCH_RESPONSE", "MIGRATED_FROM_E1_BATCH_01"):
        return False
    rf = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
    if not rf.exists():
        return False
    rrec = json.loads(rf.read_text(encoding="utf-8"))
    if not validate_response_record_e2(rrec, manifest_sha256=manifest_sha256, request_sha256=mc["request_payload_sha256"], alias_map_sha256=mc["alias_map_sha256"]):
        return False
    return cdata.get("response_sha256") == rrec.get("response_content_sha256")


def run_preflight() -> Dict[str, Any]:
    for d in (RELEASE_DIR, REQ_DIR, REG_DIR, ALIAS_DIR, REQ_BUNDLE_DIR):
        d.mkdir(parents=True, exist_ok=True)

    cells = e1_runner.build_all_48_task03j_e1_cells()
    seen_live_req: Dict[str, str] = {}
    seen_live_alias: Dict[str, str] = {}
    manifest_cells: List[Dict[str, Any]] = []
    dispatch_cells: List[Dict[str, Any]] = []

    planned_new = 0
    planned_reused = 0
    planned_abstain = 0

    for c in cells:
        cid, cfg = c["case_id"], c["config"]
        key = f"{cid}__{cfg}"
        (REQ_DIR / f"{key}.json").write_bytes(c["request_bytes"])
        (REG_DIR / f"{key}.json").write_bytes(c["reg_bytes"])
        (ALIAS_DIR / f"{key}.json").write_bytes(c["alias_bytes"])
        (REQ_BUNDLE_DIR / f"{key}.json").write_bytes(c["req_bundle_bytes"])

        rsha = c["request_sha256"]
        reg_sha = _sha256_bytes(c["reg_bytes"])
        alias_sha = _sha256_bytes(c["alias_bytes"])
        rb_sha = _sha256_bytes(c["req_bundle_bytes"])
        fst = c["feas_3j"]["feasibility_status"]

        if fst in ("INSUFFICIENT_EVIDENCE", "UNSUPPORTED_DETECTION_SEMANTICS", "NO_SUPPORTED_CANDIDATE_MAPPING"):
            act = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
            reused_from = None
            planned_abstain += 1
        elif rsha in seen_live_req and seen_live_alias.get(rsha) == alias_sha:
            act = "REUSED_IDENTICAL_BATCH_RESPONSE"
            reused_from = seen_live_req[rsha]
            planned_reused += 1
        else:
            act = "NEW_LIVE_REQUEST"
            reused_from = None
            seen_live_req[rsha] = key
            seen_live_alias[rsha] = alias_sha
            planned_new += 1

        dispatch_cells.append({
            "case_id": cid, "case_role": c["case_role"], "config": cfg,
            "logsource_category": c["ticket"]["logsource_category"],
            "dispatch_action": act, "request_payload_sha256": rsha,
            "alias_map_sha256": alias_sha, "reuses_identical_input_from": reused_from,
            "budget": c["budget"],
        })
        manifest_cells.append({
            "case_id": cid, "case_role": c["case_role"], "config": cfg,
            "dispatch_action": act, "canonical_registry_sha256": reg_sha,
            "alias_map_sha256": alias_sha, "requirement_bundle_sha256": rb_sha,
            "request_payload_sha256": rsha, "reuses_identical_input_from": reused_from,
            "budget": c["budget"],
        })

    batch_plan = e1_runner._assign_batches(dispatch_cells)
    batch_plan["task"] = "TASK03J_E2_CLOSURE_FROZEN_BATCH_PLAN"
    batch_plan["methodology_version"] = TASK03J_E2_VERSION
    for mc, dc in zip(manifest_cells, dispatch_cells):
        mc["batch_id"] = dc["batch_id"]

    e1_runner._atomic_write_text(BATCH_PLAN_PATH, json.dumps(batch_plan, indent=2) + "\n")
    manifest = {
        "task": "TASK03J_E2_CLOSURE_EXECUTION_MANIFEST",
        "methodology_version": TASK03J_E2_VERSION,
        "runtime_config": RUNTIME_CONFIG,
        "planned_new_live_requests": planned_new,
        "planned_reused_identical_batch": planned_reused,
        "planned_deterministic_preflight_abstentions": planned_abstain,
        "max_new_live_requests_per_batch": MAX_BATCH_LIVE_REQUESTS,
        "ordered_live_batches": batch_plan["ordered_live_batches"],
        "input_hashes": collect_task03j_e2_closure_hashes(),
        "cells": manifest_cells,
    }
    e1_runner._atomic_write_text(MANIFEST_PATH, json.dumps(manifest, indent=2) + "\n")
    return manifest


def migrate_e1_batch01_responses_to_e2(
    *,
    e2_manifest_sha256: str,
    run_dir: Optional[Path] = None,
    e1_run_dir: Path = E1_RUN_DIR,
    e1_manifest_path: Path = E1_MANIFEST_PATH,
) -> Dict[str, Any]:
    """P49: Bind immutable E1 Batch 01 responses to E2 manifest & re-evaluate 21 checkpoints (0 LLM calls)."""
    cells = e1_runner.build_all_48_task03j_e1_cells()
    frozen_e2 = validate_all_cells_pre_dispatch_e2(
        manifest_path=MANIFEST_PATH,
        expected_manifest_sha256=e2_manifest_sha256,
        cells=cells,
    )
    e1_manifest = json.loads(e1_manifest_path.read_text(encoding="utf-8"))
    e1_msha = _sha256_file(e1_manifest_path)

    # Verify byte-identical generation inputs across all 48 cells
    for c1, c2 in zip(e1_manifest["cells"], frozen_e2["cells"]):
        for f in ("request_payload_sha256", "canonical_registry_sha256", "alias_map_sha256", "requirement_bundle_sha256", "dispatch_action", "batch_id"):
            if c1.get(f) != c2.get(f):
                raise RuntimeError(f"E1_E2_MIGRATION_BLOCKED: Input mismatch on {c1['case_id']}__{c1['config']} field {f}")

    target_run_dir = run_dir if run_dir is not None else (RUNS_ROOT / e2_manifest_sha256[:12])
    resp_dir = target_run_dir / "responses"
    ckpt_dir = target_run_dir / "checkpoints"
    resp_dir.mkdir(parents=True, exist_ok=True)
    ckpt_dir.mkdir(parents=True, exist_ok=True)

    migrated_responses = 0
    reused_responses = 0
    preflight_abstentions = 0
    reconciled_keys: List[str] = []

    for c, mc in zip(cells, frozen_e2["cells"]):
        key = f"{c['case_id']}__{c['config']}"
        in_b01 = mc.get("batch_id") == "batch_01" or mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION"
        if not in_b01:
            continue

        rsha = c["request_sha256"]
        ckpt_file = ckpt_dir / f"{key}.json"

        if mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            out = {"overall_status": "DETERMINISTIC_PREFLIGHT_ABSTENTION", "abstained": True, "terminal_outcome": "VALID_ABSTENTION"}
            inf_src = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
            resp_sha = "NONE"
            preflight_abstentions += 1
        else:
            src_rf = _cache_response_path(e1_run_dir / "responses", rsha, mc["alias_map_sha256"], e1_msha)
            if not src_rf.exists():
                raise RuntimeError(f"E1_E2_MIGRATION_BLOCKED: Missing E1 response {src_rf}")
            e1_rec = json.loads(src_rf.read_text(encoding="utf-8"))
            if not e1_runner._validate_response_record(e1_rec, manifest_sha256=e1_msha, request_sha256=rsha, alias_map_sha256=mc["alias_map_sha256"]):
                raise RuntimeError(f"E1_E2_MIGRATION_BLOCKED: Invalid E1 response {src_rf}")

            dst_rf = _cache_response_path(resp_dir, rsha, mc["alias_map_sha256"], e2_manifest_sha256)
            e2_rec = dict(e1_rec)
            e2_rec["manifest_sha256"] = e2_manifest_sha256
            e2_rec["methodology_version"] = TASK03J_E2_VERSION
            e2_rec["migrated_from_e1_manifest_sha256"] = e1_msha
            e2_rec["migrated_from_e1_response_file"] = src_rf.name
            e1_runner._atomic_write_text(dst_rf, json.dumps(e2_rec, indent=2) + "\n")

            if mc["dispatch_action"] == "NEW_LIVE_REQUEST":
                migrated_responses += 1
                inf_src = "MIGRATED_FROM_E1_BATCH_01"
            else:
                reused_responses += 1
                inf_src = "REUSED_IDENTICAL_BATCH_RESPONSE"

            resp_sha = e2_rec["response_content_sha256"]
            out = e2_base.evaluate_task03j_e2_downstream(
                ticket=c["ticket"], fus=c["fus"], gsel_bundle=c["gb"], alias_maps=c["alias_maps"],
                req_bundle=c["req_bundle"], req_mapping=c["req_map"], decision_content_str=e2_rec["content"],
            )
            if out.get("overall_status") == "SUCCEEDED" and out.get("final_spec_dict"):
                out["replay"] = replay_task03_rule(case_id=c["case_id"], spec_dict=out["final_spec_dict"])

        t_out = out.get("terminal_outcome") or e1_runner.classify_terminal_outcome(out)
        ckpt_data = {
            "manifest_sha256": e2_manifest_sha256,
            "methodology_version": TASK03J_E2_VERSION,
            "migrated_from_e1_manifest_sha256": e1_msha,
            "case_id": c["case_id"],
            "config": c["config"],
            "batch_id": mc.get("batch_id"),
            "request_sha256": rsha,
            "canonical_registry_sha256": mc["canonical_registry_sha256"],
            "alias_map_sha256": mc["alias_map_sha256"],
            "requirement_bundle_sha256": mc["requirement_bundle_sha256"],
            "response_sha256": resp_sha,
            "inference_source": inf_src,
            "terminal_outcome": t_out,
            "result": out,
        }
        e1_runner._atomic_write_text(ckpt_file, json.dumps(ckpt_data, indent=2) + "\n")
        reconciled_keys.append(key)

    return {
        "status": "E1_BATCH_01_MIGRATED_TO_E2",
        "e1_manifest_sha256": e1_msha,
        "e2_manifest_sha256": e2_manifest_sha256,
        "migrated_unique_e1_responses": migrated_responses,
        "reused_responses": reused_responses,
        "preflight_abstentions": preflight_abstentions,
        "reconciled_checkpoints": len(reconciled_keys),
        "newly_executed_e2_inference": 0,
        "remaining_unique_live_requests": int(frozen_e2["planned_new_live_requests"]) - migrated_responses,
    }


def record_batch_acceptance_e2(
    *,
    run_dir: Path,
    manifest_sha256: str,
    batch_id: str,
    frozen_manifest: Dict[str, Any],
    accepted_by: str = "researcher",
) -> Path:
    """Bind explicit researcher batch acceptance to complete E2 checkpoint & response hash sets."""
    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    batch_cells = [
        mc for mc in frozen_manifest["cells"]
        if mc.get("batch_id") == batch_id or (batch_id == "batch_01" and mc.get("batch_id") == "batch_00_preflight")
    ]
    ckpt_hashes: Dict[str, str] = {}
    resp_hashes: Dict[str, str] = {}
    for mc in batch_cells:
        key = f"{mc['case_id']}__{mc['config']}"
        cf = ckpt_dir / f"{key}.json"
        if not cf.exists():
            raise RuntimeError(f"BATCH_ACCEPTANCE_BLOCKED: Missing checkpoint {key} for {batch_id}")
        ckpt_hashes[key] = _sha256_file(cf)
        if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            rf = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256)
            if not rf.exists():
                raise RuntimeError(f"BATCH_ACCEPTANCE_BLOCKED: Missing response for {key}")
            resp_hashes[key] = _sha256_file(rf)

    acc_path = run_dir / "batch_acceptances" / f"{batch_id}_ACCEPTED.json"
    e1_runner._atomic_write_text(
        acc_path,
        json.dumps(
            {
                "manifest_sha256": manifest_sha256,
                "methodology_version": TASK03J_E2_VERSION,
                "batch_id": batch_id,
                "accepted_by": accepted_by,
                "accepted_utc": datetime.now(timezone.utc).isoformat(),
                "checkpoint_hashes": ckpt_hashes,
                "response_hashes": resp_hashes,
            },
            indent=2,
        )
        + "\n",
    )
    return acc_path


def finalize_task03j_e2_run(
    *,
    run_dir: Path,
    manifest_sha256: str,
    expected_cells: List[Dict[str, Any]],
    frozen_manifest: Dict[str, Any],
) -> Dict[str, Any]:
    """Finalization reporting exact E2 methodology identity & migrated vs new inference counts."""
    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    if not resp_dir.is_dir() or not ckpt_dir.is_dir():
        raise RuntimeError(f"FINALIZE_BLOCKED: Missing responses/ or checkpoints/ in {run_dir}")

    expected_ckpt = {f"{c['case_id']}__{c['config']}.json" for c in expected_cells}
    if {p.name for p in ckpt_dir.glob("*.json")} != expected_ckpt:
        raise RuntimeError("FINALIZE_BLOCKED: Checkpoint identity set mismatch (48 validated checkpoints required)")
    expected_resp = {
        _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], manifest_sha256).name: mc
        for mc in frozen_manifest["cells"] if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION"
    }
    if {p.name for p in resp_dir.glob("*.json")} != set(expected_resp.keys()):
        raise RuntimeError("FINALIZE_BLOCKED: Unique response artifact set mismatch")

    ckpts: Dict[str, Dict[str, Any]] = {}
    for c, mc in zip(expected_cells, frozen_manifest["cells"]):
        key = f"{c['case_id']}__{c['config']}"
        cdata = json.loads((ckpt_dir / f"{key}.json").read_text(encoding="utf-8"))
        if not validate_checkpoint_e2(cdata, manifest_sha256=manifest_sha256, cell=c, mc=mc, resp_dir=resp_dir):
            raise RuntimeError(f"FINALIZE_BLOCKED: Corrupt or foreign checkpoint {key}")
        ckpts[key] = cdata

    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    ledger_rows: List[Dict[str, Any]] = []
    for c in expected_cells:
        cid, cfg = c["case_id"], c["config"]
        key = f"{cid}__{cfg}"
        ck = ckpts[key]
        res = ck["result"]
        st = res.get("overall_status")
        replay = res.get("replay") or {}
        gt_case = next(gc for gc in gt["cases"] if gc["case_id"] == cid)
        traces = (replay.get("sied_v1_traces") or []) if replay else []
        tr_by_uid = {str(t.get("event_id") or ""): t for t in traces}
        for ev in gt_case["events"]:
            uid = str(ev["event_uid"])
            lbl = str(ev.get("final_label") or "UNKNOWN").upper()
            tr = tr_by_uid.get(uid)
            if cid in CONTROL_CASES:
                lcat, lst = "CONTROL_ABSTAINED", st
            elif st != "SUCCEEDED":
                lcat, lst = "NO_RULE_AVAILABLE", st
            elif not tr:
                lcat, lst = "MISSING_TRACE", "MISSING_TRACE"
            else:
                rst = str(tr.get("status") or "UNKNOWN").upper()
                lst = rst
                lcat = rst if rst in ("SKIPPED", "INDETERMINATE", "ERROR") else ("UNKNOWN_LABEL" if lbl == "UNKNOWN" else "EVALUATED")
            ledger_rows.append({"config": cfg, "case_id": cid, "case_role": c["case_role"], "event_uid": uid, "ground_truth_label": lbl, "ledger_category": lcat, "replay_status": lst})

    agg_by_cfg: Dict[str, Any] = {}
    for cfg in CONFIGS:
        pos_cks = [ckpts[f"{c['case_id']}__{cfg}"] for c in expected_cells if c["config"] == cfg and c["case_id"] not in CONTROL_CASES]
        tp = sum(1 for lr in ledger_rows if lr["config"] == cfg and lr["case_role"] == "POSITIVE_CASE" and lr["ledger_category"] == "EVALUATED" and lr["ground_truth_label"] == "ATTACK" and lr["replay_status"] == "MATCH")
        fn = sum(1 for lr in ledger_rows if lr["config"] == cfg and lr["case_role"] == "POSITIVE_CASE" and lr["ledger_category"] == "EVALUATED" and lr["ground_truth_label"] == "ATTACK" and lr["replay_status"] == "NO_MATCH")
        tn = sum(1 for lr in ledger_rows if lr["config"] == cfg and lr["case_role"] == "POSITIVE_CASE" and lr["ledger_category"] == "EVALUATED" and lr["ground_truth_label"] == "BENIGN" and lr["replay_status"] == "NO_MATCH")
        fp = sum(1 for lr in ledger_rows if lr["config"] == cfg and lr["case_role"] == "POSITIVE_CASE" and lr["ledger_category"] == "EVALUATED" and lr["ground_truth_label"] == "BENIGN" and lr["replay_status"] == "MATCH")
        agg_by_cfg[cfg] = {
            "positive_cases_total": len(pos_cks),
            "compiled_valid": sum(1 for ck in pos_cks if ck["result"].get("overall_status") == "SUCCEEDED"),
            "structurally_covered": sum(1 for ck in pos_cks if ck.get("terminal_outcome") == "COMPILED_STRUCTURALLY_COVERED"),
            "partial_scope": sum(1 for ck in pos_cks if ck.get("terminal_outcome") == "COMPILED_PARTIAL_SCOPE"),
            "researcher_approved": 0,
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        }

    return {
        "task": "TASK03J_E2_FINALIZED_SUMMARY",
        "methodology_version": TASK03J_E2_VERSION,
        "manifest_sha256": manifest_sha256,
        "total_cells": len(expected_cells),
        "event_ledger_rows": len(ledger_rows),
        "migrated_from_e1_count": sum(1 for ck in ckpts.values() if ck.get("inference_source") == "MIGRATED_FROM_E1_BATCH_01"),
        "newly_executed_e2_count": sum(1 for ck in ckpts.values() if ck.get("inference_source") == "NEW_LIVE_REQUEST"),
        "reused_count": sum(1 for ck in ckpts.values() if ck.get("inference_source") == "REUSED_IDENTICAL_BATCH_RESPONSE"),
        "aggregate_by_config": agg_by_cfg,
    }


def execute_or_resume_e2(
    *,
    mode: str,
    expected_manifest_sha256: str,
    batch_id: str,
    authorize_live_batch: bool = False,
    max_new_live_requests: int = MAX_BATCH_LIVE_REQUESTS,
) -> Dict[str, Any]:
    """P47-P49: Self-contained E2 execution entry point with connected safeguards."""
    if mode in ("execute", "resume"):
        if not authorize_live_batch:
            raise RuntimeError("BATCH_AUTH_BLOCKED: Explicit --authorize-live-batch is required for execute/resume")
        if batch_id == "all":
            raise ValueError("BATCH_AUTH_BLOCKED: Unrestricted batch_id='all' is forbidden")
        if max_new_live_requests < 1 or max_new_live_requests > MAX_BATCH_LIVE_REQUESTS:
            raise ValueError(f"max_new_live_requests must be in [1, {MAX_BATCH_LIVE_REQUESTS}], got {max_new_live_requests}")

    cells = e1_runner.build_all_48_task03j_e1_cells()
    frozen = validate_all_cells_pre_dispatch_e2(
        manifest_path=MANIFEST_PATH,
        expected_manifest_sha256=expected_manifest_sha256,
        cells=cells,
    )

    run_dir = RUNS_ROOT / expected_manifest_sha256[:12]
    resp_dir = run_dir / "responses"
    ckpt_dir = run_dir / "checkpoints"
    journal_path = run_dir / "TASK03J_E2_DISPATCH_JOURNAL.jsonl"
    for d in (run_dir, resp_dir, ckpt_dir):
        d.mkdir(parents=True, exist_ok=True)

    if mode == "finalize":
        return finalize_task03j_e2_run(
            run_dir=run_dir, manifest_sha256=expected_manifest_sha256, expected_cells=cells, frozen_manifest=frozen,
        )

    e2_base.verify_prior_batch_accepted_strict(
        run_dir=run_dir, manifest_sha256=expected_manifest_sha256, batch_id=batch_id, frozen_manifest=frozen,
    )
    verify_ollama_model_digest(
        tags_endpoint=RUNTIME_CONFIG["tags_endpoint"], model=RUNTIME_CONFIG["model"], pinned_digest=RUNTIME_CONFIG["pinned_model_digest"],
    )

    lock_path = run_dir / ".run.lock"
    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(fd, "w", encoding="utf-8") as lf:
            lf.write(f"pid={os.getpid()} mode={mode} batch_id={batch_id} utc={datetime.now(timezone.utc).isoformat()}\n")
    except FileExistsError as exc:
        raise RuntimeError(f"CONCURRENT_WRITER_BLOCKED: Lock exists at {lock_path}") from exc

    try:
        expected_new_live_by_key = {
            f"{c['case_id']}__{c['config']}": (
                mc["request_payload_sha256"],
                mc["alias_map_sha256"],
                _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], expected_manifest_sha256).name,
            )
            for c, mc in zip(cells, frozen["cells"])
            if mc["dispatch_action"] == "NEW_LIVE_REQUEST"
        }

        started_keys: Dict[str, str] = {}
        completed_keys: set[str] = set()
        if journal_path.exists():
            for line in journal_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                ev = json.loads(line)
                jkey = ev.get("key")
                if jkey not in expected_new_live_by_key:
                    raise RuntimeError(f"CORRUPT_OR_FOREIGN_JOURNAL_ENTRY: {jkey!r}")
                exp_rsha, _, exp_cache = expected_new_live_by_key[jkey]
                if ev.get("request_sha256") != exp_rsha or ev.get("cache_filename") != exp_cache:
                    raise RuntimeError(f"JOURNAL_HASH_OR_CACHE_MISMATCH: {jkey!r}")
                if ev.get("event") == "DISPATCH_STARTED":
                    if jkey in started_keys:
                        raise RuntimeError(f"DUPLICATE_DISPATCH_STARTED: {jkey}")
                    started_keys[jkey] = exp_cache
                elif ev.get("event") == "DISPATCH_COMPLETED":
                    if jkey not in started_keys or not (resp_dir / exp_cache).exists():
                        raise RuntimeError(f"COMPLETED_JOURNAL_MISSING_RESPONSE: {jkey}")
                    completed_keys.add(jkey)
        for skey, cname in started_keys.items():
            if skey not in completed_keys and not (resp_dir / cname).exists():
                raise RuntimeError(f"UNCERTAIN_INFLIGHT_REQUEST_BLOCKED: {skey}")

        cell_mc_by_key = {f"{c['case_id']}__{c['config']}": (c, mc) for c, mc in zip(cells, frozen["cells"])}
        for existing_ckpt in ckpt_dir.glob("*.json"):
            if existing_ckpt.stem not in cell_mc_by_key:
                raise RuntimeError(f"FOREIGN_OR_UNEXPECTED_CHECKPOINT: {existing_ckpt.name}")
            c_exp, mc_exp = cell_mc_by_key[existing_ckpt.stem]
            cdata = json.loads(existing_ckpt.read_text(encoding="utf-8"))
            t_out = str(cdata.get("terminal_outcome") or "")
            # P48: Technical failure checkpoint blocks continuation until explicitly reviewed and resolved
            if t_out in TECHNICAL_FAILURE_OUTCOMES:
                raise RuntimeError(f"TECHNICAL_FAILURE_CHECKPOINT_BLOCKED:{existing_ckpt.stem}:{t_out}")
            if not validate_checkpoint_e2(cdata, manifest_sha256=expected_manifest_sha256, cell=c_exp, mc=mc_exp, resp_dir=resp_dir):
                raise RuntimeError(f"CHECKPOINT_CORRUPT_OR_FOREIGN: {existing_ckpt.stem}")

        live_calls_made = 0
        processed_keys: List[str] = []
        fail_fast_triggered = False
        fail_fast_reason: Optional[str] = None
        stopped_due_to_cap = False

        for c, mc in zip(cells, frozen["cells"]):
            key = f"{c['case_id']}__{c['config']}"
            in_scope = mc.get("batch_id") == batch_id or (batch_id == "batch_01" and mc["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION")
            if not in_scope:
                continue

            ckpt_file = ckpt_dir / f"{key}.json"
            if ckpt_file.exists():
                # P48: Connected should_resume_skip_checkpoint safeguard
                if not e2_base.should_resume_skip_checkpoint(ckpt_file):
                    cdata = json.loads(ckpt_file.read_text(encoding="utf-8"))
                    raise RuntimeError(f"TECHNICAL_FAILURE_CHECKPOINT_BLOCKED:{key}:{cdata.get('terminal_outcome')}")
                if mode == "resume":
                    continue

            action = mc["dispatch_action"]
            rsha = c["request_sha256"]
            resp_file = _cache_response_path(resp_dir, rsha, mc["alias_map_sha256"], expected_manifest_sha256)

            if action == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                out = {"overall_status": "DETERMINISTIC_PREFLIGHT_ABSTENTION", "abstained": True, "terminal_outcome": "VALID_ABSTENTION"}
                inf_src = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
                resp_sha = "NONE"
            else:
                if resp_file.exists():
                    resp_rec = json.loads(resp_file.read_text(encoding="utf-8"))
                    if str(resp_rec.get("transport_status") or "") != "OK":
                        raise RuntimeError(f"TECHNICAL_FAILURE_RESPONSE_BLOCKED:{key}:{resp_rec.get('transport_status')}")
                    if not validate_response_record_e2(resp_rec, manifest_sha256=expected_manifest_sha256, request_sha256=rsha, alias_map_sha256=mc["alias_map_sha256"]):
                        raise RuntimeError(f"INVALID_CACHED_RESPONSE: {resp_file.name}")
                    inf_src = "REUSED_IDENTICAL_BATCH_RESPONSE" if action == "REUSED_IDENTICAL_BATCH_RESPONSE" else "RESUMED_SAVED_RESPONSE"
                else:
                    if live_calls_made >= max_new_live_requests:
                        stopped_due_to_cap = True
                        break
                    e1_runner._append_journal(journal_path, {"event": "DISPATCH_STARTED", "key": key, "batch_id": batch_id, "request_sha256": rsha, "cache_filename": resp_file.name, "utc": datetime.now(timezone.utc).isoformat()})
                    raw_call = _call_ollama_once(c["request_bytes"])
                    t_status = str(raw_call.get("transport_status") or "TRANSPORT_ERROR")
                    content_str = str(raw_call.get("content") or "")
                    content_sha = _sha256_bytes(content_str.encode("utf-8"))
                    resp_rec = {
                        "manifest_sha256": expected_manifest_sha256,
                        "methodology_version": TASK03J_E2_VERSION,
                        "request_sha256": rsha,
                        "alias_map_sha256": mc["alias_map_sha256"],
                        "origin_key": key,
                        "batch_id": batch_id,
                        "model_digest": RUNTIME_CONFIG["pinned_model_digest"],
                        "runtime_config": RUNTIME_CONFIG,
                        "transport_status": t_status,
                        "inference_latency_seconds": raw_call.get("inference_latency_seconds"),
                        "prompt_eval_count": raw_call.get("prompt_eval_count"),
                        "eval_count": raw_call.get("eval_count"),
                        "done_reason": raw_call.get("done_reason"),
                        "error": raw_call.get("error"),
                        "content": content_str,
                        "response_content_sha256": content_sha,
                        "raw_response": raw_call.get("raw_response"),
                    }
                    e1_runner._atomic_write_text(resp_file, json.dumps(resp_rec, indent=2) + "\n")
                    e1_runner._append_journal(journal_path, {"event": "DISPATCH_COMPLETED", "key": key, "batch_id": batch_id, "request_sha256": rsha, "cache_filename": resp_file.name, "transport_status": t_status, "latency_s": raw_call.get("inference_latency_seconds"), "utc": datetime.now(timezone.utc).isoformat()})
                    live_calls_made += 1
                    inf_src = "NEW_LIVE_REQUEST"
                    if t_status != "OK":
                        fail_fast_triggered = True
                        fail_fast_reason = f"TRANSPORT_FAILURE:{key}:{t_status}:{raw_call.get('error')}"
                        break

                resp_sha = resp_rec["response_content_sha256"]
                out = e2_base.evaluate_task03j_e2_downstream(
                    ticket=c["ticket"], fus=c["fus"], gsel_bundle=c["gb"], alias_maps=c["alias_maps"],
                    req_bundle=c["req_bundle"], req_mapping=c["req_map"], decision_content_str=resp_rec["content"],
                )
                if out.get("overall_status") == "SUCCEEDED" and out.get("final_spec_dict"):
                    out["replay"] = replay_task03_rule(case_id=c["case_id"], spec_dict=out["final_spec_dict"])

            t_out = out.get("terminal_outcome") or e1_runner.classify_terminal_outcome(out)
            ckpt_data = {
                "manifest_sha256": expected_manifest_sha256,
                "methodology_version": TASK03J_E2_VERSION,
                "case_id": c["case_id"],
                "config": c["config"],
                "batch_id": mc.get("batch_id"),
                "request_sha256": rsha,
                "canonical_registry_sha256": mc["canonical_registry_sha256"],
                "alias_map_sha256": mc["alias_map_sha256"],
                "requirement_bundle_sha256": mc["requirement_bundle_sha256"],
                "response_sha256": resp_sha,
                "inference_source": inf_src,
                "terminal_outcome": t_out,
                "result": out,
            }
            e1_runner._atomic_write_text(ckpt_file, json.dumps(ckpt_data, indent=2) + "\n")
            processed_keys.append(key)
            if t_out in ("RESPONSE_CONTRACT_FAILURE", "IMPLEMENTATION_FAILURE"):
                fail_fast_triggered = True
                fail_fast_reason = f"{t_out}:{key}:{out.get('overall_status')}"
                break

        cum_unique = len(list(resp_dir.glob("*.json")))
        total_planned_unique = int(frozen["planned_new_live_requests"])
        summary = {
            "mode": mode,
            "methodology_version": TASK03J_E2_VERSION,
            "batch_id": batch_id,
            "manifest_sha256": expected_manifest_sha256,
            "live_calls_made_this_invocation": live_calls_made,
            "cumulative_unique_responses": cum_unique,
            "remaining_unique_budget": max(0, total_planned_unique - cum_unique),
            "stopped_due_to_cap": stopped_due_to_cap,
            "fail_fast_triggered": fail_fast_triggered,
            "fail_fast_reason": fail_fast_reason,
            "processed_keys": processed_keys,
            "total_checkpoints_present": len(list(ckpt_dir.glob("*.json"))),
        }
        e1_runner._atomic_write_text(run_dir / f"TASK03J_E2_BATCH_REPORT_{batch_id}.json", json.dumps(summary, indent=2) + "\n")
        return summary
    finally:
        if lock_path.exists():
            lock_path.unlink()


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03J-E2 Execution Integration Closure Runner")
    parser.add_argument("--mode", required=True, choices=["preflight", "migrate-b01", "execute", "resume", "finalize"])
    parser.add_argument("--expected-manifest-sha256", default="")
    parser.add_argument("--batch-id", default="batch_01")
    parser.add_argument("--authorize-live-batch", action="store_true")
    parser.add_argument("--max-new-live-requests", type=int, default=MAX_BATCH_LIVE_REQUESTS)
    args = parser.parse_args()

    if args.mode == "preflight":
        manifest = run_preflight()
        print(json.dumps({"mode": "preflight", "manifest_path": str(MANIFEST_PATH), "manifest_sha256": _sha256_file(MANIFEST_PATH), "planned_new_live_requests": manifest["planned_new_live_requests"], "ordered_live_batches": manifest["ordered_live_batches"]}, indent=2))
        return
    if not args.expected_manifest_sha256:
        raise SystemExit("--expected-manifest-sha256 is required")
    if args.mode == "migrate-b01":
        print(json.dumps(migrate_e1_batch01_responses_to_e2(e2_manifest_sha256=args.expected_manifest_sha256), indent=2))
        return
    print(json.dumps(execute_or_resume_e2(mode=args.mode, expected_manifest_sha256=args.expected_manifest_sha256, batch_id=args.batch_id, authorize_live_batch=args.authorize_live_batch, max_new_live_requests=args.max_new_live_requests), indent=2))


if __name__ == "__main__":
    main()
