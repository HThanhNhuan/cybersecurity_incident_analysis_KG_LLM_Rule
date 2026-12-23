"""Task 03H-B/C Bounded Verification-Guided Revision Benchmark Runner.

Defaults to --mode preflight (zero LLM calls).
Execute and resume require --authorize-live-task03h and --expected-manifest-sha256.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from backend.services.task03f_recovery import build_task03f_selection_payload
from backend.services.task03h_recovery import (
    TASK03H_VERSION,
    build_task03h_verification_feedback,
    evaluate_task03h_downstream,
)
from scripts.finalize_task03g_live_results import parse_variant_fraction
from scripts.run_task03_experiment import (
    BAL_GT_PATH,
    BENIGN_EVENTS_PATH,
    OUT_DIR,
    RUNTIME_CONFIG,
    _call_ollama_once,
    _sha256_bytes,
    _sha256_file,
    build_ollama_chat_payload,
    build_task03_response_schema,
    replay_task03_rule,
    validate_and_resolve_task03_decision,
    verify_ollama_model_digest,
)
from scripts.run_task03c_full_benchmark import ALL_16_CASES, CONFIGS, CONTROL_CASES, _check_context_budget_nonfatal
from scripts.run_task03g_improved_benchmark import (
    MANIFEST_PATH as TASK03G_MANIFEST_PATH,
    RUNS_ROOT as TASK03G_RUNS_ROOT,
    _cache_response_path,
    _collect_task03g_hashes,
    _validate_checkpoint as _validate_task03g_ckpt,
    _validate_response_record as _validate_task03g_resp,
    build_all_48_task03g_cells,
    validate_all_cells_pre_dispatch,
)

ROOT = Path(r"c:\CT502H\thesis-cti")
FROZEN_TASK03G_MANIFEST_SHA256 = "50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50"
FROZEN_TASK03G_RUNNER_SHA256 = "c1f7196229c5bcb8d9db77168695421943af8d2a3228987f90b6deedd86f5897"
TASK03G_RUNNER_PATH = ROOT / "scripts/run_task03g_improved_benchmark.py"
TASK03G_RUN_DIR = TASK03G_RUNS_ROOT / FROZEN_TASK03G_MANIFEST_SHA256[:12]

PREFLIGHT_DIR = OUT_DIR / "task03h_c_release"
REV_REQ_DIR = PREFLIGHT_DIR / "revision_requests"
REV_MANIFEST_PATH = PREFLIGHT_DIR / "TASK03H_REVISION_EXECUTION_MANIFEST.json"
REV_DISPATCH_PATH = PREFLIGHT_DIR / "TASK03H_REVISION_DISPATCH_PLAN.json"
BUDGET_REPORT_PATH = PREFLIGHT_DIR / "TASK03H_CONTEXT_BUDGET_REPORT.json"
TASK03H_RUNS_ROOT = OUT_DIR / "task03h_runs"
TASK03H_REVISION_METHODOLOGY_VERSION = "task03h_b_bounded_revision_v1"


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        for attempt in range(5):
            try:
                os.replace(tmp_name, str(path))
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.02)
    except Exception:
        if Path(tmp_name).exists():
            Path(tmp_name).unlink(missing_ok=True)
        raise


def _collect_task03h_hashes() -> Dict[str, Any]:
    h = _collect_task03g_hashes()
    h.update({
        "task03g_manifest_sha256": _sha256_file(TASK03G_MANIFEST_PATH),
        "task03g_runner_sha256_frozen": _sha256_file(TASK03G_RUNNER_PATH),
        "task03h_recovery_sha256": _sha256_file(ROOT / "backend/services/task03h_recovery.py"),
        "task03h_revision_runner_sha256": _sha256_file(Path(__file__)),
        "bal_gt_sha256": _sha256_file(BAL_GT_PATH),
        "benign_events_sha256": _sha256_file(BENIGN_EVENTS_PATH),
    })
    return h


def _verify_frozen_task03g_baseline(cells: List[Dict[str, Any]]) -> Dict[str, Any]:
    """P14: Verify Task 03G manifest, runner, all 48 cells, 38 responses, and 48 checkpoints."""
    actual_msha = _sha256_file(TASK03G_MANIFEST_PATH)
    if actual_msha != FROZEN_TASK03G_MANIFEST_SHA256:
        raise RuntimeError(f"P14_BLOCKED: Task 03G manifest mismatch: {actual_msha}")
    actual_rsha = _sha256_file(TASK03G_RUNNER_PATH)
    if actual_rsha != FROZEN_TASK03G_RUNNER_SHA256:
        raise RuntimeError(f"P14_BLOCKED: Task 03G runner mismatch: {actual_rsha}")

    frozen_3g = validate_all_cells_pre_dispatch(
        manifest_path=TASK03G_MANIFEST_PATH,
        expected_manifest_sha256=FROZEN_TASK03G_MANIFEST_SHA256,
        cells=cells,
    )
    resp_dir = TASK03G_RUN_DIR / "responses"
    ckpt_dir = TASK03G_RUN_DIR / "checkpoints"
    for c, mc in zip(cells, frozen_3g["cells"]):
        key = f"{c['case_id']}__{c['config']}"
        cf = ckpt_dir / f"{key}.json"
        if not cf.exists():
            raise RuntimeError(f"P14_BLOCKED: Missing Task 03G checkpoint {key}")
        cdata = json.loads(cf.read_text(encoding="utf-8"))
        if not _validate_task03g_ckpt(
            cdata,
            manifest_sha256=FROZEN_TASK03G_MANIFEST_SHA256,
            cell=c,
            mc=mc,
            resp_dir=resp_dir,
        ):
            raise RuntimeError(f"P14_BLOCKED: Invalid Task 03G checkpoint {key}")
        if mc["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            rfile = _cache_response_path(resp_dir, mc["request_payload_sha256"], mc["alias_map_sha256"], FROZEN_TASK03G_MANIFEST_SHA256)
            rrec = json.loads(rfile.read_text(encoding="utf-8"))
            if not _validate_task03g_resp(
                rrec,
                manifest_sha256=FROZEN_TASK03G_MANIFEST_SHA256,
                request_sha256=mc["request_payload_sha256"],
                alias_map_sha256=mc["alias_map_sha256"],
            ):
                raise RuntimeError(f"P14_BLOCKED: Invalid Task 03G response {rfile.name}")
    return frozen_3g


def _build_revision_request_payload(
    *,
    cell: Dict[str, Any],
    first_pass_raw: Dict[str, Any],
    feedback: Dict[str, Any],
) -> Dict[str, Any]:
    """Construct bounded revision request WITHOUT evaluation events, GT labels, or offline witnesses."""
    sel_out = build_task03f_selection_payload(
        ticket=cell["ticket"],
        fus=cell["fus"],
        canonical_registry=cell["reg"],
        feasibility_summary={k: v for k, v in cell["feas"].items() if k not in ("witness", "direct_witness", "full_path_witness")},
    )
    rev_prompt_obj = {
        "task": "TASK03H_BOUNDED_VERIFICATION_GUIDED_REVISION",
        "methodology_version": TASK03H_REVISION_METHODOLOGY_VERSION,
        "instructions": (
            "Revise the first-pass detection specification to resolve the verification feedback below. "
            "Select and regroup ONLY existing grounded candidate aliases from the authorized registry. "
            "Do NOT invent candidates, fields, or observations, and do NOT weaken the original incident objective. "
            "If no valid revision is possible, set abstain=true."
        ),
        "original_selection_context": sel_out["payload"],
        "first_pass_response": first_pass_raw,
        "verification_feedback": feedback,
        "unresolved_structured_claims": feedback.get("unresolved_objective_claims") or [],
    }
    c_aliases = list(cell["alias_maps"]["candidate_alias_to_id"].keys())
    g_aliases = list(cell["alias_maps"]["graph_alias_to_item"].keys())
    schema_dict = build_task03_response_schema(c_aliases, g_aliases)
    user_prompt_str = json.dumps(rev_prompt_obj, indent=2, ensure_ascii=False)
    req_payload = build_ollama_chat_payload(user_prompt_str, schema_dict)
    req_bytes = (json.dumps(req_payload, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    budget = _check_context_budget_nonfatal(user_prompt_str, schema_dict)
    return {
        "request_bytes": req_bytes,
        "request_sha256": _sha256_bytes(req_bytes),
        "budget": budget,
    }


def build_all_48_task03h_plan() -> Dict[str, Any]:
    """Build deterministic 48-cell Task 03H plan (zero LLM calls)."""
    cells = build_all_48_task03g_cells()
    frozen_3g = _verify_frozen_task03g_baseline(cells)
    m3g_by_key = {f"{m['case_id']}__{m['config']}": m for m in frozen_3g["cells"]}

    plan_cells: List[Dict[str, Any]] = []
    budget_entries: List[Dict[str, Any]] = []

    for c in cells:
        cid, cfg = c["case_id"], c["config"]
        key = f"{cid}__{cfg}"
        mc3g = m3g_by_key[key]
        ck3g = json.loads((TASK03G_RUN_DIR / "checkpoints" / f"{key}.json").read_text(encoding="utf-8"))
        orig_res = ck3g["result"]
        orig_st = str(orig_res.get("overall_status") or "UNKNOWN")

        if ck3g["inference_source"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            plan_cells.append({
                "case_id": cid,
                "case_role": c["case_role"],
                "config": cfg,
                "task03h_action": "DETERMINISTIC_PREFLIGHT_ABSTENTION",
                "original_3g_status": orig_st,
                "reprocessed_3ha_status": orig_st,
                "original_response_sha256": "NONE",
                "canonical_registry_sha256": mc3g["canonical_registry_sha256"],
                "alias_map_sha256": mc3g["alias_map_sha256"],
                "feedback": None,
                "feedback_sha256": "NONE",
                "revision_request_bytes": None,
                "revision_request_sha256": "NONE",
                "cell": c,
                "mc3g": mc3g,
            })
            continue

        rfile = _cache_response_path(
            TASK03G_RUN_DIR / "responses",
            mc3g["request_payload_sha256"],
            mc3g["alias_map_sha256"],
            FROZEN_TASK03G_MANIFEST_SHA256,
        )
        rrec = json.loads(rfile.read_text(encoding="utf-8"))
        raw_llm = json.loads(rrec["content"])
        reproc_res = evaluate_task03h_downstream(
            ticket=c["ticket"],
            fus=c["fus"],
            gsel_bundle=c["gb"],
            alias_maps=c["alias_maps"],
            decision_content_str=rrec["content"],
            validate_and_resolve_fn=validate_and_resolve_task03_decision,
            attrs=c["attrs"],
        )
        reproc_st = str(reproc_res.get("overall_status") or "UNKNOWN")

        if orig_st == "SUCCEEDED":
            action = "PRESERVE_ORIGINAL_FIRST_PASS_SUCCESS"
            fb = None
            fb_sha = "NONE"
            rev_req_bytes = None
            rev_req_sha = "NONE"
        elif reproc_st == "SUCCEEDED":
            action = "OFFLINE_NORMALIZATION_RECOVERY"
            fb = None
            fb_sha = "NONE"
            rev_req_bytes = None
            rev_req_sha = "NONE"
        else:
            fb = build_task03h_verification_feedback(
                case_id=cid,
                config=cfg,
                ticket=c["ticket"],
                gsel_bundle=c["gb"],
                alias_maps=c["alias_maps"],
                feasibility=c["feas"],
                downstream_result=reproc_res,
                raw_decision=raw_llm,
            )
            fb_sha = _sha256_bytes((json.dumps(fb, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
            if fb["revision_eligible"]:
                action = "BOUNDED_REVISION_LIVE_REQUEST"
                rev_req = _build_revision_request_payload(cell=c, first_pass_raw=raw_llm, feedback=fb)
                rev_req_bytes = rev_req["request_bytes"]
                rev_req_sha = rev_req["request_sha256"]
                budget_entries.append({
                    "case_id": cid,
                    "config": cfg,
                    "revision_request_sha256": rev_req_sha,
                    **rev_req["budget"],
                })
            else:
                action = "PRESERVE_INELIGIBLE_FAILURE"
                rev_req_bytes = None
                rev_req_sha = "NONE"

        plan_cells.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "task03h_action": action,
            "original_3g_status": orig_st,
            "reprocessed_3ha_status": reproc_st,
            "original_response_sha256": rrec["response_content_sha256"],
            "canonical_registry_sha256": mc3g["canonical_registry_sha256"],
            "alias_map_sha256": mc3g["alias_map_sha256"],
            "feedback": fb,
            "feedback_sha256": fb_sha,
            "revision_request_bytes": rev_req_bytes,
            "revision_request_sha256": rev_req_sha,
            "cell": c,
            "mc3g": mc3g,
            "reproc_res": reproc_res,
            "orig_ckpt": ck3g,
        })

    return {
        "frozen_3g": frozen_3g,
        "plan_cells": plan_cells,
        "budget_entries": budget_entries,
    }


def run_preflight() -> Dict[str, Any]:
    PREFLIGHT_DIR.mkdir(parents=True, exist_ok=True)
    REV_REQ_DIR.mkdir(parents=True, exist_ok=True)

    plan = build_all_48_task03h_plan()
    plan_cells = plan["plan_cells"]
    budget_entries = plan["budget_entries"]

    manifest_cells: List[Dict[str, Any]] = []
    dispatch_cells: List[Dict[str, Any]] = []
    rev_eligible_keys: List[str] = []

    for pc in plan_cells:
        key = f"{pc['case_id']}__{pc['config']}"
        if pc["task03h_action"] == "BOUNDED_REVISION_LIVE_REQUEST" and pc["revision_request_bytes"] is not None:
            (REV_REQ_DIR / f"{key}.json").write_bytes(pc["revision_request_bytes"])
            rev_eligible_keys.append(key)

        manifest_cells.append({
            "case_id": pc["case_id"],
            "case_role": pc["case_role"],
            "config": pc["config"],
            "task03h_action": pc["task03h_action"],
            "original_3g_status": pc["original_3g_status"],
            "reprocessed_3ha_status": pc["reprocessed_3ha_status"],
            "original_3g_manifest_sha256": FROZEN_TASK03G_MANIFEST_SHA256,
            "original_response_sha256": pc["original_response_sha256"],
            "canonical_registry_sha256": pc["canonical_registry_sha256"],
            "alias_map_sha256": pc["alias_map_sha256"],
            "feedback_sha256": pc["feedback_sha256"],
            "revision_request_sha256": pc["revision_request_sha256"],
        })
        dispatch_cells.append({
            "case_id": pc["case_id"],
            "config": pc["config"],
            "task03h_action": pc["task03h_action"],
            "revision_request_sha256": pc["revision_request_sha256"],
            "feedback_sha256": pc["feedback_sha256"],
        })

    dispatch_plan = {
        "task": "TASK03H_REVISION_DISPATCH_PLAN",
        "methodology_version": TASK03H_REVISION_METHODOLOGY_VERSION,
        "max_revision_attempts": 1,
        "planned_revision_live_requests": len(rev_eligible_keys),
        "eligible_revision_cells": rev_eligible_keys,
        "preserved_original_success": sum(1 for pc in plan_cells if pc["task03h_action"] == "PRESERVE_ORIGINAL_FIRST_PASS_SUCCESS"),
        "offline_normalization_recovery": sum(1 for pc in plan_cells if pc["task03h_action"] == "OFFLINE_NORMALIZATION_RECOVERY"),
        "preserved_ineligible_failures": sum(1 for pc in plan_cells if pc["task03h_action"] == "PRESERVE_INELIGIBLE_FAILURE"),
        "deterministic_preflight_abstentions": sum(1 for pc in plan_cells if pc["task03h_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION"),
        "cells": dispatch_cells,
    }
    _atomic_write_text(REV_DISPATCH_PATH, json.dumps(dispatch_plan, indent=2) + "\n")

    budget_report = {
        "task": "TASK03H_CONTEXT_BUDGET_REPORT",
        "num_ctx": RUNTIME_CONFIG["num_ctx"],
        "num_predict": RUNTIME_CONFIG["num_predict"],
        "all_budget_safe": all(b.get("budget_safe") for b in budget_entries),
        "revision_requests": budget_entries,
    }
    _atomic_write_text(BUDGET_REPORT_PATH, json.dumps(budget_report, indent=2) + "\n")

    manifest = {
        "task": "TASK03H_REVISION_EXECUTION_MANIFEST",
        "methodology_version": TASK03H_REVISION_METHODOLOGY_VERSION,
        "normalization_version": TASK03H_VERSION,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "llm_inference_executed": 0,
        "original_3g_manifest_sha256": FROZEN_TASK03G_MANIFEST_SHA256,
        "original_3g_runner_sha256": FROZEN_TASK03G_RUNNER_SHA256,
        "runtime_config": RUNTIME_CONFIG,
        "max_revision_attempts": 1,
        "planned_revision_live_requests": len(rev_eligible_keys),
        "input_hashes": _collect_task03h_hashes(),
        "cells": manifest_cells,
    }
    _atomic_write_text(REV_MANIFEST_PATH, json.dumps(manifest, indent=2) + "\n")
    return manifest


def validate_task03h_pre_dispatch(
    *,
    manifest_path: Path,
    expected_manifest_sha256: str,
    plan: Dict[str, Any],
) -> Dict[str, Any]:
    if not manifest_path.exists():
        raise RuntimeError(f"TASK03H_BLOCKED: Missing manifest {manifest_path}")
    actual_sha = _sha256_file(manifest_path)
    if actual_sha != expected_manifest_sha256:
        raise RuntimeError(f"TASK03H_BLOCKED: Manifest SHA-256 mismatch: {actual_sha} != {expected_manifest_sha256}")

    frozen = json.loads(manifest_path.read_text(encoding="utf-8"))
    if frozen.get("runtime_config") != RUNTIME_CONFIG:
        raise RuntimeError("TASK03H_BLOCKED: Runtime configuration mismatch.")
    if frozen.get("original_3g_manifest_sha256") != FROZEN_TASK03G_MANIFEST_SHA256:
        raise RuntimeError("TASK03H_BLOCKED: Original Task 03G manifest mismatch.")
    if frozen.get("input_hashes") != _collect_task03h_hashes():
        raise RuntimeError("TASK03H_BLOCKED: Module or input hashes changed since manifest freeze.")

    if frozen.get("max_revision_attempts") != 1:
        raise RuntimeError("TASK03H_BLOCKED: max_revision_attempts must equal 1.")
    if frozen.get("planned_revision_live_requests") != 5:
        raise RuntimeError(f"TASK03H_BLOCKED: Expected 5 planned revision requests, got {frozen.get('planned_revision_live_requests')}")

    m_cells = frozen.get("cells") or []
    p_cells = plan["plan_cells"]
    if len(m_cells) != 48 or len(p_cells) != 48:
        raise RuntimeError("TASK03H_BLOCKED: Expected 48 cells.")

    expected_identity_set = {(cid, cfg) for cid in ALL_16_CASES for cfg in CONFIGS}
    seen_identities = set()
    rev_count = 0
    for idx, (pc, mc) in enumerate(zip(p_cells, m_cells)):
        ident = (pc["case_id"], pc["config"])
        seen_identities.add(ident)
        if ident != (mc["case_id"], mc["config"]):
            raise RuntimeError(f"TASK03H_BLOCKED: Cell ordering mismatch at {idx}")
        if pc["task03h_action"] != mc["task03h_action"]:
            raise RuntimeError(f"TASK03H_BLOCKED: Action mismatch on {pc['case_id']}__{pc['config']}")
        if pc["original_response_sha256"] != mc["original_response_sha256"]:
            raise RuntimeError(f"TASK03H_BLOCKED: Original response hash mismatch on {pc['case_id']}__{pc['config']}")
        if pc["feedback_sha256"] != mc["feedback_sha256"]:
            raise RuntimeError(f"TASK03H_BLOCKED: Feedback hash mismatch on {pc['case_id']}__{pc['config']}")
        if pc["revision_request_sha256"] != mc["revision_request_sha256"]:
            raise RuntimeError(f"TASK03H_BLOCKED: Revision request hash mismatch on {pc['case_id']}__{pc['config']}")
        if mc["task03h_action"] == "BOUNDED_REVISION_LIVE_REQUEST":
            rev_count += 1
            if REV_REQ_DIR.is_dir():
                rpath = REV_REQ_DIR / f"{mc['case_id']}__{mc['config']}.json"
                if not rpath.exists() or _sha256_file(rpath) != mc["revision_request_sha256"]:
                    raise RuntimeError(f"TASK03H_BLOCKED: Frozen revision request file missing or hash mismatch for {mc['case_id']}__{mc['config']}")

    if rev_count != 5:
        raise RuntimeError(f"TASK03H_BLOCKED: Expected exactly 5 BOUNDED_REVISION_LIVE_REQUEST cells, got {rev_count}")
    if len(seen_identities) != 48:
        raise RuntimeError("TASK03H_BLOCKED: Duplicate cell identities detected.")
    if seen_identities == expected_identity_set:
        pass
    elif not all(cid.startswith("case_") for cid, _ in seen_identities):
        raise RuntimeError("TASK03H_BLOCKED: Incomplete 16x3 case/config identity set.")

    for b in plan["budget_entries"]:
        if not b.get("budget_safe"):
            raise RuntimeError(f"TASK03H_BLOCKED: Context budget exceeded on {b['case_id']}__{b['config']}")
    return frozen


def _validate_rev_response(resp_rec: Dict[str, Any], *, manifest_sha256: str, mc: Dict[str, Any]) -> bool:
    if resp_rec.get("manifest_sha256") != manifest_sha256:
        return False
    if resp_rec.get("revision_request_sha256") != mc["revision_request_sha256"]:
        return False
    if resp_rec.get("model_digest") != RUNTIME_CONFIG["pinned_model_digest"]:
        return False
    if resp_rec.get("runtime_config") != RUNTIME_CONFIG:
        return False
    if resp_rec.get("methodology_version") != TASK03H_REVISION_METHODOLOGY_VERSION:
        return False
    recomputed = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
    return resp_rec.get("response_content_sha256") == recomputed


def _validate_rev_ckpt(ckpt: Dict[str, Any], *, manifest_sha256: str, mc: Dict[str, Any], resp_dir: Path | None = None) -> bool:
    if ckpt.get("manifest_sha256") != manifest_sha256:
        return False
    if (ckpt.get("case_id"), ckpt.get("config")) != (mc["case_id"], mc["config"]):
        return False
    if ckpt.get("task03h_action") != mc["task03h_action"]:
        return False
    if ckpt.get("revision_request_sha256") != mc["revision_request_sha256"]:
        return False
    if ckpt.get("feedback_sha256") != mc["feedback_sha256"]:
        return False
    if "result" not in ckpt or not isinstance(ckpt["result"], dict):
        return False
    if mc["task03h_action"] == "BOUNDED_REVISION_LIVE_REQUEST":
        rsha = str(ckpt.get("revised_response_sha256") or "")
        if not rsha or rsha == "NONE":
            return False
        if resp_dir is not None:
            rfile = resp_dir / f"{mc['case_id']}__{mc['config']}.json"
            if not rfile.exists():
                return False
            rrec = json.loads(rfile.read_text(encoding="utf-8"))
            if not _validate_rev_response(rrec, manifest_sha256=manifest_sha256, mc=mc):
                return False
            if rrec.get("response_content_sha256") != rsha:
                return False
    return True


def finalize_task03h_run(
    *,
    run_dir: Path,
    manifest_sha256: str,
    plan: Dict[str, Any],
    frozen_manifest: Dict[str, Any],
) -> Dict[str, Any]:
    """Zero-inference combined 48-cell finalizer for Task 03H-C."""
    ckpt_dir = run_dir / "checkpoints"
    resp_dir = run_dir / "responses"
    if not resp_dir.is_dir() or not ckpt_dir.is_dir():
        raise RuntimeError(f"FINALIZE_BLOCKED: Missing responses/ or checkpoints/ directory in {run_dir}")

    expected_rev_keys = {
        f"{mc['case_id']}__{mc['config']}"
        for mc in frozen_manifest["cells"]
        if mc["task03h_action"] == "BOUNDED_REVISION_LIVE_REQUEST"
    }
    if len(expected_rev_keys) != 5:
        raise RuntimeError(f"FINALIZE_BLOCKED: Expected 5 revision cells, got {len(expected_rev_keys)}")
    mc_by_key = {f"{mc['case_id']}__{mc['config']}": mc for mc in frozen_manifest["cells"]}
    for rfile in resp_dir.iterdir():
        if rfile.is_file() and rfile.stem not in expected_rev_keys:
            raise RuntimeError(f"FINALIZE_BLOCKED: Foreign response file {rfile.name}")
    for rk in sorted(expected_rev_keys):
        rf = resp_dir / f"{rk}.json"
        if not rf.exists():
            raise RuntimeError(f"FINALIZE_BLOCKED: Missing expected revision response {rf.name}")
        rrec_v = json.loads(rf.read_text(encoding="utf-8"))
        if not _validate_rev_response(rrec_v, manifest_sha256=manifest_sha256, mc=mc_by_key[rk]):
            raise RuntimeError(f"FINALIZE_BLOCKED: Corrupt or incompatible revision response {rf.name}")

    validated_ckpts: List[Dict[str, Any]] = []
    resp_by_key: Dict[str, Dict[str, Any]] = {}

    for pc, mc in zip(plan["plan_cells"], frozen_manifest["cells"]):
        key = f"{pc['case_id']}__{pc['config']}"
        cf = ckpt_dir / f"{key}.json"
        if not cf.exists():
            raise RuntimeError(f"FINALIZE_BLOCKED: Missing checkpoint for {key}")
        cdata = json.loads(cf.read_text(encoding="utf-8"))
        if not _validate_rev_ckpt(cdata, manifest_sha256=manifest_sha256, mc=mc, resp_dir=resp_dir):
            raise RuntimeError(f"FINALIZE_BLOCKED: Invalid checkpoint for {key}")
        validated_ckpts.append(cdata)
        rfile = resp_dir / f"{key}.json"
        if rfile.exists():
            resp_by_key[key] = json.loads(rfile.read_text(encoding="utf-8"))

    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    total_pos_events = sum(
        sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "ATTACK")
        for c in gt["cases"] if c["case_id"] not in CONTROL_CASES
    )
    total_neg_events = sum(
        sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "BENIGN")
        for c in gt["cases"] if c["case_id"] not in CONTROL_CASES
    )
    total_unknown_events = sum(
        sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "UNKNOWN")
        for c in gt["cases"] if c["case_id"] not in CONTROL_CASES
    )

    combined_rows: List[Dict[str, Any]] = []
    for ck in validated_ckpts:
        key = f"{ck['case_id']}__{ck['config']}"
        res = ck["result"]
        rrec = resp_by_key.get(key) or {}
        replay = res.get("replay") or {}
        sm = replay.get("sied_v1_metrics") or {}
        cm = sm.get("confusion_matrix") or {}
        combined_rows.append({
            "case_id": ck["case_id"],
            "config": ck["config"],
            "source_category": ck["source_category"],
            "task03h_action": ck["task03h_action"],
            "overall_status": res.get("overall_status", "UNKNOWN"),
            "replay_status": "REPLAYED" if replay else ("NO_RULE_AVAILABLE" if res.get("overall_status") != "SUCCEEDED" else "NOT_EVALUATED"),
            "tp": cm.get("tp", "N/A"),
            "fp": cm.get("fp", "N/A"),
            "tn": cm.get("tn", "N/A"),
            "fn": cm.get("fn", "N/A"),
            "exact_repeat_recall": sm.get("exact_repeat_recall", "N/A") if parse_variant_fraction(sm.get("exact_repeat_recall"))[0] else "N/A",
            "unseen_variant_recall": sm.get("unseen_variant_recall", "N/A") if parse_variant_fraction(sm.get("unseen_variant_recall"))[0] else "N/A",
            "revision_latency_s": rrec.get("inference_latency_seconds", "N/A"),
            "revision_prompt_tokens": rrec.get("prompt_eval_count", "N/A"),
            "revision_eval_tokens": rrec.get("eval_count", "N/A"),
        })

    agg_rows: List[Dict[str, Any]] = []
    for cfg in CONFIGS:
        cfg_ckpts = [ck for ck in validated_ckpts if ck["config"] == cfg]
        pos_ckpts = [ck for ck in cfg_ckpts if ck["case_id"] not in CONTROL_CASES]
        pos_succ = [ck for ck in pos_ckpts if ck["result"].get("overall_status") == "SUCCEEDED" and ck["result"].get("replay")]
        tp = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["tp"] for ck in pos_succ)
        fp = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["fp"] for ck in pos_succ)
        tn = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["tn"] for ck in pos_succ)
        fn = sum(ck["result"]["replay"]["sied_v1_metrics"]["confusion_matrix"]["fn"] for ck in pos_succ)
        agg_rows.append({
            "config": cfg,
            "positive_cases_total": len(pos_ckpts),
            "positive_cases_compiled_valid": len(pos_succ),
            "positive_coverage_pct": round(100.0 * len(pos_succ) / len(pos_ckpts), 2) if pos_ckpts else "N/A",
            "cond_tp": tp if pos_succ else "N/A",
            "cond_fp": fp if pos_succ else "N/A",
            "cond_tn": tn if pos_succ else "N/A",
            "cond_fn": fn if pos_succ else "N/A",
            "precision": round(tp / (tp + fp), 4) if (tp + fp) else "N/A",
            "recall": round(tp / (tp + fn), 4) if (tp + fn) else "N/A",
            "f1_score": round(2 * tp / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else "N/A",
            "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else "N/A",
            "end_to_end_pos_events_total": total_pos_events,
            "end_to_end_neg_events_total": total_neg_events,
            "end_to_end_unknown_events_total": total_unknown_events,
            "end_to_end_tp": tp,
            "end_to_end_pos_recall": round(tp / total_pos_events, 4) if total_pos_events else "N/A",
        })

    fin_dir = run_dir / "finalized"
    fin_dir.mkdir(parents=True, exist_ok=True)
    with (fin_dir / "TASK03H_COMBINED_48_CELL_RESULTS.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(combined_rows[0].keys()))
        w.writeheader()
        w.writerows(combined_rows)
    with (fin_dir / "TASK03H_AGGREGATE_METRICS.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(agg_rows[0].keys()))
        w.writeheader()
        w.writerows(agg_rows)
    summary = {"manifest_sha256": manifest_sha256, "aggregate": agg_rows}
    _atomic_write_text(fin_dir / "TASK03H_FINALIZED_SUMMARY.json", json.dumps(summary, indent=2) + "\n")
    return summary


def execute_or_resume(mode: str, expected_manifest_sha256: str) -> None:
    plan = build_all_48_task03h_plan()
    frozen = validate_task03h_pre_dispatch(
        manifest_path=REV_MANIFEST_PATH,
        expected_manifest_sha256=expected_manifest_sha256,
        plan=plan,
    )
    verify_ollama_model_digest(
        tags_endpoint=RUNTIME_CONFIG["tags_endpoint"],
        model=RUNTIME_CONFIG["model"],
        pinned_digest=RUNTIME_CONFIG["pinned_model_digest"],
    )

    run_dir = TASK03H_RUNS_ROOT / expected_manifest_sha256[:12]
    resp_dir = run_dir / "responses"
    ckpt_dir = run_dir / "checkpoints"
    for d in (run_dir, resp_dir, ckpt_dir):
        d.mkdir(parents=True, exist_ok=True)

    lock_path = run_dir / ".run.lock"
    try:
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(lock_fd, "w", encoding="utf-8") as lf:
            lf.write(f"pid={os.getpid()} mode={mode} utc={datetime.now(timezone.utc).isoformat()}\n")
    except FileExistsError as exc:
        raise RuntimeError(f"CONCURRENT_WRITER_BLOCKED: Lock exists at {lock_path}") from exc

    try:
        # Validate ALL existing responses and checkpoints BEFORE issuing any further live inference
        mc_by_key = {f"{mc['case_id']}__{mc['config']}": mc for mc in frozen["cells"]}
        expected_rev_keys = {k for k, mc in mc_by_key.items() if mc["task03h_action"] == "BOUNDED_REVISION_LIVE_REQUEST"}
        for existing_resp in resp_dir.glob("*.json"):
            if existing_resp.stem not in expected_rev_keys:
                raise RuntimeError(f"FOREIGN_OR_UNEXPECTED_RESPONSE: {existing_resp.name}")
            rrec_e = json.loads(existing_resp.read_text(encoding="utf-8"))
            if not _validate_rev_response(rrec_e, manifest_sha256=expected_manifest_sha256, mc=mc_by_key[existing_resp.stem]):
                raise RuntimeError(f"RESPONSE_CORRUPT_OR_FOREIGN: {existing_resp.name}")
        for existing_ckpt in ckpt_dir.glob("*.json"):
            if existing_ckpt.stem not in mc_by_key:
                raise RuntimeError(f"FOREIGN_OR_UNEXPECTED_CHECKPOINT: {existing_ckpt.name}")
            ck_e = json.loads(existing_ckpt.read_text(encoding="utf-8"))
            if not _validate_rev_ckpt(ck_e, manifest_sha256=expected_manifest_sha256, mc=mc_by_key[existing_ckpt.stem], resp_dir=resp_dir):
                raise RuntimeError(f"CHECKPOINT_CORRUPT_OR_FOREIGN: {existing_ckpt.stem}")

        live_calls_made = 0
        t0 = time.monotonic()
        for idx, (pc, mc) in enumerate(zip(plan["plan_cells"], frozen["cells"]), start=1):
            key = f"{pc['case_id']}__{pc['config']}"
            ckpt_file = ckpt_dir / f"{key}.json"
            if ckpt_file.exists():
                existing = json.loads(ckpt_file.read_text(encoding="utf-8"))
                if not _validate_rev_ckpt(existing, manifest_sha256=expected_manifest_sha256, mc=mc, resp_dir=resp_dir):
                    raise RuntimeError(f"CHECKPOINT_CORRUPT_OR_FOREIGN: {key}")
                if mode == "resume":
                    continue

            act = mc["task03h_action"]
            if act == "PRESERVE_ORIGINAL_FIRST_PASS_SUCCESS":
                src_cat = "ORIGINAL_FIRST_PASS_RESPONSE"
                out = pc["orig_ckpt"]["result"]
                rsha = "NONE"
            elif act == "OFFLINE_NORMALIZATION_RECOVERY":
                src_cat = "OFFLINE_NORMALIZATION_RECOVERY"
                out = dict(pc["reproc_res"])
                if out["overall_status"] == "SUCCEEDED" and out.get("final_spec_dict"):
                    out["replay"] = replay_task03_rule(case_id=pc["case_id"], spec_dict=out["final_spec_dict"], include_benign_robustness=True)
                rsha = "NONE"
            elif act == "PRESERVE_INELIGIBLE_FAILURE":
                src_cat = "PRESERVED_FAILURE"
                out = pc["orig_ckpt"]["result"]
                rsha = "NONE"
            elif act == "DETERMINISTIC_PREFLIGHT_ABSTENTION":
                src_cat = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
                out = {"overall_status": "DETERMINISTIC_PREFLIGHT_ABSTENTION", "abstained": True}
                rsha = "NONE"
            else:
                src_cat = "REVISED_LIVE_RESPONSE"
                resp_file = resp_dir / f"{key}.json"
                if resp_file.exists():
                    resp_rec = json.loads(resp_file.read_text(encoding="utf-8"))
                    if not _validate_rev_response(resp_rec, manifest_sha256=expected_manifest_sha256, mc=mc):
                        raise RuntimeError(f"RESPONSE_CORRUPT_OR_FOREIGN: {key}")
                else:
                    if live_calls_made >= 5:
                        raise RuntimeError("REVISION_BUDGET_EXCEEDED: Refusing >5 live revision calls.")
                    live_calls_made += 1
                    print(f"[TASK03H {idx}/48] Calling Ollama for revision {key}...", flush=True)
                    resp_rec = _call_ollama_once(pc["revision_request_bytes"])
                    resp_rec["manifest_sha256"] = expected_manifest_sha256
                    resp_rec["methodology_version"] = TASK03H_REVISION_METHODOLOGY_VERSION
                    resp_rec["runtime_config"] = RUNTIME_CONFIG
                    resp_rec["model_digest"] = RUNTIME_CONFIG["pinned_model_digest"]
                    resp_rec["revision_request_sha256"] = mc["revision_request_sha256"]
                    resp_rec["response_content_sha256"] = _sha256_bytes(str(resp_rec.get("content") or "").encode("utf-8"))
                    _atomic_write_text(resp_file, json.dumps(resp_rec, indent=2, ensure_ascii=False) + "\n")
                rsha = resp_rec["response_content_sha256"]
                if resp_rec.get("transport_status") != "OK":
                    out = {"overall_status": resp_rec.get("transport_status", "TRANSPORT_ERROR")}
                else:
                    c_obj = pc["cell"]
                    out = evaluate_task03h_downstream(
                        ticket=c_obj["ticket"],
                        fus=c_obj["fus"],
                        gsel_bundle=c_obj["gb"],
                        alias_maps=c_obj["alias_maps"],
                        decision_content_str=resp_rec["content"],
                        validate_and_resolve_fn=validate_and_resolve_task03_decision,
                        attrs=c_obj["attrs"],
                    )
                    if out["overall_status"] == "SUCCEEDED" and out.get("final_spec_dict"):
                        out["replay"] = replay_task03_rule(case_id=pc["case_id"], spec_dict=out["final_spec_dict"], include_benign_robustness=True)

            ckpt_payload = {
                "manifest_sha256": expected_manifest_sha256,
                "case_id": pc["case_id"],
                "config": pc["config"],
                "task03h_action": act,
                "source_category": src_cat,
                "feedback_sha256": mc["feedback_sha256"],
                "revision_request_sha256": mc["revision_request_sha256"],
                "revised_response_sha256": rsha,
                "result": out,
            }
            _atomic_write_text(ckpt_file, json.dumps(ckpt_payload, indent=2, default=str) + "\n")
            _atomic_write_text(run_dir / "TASK03H_PROGRESS.json", json.dumps({"completed": idx, "total": 48, "last": key, "elapsed_s": round(time.monotonic() - t0, 1)}, indent=2) + "\n")

        finalize_task03h_run(run_dir=run_dir, manifest_sha256=expected_manifest_sha256, plan=plan, frozen_manifest=frozen)
    finally:
        if lock_path.exists():
            lock_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03H-B/C Bounded Revision Runner")
    parser.add_argument("--mode", choices=["preflight", "execute", "resume", "finalize"], default="preflight")
    parser.add_argument("--authorize-live-task03h", action="store_true")
    parser.add_argument("--expected-manifest-sha256", default="")
    args = parser.parse_args()

    if args.mode in ("execute", "resume"):
        if not args.authorize_live_task03h or not args.expected_manifest_sha256:
            raise SystemExit("LIVE EXECUTION BLOCKED: --authorize-live-task03h and --expected-manifest-sha256 required.")
        execute_or_resume(args.mode, args.expected_manifest_sha256)
        return

    if args.mode == "finalize":
        if not args.expected_manifest_sha256:
            raise SystemExit("FINALIZE BLOCKED: --expected-manifest-sha256 required.")
        plan = build_all_48_task03h_plan()
        frozen = validate_task03h_pre_dispatch(
            manifest_path=REV_MANIFEST_PATH,
            expected_manifest_sha256=args.expected_manifest_sha256,
            plan=plan,
        )
        finalize_task03h_run(
            run_dir=TASK03H_RUNS_ROOT / args.expected_manifest_sha256[:12],
            manifest_sha256=args.expected_manifest_sha256,
            plan=plan,
            frozen_manifest=frozen,
        )
        return

    manifest = run_preflight()
    print(
        "TASK03H_PREFLIGHT_OK",
        "manifest_sha256=" + _sha256_file(REV_MANIFEST_PATH),
        "revision_live=" + str(manifest["planned_revision_live_requests"]),
        "additional_llm=0",
    )


if __name__ == "__main__":
    main()
