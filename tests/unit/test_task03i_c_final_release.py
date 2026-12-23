"""Release regression tests for Task 03I-C final methodology and runner."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from backend.services.task03i_c_methodology import (
    analyze_task03i_c_constraint_closure,
    build_task03i_c_candidates,
    extract_task03i_c_lexical_requirements,
)
from scripts import run_task03i_final_benchmark as runner

ROOT = Path(r"c:\CT502H\thesis-cti")


def test_generic_actor_vs_argument_executable_including_shared_basename():
    obs = [
        {
            "evidence_id": "obs-1",
            "logsource_category": "process_creation",
            "normalized_fields": {
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": "cmd.exe /c cmd.exe /c whoami",
            },
        }
    ]
    refs = [{"evidence_id": "ref-1", "record_kind": "attack_procedure", "canonical_text": "cmd.exe /c chained execution"}]
    gb = build_task03i_c_candidates(
        logsource_category="process_creation",
        detection_objective="Detect chained cmd.exe /c execution",
        observed_records=obs,
        reference_records=refs,
    )
    # cmd.exe appears in argument position after argv[0] -> NOT silently discarded!
    assert any(h.field == "Image" and h.value == "\\cmd.exe" for h in gb.behavioral_hypotheses)
    assert any(h.field == "CommandLine" and h.value.lower() == "cmd.exe" for h in gb.behavioral_hypotheses)

    lex = extract_task03i_c_lexical_requirements(
        ticket={"description": "Detect cmd.exe /c"},
        fus={"observed_facts": obs, "reference_guidance": refs},
        gsel_bundle=gb,
    )
    assert any(r["role"] == "ARGUMENT_EXECUTABLE_INDICATOR" for r in lex["requirements"])


def test_task03i_c_preflight_manifest_gt_isolation_syn08_and_unauthorized_blocked(monkeypatch):
    dp = json.loads((runner.RELEASE_DIR / "TASK03I_C_DISPATCH_PLAN.json").read_text(encoding="utf-8"))
    assert dp["total_cells"] == 48
    assert dp["planned_new_live_requests"] == 38
    assert dp["planned_reused_identical_batch"] == 4
    assert dp["planned_deterministic_preflight_abstentions"] == 6

    syn08 = [c for c in dp["cells"] if c["case_id"] == "syn_08_insufficient_evidence_ctrl"]
    assert len(syn08) == 3
    assert all(c["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION" for c in syn08)

    br = json.loads((runner.RELEASE_DIR / "TASK03I_C_CONTEXT_BUDGET_REPORT.json").read_text(encoding="utf-8"))
    assert br["all_budget_safe"] is True

    for rf in (runner.RELEASE_DIR / "requests").glob("*.json"):
        txt = rf.read_text(encoding="utf-8")
        assert "final_variant_kind" not in txt
        assert "evaluation_events" not in txt

    monkeypatch.setattr(sys, "argv", ["run_task03i_final_benchmark.py", "--mode", "execute"])
    with pytest.raises(SystemExit, match="LIVE EXECUTION BLOCKED"):
        runner.main()


def test_mocked_execute_resume_finalize_journal_and_corrupt_rejection(tmp_path: Path):
    # Build minimal valid 48-cell manifest & cells matching ALL_16_CASES x CONFIGS (38 new live, 4 reused, 6 abstention)
    cells = []
    m_cells = []
    req_dir = tmp_path / "reqs"
    reg_dir = tmp_path / "regs"
    alias_dir = tmp_path / "aliases"
    for d in (req_dir, reg_dir, alias_dir):
        d.mkdir()

    non_ctrl = [c for c in runner.ALL_16_CASES if c not in runner.CONTROL_CASES]
    abs_pos_case = non_ctrl[-1]
    reused_targets = {
        (non_ctrl[i], "M2_B"): (non_ctrl[i], "M2_A")
        for i in range(4)
    }
    first_live_by_pair = {}
    for cid in runner.ALL_16_CASES:
        for cfg in runner.CONFIGS:
            is_abs = cid in runner.CONTROL_CASES or cid == abs_pos_case
            if is_abs:
                act = "DETERMINISTIC_PREFLIGHT_ABSTENTION"
                req_b = json.dumps({"cid": cid, "cfg": cfg}).encode("utf-8")
                reused_from = None
            elif (cid, cfg) in reused_targets:
                act = "REUSED_IDENTICAL_BATCH_RESPONSE"
                src_pair = reused_targets[(cid, cfg)]
                req_b = first_live_by_pair[src_pair]["req_b"]
                al_b = first_live_by_pair[src_pair]["al_b"]
                reused_from = f"{src_pair[0]}__{src_pair[1]}"
            else:
                act = "NEW_LIVE_REQUEST"
                req_b = json.dumps({"cid": cid, "cfg": cfg}).encode("utf-8")
                al_b = json.dumps({"candidate_alias_to_id": {}, "graph_alias_to_item": {}}).encode("utf-8")
                first_live_by_pair[(cid, cfg)] = {"req_b": req_b, "al_b": al_b}
                reused_from = None
            if is_abs:
                al_b = json.dumps({"candidate_alias_to_id": {}, "graph_alias_to_item": {}}).encode("utf-8")
            rsha = hashlib.sha256(req_b).hexdigest()
            reg_b = json.dumps({"canonical_candidates": []}).encode("utf-8")
            (req_dir / f"{cid}__{cfg}.json").write_bytes(req_b)
            (reg_dir / f"{cid}__{cfg}.json").write_bytes(reg_b)
            (alias_dir / f"{cid}__{cfg}.json").write_bytes(al_b)
            cells.append({
                "case_id": cid, "case_role": "CONTROL_CASE" if cid in runner.CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg, "ticket": {"case_id": cid, "title": cid, "description": cid, "logsource_category": "process_creation"},
                "fus": {"observed_facts": [], "reference_guidance": []}, "gb": None, "reg": {"canonical_candidates": []},
                "attrs": [], "alias_maps": {}, "lex_diag": {}, "request_bytes": req_b, "request_sha256": rsha,
                "reg_bytes": reg_b, "alias_bytes": al_b, "budget": {"budget_safe": True},
            })
            m_cells.append({
                "case_id": cid, "case_role": "CONTROL_CASE" if cid in runner.CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg, "dispatch_action": act,
                "canonical_registry_sha256": hashlib.sha256(reg_b).hexdigest(),
                "alias_map_sha256": hashlib.sha256(al_b).hexdigest(),
                "request_payload_sha256": rsha, "reuses_identical_input_from": reused_from, "budget": {"budget_safe": True},
            })

    mpath = tmp_path / "MANIFEST.json"
    mpath.write_text(json.dumps({
        "runtime_config": runner.RUNTIME_CONFIG,
        "planned_new_live_requests": sum(1 for m in m_cells if m["dispatch_action"] == "NEW_LIVE_REQUEST"),
        "planned_reused_identical_batch": sum(1 for m in m_cells if m["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE"),
        "planned_deterministic_preflight_abstentions": sum(1 for m in m_cells if m["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION"),
        "input_hashes": runner._collect_task03i_hashes(),
        "cells": m_cells,
    }, indent=2), encoding="utf-8")
    msha = hashlib.sha256(mpath.read_bytes()).hexdigest()

    assert sum(1 for m in m_cells if m["dispatch_action"] == "NEW_LIVE_REQUEST") == 38
    assert sum(1 for m in m_cells if m["dispatch_action"] == "REUSED_IDENTICAL_BATCH_RESPONSE") == 4
    assert sum(1 for m in m_cells if m["dispatch_action"] == "DETERMINISTIC_PREFLIGHT_ABSTENTION") == 6

    with (
        patch.object(runner, "MANIFEST_PATH", mpath),
        patch.object(runner, "REQ_DIR", req_dir),
        patch.object(runner, "REG_DIR", reg_dir),
        patch.object(runner, "ALIAS_DIR", alias_dir),
        patch.object(runner, "RUNS_ROOT", tmp_path / "runs"),
        patch.object(runner, "build_all_48_task03i_cells", return_value=cells),
        patch.object(runner, "verify_ollama_model_digest", return_value="ok"),
        patch.object(runner, "_call_ollama_once", return_value={"transport_status": "OK", "content": "{}", "inference_latency_seconds": 1.0, "prompt_eval_count": 10, "eval_count": 5}) as mock_call,
        patch.object(runner, "evaluate_task03h_downstream", return_value={"overall_status": "ABSTAINED", "abstained": True}),
    ):
        runner.execute_or_resume("execute", msha)
        assert mock_call.call_count == 38

        # Resume executes 0 additional LLM calls
        mock_call.reset_mock()
        runner.execute_or_resume("resume", msha)
        assert mock_call.call_count == 0

        rdir = (tmp_path / "runs") / msha[:12]
        # Verify finalized outputs exist (including generalization, benign, historical)
        fin_dir = rdir / "finalized"
        for fname in (
            "TASK03I_C_48_CELL_RESULTS.csv",
            "TASK03I_C_AGGREGATE_METRICS.csv",
            "TASK03I_C_GENERALIZATION_METRICS.csv",
            "TASK03I_C_BENIGN_ROBUSTNESS.csv",
            "TASK03I_C_KG_ATTRIBUTION_RECONCILIATION.csv",
            "TASK03I_C_RESEARCHER_REVIEW_WORKSHEET.csv",
            "TASK03I_C_COMPLETE_EVENT_LEDGER.csv",
            "TASK03I_C_HISTORICAL_MILESTONES.csv",
            "TASK03I_C_FINALIZED_SUMMARY.json",
        ):
            assert (fin_dir / fname).exists(), f"Missing finalized artifact {fname}"

        summary = json.loads((fin_dir / "TASK03I_C_FINALIZED_SUMMARY.json").read_text(encoding="utf-8"))
        assert summary["total_unique_inference_cost"]["unique_executed_inferences"] == 38

        # Foreign response blocks finalization
        foreign_resp = rdir / "responses" / "foreign_resp.json"
        foreign_resp.write_text("{}", encoding="utf-8")
        with pytest.raises(RuntimeError, match="FOREIGN_OR_UNEXPECTED_RESPONSE|FINALIZE_BLOCKED"):
            runner.execute_or_resume("resume", msha)
        with pytest.raises(RuntimeError, match="FINALIZE_BLOCKED: Response artifact set mismatch"):
            runner.finalize_task03i_run(run_dir=rdir, manifest_sha256=msha, expected_cells=cells, frozen_manifest=json.loads(mpath.read_text(encoding="utf-8")))
        foreign_resp.unlink()

        # Completed journal entry with missing response blocks resume
        first_live = next(m for m in m_cells if m["dispatch_action"] == "NEW_LIVE_REQUEST")
        first_key = f"{first_live['case_id']}__{first_live['config']}"
        first_cache = runner._cache_response_path(rdir / "responses", first_live["request_payload_sha256"], first_live["alias_map_sha256"], msha)
        first_cache.unlink()
        with pytest.raises(RuntimeError, match="COMPLETED_JOURNAL_MISSING_RESPONSE"):
            runner.execute_or_resume("resume", msha)

        # Foreign/corrupt journal key blocks resume
        runner._append_journal(rdir / "TASK03I_C_DISPATCH_JOURNAL.jsonl", {"event": "DISPATCH_STARTED", "key": "inflight_x__M2_A", "cache_file": "missing.json"})
        with pytest.raises(RuntimeError, match="CORRUPT_OR_FOREIGN_JOURNAL_ENTRY|COMPLETED_JOURNAL_MISSING_RESPONSE"):
            runner.execute_or_resume("resume", msha)


def test_all_48_frozen_payloads_canonical_aliases_and_no_witness_leak():
    alias_mismatches = 0
    witness_leaks = 0
    checked = 0
    for rf in sorted((runner.REQ_DIR).glob("*.json")):
        af = runner.ALIAS_DIR / rf.name
        assert af.exists()
        req = json.loads(rf.read_text(encoding="utf-8"))
        amap = json.loads(af.read_text(encoding="utf-8"))
        auth = set(amap["candidate_alias_to_id"].keys())
        user_msg = next(m["content"] for m in req["messages"] if m["role"] == "user")
        payload = json.loads(user_msg)
        for ov in payload.get("observation_compatibility_views", []):
            for a in ov.get("compatible_image_aliases", []) + ov.get("compatible_command_or_target_aliases", []):
                if a not in auth:
                    alias_mismatches += 1
        if "WITNESS" in user_msg.upper() or "GROUND_TRUTH" in user_msg.upper():
            witness_leaks += 1
        checked += 1
    assert checked == 48
    assert alias_mismatches == 0
    assert witness_leaks == 0


def test_missing_frozen_dirs_blocks_preflight_validation(tmp_path: Path):
    with (
        patch.object(runner, "REQ_DIR", tmp_path / "missing_reqs"),
        patch.object(runner, "verify_ollama_model_digest", return_value="ok"),
    ):
        msha = hashlib.sha256(runner.MANIFEST_PATH.read_bytes()).hexdigest()
        with pytest.raises(RuntimeError, match="PRE_DISPATCH_BLOCKED"):
            runner.execute_or_resume("execute", msha)


def test_kg_origin_attribution_uses_representative_and_compiled_evidence(tmp_path: Path):
    # Verify finalize_task03i_run derives representative_graph_origin from representative's own reference_knowledge_id
    # and compiled_graph_origin / graph_exclusive_compiled from selection_conditions evidence_ids + attrs.
    cells = []
    m_cells = []
    run_dir = tmp_path / "run"
    resp_dir = run_dir / "responses"
    ckpt_dir = run_dir / "checkpoints"
    resp_dir.mkdir(parents=True)
    ckpt_dir.mkdir(parents=True)

    target_cid = [c for c in runner.ALL_16_CASES if c not in runner.CONTROL_CASES][0]
    for cid in runner.ALL_16_CASES:
        for cfg in runner.CONFIGS:
            req_b = json.dumps({"cid": cid, "cfg": cfg}).encode("utf-8")
            rsha = hashlib.sha256(req_b).hexdigest()
            reg_b = b"{}"
            al_b = b"{}"
            is_target = cid == target_cid and cfg == "M3"
            fus = {
                "observed_facts": [],
                "reference_guidance": [
                    {"evidence_id": "ref_flat", "retrieval_origin": "FLAT"},
                    {"evidence_id": "ref_graph", "retrieval_origin": "GRAPH_DISCOVERED"},
                ] if is_target else [],
            }
            reg = {
                "canonical_candidates": [
                    {"reference_knowledge_id": "ref_flat", "has_graph_support": True},
                    {"reference_knowledge_id": "ref_graph", "has_graph_support": True},
                ] if is_target else []
            }
            attrs = [
                {"canonical_predicate_identity": "process_creation:Image:endswith:\\bitsadmin.exe", "attribution_class": "GRAPH_ONLY"}
            ] if is_target else []
            cells.append({
                "case_id": cid, "case_role": "CONTROL_CASE" if cid in runner.CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg, "ticket": {"case_id": cid, "title": cid, "description": cid, "logsource_category": "process_creation"},
                "fus": fus, "gb": None, "reg": reg, "attrs": attrs, "alias_maps": {}, "lex_diag": {},
                "request_bytes": req_b, "request_sha256": rsha, "reg_bytes": reg_b, "alias_bytes": al_b, "budget": {"budget_safe": True},
            })
            m_cells.append({
                "case_id": cid, "case_role": "CONTROL_CASE" if cid in runner.CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg, "dispatch_action": "DETERMINISTIC_PREFLIGHT_ABSTENTION",
                "canonical_registry_sha256": hashlib.sha256(reg_b).hexdigest(),
                "alias_map_sha256": hashlib.sha256(al_b).hexdigest(),
                "request_payload_sha256": rsha, "reuses_identical_input_from": None, "budget": {"budget_safe": True},
            })

    frozen_manifest = {"cells": m_cells}
    msha = "a" * 64
    for c, mc in zip(cells, m_cells):
        cid, cfg = c["case_id"], c["config"]
        is_target = cid == target_cid and cfg == "M3"
        out = {
            "overall_status": "SUCCEEDED" if is_target else "DETERMINISTIC_PREFLIGHT_ABSTENTION",
            "final_spec_dict": {
                "condition": "sel_1",
                "selection_conditions": [
                    {"field": "Image", "operator": "endswith", "value": "\\bitsadmin.exe", "evidence_ids": ["ref_graph"]}
                ],
            } if is_target else None,
            "graph_provenance": {"graph_supported_selected_count": 1 if is_target else 0, "graph_supported_compiled_count": 99},
            "c0_accepted": is_target,
        }
        ckpt = {
            "manifest_sha256": msha, "case_id": cid, "config": cfg,
            "request_sha256": c["request_sha256"],
            "canonical_registry_sha256": mc["canonical_registry_sha256"],
            "alias_map_sha256": mc["alias_map_sha256"],
            "response_sha256": "NONE",
            "inference_source": "DETERMINISTIC_PREFLIGHT_ABSTENTION",
            "result": out,
        }
        (ckpt_dir / f"{cid}__{cfg}.json").write_text(json.dumps(ckpt), encoding="utf-8")

    summary = runner.finalize_task03i_run(run_dir=run_dir, manifest_sha256=msha, expected_cells=cells, frozen_manifest=frozen_manifest)
    m3_kg = next(r for r in summary["kg_attribution"] if r["config"] == "M3")
    # Only 1 representative has ref_graph (the other has ref_flat despite has_graph_support=True)
    assert m3_kg["representative_graph_origin"] == 1
    # Derived from selection_conditions evidence_ids + attrs, NOT the stale 99 in graph_provenance
    assert m3_kg["compiled_graph_origin"] == 1
    assert m3_kg["graph_exclusive_compiled"] == 1


def test_historical_task03i_a_hashes_preserved():
    assert hashlib.sha256((ROOT / "backend/services/task03i_behavioral_coverage.py").read_bytes()).hexdigest() == "06ac310d03c1a972c01389a738f953a2d277c16112031f987bbf1bad9f414e22"
    assert hashlib.sha256((ROOT / "backend/services/task03i_constraint_closure.py").read_bytes()).hexdigest() == "ad4b649464974793c81fe65cbce99eaa329d1ffa0270d116514c93469cefc9b1"
