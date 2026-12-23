"""Offline Regression Tests for Task 03G Gate 1 Corrective Patch (Zero LLM Calls)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.gsel_v2 import materialize_gsel_v2_candidates
from backend.services.shared_retrieval_v2 import fuse_v2_research
from backend.services.task03e_recovery import build_canonical_candidate_registry, build_task03e_candidates
from backend.services.task03f_recovery import build_task03f_selection_payload
from backend.services.task03g_evaluator import (
    _build_val_ctx,
    evaluate_task03g_feasibility,
    run_full_path_fixture_check,
    verify_task03g_c0,
)
from backend.services.task03g_validator import Task03GDetectionSpecValidator
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.run_task03_experiment import validate_and_resolve_task03_decision
from scripts.run_task03c_full_benchmark import ALL_16_CASES, CONFIGS
from scripts.run_task03g_improved_benchmark import _validate_checkpoint, finalize_run

ROOT = Path(__file__).resolve().parents[2]


def _pub06_ctx():
    cdir = ROOT / "datasets/sigmagen_sied_v1/cases/pub_06_otrf_registry_run_key"
    ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
    ticket = {**ticket, "description": "Detect PowerShell Registry Run key persistence."}
    gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
    raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])
    s1 = ingest_st1_v2(ticket_id="pub_06_otrf_registry_run_key", title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
    refs = [
        {"evidence_id": "rel-run-1", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "rank": 1, "score": 0.9, "provenance": {}, "canonical_text": r"Adversaries use PowerShell to add \CurrentVersion\Run registry persistence."},
        {"evidence_id": "rel-run-2", "record_kind": "attack_technique", "retrieval_origin": "FLAT", "rank": 2, "score": 0.8, "provenance": {}, "canonical_text": r"T1547.001 Registry Run Keys persistence."},
    ]
    fus = fuse_v2_research(st1_out=s1, flat_results=refs, max_reference_guidance=2)
    gb = build_task03e_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
    return ticket, fus, gb


def test_logsource_aware_validator_positive_and_negative_registry_actor():
    ticket, fus, gb = _pub06_ctx()
    img_id = next(h.candidate_id for h in gb.behavioral_hypotheses if h.field == "Image")
    tgt_id = next(h.candidate_id for h in gb.behavioral_hypotheses if h.field == "TargetObject")
    mat = materialize_gsel_v2_candidates(ticket_id=ticket["case_id"], evidence_bundle_id="b1", title=ticket["title"], detection_objective=ticket["description"], logsource_category=ticket["logsource_category"], selected_candidate_ids=[img_id, tgt_id], condition=f"{img_id} and {tgt_id}", gsel_bundle=gb)
    spec_obj = DetectionSpecification.model_validate(mat["spec_dict"])
    val_ctx = _build_val_ctx(ticket, fus, "t1")

    # Legacy validator rejects Image on registry_event
    leg_st, leg_msgs, _, _ = DetectionSpecValidator().validate_detailed(spec_obj, val_ctx)
    assert leg_st == ValidationStatus.NEEDS_REVISION
    assert any("lacking process or command execution claim support" in m for m in leg_msgs)

    # Recovered validator accepts Image as registry_operation_actor
    rec_st, rec_msgs, _, rec_fds = Task03GDetectionSpecValidator().validate_detailed(spec_obj, val_ctx)
    assert rec_st == ValidationStatus.VERIFIED
    assert rec_msgs == []
    assert any(fd.get("logsource_actor_role") == "registry_operation_actor" for fd in rec_fds)

    # Negative: missing provenance must STILL be rejected by Task03GDetectionSpecValidator
    bad_spec = spec_obj.model_copy(deep=True)
    bad_spec.selection_conditions[0].evidence_ids = []
    bad_st, _, _, _ = Task03GDetectionSpecValidator().validate_detailed(bad_spec, val_ctx)
    assert bad_st != ValidationStatus.VERIFIED


def test_full_path_synthetic_fixture_end_to_end_and_per_branch_objective_check():
    ticket, fus, gb = _pub06_ctx()
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=fus["reference_guidance"])
    feas = evaluate_task03g_feasibility(ticket=ticket, fus=fus, gsel_bundle=gb, canonical_registry=reg)
    assert feas["downstream_compilation_eligible"] is True

    sel = build_task03f_selection_payload(ticket=ticket, fus=fus, canonical_registry=reg, feasibility_summary=feas)
    fres = run_full_path_fixture_check(
        ticket=ticket,
        fus=fus,
        gsel_bundle=gb,
        alias_maps=sel["alias_maps"],
        feasibility=feas,
        validate_and_resolve_fn=validate_and_resolve_task03_decision,
    )
    assert fres["fixture_type"] == "SYNTHETIC_OFFLINE_FEASIBILITY_FIXTURE_NOT_LLM"
    assert fres["full_path_status"] == "SUCCEEDED"

    # Per-branch lexical check: if branch 2 has no token overlap with objective, C0 must reject!
    obs2 = [
        {"evidence_id": "obs-1", "normalized_fields": {"Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Create"}},
        {"evidence_id": "obs-2", "normalized_fields": {"Image": r"C:\Windows\System32\bitsadmin.exe", "CommandLine": "bitsadmin.exe /transfer"}},
    ]
    refs2 = [{"evidence_id": "r1", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "schtasks.exe /Create and bitsadmin.exe /transfer"}]
    gb2 = build_task03e_candidates(logsource_category="process_creation", detection_objective="Detect schtasks.exe /Create", observed_records=obs2, reference_records=refs2)
    s_img = next(h for h in gb2.behavioral_hypotheses if h.observed_source_ref == "obs-1" and h.field == "Image")
    s_cr = next(h for h in gb2.behavioral_hypotheses if h.observed_source_ref == "obs-1" and h.field == "CommandLine")
    b_img = next(h for h in gb2.behavioral_hypotheses if h.observed_source_ref == "obs-2" and h.field == "Image")
    b_tr = next(h for h in gb2.behavioral_hypotheses if h.observed_source_ref == "obs-2" and h.field == "CommandLine")
    or_spec = {
        "log_source": {"category": "process_creation", "product": "windows"},
        "detection_objective": "Detect schtasks.exe /Create",
        "selection_conditions": [
            {"selection_id": h.candidate_id, "field": h.field, "operator": h.operator, "value": h.value, "evidence_ids": [h.observed_source_ref, h.reference_knowledge_id]}
            for h in (s_img, s_cr, b_img, b_tr)
        ],
        "condition": f"({s_img.candidate_id} and {s_cr.candidate_id}) or ({b_img.candidate_id} and {b_tr.candidate_id})",
    }
    c0_or = verify_task03g_c0(ticket={"description": "Detect schtasks.exe /Create"}, spec_dict=or_spec, gsel_bundle=gb2)
    assert not c0_or["c0_accepted"]
    assert c0_or["objective_compatibility_status"] == "PENDING_REVIEW"


def test_checkpoint_validation_and_synthetic_48_cell_finalizer():
    cell = {"case_id": "pub_05_splunk_schtasks", "config": "M2_A"}
    mc = {"request_payload_sha256": "req1", "canonical_registry_sha256": "reg1", "alias_map_sha256": "al1"}
    good_ckpt = {"manifest_sha256": "man1", **cell, "request_sha256": "req1", "canonical_registry_sha256": "reg1", "alias_map_sha256": "al1", "inference_source": "DETERMINISTIC_PREFLIGHT_ABSTENTION", "response_sha256": "NONE", "result": {"overall_status": "ABSTAINED"}}
    assert _validate_checkpoint(good_ckpt, manifest_sha256="man1", cell=cell, mc=mc) is True
    assert _validate_checkpoint({**good_ckpt, "manifest_sha256": "foreign"}, manifest_sha256="man1", cell=cell, mc=mc) is False

    # Finalizer rejects incomplete (<48) and succeeds on complete synthetic 48-cell fixture
    with tempfile.TemporaryDirectory() as td:
        rdir = Path(td)
        (rdir / "checkpoints").mkdir()
        cells = [{"case_id": cid, "config": cfg} for cid in ALL_16_CASES for cfg in CONFIGS]
        mcells = [{"case_id": c["case_id"], "config": c["config"], "request_payload_sha256": "r", "canonical_registry_sha256": "g", "alias_map_sha256": "a"} for c in cells]
        with pytest.raises(RuntimeError, match="FINALIZE_BLOCKED"):
            finalize_run(run_dir=rdir, manifest_sha256="m1", expected_cells=cells, frozen_manifest={"cells": mcells})

        for c in cells:
            key = f"{c['case_id']}__{c['config']}"
            is_ctrl = c["case_id"] == "syn_08_insufficient_evidence_ctrl"
            ck = {
                "manifest_sha256": "m1",
                "case_id": c["case_id"],
                "config": c["config"],
                "request_sha256": "r",
                "canonical_registry_sha256": "g",
                "alias_map_sha256": "a",
                "inference_source": "DETERMINISTIC_PREFLIGHT_ABSTENTION" if is_ctrl else "NEW_LIVE_REQUEST",
                "response_sha256": "NONE" if is_ctrl else "resp_sha_placeholder",
                "result": {"overall_status": "ABSTAINED" if is_ctrl else "C0_REJECTED"},
            }
            (rdir / "checkpoints" / f"{key}.json").write_text(json.dumps(ck), encoding="utf-8")
        fin = finalize_run(run_dir=rdir, manifest_sha256="m1", expected_cells=cells, frozen_manifest={"cells": mcells})
        assert len(fin["aggregate"]) == 3
        assert all(a["deterministic_preflight_abstentions"] == 1 and a["llm_abstentions"] == 0 for a in fin["aggregate"])
