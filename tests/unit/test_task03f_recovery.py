"""Offline Regression Tests for Task 03F Evidence Utility Recovery & Fail-Closed Acceptance (Zero LLM Calls)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from backend.services.shared_retrieval_v2 import fuse_v2_research
from backend.services.task03e_recovery import (
    build_canonical_candidate_registry,
    build_task03e_candidates,
    reconcile_task03e_claims,
    verify_task03e_c0,
)
from backend.services.task03f_recovery import (
    build_task03f_selection_payload,
    evaluate_task03f_six_level_feasibility,
    retrieve_flat_utility_reranked_task03f,
)
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.run_task03_experiment import GATE5_FREEZE_SHA256, GATE5_FREEZE_ZIP, build_alias_maps

ROOT = Path(__file__).resolve().parents[2]


class _MockRetriever:
    def retrieve_flat_m2_hybrid(self, query_text: str, top_k: int = 12, require_real_dense: bool = True):
        # Ranks 1-12 are generic; rank 13 has exact executable + behavioral evidence
        items = [
            {
                "evidence_id": f"rel-generic-{i}",
                "record_kind": "attack_procedure",
                "source": "mitre",
                "retrieval_origin": "FLAT",
                "rank": i,
                "score": 1.0 / i,
                "provenance": {},
                "canonical_text": "Adversaries dump credentials from memory on compromised hosts.",
            }
            for i in range(1, 13)
        ]
        items.append({
            "evidence_id": "entity:attack_technique:T1003.001",
            "record_kind": "attack_technique",
            "source": "mitre",
            "retrieval_origin": "FLAT",
            "rank": 13,
            "score": 0.05,
            "provenance": {},
            "canonical_text": "Adversaries may use procdump.exe -ma lsass.exe to create a .dmp file.",
        })
        return items[:top_k]


def test_wp_b_utility_reranker_promotes_executable_evidence_without_labels():
    s1 = ingest_st1_v2(
        ticket_id="t-rerank",
        title="LSASS dump",
        description="Detect procdump dumping lsass",
        raw_text="procdump.exe -ma lsass.exe",
        structured_events=[{"event_uid": "e1", "logsource_category": "process_creation", "platform": "windows", "Image": r"C:\Tools\procdump.exe", "CommandLine": "procdump.exe -ma lsass.exe C:\\Temp\\a.dmp"}],
    )
    res = retrieve_flat_utility_reranked_task03f(retriever=_MockRetriever(), query_text="procdump lsass", st1_out=s1, top_k=12, pool_k=36)
    assert res["retained"][0]["evidence_id"] == "entity:attack_technique:T1003.001"
    assert res["retained"][0]["rank"] == 1
    assert res["retained"][0]["pre_rerank_rank"] == 13


def test_wp_c_constraint_aware_selection_payload_exposes_constraints_without_leaking_answers():
    obs = [{"evidence_id": "obs-1", "normalized_fields": {"Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Create"}}]
    refs = [{"evidence_id": "rel-1", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "rank": 1, "score": 0.9, "provenance": {}, "canonical_text": "schtasks.exe /Create persistence."}]
    s1 = ingest_st1_v2(ticket_id="t-sel", title="Schtasks", description="Detect schtasks.exe /Create", raw_text="schtasks.exe /Create", structured_events=[{"event_uid": "obs-1", "logsource_category": "process_creation", "platform": "windows", **obs[0]["normalized_fields"]}])
    fus = fuse_v2_research(st1_out=s1, flat_results=refs, max_reference_guidance=1)
    gb = build_task03e_candidates(logsource_category="process_creation", detection_objective="Detect schtasks.exe /Create", observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
    reg = build_canonical_candidate_registry(gsel_bundle=gb, reference_records=fus["reference_guidance"])
    feas = evaluate_task03f_six_level_feasibility(ticket={"case_id": "t-sel", "title": "Schtasks", "description": "Detect schtasks.exe /Create", "platform": "windows", "logsource_category": "process_creation"}, fus=fus, gsel_bundle=gb, canonical_registry=reg, run_downstream_check=False)
    sel = build_task03f_selection_payload(ticket={"case_id": "t-sel", "title": "Schtasks", "description": "Detect schtasks.exe /Create", "platform": "windows", "logsource_category": "process_creation"}, fus=fus, canonical_registry=reg, feasibility_summary=feas)
    p = sel["payload"]
    assert p["selection_constraints"]["same_observation_conjunction_required"] is True
    assert all("required_companion_fields_in_same_observation" in c for c in p["candidate_registry"])
    assert "witness" not in json.dumps(p)


def test_wp_d_eight_fail_closed_negative_and_control_checks():
    obs = [
        {"evidence_id": "obs-1", "normalized_fields": {"Image": r"C:\Windows\System32\schtasks.exe", "CommandLine": "schtasks.exe /Create /TN foo"}},
        {"evidence_id": "obs-2", "normalized_fields": {"Image": r"C:\Windows\System32\cmd.exe", "CommandLine": "cmd.exe /c dir"}},
    ]
    refs = [{"evidence_id": "rel-1", "record_kind": "attack_procedure", "retrieval_origin": "FLAT", "canonical_text": "schtasks.exe /Create and cmd.exe /c"}]
    gb = build_task03e_candidates(logsource_category="process_creation", detection_objective="Detect schtasks.exe /Create", observed_records=obs, reference_records=refs)
    amaps = build_alias_maps(gb, {"reference_guidance": refs})

    img1 = next(h for h in gb.behavioral_hypotheses if h.observed_source_ref == "obs-1" and h.field == "Image")
    cr1 = next(h for h in gb.behavioral_hypotheses if h.observed_source_ref == "obs-1" and h.value.lower() == "/create")
    cmd2 = next(h for h in gb.behavioral_hypotheses if h.observed_source_ref == "obs-2" and h.field == "Image")

    # 1. Unsupported claims & 5. Invalid typed claims
    sels = [{"selection_id": img1.candidate_id, "field": img1.field, "operator": img1.operator, "value": img1.value}, {"selection_id": cr1.candidate_id, "field": cr1.field, "operator": cr1.operator, "value": cr1.value}]
    rec_bad = reconcile_task03e_claims(detection_objective="Detect schtasks.exe /Create", required_detection_claims=["CommandLine contains /TN", "InvalidField regex foo"], contextual_notes=[], alias_maps=amaps, gsel_bundle=gb, selection_conditions=sels, condition=f"{img1.candidate_id} and {cr1.candidate_id}", logsource_category="process_creation")
    assert rec_bad["status"] == "PENDING_REVIEW"

    # 2. Cross-observation pairing violation
    cross_spec = {
        "log_source": {"category": "process_creation", "product": "windows"},
        "detection_objective": "Detect schtasks.exe /Create",
        "selection_conditions": [
            {"selection_id": cr1.candidate_id, "field": cr1.field, "operator": cr1.operator, "value": cr1.value, "evidence_ids": [cr1.observed_source_ref, cr1.reference_knowledge_id]},
            {"selection_id": cmd2.candidate_id, "field": cmd2.field, "operator": cmd2.operator, "value": cmd2.value, "evidence_ids": [cmd2.observed_source_ref, cmd2.reference_knowledge_id]},
        ],
        "condition": f"{cr1.candidate_id} and {cmd2.candidate_id}",
    }
    assert not verify_task03e_c0(ticket={"description": "Detect schtasks.exe /Create"}, spec_dict=cross_spec, gsel_bundle=gb)["c0_accepted"]

    # 3. Incorrect executable/path match in objective
    bad_obj_spec = {
        "log_source": {"category": "process_creation", "product": "windows"},
        "detection_objective": "Detect rundll32.exe dll loading",
        "selection_conditions": [
            {"selection_id": img1.candidate_id, "field": img1.field, "operator": img1.operator, "value": img1.value, "evidence_ids": [img1.observed_source_ref, img1.reference_knowledge_id]},
            {"selection_id": cr1.candidate_id, "field": cr1.field, "operator": cr1.operator, "value": cr1.value, "evidence_ids": [cr1.observed_source_ref, cr1.reference_knowledge_id]},
        ],
        "condition": f"{img1.candidate_id} and {cr1.candidate_id}",
    }
    assert not verify_task03e_c0(ticket={"description": "Detect rundll32.exe"}, spec_dict=bad_obj_spec, gsel_bundle=gb)["c0_accepted"]

    # 4. Overly broad token matching (1-char flag boundary must not match inside path)
    gb_broad = build_task03e_candidates(logsource_category="process_creation", detection_objective="Detect /s", observed_records=[{"evidence_id": "obs-b", "normalized_fields": {"Image": r"C:\Windows\System32\regsvr32.exe", "CommandLine": r"regsvr32.exe C:\system32\test.dll"}}], reference_records=[{"evidence_id": "r1", "record_kind": "attack_procedure", "canonical_text": "regsvr32.exe /s silent"}])
    assert not any(h.value.lower() == "/s" for h in gb_broad.behavioral_hypotheses)

    # 6. Missing provenance
    no_prov_spec = {
        "log_source": {"category": "process_creation", "product": "windows"},
        "detection_objective": "Detect schtasks.exe /Create",
        "selection_conditions": [
            {"selection_id": img1.candidate_id, "field": img1.field, "operator": img1.operator, "value": img1.value, "evidence_ids": []},
            {"selection_id": cr1.candidate_id, "field": cr1.field, "operator": cr1.operator, "value": cr1.value, "evidence_ids": [cr1.observed_source_ref, cr1.reference_knowledge_id]},
        ],
        "condition": f"{img1.candidate_id} and {cr1.candidate_id}",
    }
    c0_noprov = verify_task03e_c0(ticket={"description": "Detect schtasks.exe /Create"}, spec_dict=no_prov_spec, gsel_bundle=gb)
    assert c0_noprov["c0_violations"][0]["code"] == "PROVENANCE_MISMATCH_OR_TAMPERED"

    # 7. Unsupported DNS semantics & 8. Expected insufficient-evidence control
    dns_gb = build_task03e_candidates(logsource_category="dns_query", detection_objective="Detect DGA entropy", observed_records=[{"evidence_id": "o-dns", "normalized_fields": {"QueryName": "x9k2m8p1.bad"}}], reference_records=[])
    dns_reg = build_canonical_candidate_registry(gsel_bundle=dns_gb, reference_records=[])
    assert evaluate_task03f_six_level_feasibility(ticket={"case_id": "syn_06", "logsource_category": "dns_query", "description": "Detect DGA"}, fus={"observed_facts": [], "reference_guidance": []}, gsel_bundle=dns_gb, canonical_registry=dns_reg)["feasibility_class"] == "UNSUPPORTED_SEMANTICS"

    ctrl_gb = build_task03e_candidates(logsource_category="unknown", detection_objective="Insufficient evidence", observed_records=[], reference_records=[])
    ctrl_reg = build_canonical_candidate_registry(gsel_bundle=ctrl_gb, reference_records=[])
    assert evaluate_task03f_six_level_feasibility(ticket={"case_id": "syn_08", "logsource_category": "unknown", "description": "Insufficient"}, fus={"observed_facts": [], "reference_guidance": []}, gsel_bundle=ctrl_gb, canonical_registry=ctrl_reg)["feasibility_class"] == "EMPTY_REGISTRY"

    # Frozen Gate 5 integrity
    assert hashlib.sha256(GATE5_FREEZE_ZIP.read_bytes()).hexdigest() == GATE5_FREEZE_SHA256
