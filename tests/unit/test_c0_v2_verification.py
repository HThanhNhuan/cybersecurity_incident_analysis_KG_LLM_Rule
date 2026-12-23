"""Unit tests for separately versioned C0 V2 multi-observation & objective-aware verification."""

from __future__ import annotations

import json
from pathlib import Path

from backend.detection_spec.typed_predicate_grounding_c0_v2 import verify_spec_with_c0_v2

ROOT = Path(__file__).resolve().parents[2]
SYN02_REQ = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_balanced_eval/planned_requests/SIEDBAL-SYN_02_MSHTA_REMOTE_HTA-M2.json"


def _syn02_fixture():
    req = json.loads(SYN02_REQ.read_text(encoding="utf-8"))
    reg = req["predicate_registry"]["observed_predicates"]
    sels = [
        {
            "selection_id": op["predicate_id"],
            "field": op["field"],
            "operator": op["operator"],
            "value": op["value"],
            "evidence_ids": op["supporting_evidence_ids"],
        }
        for op in reg
    ]
    return req["ticket"], req["grounding_result"], sels


def _spec(ticket_id, sels, cond, obj="Detect mshta remote HTA execution"):
    return {
        "ticket_id": ticket_id,
        "evidence_bundle_id": "b1",
        "title": "Test",
        "detection_objective": obj,
        "log_source": {"category": "process_creation", "product": "windows"},
        "selection_conditions": sels,
        "filter_conditions": [],
        "condition": cond,
    }


def test_c0_v2_accepts_sound_multi_obs_dnf():
    ticket, gr, sels = _syn02_fixture()
    p1, p2, p3, p4 = [s["selection_id"] for s in sels]
    res = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], sels, f"({p1} and {p2}) or ({p3} and {p4})"), grounding_result=gr)
    assert res["c0_accepted"] is True
    assert len(res["branch_traces"]) == 2


def test_c0_v2_rejects_overbroad_flat_or():
    ticket, gr, sels = _syn02_fixture()
    p1, p2, p3, p4 = [s["selection_id"] for s in sels]
    res = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], sels, f"{p1} or {p2} or {p3} or {p4}"), grounding_result=gr)
    assert res["c0_accepted"] is False
    assert any(v["code"] == "OVERBROAD_DISJUNCTION_BRANCH_OMITS_ESSENTIAL_FIELD" for v in res["c0_violations"])


def test_c0_v2_rejects_cross_observation_conjunction():
    ticket, gr, sels = _syn02_fixture()
    p1, _, _, p4 = [s["selection_id"] for s in sels]
    res = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], [sels[0], sels[3]], f"{p1} and {p4}"), grounding_result=gr)
    assert res["c0_accepted"] is False
    assert res["c0_violations"][0]["code"] == "CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED"


def test_c0_v2_parentimage_objective_aware_gate():
    req = json.loads((ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_balanced_eval/planned_requests/SIEDBAL-PUB_01_OTRF_BITSADMIN_DOWNLOAD-M3.json").read_text(encoding="utf-8"))
    ticket, gr = req["ticket"], req["grounding_result"]
    reg = req["predicate_registry"]["observed_predicates"]
    # Select Image and CommandLine only (omitting ParentImage)
    sels = [
        {"selection_id": op["predicate_id"], "field": op["field"], "operator": op["operator"], "value": op["value"], "evidence_ids": op["supporting_evidence_ids"]}
        for op in reg if op["field"] in ("Image", "CommandLine")
    ]
    cond = " and ".join(s["selection_id"] for s in sels)
    res_ok = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], sels, cond, obj="Detect bitsadmin remote download"), grounding_result=gr)
    assert res_ok["c0_accepted"] is True

    res_req_parent = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], sels, cond, obj="Detect parent cmd.exe spawning bitsadmin"), grounding_result=gr)
    assert res_req_parent["c0_accepted"] is False
    assert "parentimage" in res_req_parent["c0_violations"][0]["missing_essential_fields"]


def test_c0_v2_hardening_rejects_unknown_id_duplicate_id_tampering_and_missing_objective():
    ticket, gr, sels = _syn02_fixture()
    p1, p2, _, _ = [s["selection_id"] for s in sels]

    # Unknown identifier in condition
    res_unk = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], sels[:2], f"{p1} and p_unknown"), grounding_result=gr)
    assert res_unk["c0_accepted"] is False
    assert res_unk["c0_violations"][0]["code"] in ("UNKNOWN_CONDITION_IDENTIFIER", "INVALID_CONDITION_EXPRESSION")

    # Duplicate selection_id
    dup_sels = [sels[0], {**sels[1], "selection_id": p1}]
    res_dup = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], dup_sels, p1), grounding_result=gr)
    assert res_dup["c0_accepted"] is False
    assert res_dup["c0_violations"][0]["code"] in ("DUPLICATE_SELECTION_ID", "DUPLICATE_OR_EMPTY_SELECTION_ID")

    # Ambiguous evidence provenance (>1 admitted evidence_id)
    amb_sels = [{**sels[0], "evidence_ids": sels[0]["evidence_ids"] + sels[2]["evidence_ids"]}, sels[1]]
    res_amb = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], amb_sels, f"{p1} and {p2}"), grounding_result=gr)
    assert res_amb["c0_accepted"] is False
    assert res_amb["c0_violations"][0]["code"] == "AMBIGUOUS_EVIDENCE_PROVENANCE"

    # Non-admitted / tampered evidence ID
    tam_sels = [{**sels[0], "evidence_ids": ["tampered-ev-999"]}, sels[1]]
    res_tam = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], tam_sels, f"{p1} and {p2}"), grounding_result=gr)
    assert res_tam["c0_accepted"] is False
    assert res_tam["c0_violations"][0]["code"] == "CITED_EVIDENCE_NOT_ADMITTED"

    # Missing detection objective + empty description
    res_obj = verify_spec_with_c0_v2(ticket={**ticket, "description": ""}, spec_dict=_spec(ticket["ticket_id"], sels[:2], f"{p1} and {p2}", obj=""), grounding_result=gr)
    assert res_obj["c0_accepted"] is False
    assert res_obj["c0_violations"][0]["code"] == "MISSING_DETECTION_OBJECTIVE"

    # Negation rejected
    res_not = verify_spec_with_c0_v2(ticket=ticket, spec_dict=_spec(ticket["ticket_id"], sels[:2], f"{p1} and not {p2}"), grounding_result=gr)
    assert res_not["c0_accepted"] is False
    assert res_not["c0_violations"][0]["code"] == "INVALID_OR_UNSUPPORTED_CONDITION_C0_V2"
