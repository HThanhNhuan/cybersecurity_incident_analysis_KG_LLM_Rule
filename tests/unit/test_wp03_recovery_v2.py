"""AW09 WP03 Recovery V2 — Offline Unit & Real End-to-End Integration Tests (Zero LLM Calls)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from backend.detection_spec.context_models import (
    ContextAttackReference,
    ContextEvidenceItem,
    ContextGraphPathItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import (
    AttackTechniqueReference,
    DetectionFilter,
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
)
from backend.detection_spec.prompt_builder import (
    DEFAULT_PROMPT_VERSION,
    DetectionPromptBuilder,
    PROMPT_VERSION_CONDITION_ALIGNED_V1,
    PROMPT_VERSION_GROUNDED_TELEMETRY_V1,
)
from backend.detection_spec.recovery_v2 import (
    enrich_context_for_recovery_v2,
    run_recovery_v2_reprocess,
)
from backend.detection_spec.typed_predicate_grounding import _extract_ticket_fps
from backend.detection_spec.typed_predicate_grounding_r1 import TypedPredicateGroundingServiceR1


def _make_ticket(tid: str = "TKT-REC-001", title: str = "Encoded PowerShell", desc: str = "powershell.exe -EncodedCommand observed on host") -> Dict[str, Any]:
    return {
        "ticket_id": tid,
        "title": title,
        "description": desc,
        "platform": "Windows",
    }


def _make_positive_evidence() -> Dict[str, Any]:
    return {
        "evidence_id": "ev-pos-1",
        "source": "incident_telemetry",
        "source_record_id": "src-pos-1",
        "evidence_role": "observation",
        "evidence_type": "analytic",
        "origin": "FLAT_ONLY",
        "canonical_text": 'Sysmon process_creation observed CommandLine contains "powershell.exe" and CommandLine contains "-EncodedCommand"',
        "raw_value": 'Sysmon process_creation observed CommandLine contains "powershell.exe" and CommandLine contains "-EncodedCommand"',
        "provenance": {"source": "incident_telemetry", "record_id": "src-pos-1"},
    }


def _run_real_grounding(ticket: Dict[str, Any], records: List[Dict[str, Any]], *, enable_graph_arm: bool = False) -> Dict[str, Any]:
    svc = TypedPredicateGroundingServiceR1()
    tid, fps, _, _ = _extract_ticket_fps(ticket)
    fusion_res = {
        "source_ticket_identity": {"ticket_id": tid},
        "source_text_fingerprints": fps,
        "kg_projection": "enabled" if enable_graph_arm else "disabled",
        "selected_records": records,
    }
    return svc.ground_typed_detection_support(
        ticket,
        fusion_res,
        enable_graph_arm=enable_graph_arm,
    )


def _ctx_from_records(
    ticket: Dict[str, Any],
    records: List[Dict[str, Any]],
    *,
    req_ls: List[str] | None = None,
    req_fields: List[str] | None = None,
    attack_ids: List[str] | None = None,
    graph_items: List[ContextGraphPathItem] | None = None,
) -> DetectionGenerationContext:
    ev_items = [
        ContextEvidenceItem(
            evidence_id=r["evidence_id"],
            evidence_role=r.get("evidence_role"),
            evidence_type=r.get("evidence_type", "analytic"),
            source=r.get("source", "mitre_attack"),
            normalized_value=r.get("canonical_text"),
            raw_value=r.get("raw_value"),
            candidate_origin="GRAPH_DISCOVERED" if r.get("origin") == "KG_ONLY" else "FLAT",
        )
        for r in records
    ]
    ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(
            ticket_id=ticket["ticket_id"],
            title=ticket["title"],
            description=ticket["description"],
            source="unit_test",
            attack_references=[ContextAttackReference(attack_id=a, raw_value=a) for a in (attack_ids or [])],
        ),
        evidence_items=ev_items,
        detection_context={
            "attack_techniques": list(attack_ids or []),
            "required_log_sources": list(req_ls or []),
            "required_fields": list(req_fields or []),
            "supporting_evidence_ids": [r["evidence_id"] for r in records],
        },
    )
    if graph_items:
        ctx.graph_context = graph_items
    return ctx


def test_e1_grounding_telemetry_promotion_provenance_and_m2_m3_parity():
    assert DEFAULT_PROMPT_VERSION == PROMPT_VERSION_CONDITION_ALIGNED_V1
    ticket = _make_ticket()
    base_ev = {
        "evidence_id": "ev-base-1",
        "source": "mitre_attack",
        "source_record_id": "src-base-1",
        "evidence_role": "reference_knowledge",
        "evidence_type": "detection",
        "origin": "FLAT_ONLY",
        "canonical_text": "Detected through Sysmon logs for T1059.001 PowerShell execution.",
        "raw_value": "Detected through Sysmon logs for T1059.001 PowerShell execution.",
        "provenance": {"source": "mitre_attack", "record_id": "src-base-1"},
    }
    kg_ev = {
        "evidence_id": "ev-kg-1",
        "source": "mitre_attack",
        "evidence_role": "reference_knowledge",
        "evidence_type": "attack_mapping",
        "origin": "KG_ONLY",
        "canonical_text": "T1059.001 PowerShell mapping",
        "raw_value": "T1059.001 PowerShell mapping",
    }

    gr_m2 = _run_real_grounding(ticket, [base_ev], enable_graph_arm=False)
    gr_m3 = _run_real_grounding(ticket, [base_ev, kg_ev], enable_graph_arm=True)

    ctx_m2 = _ctx_from_records(ticket, [base_ev], attack_ids=["T1059.001"])
    ctx_m3 = _ctx_from_records(
        ticket,
        [base_ev, kg_ev],
        attack_ids=["T1059.001"],
        graph_items=[
            ContextGraphPathItem(
                source_node_id="n1",
                relation_type="DETECTS",
                target_node_id="n2",
                hop=1,
                confidence_tier="DETERMINISTIC",
            )
        ],
    )

    v2_m2 = enrich_context_for_recovery_v2(ctx_m2, grounding_result=gr_m2)
    v2_m3 = enrich_context_for_recovery_v2(ctx_m3, grounding_result=gr_m3, base_evidence_items=ctx_m2.evidence_items)

    # TELEMETRY_SOURCE promoted, required_fields NOT arbitrarily copied from schema
    assert "sysmon" in v2_m2.detection_context["compatible_services"]
    assert "process_creation" in v2_m2.detection_context["required_log_sources"]
    assert v2_m2.detection_context["required_fields"] == []
    assert "CommandLine" in v2_m2.detection_context["category_allowed_fields"]["process_creation"]
    assert v2_m2.detection_context["telemetry_schema_provenance"]["schema_compatibility_only"] is True
    assert v2_m2.detection_context["grounding_completeness"]["status"] == "SCHEMA_ONLY_NO_ATOMIC_PREDICATES"

    # Grounded attacks hydrated only with admitted evidence + authority scope
    assert len(v2_m2.grounded_attacks) == 1
    assert v2_m2.grounded_attacks[0]["authority_scope"] == "TECHNIQUE_IDENTITY_ONLY_NOT_INCIDENT_RELEVANCE"

    # M2/M3 base telemetry parity + zero KG leakage into M2
    assert v2_m2.detection_context["required_log_sources"] == v2_m3.detection_context["required_log_sources"]
    assert v2_m2.detection_context["compatible_services"] == v2_m3.detection_context["compatible_services"]
    assert v2_m2.detection_context["category_allowed_fields"] == v2_m3.detection_context["category_allowed_fields"]
    assert len(v2_m2.graph_context) == 0
    assert all(e.candidate_origin != "GRAPH_DISCOVERED" for e in v2_m2.evidence_items)

    # Grounded prompt version works without touching default
    sys_p, user_p = DetectionPromptBuilder.build_prompt(v2_m2, prompt_version=PROMPT_VERSION_GROUNDED_TELEMETRY_V1)
    assert "category_allowed_fields" in sys_p
    assert "SCHEMA_ONLY_NO_ATOMIC_PREDICATES" in user_p


def test_e3_1_real_positive_fixture_passes_c0_validator_compiler_and_pysigma():
    ticket = _make_ticket()
    ev = _make_positive_evidence()
    gr = _run_real_grounding(ticket, [ev], enable_graph_arm=False)
    ctx = enrich_context_for_recovery_v2(
        _ctx_from_records(ticket, [ev], req_ls=["process_creation"], req_fields=["CommandLine"]),
        grounding_result=gr,
    )

    # Propose lowercase alias 'command_line' + missing top-level union -> Recovery V2 repairs cleanly and passes ALL real gates
    spec = DetectionSpecification(
        ticket_id=ticket["ticket_id"],
        evidence_bundle_id="bundle-pos-1",
        title="Encoded PowerShell Execution",
        detection_objective="Detect powershell.exe -EncodedCommand execution",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-pos-1"]),
        required_fields=["command_line"],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_1",
                field="command_line",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-pos-1"],
            ),
            DetectionSelection(
                selection_id="sel_2",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="-EncodedCommand",
                evidence_ids=["ev-pos-1"],
            ),
        ],
        filters=[],
        condition="sel_1 and sel_2",
        rationale="Grounded in Sysmon observation ev-pos-1",
        evidence_ids=[],  # missing union -> T6 fixes
    )

    res = run_recovery_v2_reprocess(ticket=ticket, spec=spec, context=ctx, grounding_result=gr)
    assert res["pre_revision"]["c0_accepted"] is False
    assert res["post_revision"]["c0_accepted"] is True
    assert res["post_revision"]["spec_validator_status"] == "VERIFIED"
    assert res["compiler_invoked"] is True
    assert res["status"] == "VERIFIED_AND_COMPILED"
    assert res["pysigma_validation"]["passed"] is True


def test_e3_2_insufficient_telemetry_fixture():
    ticket = _make_ticket(desc="Suspicious activity reported without telemetry details.")
    ev = {
        "evidence_id": "ev-insuf-1",
        "source": "mitre_attack",
        "evidence_role": "reference_knowledge",
        "evidence_type": "analytic",
        "origin": "FLAT_ONLY",
        "canonical_text": "Adversaries may abuse valid accounts.",
        "raw_value": "Adversaries may abuse valid accounts.",
    }
    gr = _run_real_grounding(ticket, [ev])
    ctx = enrich_context_for_recovery_v2(_ctx_from_records(ticket, [ev]), grounding_result=gr)
    assert ctx.detection_context["grounding_completeness"]["status"] == "INSUFFICIENT_TELEMETRY"

    abstain_spec = DetectionSpecification(
        ticket_id=ticket["ticket_id"],
        evidence_bundle_id="b-insuf",
        title="Abstained Spec",
        detection_objective="Cannot define telemetry rule",
        log_source=DetectionLogSource(category=None, product=None, source_evidence_ids=[]),
        selection_conditions=[],
        condition="selection",
        rationale="Insufficient telemetry",
        limitations=["INSUFFICIENT_TELEMETRY"],
    )
    res = run_recovery_v2_reprocess(ticket=ticket, spec=abstain_spec, context=ctx, grounding_result=gr)
    assert res["status"] == "MODEL_ABSTENTION"
    assert res["compiler_invoked"] is False


def test_e3_3_unsupported_predicate_fixture_stays_rejected():
    ticket = _make_ticket()
    ev = _make_positive_evidence()
    gr = _run_real_grounding(ticket, [ev])
    ctx = enrich_context_for_recovery_v2(
        _ctx_from_records(ticket, [ev], req_ls=["process_creation"], req_fields=["CommandLine"]),
        grounding_result=gr,
    )
    spec = DetectionSpecification(
        ticket_id=ticket["ticket_id"],
        evidence_bundle_id="b-unsup",
        title="Fabricated Value",
        detection_objective="Unsupported value test",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-pos-1"]),
        required_fields=["CommandLine"],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_1",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="mimikatz.exe",
                evidence_ids=["ev-pos-1"],
            )
        ],
        condition="sel_1",
        rationale="Unsupported value",
        evidence_ids=["ev-pos-1"],
    )
    res = run_recovery_v2_reprocess(ticket=ticket, spec=spec, context=ctx, grounding_result=gr)
    assert res["post_revision"]["c0_accepted"] is False
    assert res["compiler_invoked"] is False
    assert res["status"] == "VERIFICATION_REJECTED"


def test_e3_4_invalid_field_category_fixture():
    ticket = _make_ticket()
    ev = _make_positive_evidence()
    gr = _run_real_grounding(ticket, [ev])
    ctx = enrich_context_for_recovery_v2(
        _ctx_from_records(ticket, [ev], req_ls=["process_creation"], req_fields=["CommandLine"]),
        grounding_result=gr,
    )
    spec = DetectionSpecification(
        ticket_id=ticket["ticket_id"],
        evidence_bundle_id="b-inv",
        title="Invalid Field",
        detection_objective="Invalid field test",
        log_source=DetectionLogSource(category="dns_query", product="windows", source_evidence_ids=["ev-pos-1"]),
        required_fields=["CommandLine"],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_1",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-pos-1"],
            )
        ],
        condition="sel_1",
        rationale="Incompatible field for dns_query",
        evidence_ids=["ev-pos-1"],
    )
    res = run_recovery_v2_reprocess(ticket=ticket, spec=spec, context=ctx, grounding_result=gr)
    assert res["compiler_invoked"] is False
    assert res["status"] == "VERIFICATION_REJECTED"


def test_e3_5_unknown_citation_fixture():
    ticket = _make_ticket()
    ev = _make_positive_evidence()
    gr = _run_real_grounding(ticket, [ev])
    ctx = enrich_context_for_recovery_v2(
        _ctx_from_records(ticket, [ev], req_ls=["process_creation"], req_fields=["CommandLine"]),
        grounding_result=gr,
    )
    spec = DetectionSpecification(
        ticket_id=ticket["ticket_id"],
        evidence_bundle_id="b-unk",
        title="Unknown Citation",
        detection_objective="Unknown citation test",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-pos-1"]),
        required_fields=["CommandLine"],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_1",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-pos-1", "ev-does-not-exist"],
            ),
            DetectionSelection(
                selection_id="sel_2",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="-EncodedCommand",
                evidence_ids=["ev-pos-1"],
            ),
        ],
        condition="sel_1 and sel_2",
        rationale="Includes unknown ID",
        evidence_ids=["ev-pos-1", "ev-does-not-exist"],
    )
    res = run_recovery_v2_reprocess(ticket=ticket, spec=spec, context=ctx, grounding_result=gr)
    assert any(r["type"] == "DROP_UNKNOWN_CITATION" for r in res["repairs"])
    assert "ev-does-not-exist" not in res["revised_spec"]["evidence_ids"]
    assert res["post_revision"]["c0_accepted"] is True
    assert res["status"] == "VERIFIED_AND_COMPILED"


def test_e3_6_contradictory_condition_fixture():
    ticket = _make_ticket()
    ev = _make_positive_evidence()
    gr = _run_real_grounding(ticket, [ev])
    ctx = enrich_context_for_recovery_v2(
        _ctx_from_records(ticket, [ev], req_ls=["process_creation"], req_fields=["CommandLine"]),
        grounding_result=gr,
    )
    spec = DetectionSpecification(
        ticket_id=ticket["ticket_id"],
        evidence_bundle_id="b-contra",
        title="Contradictory Condition",
        detection_objective="Contradictory boolean expression",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-pos-1"]),
        required_fields=["CommandLine"],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_1",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-pos-1"],
            )
        ],
        condition="sel_1 and not sel_1",
        rationale="Contradiction",
        evidence_ids=["ev-pos-1"],
    )
    res = run_recovery_v2_reprocess(ticket=ticket, spec=spec, context=ctx, grounding_result=gr)
    assert res["compiler_invoked"] is False
    assert res["status"] == "VERIFICATION_REJECTED"


def test_e3_7_essential_predicate_removal_blocked():
    ticket = _make_ticket()
    ev = _make_positive_evidence()
    gr = _run_real_grounding(ticket, [ev])
    ctx = enrich_context_for_recovery_v2(
        _ctx_from_records(ticket, [ev], req_ls=["process_creation"], req_fields=["CommandLine"]),
        grounding_result=gr,
    )
    spec = DetectionSpecification(
        ticket_id=ticket["ticket_id"],
        evidence_bundle_id="b-ess",
        title="Sole Selection Bad Field",
        detection_objective="Sole selection should not be silently deleted",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-pos-1"]),
        required_fields=["CommandLine"],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_1",
                field="NonExistentField",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-pos-1"],
            )
        ],
        condition="sel_1",
        rationale="Essential sole predicate",
        evidence_ids=["ev-pos-1"],
    )
    res = run_recovery_v2_reprocess(ticket=ticket, spec=spec, context=ctx, grounding_result=gr)
    assert len(res["revised_spec"]["selection_conditions"]) == 1
    assert res["compiler_invoked"] is False
    assert res["status"] == "VERIFICATION_REJECTED"
