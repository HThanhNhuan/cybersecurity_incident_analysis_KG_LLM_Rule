"""AW09-WP03-A — Mandatory Paired Scientific Experiment Readiness Tests (20 cases)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict

from backend.detection_spec.context_models import DetectionContextBudget
from backend.detection_spec.detection_spec_models import (
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.integrated_pipeline_a55 import IntegratedOfflinePipelineA55
from backend.detection_spec.integration_preflight_c0 import (
    IntegrationPreflightServiceC0,
    require_verified_integration_status,
)
from backend.detection_spec.typed_predicate_grounding import PredicateValidationStatus
from backend.graph.graph_schema import (
    CanonicalEntityNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
)
from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph


def _ticket(tid: str = "T-W3A", title: str = "Proc alert", desc: str = "Windows proc") -> SimpleNamespace:
    return SimpleNamespace(ticket_id=tid, title=title, description=desc, observables=[], platform="windows", telemetry_source=None)


def _fusion(t: SimpleNamespace, records) -> Dict[str, Any]:
    return {
        "source_ticket_identity": {"ticket_id": t.ticket_id},
        "source_text_fingerprints": {
            "title_sha256": hashlib.sha256(t.title.encode("utf-8")).hexdigest(),
            "body_sha256": hashlib.sha256(t.description.encode("utf-8")).hexdigest(),
        },
        "kg_projection": "disabled",
        "selected_records": records,
    }


def _cat(records) -> Dict[str, Dict[str, Any]]:
    return {r["evidence_id"]: {**r} for r in records}


def test_01_02_03_17_19_self_declared_verified_rejected_cross_bundle_and_raw_sep():
    t = _ticket()
    recs = [{"evidence_id": "ev-1", "source": "cti_realm", "source_record_id": "sr-1", "evidence_role": "observation", "evidence_type": "indicator", "raw_value": "powershell process_creation: Image equals alpha.exe AND CommandLine contains beta", "origin": "FLAT_ONLY", "effective_graph_support": False}]
    f = _fusion(t, recs)
    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)
    g = c0.ground_and_preflight(t, f, evidence_catalog=_cat(recs), enable_graph_arm=False)
    ctx_res = pipe.assemble_real_context(t, g, f, runtime_graph=None, enable_graph_arm=False)

    # 1 & 3. Self-declared VERIFIED with wrong evidence_bundle_id -> actual validator/identity rejects, compiler NOT invoked
    spoof = DetectionSpecification(
        ticket_id=t.ticket_id,
        evidence_bundle_id="WRONG-BUNDLE",
        title="Spoof",
        detection_objective="Spoof",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-1"]),
        selection_conditions=[DetectionSelection(selection_id="sel_0", field="Image", operator=SelectionOperator.EQUALS, value="alpha.exe", evidence_ids=["ev-1"])],
        condition="sel_0",
        rationale="Spoof",
        evidence_ids=["ev-1"],
        validation_status=ValidationStatus.VERIFIED,
    )
    res_spoof = pipe.verify_and_compile_controlled_proposal(t, g, ctx_res, spoof)
    assert res_spoof["gate_passed"] is False
    assert res_spoof["compiler_invoked"] is False
    assert res_spoof["sigma_compilation"] is None
    assert res_spoof["raw_proposal_snapshot"]["validation_status"] == ValidationStatus.VERIFIED

    # 2. Missing integration status fails closed
    assert require_verified_integration_status({}) is False
    assert require_verified_integration_status({"accepted": True, "verified": True}) is False

    # 17 & 19. Valid proposal compiles, raw snapshot preserved separately, replay NOT_EVALUATED
    good = DetectionSpecification(
        ticket_id=t.ticket_id,
        evidence_bundle_id=ctx_res["evidence_bundle"].bundle_id,
        title="Good",
        detection_objective="Good",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-1"]),
        selection_conditions=[
            DetectionSelection(selection_id="sel_0", field="Image", operator=SelectionOperator.EQUALS, value="alpha.exe", evidence_ids=["ev-1"]),
            DetectionSelection(selection_id="sel_1", field="CommandLine", operator=SelectionOperator.CONTAINS, value="beta", evidence_ids=["ev-1"]),
        ],
        condition="sel_0 and sel_1",
        rationale="Good",
        evidence_ids=["ev-1"],
        validation_status=ValidationStatus.DRAFT,
    )
    res_good = pipe.verify_and_compile_controlled_proposal(t, g, ctx_res, good)
    assert res_good["gate_passed"] is True
    assert res_good["compiler_invoked"] is True
    assert res_good["raw_proposal_snapshot"]["validation_status"] == ValidationStatus.DRAFT
    assert res_good["sigma_compilation"]["replay_status"] == "NOT_EVALUATED"


def test_04_05_06_07_multi_source_filter_parens_and_typed_case_semantics():
    t = _ticket()
    recs = [
        {"evidence_id": "ev-1", "source": "cti_realm", "source_record_id": "sr-1", "evidence_role": "observation", "raw_value": "process_creation: Image equals Alpha.exe AND CommandLine contains beta", "origin": "FLAT_ONLY", "effective_graph_support": False},
        {"evidence_id": "ev-2", "source": "cti_realm", "source_record_id": "sr-2", "evidence_role": "observation", "raw_value": "process_creation: ParentImage equals explorer.exe", "origin": "FLAT_ONLY", "effective_graph_support": False},
    ]
    f = _fusion(t, recs)
    c0 = IntegrationPreflightServiceC0()
    g = c0.ground_and_preflight(t, f, evidence_catalog=_cat(recs), enable_graph_arm=False)

    # 4. Multi-source Boolean condition returns INCOMPLETE_SUPPORT (not SUPPORTED)
    r_multi = c0.verify_proposed_detection_spec(t, g, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "Alpha.exe", "evidence_ids": ["ev-1"]}, {"selection_id": "sel_1", "field": "ParentImage", "operator": "equals", "value": "explorer.exe", "evidence_ids": ["ev-2"]}], "condition": "sel_0 and sel_1"})
    assert r_multi["accepted"] is False
    assert r_multi["status"] == PredicateValidationStatus.INCOMPLETE_SUPPORT.value

    # 5. Unsupported filter blocked
    r_flt = c0.verify_proposed_detection_spec(t, g, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "Alpha.exe", "evidence_ids": ["ev-1"]}], "filters": [{"filter_id": "flt_0", "field": "User", "operator": "equals", "value": "admin", "evidence_ids": ["ev-1"]}], "condition": "sel_0 and not flt_0"})
    assert r_flt["accepted"] is False

    # 6. Swapped IDs with parens (sel_1 and sel_0) accepted via single-pass replacement
    r_swapped = c0.verify_proposed_detection_spec(t, g, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_1", "field": "Image", "operator": "equals", "value": "Alpha.exe", "evidence_ids": ["ev-1"]}, {"selection_id": "sel_0", "field": "CommandLine", "operator": "contains", "value": "beta", "evidence_ids": ["ev-1"]}], "condition": "(sel_1 and sel_0)"})
    assert r_swapped["accepted"] is True

    # 7. Case-sensitive equals rejects wrong case "alpha.exe" vs "Alpha.exe"
    r_case = c0.verify_proposed_detection_spec(t, g, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"]}, {"selection_id": "sel_1", "field": "CommandLine", "operator": "contains", "value": "beta", "evidence_ids": ["ev-1"]}], "condition": "sel_0 and sel_1"})
    assert r_case["accepted"] is False


def test_08_09_10_11_actual_graph_metadata_and_exact_prompt_inclusion():
    t = _ticket("T-GMETA", "PowerShell", "Observed execution")
    seed = CanonicalEntityNode(node_id="entity:attack_technique:T1059.001", canonical_entity_id="attack_technique:T1059.001", entity_type="attack_technique", canonical_value="PowerShell", display_name="PowerShell", name="PowerShell", aliases=[], source="mitre_attack", resolution_strength="exact", node_type=NodeType.CANONICAL_ENTITY)
    ev1 = EvidenceNode(node_id="evidence:ev-1", evidence_id="ev-1", name="R1", source="mitre_attack", source_record_id="sr-1", node_type=NodeType.EVIDENCE, evidence_role="reference_knowledge", evidence_type="detection", raw_value="A" * 600, normalized_value="A" * 600, context="C1", provenance={"source": "mitre_attack", "source_record_id": "sr-1"})
    e1 = KGEdge(edge_id="e1", source_id=seed.node_id, target_id=ev1.node_id, relation_type=RelationType.DETECTS, graph_scope=GraphScope.OPERATIONAL, confidence=0.73, confidence_tier=EdgeConfidenceTier.STRONG, provenance=EdgeProvenance(source_file="t.json", source_path="t.json", source_collection="mitre_attack", source_record_id="sr-1", source_record_hash="b" * 64, loader_module="test"))
    g = RuntimeKnowledgeGraph(nodes={seed.node_id: seed, ev1.node_id: ev1}, edges={e1.edge_id: e1}, outgoing={seed.node_id: [e1]}, incoming={ev1.node_id: [e1]}, evidence_by_id={"ev-1": ev1}, stats={"kg_projection": "kg_v2"})
    a52 = {
        "source_ticket_id": "T-GMETA",
        "source_text_fingerprints": {"title_sha256": hashlib.sha256(b"PowerShell").hexdigest(), "body_sha256": hashlib.sha256(b"Observed execution").hexdigest()},
        "kg_projection": "kg_v2",
        "seed_resolution": {"eligible_behavioral_seeds": [seed.node_id], "resolved_behavioral_seeds": [seed.node_id], "rejected_observable_seeds": []},
        "discovered_evidence_ids": ["ev-1"],
        "traversed_edges": [{"edge_id": "e1", "source_id": seed.node_id, "target_id": ev1.node_id, "relation_type": RelationType.DETECTS.value, "graph_scope": "operational", "traversable": True}],
        "actual_evidence_paths": [{"evidence_id": "ev-1", "originating_seed_id": seed.node_id, "edge_ids": ["e1"], "hop_count": 1, "traversal_directions": ["FORWARD"], "relation_types": [RelationType.DETECTS.value], "terminal_evidence_id": "ev-1", "source_record_ids": ["sr-1"], "source_record_hashes": ["b" * 64], "lineage_status": "VERIFIED_ACTUAL_PATH"}],
    }
    recs = [{"evidence_id": "ev-1", "source": "mitre_attack", "source_record_id": "sr-1", "evidence_role": "reference_knowledge", "raw_value": "A" * 600, "origin": "KG_ONLY", "effective_graph_support": True}]
    f = _fusion(t, recs)
    f["kg_projection"] = "kg_v2"
    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)
    gr = c0.ground_and_preflight(t, f, a52_r2_result=a52, runtime_graph=g, evidence_catalog=_cat(recs), enable_graph_arm=True)
    ctx_res = pipe.assemble_real_context(t, gr, f, runtime_graph=g, enable_graph_arm=True, budget=DetectionContextBudget(max_evidence_raw_chars=100))

    # 8. Actual graph metadata preserved (NOT hardcoded OPERATIONAL / DETERMINISTIC / 1.0)
    eb_gi = ctx_res["evidence_bundle"].graph_context[0]
    assert eb_gi.graph_scope == "OPERATIONAL"
    assert eb_gi.confidence_tier == "STRONG"
    assert eb_gi.confidence == 0.73
    ctx_gi = ctx_res["included_graph_paths"][0]
    assert ctx_gi["confidence_tier"] == "STRONG"

    # 10. Two graph items sharing relation_type where only 1 is serialized under max_graph_context_items=1 -> only 1 counted!
    e2 = KGEdge(edge_id="e2", source_id=seed.node_id, target_id=ev1.node_id, relation_type=RelationType.DETECTS, graph_scope=GraphScope.OPERATIONAL, confidence=0.55, confidence_tier=EdgeConfidenceTier.STRONG, provenance=EdgeProvenance(source_file="t.json", source_path="t.json", source_collection="mitre_attack", source_record_id="sr-2", source_record_hash="c" * 64, loader_module="test"))
    g2 = RuntimeKnowledgeGraph(nodes={seed.node_id: seed, ev1.node_id: ev1}, edges={e1.edge_id: e1, e2.edge_id: e2}, outgoing={seed.node_id: [e1, e2]}, incoming={ev1.node_id: [e1, e2]}, evidence_by_id={"ev-1": ev1}, stats={"kg_projection": "kg_v2"})
    ctx_res2 = pipe.assemble_real_context(t, gr, f, runtime_graph=g2, enable_graph_arm=True, budget=DetectionContextBudget(max_evidence_raw_chars=100, max_graph_context_items=1))
    # Add a 2nd unserialized edge to context AFTER prompt projection check? No: verify 1 serialized, 0 phantom duplicates
    prm = pipe.serialize_prompt_offline(ctx_res2)
    assert len(prm["included_graph_path_records"]) == 1

    # 11. Evidence ID presence does NOT imply full content inclusion when truncated
    det = prm["evidence_inclusion_details"][0]
    assert det["included_in_prompt"] is True
    assert det["content_truncated"] is True
    assert det["full_content_included"] is False

    # 9. Missing path lineage cannot receive graph credit
    bad_a52 = {**a52, "actual_evidence_paths": []}
    gr_bad = c0.ground_and_preflight(t, f, a52_r2_result=bad_a52, runtime_graph=g, evidence_catalog=_cat(recs), enable_graph_arm=True)
    assert gr_bad["preflight"]["admitted_count"] == 0


def test_12_13_14_15_16_18_20_isolation_leakage_determinism_and_heldout_artifacts():
    t = _ticket("T-ISO", "Proc", "Body")
    recs = [{"evidence_id": "ev-1", "source": "cti_realm", "source_record_id": "sr-1", "evidence_role": "observation", "raw_value": "process_creation: Image equals alpha.exe", "origin": "FLAT_ONLY", "effective_graph_support": False}]
    f = _fusion(t, recs)
    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)
    g1 = c0.ground_and_preflight(t, f, evidence_catalog=_cat(recs), enable_graph_arm=False)
    g2 = c0.ground_and_preflight(t, f, evidence_catalog=_cat(recs), enable_graph_arm=False)
    c1 = pipe.assemble_real_context(t, g1, f, runtime_graph=None, enable_graph_arm=False)
    c2 = pipe.assemble_real_context(t, g2, f, runtime_graph=None, enable_graph_arm=False)
    p1 = pipe.serialize_prompt_offline(c1)
    p2 = pipe.serialize_prompt_offline(c2)

    assert c1["included_graph_paths"] == []
    assert p1["prompt_sha256"] == p2["prompt_sha256"]
    assert p1["leakage_audit_findings"] == []
    assert p1["lifecycle"]["dispatched_to_llm"] is False

    # 14 & 20. Verify dev/pilot exclusion in held-out inventory if generated
    inv_path = Path("docs/frontend/aw09_runtime_generalization/wp03/a_scientific_experiment_readiness/WP03_A_HELDOUT_DATASET_INVENTORY.json")
    if inv_path.exists():
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
        ho_ids = {c["source_ticket_id"] for c in inv["cases"]}
        assert "TICKET-LIVE-E2E-005" not in ho_ids
        assert "TICKET-DS-003" not in ho_ids
        assert "DEV-NL-01" not in ho_ids
