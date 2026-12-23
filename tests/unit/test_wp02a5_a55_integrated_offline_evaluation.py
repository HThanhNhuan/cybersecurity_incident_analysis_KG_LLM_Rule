"""AW09-WP02A.5-A5.5-C1–C7 — Integrated Offline Pipeline & Residual Correctness Tests."""

from __future__ import annotations

import hashlib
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
from backend.detection_spec.integrated_pipeline_a55 import (
    INTEGRATED_PIPELINE_VERSION,
    IntegratedOfflinePipelineA55,
)
from backend.detection_spec.integration_preflight_c0 import (
    IntegrationPreflightServiceC0,
    normalize_flat_results_canonical,
)
from backend.detection_spec.typed_predicate_grounding import PredicateValidationStatus
from backend.fusion.complementary_kg_fusion_r2 import (
    ComplementaryFusionConfigR2,
    ComplementaryKGFusionServiceR2,
    SharedIDFReference,
)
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
from backend.models.retrieval_result import RetrievalResult


def _ticket(tid: str = "T-A55-1", title: str = "Process alert", desc: str = "Windows process execution") -> SimpleNamespace:
    return SimpleNamespace(
        ticket_id=tid,
        title=title,
        description=desc,
        observables=[],
        platform="windows",
        telemetry_source=None,
    )


def _fusion(t: SimpleNamespace, text: str, *, ev_id: str = "ev-1", role: str = "observation") -> Dict[str, Any]:
    return {
        "source_ticket_identity": {"ticket_id": t.ticket_id},
        "source_text_fingerprints": {
            "title_sha256": hashlib.sha256(t.title.encode("utf-8")).hexdigest(),
            "body_sha256": hashlib.sha256(t.description.encode("utf-8")).hexdigest(),
        },
        "kg_projection": "disabled",
        "selected_records": [{
            "evidence_id": ev_id,
            "source": "cti_realm",
            "source_record_id": f"src-{ev_id}",
            "evidence_role": role,
            "raw_value": text,
            "origin": "FLAT_ONLY",
            "effective_graph_support": False,
        }],
    }


def _cat(f: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {r["evidence_id"]: {**r} for r in f["selected_records"]}


def test_c1_four_residual_counterexamples_rejected_and_equivalent_accepted():
    t = _ticket()
    f = _fusion(t, "process_creation: Image equals alpha.exe AND CommandLine contains beta")
    c0 = IntegrationPreflightServiceC0()
    g = c0.ground_and_preflight(t, f, evidence_catalog=_cat(f), enable_graph_arm=False)
    sels = [
        {"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"]},
        {"selection_id": "sel_1", "field": "CommandLine", "operator": "contains", "value": "beta", "evidence_ids": ["ev-1"]},
    ]
    # 1. Replace AND with OR
    r1 = c0.verify_proposed_detection_spec(t, g, {"logsource": {"category": "process_creation"}, "selections": sels, "condition": "sel_0 or sel_1"})
    assert r1["accepted"] is False
    assert any(v["code"] == "CONDITION_SEMANTIC_MISMATCH" for v in r1["violations"])

    # 2. Negate source-positive selection
    r2 = c0.verify_proposed_detection_spec(t, g, {"logsource": {"category": "process_creation"}, "selections": sels, "condition": "not sel_0 and sel_1"})
    assert r2["accepted"] is False

    # 3. Unsupported filter referenced by condition
    r3 = c0.verify_proposed_detection_spec(t, g, {"logsource": {"category": "process_creation"}, "selections": sels, "filters": [{"filter_id": "flt_0", "field": "User", "operator": "equals", "value": "admin", "evidence_ids": ["ev-1"]}], "condition": "sel_0 and sel_1 and not flt_0"})
    assert r3["accepted"] is False
    assert any(v["code"] == "UNSUPPORTED_FILTER" for v in r3["violations"])

    # 4. Change supporting schema process_creation -> sysmon without established mapping
    r4 = c0.verify_proposed_detection_spec(t, g, {"logsource": {"service": "sysmon"}, "selections": sels, "condition": "sel_0 and sel_1"})
    assert r4["accepted"] is False
    assert r4["status"] == PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value

    # 5. Valid logically equivalent reordered condition accepted
    r5 = c0.verify_proposed_detection_spec(t, g, {"logsource": {"category": "process_creation"}, "selections": sels, "condition": "(sel_1 and sel_0)"})
    assert r5["accepted"] is True
    assert r5["status"] == PredicateValidationStatus.SUPPORTED.value


def test_c1_typed_escaping_parentheses_and_incomplete_source_condition():
    t = _ticket()
    c0 = IntegrationPreflightServiceC0()
    # Escaped quote preserved without truncation
    f_esc = _fusion(t, r'process_creation: CommandLine contains "alpha \"beta\""')
    g_esc = c0.ground_and_preflight(t, f_esc, evidence_catalog=_cat(f_esc), enable_graph_arm=False)
    ap = g_esc["predicate_validations"][0]["atomic_predicates"][0]
    assert ap["value"] == 'alpha "beta"'

    # Incomplete source condition cannot establish whole-rule correctness
    f_inc = _fusion(t, "process_creation: Image equals alpha.exe xor CommandLine contains beta")
    g_inc = c0.ground_and_preflight(t, f_inc, evidence_catalog=_cat(f_inc), enable_graph_arm=False)
    r_inc = c0.verify_proposed_detection_spec(t, g_inc, {"logsource": {"category": "process_creation"}, "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"]}], "condition": "sel_0"})
    assert r_inc["accepted"] is False
    assert r_inc["status"] == PredicateValidationStatus.INCOMPLETE_SUPPORT.value


def test_c1_lineage_membership_and_source_ticket_id():
    t = _ticket("T-LIN", "PowerShell", "Observed execution")
    seed = CanonicalEntityNode(
        node_id="entity:attack_technique:T1059.001",
        canonical_entity_id="attack_technique:T1059.001",
        entity_type="attack_technique",
        canonical_value="PowerShell",
        display_name="PowerShell",
        name="PowerShell",
        aliases=[],
        source="mitre_attack",
        resolution_strength="exact",
        node_type=NodeType.CANONICAL_ENTITY,
    )
    ev = EvidenceNode(
        node_id="evidence:ev-kg",
        evidence_id="ev-kg",
        name="Ref",
        source="mitre_attack",
        source_record_id="sr-1",
        node_type=NodeType.EVIDENCE,
        evidence_role="reference_knowledge",
        evidence_type="detection",
        raw_value="Monitor powershell.exe",
        normalized_value="Monitor powershell.exe",
        context="Monitor powershell.exe",
        provenance={"source": "mitre_attack", "source_record_id": "sr-1"},
    )
    edge = KGEdge(
        edge_id="e1",
        source_id=seed.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.DETECTS,
        graph_scope=GraphScope.OPERATIONAL,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        provenance=EdgeProvenance(source_file="t.json", source_path="t.json", source_collection="mitre_attack", source_record_id="sr-1", source_record_hash="b" * 64, loader_module="test"),
    )
    g = RuntimeKnowledgeGraph(nodes={seed.node_id: seed, ev.node_id: ev}, edges={edge.edge_id: edge}, outgoing={seed.node_id: [edge]}, incoming={ev.node_id: [edge]}, evidence_by_id={"ev-kg": ev}, stats={"kg_projection": "kg_v2"})
    a52 = {
        "source_ticket_id": "T-LIN",
        "source_text_fingerprints": {"title_sha256": hashlib.sha256(b"PowerShell").hexdigest(), "body_sha256": hashlib.sha256(b"Observed execution").hexdigest()},
        "kg_projection": "kg_v2",
        "seed_resolution": {"eligible_behavioral_seeds": [seed.node_id], "resolved_behavioral_seeds": [seed.node_id], "rejected_observable_seeds": []},
        "discovered_evidence_ids": ["ev-kg"],
        "traversed_edges": [{"edge_id": "e1", "source_id": seed.node_id, "target_id": ev.node_id, "relation_type": RelationType.DETECTS.value, "graph_scope": "operational", "traversable": True}],
        "actual_evidence_paths": [{"evidence_id": "ev-kg", "originating_seed_id": seed.node_id, "edge_ids": ["e1"], "hop_count": 1, "traversal_directions": ["FORWARD"], "relation_types": [RelationType.DETECTS.value], "terminal_evidence_id": "ev-kg", "source_record_ids": ["sr-1"], "source_record_hashes": ["b" * 64], "lineage_status": "VERIFIED_ACTUAL_PATH"}],
    }
    f_kg = _fusion(t, "Monitor powershell.exe", ev_id="ev-kg", role="reference_knowledge")
    f_kg["kg_projection"] = "kg_v2"
    f_kg["selected_records"][0]["source"] = "mitre_attack"
    f_kg["selected_records"][0]["source_record_id"] = "sr-1"
    f_kg["selected_records"][0]["origin"] = "KG_ONLY"
    f_kg["selected_records"][0]["effective_graph_support"] = True

    c0 = IntegrationPreflightServiceC0()
    # Valid lineage passes
    ok = c0.ground_and_preflight(t, f_kg, a52_r2_result=a52, runtime_graph=g, evidence_catalog=_cat(f_kg), enable_graph_arm=True)
    assert ok["preflight"]["admitted_count"] == 1
    assert len(ok["kg_contributions"]) == 1

    # Invalid lineage_status blocked
    bad_ls = {**a52, "actual_evidence_paths": [{**a52["actual_evidence_paths"][0], "lineage_status": "REJECTED"}]}
    blk = c0.ground_and_preflight(t, f_kg, a52_r2_result=bad_ls, runtime_graph=g, evidence_catalog=_cat(f_kg), enable_graph_arm=True)
    assert blk["preflight"]["admitted_count"] == 0


def test_c2_c3_c4_c5_real_context_prompt_verification_and_sigma_compilation():
    t = _ticket("T-E2E", "Process alert", "Windows process execution")
    f = _fusion(t, "process_creation: Image equals alpha.exe AND CommandLine contains beta", role="observation")
    f["selected_records"][0]["evidence_type"] = "indicator"
    # Also test 'derived' canonical role normalization in EvidenceBundle
    f["selected_records"].append({
        "evidence_id": "ev-der",
        "source": "cti_realm",
        "source_record_id": "sr-der",
        "evidence_role": "derived",
        "raw_value": "Derived process behavior",
        "origin": "FLAT_ONLY",
        "effective_graph_support": False,
    })
    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)
    g = c0.ground_and_preflight(t, f, evidence_catalog=_cat(f), enable_graph_arm=False)

    # C2: Real DetectionContextAssembler + budget enforcement
    ctx_res = pipe.assemble_real_context(t, g, f, runtime_graph=None, enable_graph_arm=False)
    assert ctx_res["pipeline_version"] == INTEGRATED_PIPELINE_VERSION
    assert set(ctx_res["included_evidence_ids"]) == {"ev-1", "ev-der"}

    # Budget enforcement test (max_evidence_items=1)
    ctx_b = pipe.assemble_real_context(t, g, f, runtime_graph=None, enable_graph_arm=False, budget=DetectionContextBudget(max_evidence_items=1))
    assert len(ctx_b["included_evidence_ids"]) == 1

    # C3: Real offline prompt serialization + no leakage + lifecycle honesty + deterministic rerun
    p1 = pipe.serialize_prompt_offline(ctx_res)
    p2 = pipe.serialize_prompt_offline(ctx_res)
    assert p1["prompt_sha256"] == p2["prompt_sha256"]
    assert p1["leakage_audit_findings"] == []
    assert p1["lifecycle"]["dispatched_to_llm"] is False
    assert p1["lifecycle"]["cited_in_generated_output"] is False
    assert p1["lifecycle"]["verified_rule_contribution"] is False
    assert "ev-1" in p1["included_evidence_ids"]

    # C4 + C5: Controlled synthetic DetectionSpecification -> Verify + Compile + Schema + pySigma + Replay NOT_EVALUATED
    spec = DetectionSpecification(
        ticket_id=t.ticket_id,
        evidence_bundle_id=ctx_res["evidence_bundle"].bundle_id,
        title="Controlled Alpha Beta Rule",
        detection_objective="Detect alpha.exe with beta",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-1"]),
        selection_conditions=[
            DetectionSelection(selection_id="sel_0", field="Image", operator=SelectionOperator.EQUALS, value="alpha.exe", evidence_ids=["ev-1"]),
            DetectionSelection(selection_id="sel_1", field="CommandLine", operator=SelectionOperator.CONTAINS, value="beta", evidence_ids=["ev-1"]),
        ],
        condition="sel_0 and sel_1",
        rationale="Grounded in ev-1.",
        evidence_ids=["ev-1"],
        validation_status=ValidationStatus.VERIFIED,
    )
    res = pipe.verify_and_compile_controlled_proposal(t, g, ctx_res, spec)
    assert res["c0_verification"]["accepted"] is True
    assert res["sigma_compilation"]["compilation_status"].lower() in ("compiled", "success", "compiled_with_warnings")
    assert res["sigma_compilation"]["yaml_content"]
    assert res["sigma_compilation"]["replay_status"] == "NOT_EVALUATED"


def test_c6_negative_control_equivalence_and_m2_isolation():
    t = _ticket("DEV-NEG-01", "Routine admin", "Standard administrative powershell check")
    rr = RetrievalResult(
        evidence_id="ev-det-1",
        source="EvidenceSource.MITRE_ATTACK",
        evidence_type="EvidenceType.DETECTION",
        raw_value="Analytic AN1987 Monitor routine administrative script execution for false positives",
        normalized_value="Analytic AN1987 Monitor routine administrative script execution for false positives",
        raw_score=0.5,
        fused_score=0.5,
        retrieval_method="bm25",
        metadata={},
    )
    cat = {"ev-det-1": {"evidence_id": "ev-det-1", "source": "mitre_attack", "source_record_id": "AN1987", "evidence_role": "reference_knowledge", "evidence_type": "detection", "raw_value": rr.raw_value}}
    norm = normalize_flat_results_canonical([rr], evidence_catalog=cat)
    idf = SharedIDFReference(corpus_id="test", corpus_sha256="a" * 64, doc_count=10, idf={"analytic": 1.0, "monitor": 1.0, "routine": 1.0})
    f_m2 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=False), idf_reference=idf)
    f_m3 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=True), idf_reference=idf)
    g = RuntimeKnowledgeGraph(nodes={"evidence:ev-det-1": EvidenceNode(node_id="evidence:ev-det-1", node_type=NodeType.EVIDENCE, name="AN1987", evidence_id="ev-det-1", source="mitre_attack", source_record_id="AN1987", evidence_role="reference_knowledge", evidence_type="detection", raw_value=rr.raw_value, normalized_value=rr.raw_value, context=rr.raw_value)}, edges={}, evidence_by_id={}, stats={"kg_projection": "kg_v2"})
    a52_empty = {"source_ticket_id": t.ticket_id, "source_text_fingerprints": {"title_sha256": hashlib.sha256(t.title.encode()).hexdigest(), "body_sha256": hashlib.sha256(t.description.encode()).hexdigest()}, "kg_projection": "kg_v2", "discovered_evidence_ids": [], "traversed_edges": [], "actual_evidence_paths": []}

    m2_f = f_m2.fuse(t, flat_results=norm, a52_r2_result=None, runtime_graph=None, evidence_catalog=cat)
    m3_f = f_m3.fuse(t, flat_results=norm, a52_r2_result=a52_empty, runtime_graph=g, evidence_catalog=cat)
    c0 = IntegrationPreflightServiceC0()
    pipe = IntegratedOfflinePipelineA55(c0_service=c0)
    m2_g = c0.ground_and_preflight(t, m2_f, evidence_catalog=cat, enable_graph_arm=False)
    m3_g = c0.ground_and_preflight(t, m3_f, a52_r2_result=a52_empty, runtime_graph=g, evidence_catalog=cat, enable_graph_arm=True)
    m2_ctx = pipe.assemble_real_context(t, m2_g, m2_f, runtime_graph=None, enable_graph_arm=False)
    m3_ctx = pipe.assemble_real_context(t, m3_g, m3_f, runtime_graph=g, enable_graph_arm=True)
    m2_prm = pipe.serialize_prompt_offline(m2_ctx)
    m3_prm = pipe.serialize_prompt_offline(m3_ctx)
    assert m2_ctx["context_sha256"] == m3_ctx["context_sha256"]
    assert m2_prm["prompt_sha256"] == m3_prm["prompt_sha256"]
