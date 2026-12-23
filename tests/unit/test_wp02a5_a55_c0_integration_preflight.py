"""AW09-WP02A.5-A5.5-C0 — Mandatory Integration Preflight & Verification Gate Closure Tests (20 cases)."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any, Dict

from backend.detection_spec.detection_spec_models import (
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
)
from backend.detection_spec.integration_preflight_c0 import (
    INTEGRATION_CONTRACT_VERSION,
    IntegrationPreflightServiceC0,
    build_context_integration_payload,
    normalize_flat_results_canonical,
    require_verified_integration_status,
)
from backend.detection_spec.typed_predicate_grounding import PredicateValidationStatus
from backend.detection_spec.typed_predicate_grounding_r1 import TypedPredicateGroundingServiceR1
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


def _ticket(tid: str = "T-C0-01", title: str = "Process alert", desc: str = "Windows process execution") -> SimpleNamespace:
    return SimpleNamespace(
        ticket_id=tid,
        title=title,
        description=desc,
        observables=[],
        platform="windows",
        telemetry_source=None,
    )


def _fusion_for_text(ticket: SimpleNamespace, text: str, *, ev_id: str = "ev-1", role: str = "observation", extra_records=None, kg_proj: str = "disabled") -> Dict[str, Any]:
    t_sha = hashlib.sha256(ticket.title.encode("utf-8")).hexdigest()
    b_sha = hashlib.sha256(ticket.description.encode("utf-8")).hexdigest()
    recs = [
        {
            "evidence_id": ev_id,
            "source": "cti_realm",
            "source_record_id": f"src-{ev_id}",
            "evidence_role": role,
            "raw_value": text,
            "origin": "FLAT_ONLY",
            "effective_graph_support": False,
        }
    ]
    if extra_records:
        recs.extend(extra_records)
    return {
        "source_ticket_identity": {"ticket_id": ticket.ticket_id},
        "source_text_fingerprints": {"title_sha256": t_sha, "body_sha256": b_sha},
        "kg_projection": kg_proj,
        "selected_records": recs,
    }


def _catalog_from_fusion(fusion_res: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {
        r["evidence_id"]: {
            "evidence_id": r["evidence_id"],
            "source": r["source"],
            "source_record_id": r["source_record_id"],
            "evidence_role": r["evidence_role"],
            "raw_value": r["raw_value"],
        }
        for r in fusion_res["selected_records"]
    }


def test_01_wrong_field_value_binding_rejected():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: Image equals alpha.exe and CommandLine contains beta")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    bad = {
        "logsource": {"category": "process_creation"},
        "selections": [{"selection_id": "sel_0", "field": "CommandLine", "operator": "contains", "value": "alpha.exe", "evidence_ids": ["ev-1"]}],
        "condition": "sel_0",
    }
    res = svc.verify_proposed_detection_spec(t, g, bad)
    assert res["accepted"] is False
    assert res["verified"] is False
    assert res["selection_results"][0]["reason"] == "UNGROUNDED_PROPOSED_PREDICATE_IN_CITED_EVIDENCE"


def test_02_unsupported_operator_substitution_rejected():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: Image equals alpha.exe and CommandLine contains beta")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    bad = {
        "logsource": {"category": "process_creation"},
        "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "contains", "value": "alpha.exe", "evidence_ids": ["ev-1"]}],
        "condition": "sel_0",
    }
    res = svc.verify_proposed_detection_spec(t, g, bad)
    assert res["accepted"] is False
    assert res["verified"] is False


def test_03_empty_or_malformed_value_rejected_or_incomplete():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: Image equals alpha.exe and CommandLine contains beta")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    bad_empty = {
        "logsource": {"category": "process_creation"},
        "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "", "evidence_ids": ["ev-1"]}],
        "condition": "sel_0",
    }
    res = svc.verify_proposed_detection_spec(t, g, bad_empty)
    assert res["accepted"] is False
    assert res["status"] == PredicateValidationStatus.INCOMPLETE_SUPPORT.value

    # Parser: unclosed quote in source text must be marked INCOMPLETE_SUPPORT, not truncated
    fusion_q = _fusion_for_text(t, 'process_creation: Image equals "alpha.exe')
    gq = svc.ground_and_preflight(t, fusion_q, evidence_catalog=_catalog_from_fusion(fusion_q), enable_graph_arm=False)
    assert gq["predicate_validations"][0]["status"] == PredicateValidationStatus.INCOMPLETE_SUPPORT.value


def test_04_invalid_condition_reference_rejected():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: Image equals alpha.exe and CommandLine contains beta")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    bad_cond = {
        "logsource": {"category": "process_creation"},
        "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"]}],
        "condition": "sel_0 and nonexistent",
    }
    res = svc.verify_proposed_detection_spec(t, g, bad_cond)
    assert res["accepted"] is False
    assert res["condition_validation"]["valid"] is False
    assert "nonexistent" in res["condition_validation"]["error"]


def test_05_duplicate_selection_id_rejected():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: Image equals alpha.exe and CommandLine contains beta")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    dup = {
        "logsource": {"category": "process_creation"},
        "selections": [
            {"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"]},
            {"selection_id": "sel_0", "field": "CommandLine", "operator": "contains", "value": "beta", "evidence_ids": ["ev-1"]},
        ],
        "condition": "sel_0",
    }
    res = svc.verify_proposed_detection_spec(t, g, dup)
    assert res["accepted"] is False
    assert any(v["code"] == "DUPLICATE_SELECTION_ID" for v in res["violations"])


def test_06_cross_ticket_grounding_rejected():
    t1 = _ticket("T-1", "Alert 1", "Body 1")
    t2 = _ticket("T-2", "Alert 2", "Body 2")
    fusion1 = _fusion_for_text(t1, "process_creation: Image equals alpha.exe")
    svc = IntegrationPreflightServiceC0()
    g1 = svc.ground_and_preflight(t1, fusion1, evidence_catalog=_catalog_from_fusion(fusion1), enable_graph_arm=False)
    good_for_t1 = {
        "logsource": {"category": "process_creation"},
        "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"]}],
        "condition": "sel_0",
    }
    res = svc.verify_proposed_detection_spec(t2, g1, good_for_t1)
    assert res["accepted"] is False
    assert any(v["code"] == "TICKET_ID_MISMATCH" for v in res["violations"])


def test_07_negated_evidence_cannot_support_positive_predicate():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: do not alert on Image equals svchost.exe")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    pos = {
        "logsource": {"category": "process_creation"},
        "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "svchost.exe", "evidence_ids": ["ev-1"]}],
        "condition": "sel_0",
    }
    res = svc.verify_proposed_detection_spec(t, g, pos)
    assert res["accepted"] is False
    assert res["status"] == PredicateValidationStatus.CONTRADICTED.value


def test_08_reference_guidance_not_automatically_incident_predicate():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: Image equals alpha.exe", role="reference_knowledge")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    prop = {
        "logsource": {"category": "process_creation"},
        "selections": [{"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"]}],
        "condition": "sel_0",
    }
    res = svc.verify_proposed_detection_spec(t, g, prop)
    assert res["accepted"] is False
    assert res["incident_applicable"] is False
    assert res["status"] == PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value


def test_09_unsupported_boolean_expression_safely_abstains():
    t = _ticket()
    svc = IntegrationPreflightServiceC0()
    # OR NOT preserved
    f_or_not = _fusion_for_text(t, "process_creation: Image equals alpha.exe or not CommandLine contains beta")
    g_or_not = svc.ground_and_preflight(t, f_or_not, evidence_catalog=_catalog_from_fusion(f_or_not), enable_graph_arm=False)
    assert "or not" in (g_or_not["predicate_validations"][0]["condition"] or "")

    # Unknown connector XOR must NOT default to AND
    f_xor = _fusion_for_text(t, "process_creation: Image equals alpha.exe xor CommandLine contains beta")
    g_xor = svc.ground_and_preflight(t, f_xor, evidence_catalog=_catalog_from_fusion(f_xor), enable_graph_arm=False)
    pv = g_xor["predicate_validations"][0]
    assert pv["condition"] is None
    assert pv["condition_supported"] is False
    assert pv["status"] == PredicateValidationStatus.INCOMPLETE_SUPPORT.value


def test_10_missing_integration_verification_status_fails_closed():
    assert require_verified_integration_status(None) is False
    assert require_verified_integration_status({}) is False
    assert require_verified_integration_status({"accepted": True, "verified": True}) is False
    assert require_verified_integration_status({"status": None, "accepted": True, "verified": True}) is False
    assert require_verified_integration_status({"status": "UNKNOWN", "accepted": True, "verified": True}) is False
    assert require_verified_integration_status({"status": "SUPPORTED", "accepted": False, "verified": True}) is False
    assert require_verified_integration_status({"status": "SUPPORTED", "accepted": True, "verified": True}) is True


def test_11_actual_producer_output_matches_consumer_contract():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: Image equals alpha.exe and CommandLine contains beta")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    assert g["contract_version"] == INTEGRATION_CONTRACT_VERSION
    bundle = g["pre_generation_grounding_bundle"]
    assert bundle["contract_version"] == INTEGRATION_CONTRACT_VERSION
    assert "verified_predicates" in bundle
    assert "kg_contributions" in bundle

    spec = DetectionSpecification(
        ticket_id=t.ticket_id,
        evidence_bundle_id="eb-1",
        title="Alpha rule",
        detection_objective="Detect alpha",
        log_source=DetectionLogSource(category="process_creation", product="windows", source_evidence_ids=["ev-1"]),
        selection_conditions=[
            DetectionSelection(selection_id="sel_0", field="Image", operator=SelectionOperator.EQUALS, value="alpha.exe", evidence_ids=["ev-1"]),
            DetectionSelection(selection_id="sel_1", field="CommandLine", operator=SelectionOperator.CONTAINS, value="beta", evidence_ids=["ev-1"]),
        ],
        condition="sel_0 and sel_1",
        rationale="Grounded",
        evidence_ids=["ev-1"],
    )
    res = svc.verify_proposed_detection_spec(t, g, spec)
    assert require_verified_integration_status(res) is True
    assert len(res["verified_selections"]) == 2
    ctx_payload = build_context_integration_payload(g)
    assert ctx_payload["contract_version"] == INTEGRATION_CONTRACT_VERSION
    assert ctx_payload["serialized_to_llm"] is False


def _build_kg_fixture(ev_id: str = "ev-kg", include_edge: bool = True, hop_count: int = 1):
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
        node_id=f"evidence:{ev_id}",
        evidence_id=ev_id,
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
    nodes = {seed.node_id: seed, ev.node_id: ev}
    edges = {}
    outgoing = {}
    incoming = {}
    if include_edge:
        edge = KGEdge(
            edge_id="e1",
            source_id=seed.node_id,
            target_id=ev.node_id,
            relation_type=RelationType.DETECTS,
            graph_scope=GraphScope.OPERATIONAL,
            confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
            provenance=EdgeProvenance(
                source_file="t.json",
                source_path="t.json",
                source_collection="mitre_attack",
                source_record_id="sr-1",
                source_record_hash="b" * 64,
                loader_module="test",
            ),
        )
        edges[edge.edge_id] = edge
        outgoing[seed.node_id] = [edge]
        incoming[ev.node_id] = [edge]
    g = RuntimeKnowledgeGraph(
        nodes=nodes,
        edges=edges,
        outgoing=outgoing,
        incoming=incoming,
        evidence_by_id={ev_id: ev},
        stats={"kg_projection": "kg_v2"},
    )
    a52 = {
        "source_ticket_id": "T-C0-01",
        "source_text_fingerprints": {
            "title_sha256": hashlib.sha256(b"Process alert").hexdigest(),
            "body_sha256": hashlib.sha256(b"Windows process execution").hexdigest(),
        },
        "kg_projection": "kg_v2",
        "seed_resolution": {
            "eligible_behavioral_seeds": [seed.node_id],
            "resolved_behavioral_seeds": [seed.node_id],
            "accepted_behavioral_seeds": [seed.node_id],
            "rejected_behavioral_seeds": [],
            "conflicted_abstained_node_ids": [],
        },
        "discovered_evidence_ids": [ev_id],
        "traversed_edges": (
            [{
                "edge_id": "e1",
                "source_id": seed.node_id,
                "target_id": ev.node_id,
                "relation_type": "detects",
                "graph_scope": "operational",
                "traversable": True,
            }]
            if include_edge
            else []
        ),
        "actual_evidence_paths": [
            {
                "evidence_id": ev_id,
                "originating_seed_id": seed.node_id,
                "edge_ids": ["e1"] if hop_count > 0 else [],
                "hop_count": hop_count,
                "traversal_directions": ["FORWARD"] if hop_count > 0 else [],
                "relation_types": ["detects"] if hop_count > 0 else [],
                "terminal_evidence_id": ev_id,
                "source_record_ids": ["sr-1"] if hop_count > 0 else [],
                "source_record_hashes": ["b" * 64] if hop_count > 0 else [],
                "lineage_status": "VERIFIED",
            }
        ],
    }
    return g, a52


def test_12_invalid_traversal_membership_and_zero_hop_get_no_graph_credit():
    t = _ticket()
    g, a52 = _build_kg_fixture("ev-kg", include_edge=True, hop_count=0)
    fusion = _fusion_for_text(t, "Monitor powershell.exe", ev_id="ev-kg", role="reference_knowledge", kg_proj="kg_v2")
    fusion["selected_records"][0]["source"] = "mitre_attack"
    fusion["selected_records"][0]["origin"] = "KG_ONLY"
    fusion["selected_records"][0]["effective_graph_support"] = True
    svc = IntegrationPreflightServiceC0()
    res = svc.ground_and_preflight(t, fusion, a52_r2_result=a52, runtime_graph=g, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=True)
    assert res["kg_contributions"] == []


def test_13_dual_origin_fallback_preserves_only_valid_flat_support():
    t = _ticket()
    g, a52 = _build_kg_fixture("ev-dual", include_edge=False)
    a52["traversed_edges"] = [{"edge_id": "e-missing", "source_id": "technique:T1059.001", "target_id": "evidence:ev-dual", "relation_type": "detected_by", "scope": "global", "traversable": True}]
    fusion = _fusion_for_text(t, "Monitor powershell.exe", ev_id="ev-dual", role="reference_knowledge", kg_proj="kg_v2")
    fusion["selected_records"][0]["source"] = "mitre_attack"
    fusion["selected_records"][0]["origin"] = "DUAL_ORIGIN"
    fusion["selected_records"][0]["effective_graph_support"] = True
    svc = IntegrationPreflightServiceC0()
    res = svc.ground_and_preflight(t, fusion, a52_r2_result=a52, runtime_graph=g, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=True)
    assert res["preflight"]["admitted_count"] == 1
    assert res["pre_generation_grounding_bundle"]["admitted_canonical_records"][0]["verified_graph_support"] is False
    assert res["kg_contributions"] == []


def test_14_15_16_17_canonical_consistency_m2_isolation_equivalence_and_dev_neg_01_reconciliation():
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
    cat = {
        "ev-det-1": {
            "evidence_id": "ev-det-1",
            "source": "mitre_attack",
            "source_record_id": "AN1987",
            "evidence_role": "reference_knowledge",
            "evidence_type": "detection",
            "raw_value": rr.raw_value,
        }
    }
    norm = normalize_flat_results_canonical([rr], evidence_catalog=cat)
    assert norm[0].source == "mitre_attack"
    assert norm[0].evidence_type == "detection"
    assert norm[0].metadata["evidence_role"] == "reference_knowledge"

    idf = SharedIDFReference(corpus_id="test", corpus_sha256="a" * 64, doc_count=10, idf={"analytic": 1.0, "monitor": 1.0, "routine": 1.0})
    f_m2 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=False), idf_reference=idf)
    f_m3 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=True), idf_reference=idf)

    g = RuntimeKnowledgeGraph(
        nodes={
            "evidence:ev-det-1": EvidenceNode(
                node_id="evidence:ev-det-1",
                node_type=NodeType.EVIDENCE,
                name="AN1987",
                evidence_id="ev-det-1",
                source="mitre_attack",
                source_record_id="AN1987",
                evidence_role="reference_knowledge",
                evidence_type="detection",
                raw_value=rr.raw_value,
                normalized_value=rr.raw_value,
                context=rr.raw_value,
            )
        },
        edges={},
        evidence_by_id={},
        stats={"kg_projection": "kg_v2"},
    )
    a52_empty = {
        "source_ticket_id": t.ticket_id,
        "source_text_fingerprints": {"title_sha256": hashlib.sha256(t.title.encode()).hexdigest(), "body_sha256": hashlib.sha256(t.description.encode()).hexdigest()},
        "kg_projection": "kg_v2",
        "discovered_evidence_ids": [],
        "traversed_edges": [],
        "actual_evidence_paths": [],
    }
    m2_f = f_m2.fuse(t, flat_results=norm, a52_r2_result=None, runtime_graph=None, evidence_catalog=cat)
    m3_f = f_m3.fuse(t, flat_results=norm, a52_r2_result=a52_empty, runtime_graph=g, evidence_catalog=cat)
    assert m2_f["selected_evidence_ids"] == m3_f["selected_evidence_ids"] == ["ev-det-1"]

    svc = IntegrationPreflightServiceC0()
    m2_g = svc.ground_and_preflight(t, m2_f, evidence_catalog=cat, enable_graph_arm=False)
    m3_g = svc.ground_and_preflight(t, m3_f, a52_r2_result=a52_empty, runtime_graph=g, evidence_catalog=cat, enable_graph_arm=True)
    assert m2_g["preflight"]["admitted_count"] == m3_g["preflight"]["admitted_count"] == 1
    assert m2_g["kg_contributions"] == m3_g["kg_contributions"] == []


def test_18_valid_source_supported_proposal_remains_eligible():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: Image equals alpha.exe and CommandLine contains beta")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    good = {
        "logsource": {"category": "process_creation"},
        "selections": [
            {"selection_id": "sel_0", "field": "Image", "operator": "equals", "value": "alpha.exe", "evidence_ids": ["ev-1"]},
            {"selection_id": "sel_1", "field": "CommandLine", "operator": "contains", "value": "beta", "evidence_ids": ["ev-1"]},
        ],
        "condition": "sel_0 and sel_1",
    }
    res = svc.verify_proposed_detection_spec(t, g, good)
    assert res["accepted"] is True
    assert res["verified"] is True
    assert res["status"] == PredicateValidationStatus.SUPPORTED.value


def test_19_narrative_only_context_usable_without_fabricated_predicates():
    t = _ticket()
    fusion = _fusion_for_text(t, "Monitor suspicious PowerShell script block execution behavior", role="reference_knowledge")
    svc = IntegrationPreflightServiceC0()
    g = svc.ground_and_preflight(t, fusion, evidence_catalog=_catalog_from_fusion(fusion), enable_graph_arm=False)
    bundle = g["pre_generation_grounding_bundle"]
    assert bundle["eligible_for_llm_proposal"] is True
    assert bundle["incident_verified_predicates_count"] == 0
    assert len(bundle["narrative_support_items"]) == 1


def test_20_determinism_and_lifecycle_honesty():
    t = _ticket()
    fusion = _fusion_for_text(t, "process_creation: Image equals alpha.exe")
    svc = IntegrationPreflightServiceC0()
    cat = _catalog_from_fusion(fusion)
    g1 = svc.ground_and_preflight(t, fusion, evidence_catalog=cat, enable_graph_arm=False)
    g2 = svc.ground_and_preflight(t, fusion, evidence_catalog=cat, enable_graph_arm=False)
    assert g1 == g2
    assert g1["pre_generation_grounding_bundle"]["serialized_to_llm"] is False
    assert g1["pre_generation_grounding_bundle"]["cited_in_output"] is False
    assert g1["pre_generation_grounding_bundle"]["verified_contribution"] is False
