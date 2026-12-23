"""AW09-WP02A.5-A5.4 — Typed Detection Predicate Grounding & KG Contribution Tests (D9)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import pytest

from backend.detection_spec.typed_predicate_grounding import (
    PredicateValidationStatus,
    TypedComponentType,
    TypedPredicateGroundingService,
)
from backend.fusion.complementary_kg_fusion_r2 import (
    ComplementaryFusionConfigR2,
    ComplementaryKGFusionServiceR2,
)
from backend.graph.expansion.graph_expansion_service import GraphExpansionService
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
from backend.tickets.enrichment.behavioral_entity_linker import (
    BehavioralEntityLinker,
    run_behavioral_linking_and_v2_traversal,
)
from backend.tickets.ticket_models import NormalizedObservable, ObservableRole
from tests.unit.test_wp02a5_a52_behavioral_entity_linking import _make_ticket

REPO_ROOT = Path(__file__).resolve().parents[2]


def _fps(title: str, desc: str) -> dict[str, str]:
    return {
        "title_sha256": hashlib.sha256(title.encode("utf-8")).hexdigest(),
        "body_sha256": hashlib.sha256(desc.encode("utf-8")).hexdigest(),
    }


def _fusion_stub(ticket_id: str, title: str, desc: str, selected_records: list[dict], *, kg_proj: str = "disabled") -> dict:
    return {
        "source_ticket_identity": {"ticket_id": ticket_id},
        "source_text_fingerprints": _fps(title, desc),
        "kg_projection": kg_proj,
        "selected_records": selected_records,
        "budget_consumption": {"estimated_evidence_text_tokens": 20},
    }


def _sel_rec(ev_id: str, text: str, *, source: str = "cti_realm", role: str | None = "observation", origin: str = "FLAT_ONLY", effective_graph: bool = False, path_rec: dict | None = None) -> dict:
    return {
        "evidence_id": ev_id,
        "source": source,
        "source_record_id": f"rec-{ev_id}",
        "evidence_role": role,
        "raw_value": text,
        "origin": origin,
        "effective_graph_support": effective_graph,
        "path_record": path_rec,
    }


def test_01_to_05_d1_semantic_false_positive_guards():
    svc = TypedPredicateGroundingService()
    t = _make_ticket("T-D1", "PowerShell", "PowerShell alert")

    # 1. Field mention without field guidance
    f1 = _fusion_stub("T-D1", "PowerShell", "PowerShell alert", [_sel_rec("ev-1", "CommandLine is a label in the documentation.")])
    r1 = svc.ground_typed_detection_support(t, f1, enable_graph_arm=False)
    assert not any(s["component_type"] == "DETECTION_FIELD" for s in r1["typed_support_records"])
    assert any(u["reason"] == "FIELD_MENTION_WITHOUT_DETECTION_GUIDANCE" for u in r1["unsupported_and_abstention_records"])

    # 2. Installed product without logsource guidance
    f2 = _fusion_stub("T-D1", "PowerShell", "PowerShell alert", [_sel_rec("ev-2", "Sysmon is installed on the workstation.")])
    r2 = svc.ground_typed_detection_support(t, f2, enable_graph_arm=False)
    assert not any(s["component_type"] == "TELEMETRY_SOURCE" for s in r2["typed_support_records"])

    # 3. Negated detection guidance
    f3 = _fusion_stub("T-D1", "PowerShell", "PowerShell alert", [_sel_rec("ev-3", "Do not detect this event using CommandLine.")])
    r3 = svc.ground_typed_detection_support(t, f3, enable_graph_arm=False)
    assert any(u["status"] == PredicateValidationStatus.CONTRADICTED.value for u in r3["unsupported_and_abstention_records"])

    # 4. Unknown evidence role blocked in preflight
    f4 = _fusion_stub("T-D1", "PowerShell", "PowerShell alert", [_sel_rec("ev-4", "Detect CommandLine", role="unrecognized_custom_role")])
    r4 = svc.ground_typed_detection_support(t, f4, enable_graph_arm=False)
    assert r4["preflight"]["admitted_count"] == 0
    assert r4["preflight"]["blocked_records"][0]["reason"] == "UNKNOWN_OR_INVALID_EVIDENCE_ROLE"

    # 5. Source claim retains SOURCE_CLAIM epistemic mode (never OBSERVED_INCIDENT)
    f5 = _fusion_stub("T-D1", "PowerShell", "PowerShell alert", [_sel_rec("ev-5", "CommandLine contains -nop in process_creation", role="source_claim")])
    r5 = svc.ground_typed_detection_support(t, f5, enable_graph_arm=False)
    assert all(s["epistemic_mode"] == "SOURCE_CLAIM" for s in r5["typed_support_records"])


def test_06_to_11_schema_compatibility_operators_values_and_conditions():
    svc = TypedPredicateGroundingService()

    # 6. Incompatible telemetry schema (Windows registry_event on Linux)
    t_linux = _make_ticket("T-D3-LIN", "Alert", "Linux alert", norm_meta={"platform": "Linux"})
    f6 = _fusion_stub("T-D3-LIN", "Alert", "Linux alert", [_sel_rec("ev-6", "Monitor TargetObject in registry_event")])
    r6 = svc.ground_typed_detection_support(t_linux, f6, enable_graph_arm=False)
    assert any(s["grounding_status"] == PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value for s in r6["typed_support_records"])

    # 7. Field not supported by logsource (explicit D9 check: ScriptBlockText under sysmon -> INCOMPATIBLE_SCHEMA!)
    t_win = _make_ticket("T-D3-WIN", "PowerShell", "PowerShell alert")
    f7 = _fusion_stub("T-D3-WIN", "PowerShell", "PowerShell alert", [_sel_rec("ev-7", "Monitor EventID 4104 ScriptBlockText in sysmon analytic", role="reference_knowledge")])
    r7 = svc.ground_typed_detection_support(t_win, f7, enable_graph_arm=False)
    sb_recs = [s for s in r7["typed_support_records"] if s["canonical_value"] == "ScriptBlockText"]
    assert sb_recs and sb_recs[0]["grounding_status"] == PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value

    # 8. Unsupported operator: field exists without operator -> no OPERATOR fabricated!
    f8 = _fusion_stub("T-D3-WIN", "PowerShell", "PowerShell alert", [_sel_rec("ev-8", "Inspect CommandLine in process_creation")])
    r8 = svc.ground_typed_detection_support(t_win, f8, enable_graph_arm=False)
    assert not any(s["component_type"] == "OPERATOR" for s in r8["typed_support_records"])

    # 9-10. Unsupported incident value / no inferred IOC from generic reference
    f9 = _fusion_stub("T-D3-WIN", "PowerShell", "PowerShell alert", [_sel_rec("ev-9", "Generic T1059.001 guidance without IOC", role="reference_knowledge")])
    r9 = svc.ground_typed_detection_support(t_win, f9, enable_graph_arm=False)
    assert not any(s["component_type"] == "VALUE" and s["epistemic_mode"] == "OBSERVED_INCIDENT_VALUE" for s in r9["typed_support_records"])

    # 11. Unrelated field mentions do not fabricate a complete conjunction predicate
    assert r8["context_adapter"]["fully_supported_predicates_count"] == 0


def test_12_to_16_consumer_integrity_and_no_kg_arm_isolation():
    svc = TypedPredicateGroundingService()
    t = _make_ticket("T-INT", "PowerShell", "PowerShell alert")

    # 12. Missing provenance
    f12 = _fusion_stub("T-INT", "PowerShell", "PowerShell alert", [_sel_rec("ev-12", "CommandLine in process_creation", source="")])
    r12 = svc.ground_typed_detection_support(t, f12, enable_graph_arm=False)
    assert r12["preflight"]["blocked_records"][0]["reason"] == "MISSING_SOURCE_PROVENANCE"

    # 13. Rejected observable seed bypass blocked
    a52_rej = {
        "source_text_fingerprints": _fps("PowerShell", "PowerShell alert"),
        "kg_projection": "kg_v2_runtime",
        "seed_resolution": {
            "eligible_behavioral_seeds": [],
            "resolved_behavioral_seeds": [],
            "eligible_observable_seeds": [],
            "resolved_observable_seeds": [],
            "rejected_observable_seeds": [{"evidence_node_id": "evidence:ev-bad"}],
        },
        "actual_evidence_paths": [{"evidence_id": "ev-bad", "originating_seed_id": "evidence:ev-bad", "edge_ids": ["e1"]}],
    }
    g = RuntimeKnowledgeGraph(nodes={}, edges={})
    f13 = _fusion_stub("T-INT", "PowerShell", "PowerShell alert", [_sel_rec("ev-bad", "CommandLine in process_creation", origin="KG_ONLY", effective_graph=True)], kg_proj="kg_v2_runtime")
    r13 = svc.ground_typed_detection_support(t, f13, a52_r2_result=a52_rej, runtime_graph=g, enable_graph_arm=True)
    assert r13["preflight"]["admitted_count"] == 0

    # 14. Incompatible graph projection identity
    g_v1 = RuntimeKnowledgeGraph(nodes={}, edges={}, stats={"kg_projection": "kg_v1_runtime"})
    with pytest.raises(ValueError, match="KG_PROJECTION_MISMATCH"):
        svc.preflight_validate(t, _fusion_stub("T-INT", "PowerShell", "PowerShell alert", [], kg_proj="kg_v2_runtime"), a52_r2_result=a52_rej, runtime_graph=g_v1, enable_graph_arm=True)

    # 15. Same evidence ID with contradictory content across catalog
    f15 = _fusion_stub("T-INT", "PowerShell", "PowerShell alert", [_sel_rec("ev-15", "Text A")])
    cat15 = {"ev-15": {"evidence_id": "ev-15", "raw_value": "Text B", "evidence_role": "observation", "source": "cti_realm"}}
    r15 = svc.ground_typed_detection_support(t, f15, evidence_catalog=cat15, enable_graph_arm=False)
    assert r15["preflight"]["blocked_records"][0]["reason"] == "CONTRADICTORY_EVIDENCE_CONTENT"

    # 16. No-KG arm consuming graph-specific info raises ValueError
    f16 = _fusion_stub("T-INT", "PowerShell", "PowerShell alert", [_sel_rec("ev-16", "x", origin="KG_ONLY", effective_graph=True)], kg_proj="kg_v2_runtime")
    with pytest.raises(ValueError, match="NO_KG_ARM_CONTAMINATION"):
        svc.preflight_validate(t, f16, enable_graph_arm=False)


def test_17_to_26_positive_schema_compatible_kg_support_and_lifecycle():
    svc = TypedPredicateGroundingService()

    # 17-18. Genuinely schema-compatible positive fixture (process_creation + CommandLine + contains + -EncodedCommand)
    t = _make_ticket("T-POS", "PowerShell", "Observed execution matching T1059.001.")
    t.observables.append(NormalizedObservable(type="ipv4", raw_value="198.51.100.42", normalized_value="198.51.100.42", extraction_source="submitted"))
    seed = CanonicalEntityNode(
        node_id="entity:attack_technique:T1059.001", canonical_entity_id="attack_technique:T1059.001",
        entity_type="attack_technique", canonical_value="PowerShell", display_name="PowerShell", name="PowerShell",
        aliases=[], source="mitre_attack", resolution_strength="exact", node_type=NodeType.CANONICAL_ENTITY,
    )
    ev = EvidenceNode(
        node_id="evidence:ev-kg-pos", evidence_id="ev-kg-pos", name="Sigma Process Creation Rule",
        source="mitre_attack", source_record_id="AN-POS-01", node_type=NodeType.EVIDENCE,
        evidence_role="reference_knowledge", evidence_type="analytic",
        raw_value="Detect T1059.001 in process_creation where CommandLine contains -EncodedCommand",
        normalized_value="Detect T1059.001 in process_creation where CommandLine contains -EncodedCommand",
        context="Detect T1059.001 in process_creation where CommandLine contains -EncodedCommand",
        provenance={"source_record_id": "AN-POS-01"},
    )
    edge = KGEdge(
        edge_id="edge-pos-1", source_id=seed.node_id, target_id=ev.node_id,
        relation_type=RelationType.DETECTS, graph_scope=GraphScope.OPERATIONAL,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        provenance=EdgeProvenance(source_file="test.json", source_path="tests/test.json", source_collection="mitre_attack", source_record_id="AN-POS-01", source_record_hash="b" * 64, loader_module="test_suite"),
    )
    g = RuntimeKnowledgeGraph(
        nodes={seed.node_id: seed, ev.node_id: ev}, edges={edge.edge_id: edge},
        outgoing={seed.node_id: [edge]}, incoming={ev.node_id: [edge]}, evidence_by_id={"ev-kg-pos": ev},
    )
    gs = GraphExpansionService(g)
    linker = BehavioralEntityLinker(runtime_graph=g, repo_root=REPO_ROOT)
    a52 = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT, linker=linker, graph_service=gs)

    m2_fusion = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=False)).fuse(t, flat_results=[], runtime_graph=g)
    m3_fusion = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=True)).fuse(t, flat_results=[], a52_r2_result=a52, runtime_graph=g)

    m2_ground = svc.ground_typed_detection_support(t, m2_fusion, runtime_graph=g, enable_graph_arm=False)
    m3_ground = svc.ground_typed_detection_support(t, m3_fusion, a52_r2_result=a52, runtime_graph=g, enable_graph_arm=True)

    # 19. Incident observable grounded
    assert any(s["epistemic_mode"] == "OBSERVED_INCIDENT_VALUE" and s["canonical_value"] == "198.51.100.42" for s in m2_ground["typed_support_records"])
    # 22. Graph-derived additional typed support
    assert m3_ground["context_adapter"]["fully_supported_predicates_count"] == 1
    assert m3_ground["kg_contributions"] and m3_ground["kg_contributions"][0]["genuinely_additional"] is True
    # 25-26. Determinism & lifecycle honesty
    m3_ground_2 = svc.ground_typed_detection_support(t, m3_fusion, a52_r2_result=a52, runtime_graph=g, enable_graph_arm=True)
    assert m3_ground == m3_ground_2
    assert m3_ground["context_adapter"]["actual_serialized_context_tokens"] is None
    assert m3_ground["context_adapter"]["serialized_to_llm"] is False
    assert m3_ground["context_adapter"]["cited_in_output"] is False
    assert m3_ground["context_adapter"]["verified_contribution"] is False
