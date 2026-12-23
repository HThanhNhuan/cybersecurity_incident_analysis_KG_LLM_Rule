"""AW09-WP02A.5-A5.4-R1 — Final Grounding Correctness & LLM Reasoning Boundary Tests."""

from __future__ import annotations

import hashlib
from pathlib import Path
import pytest

from backend.detection_spec.typed_predicate_grounding import PredicateValidationStatus
from backend.detection_spec.typed_predicate_grounding_r1 import TypedPredicateGroundingServiceR1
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
    }


def _sel_rec(ev_id: str, text: str | None = None, *, source: str = "cti_realm", role: str | None = "observation", origin: str = "FLAT_ONLY", effective_graph: bool = False) -> dict:
    return {
        "evidence_id": ev_id,
        "source": source,
        "source_record_id": f"rec-{ev_id}",
        "evidence_role": role,
        "raw_value": text,
        "origin": origin,
        "effective_graph_support": effective_graph,
    }


def test_01_02_atomic_predicate_binding_no_cross_clause_recombination():
    svc = TypedPredicateGroundingServiceR1()
    t = _make_ticket("T-F01", "Process", "Process alert")
    f = _fusion_stub("T-F01", "Process", "Process alert", [
        _sel_rec("ev-1", "process_creation: Image equals alpha.exe and CommandLine contains beta")
    ])
    res = svc.ground_typed_detection_support(t, f, enable_graph_arm=False)
    aps = res["predicate_validations"][0]["atomic_predicates"]
    assert len(aps) == 2
    assert (aps[0]["field"], aps[0]["operator"], aps[0]["value"]) == ("Image", "equals", "alpha.exe")
    assert (aps[1]["field"], aps[1]["operator"], aps[1]["value"]) == ("CommandLine", "contains", "beta")
    assert not any(ap["field"] == "CommandLine" and ap["value"] == "alpha.exe" for ap in aps)


def test_03_04_incompatible_logsource_and_field_propagate_to_predicate_status():
    svc = TypedPredicateGroundingServiceR1()
    t_lin = _make_ticket("T-F02-LIN", "Alert", "Linux alert", norm_meta={"platform": "Linux"})
    f_lin = _fusion_stub("T-F02-LIN", "Alert", "Linux alert", [_sel_rec("ev-1", "registry_event TargetObject contains Example")])
    r_lin = svc.ground_typed_detection_support(t_lin, f_lin, enable_graph_arm=False)
    assert r_lin["predicate_validations"][0]["status"] == PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value
    assert r_lin["pre_generation_grounding_bundle"]["incident_verified_predicates_count"] == 0

    t_win = _make_ticket("T-F02-WIN", "Alert", "Win alert")
    f_sb = _fusion_stub("T-F02-WIN", "Alert", "Win alert", [_sel_rec("ev-2", "sysmon ScriptBlockText contains EncodedCommand")])
    r_sb = svc.ground_typed_detection_support(t_win, f_sb, enable_graph_arm=False)
    assert r_sb["predicate_validations"][0]["status"] == PredicateValidationStatus.INCOMPATIBLE_SCHEMA.value


def test_05_06_07_quoted_value_and_boolean_and_or_not_semantics():
    svc = TypedPredicateGroundingServiceR1()
    t = _make_ticket("T-F03", "Process", "Process alert")

    # Quoted multi-word value
    f_q = _fusion_stub("T-F03", "Process", "Process alert", [_sel_rec("ev-q", 'process_creation CommandLine contains "alpha beta"')])
    r_q = svc.ground_typed_detection_support(t, f_q, enable_graph_arm=False)
    assert r_q["predicate_validations"][0]["atomic_predicates"][0]["value"] == "alpha beta"

    # OR preserved
    f_or = _fusion_stub("T-F03", "Process", "Process alert", [_sel_rec("ev-or", "process_creation CommandLine contains alpha OR Image equals beta")])
    r_or = svc.ground_typed_detection_support(t, f_or, enable_graph_arm=False)
    assert r_or["predicate_validations"][0]["condition"] == "sel_0 or sel_1"

    # AND NOT preserved
    f_not = _fusion_stub("T-F03", "Process", "Process alert", [_sel_rec("ev-not", "process_creation Image equals a.exe AND NOT CommandLine contains benign")])
    r_not = svc.ground_typed_detection_support(t, f_not, enable_graph_arm=False)
    assert r_not["predicate_validations"][0]["condition"] == "sel_0 and not sel_1"


def test_08_09_10_11_epistemic_status_and_missing_provenance():
    svc = TypedPredicateGroundingServiceR1()
    t = _make_ticket("T-F02-EP", "Alert", "Alert")
    t.observables.append(NormalizedObservable(type="ipv4", raw_value="198.51.100.77", normalized_value="198.51.100.77", extraction_source="submitted", role=ObservableRole.DERIVED_INDICATOR))

    f = _fusion_stub("T-F02-EP", "Alert", "Alert", [
        _sel_rec("ev-sc", "process_creation CommandLine contains -nop", role="source_claim"),
        _sel_rec("ev-ref", "process_creation CommandLine contains -enc", role="reference_knowledge"),
        {"evidence_id": "ev-noprov", "source": "", "evidence_role": "observation", "raw_value": "process_creation CommandLine contains x", "origin": "FLAT_ONLY"},
    ])
    res = svc.ground_typed_detection_support(t, f, enable_graph_arm=False)
    assert any(s["epistemic_mode"] == "DERIVED_INDICATOR_VALUE" for s in res["typed_support_records"])
    assert res["pre_generation_grounding_bundle"]["incident_verified_predicates_count"] == 0
    assert res["pre_generation_grounding_bundle"]["reference_only_predicates_count"] == 2
    assert any(b["evidence_id"] == "ev-noprov" and b["reason"] == "MISSING_CANONICAL_PROVENANCE" for b in res["preflight"]["blocked_records"])


def test_12_13_14_15_16_graph_lineage_dual_fallback_m2_isolation_and_hydration():
    svc = TypedPredicateGroundingServiceR1()
    t = _make_ticket("T-F04", "PowerShell", "Observed execution matching T1059.001.")
    seed = CanonicalEntityNode(
        node_id="entity:attack_technique:T1059.001", canonical_entity_id="attack_technique:T1059.001",
        entity_type="attack_technique", canonical_value="PowerShell", display_name="PowerShell", name="PowerShell",
        aliases=[], source="mitre_attack", resolution_strength="exact", node_type=NodeType.CANONICAL_ENTITY,
    )
    ev = EvidenceNode(
        node_id="evidence:ev-kg-1", evidence_id="ev-kg-1", name="Rule", source="mitre_attack",
        source_record_id="AN-1", node_type=NodeType.EVIDENCE, evidence_role="reference_knowledge",
        evidence_type="analytic", raw_value="GRAPH_ONLY_TEXT", normalized_value="GRAPH_ONLY_TEXT",
        context="GRAPH_ONLY_TEXT", provenance={"source_record_id": "AN-1"},
    )
    edge = KGEdge(
        edge_id="e1", source_id=seed.node_id, target_id=ev.node_id, relation_type=RelationType.DETECTS,
        graph_scope=GraphScope.OPERATIONAL, confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        provenance=EdgeProvenance(source_file="t.json", source_path="t.json", source_collection="mitre_attack", source_record_id="AN-1", source_record_hash="b" * 64, loader_module="test"),
    )
    g = RuntimeKnowledgeGraph(nodes={seed.node_id: seed, ev.node_id: ev}, edges={edge.edge_id: edge}, outgoing={seed.node_id: [edge]}, incoming={ev.node_id: [edge]}, evidence_by_id={"ev-kg-1": ev})
    gs = GraphExpansionService(g)
    linker = BehavioralEntityLinker(runtime_graph=g, repo_root=REPO_ROOT)
    a52 = run_behavioral_linking_and_v2_traversal(t, repo_root=REPO_ROOT, linker=linker, graph_service=gs)

    # 12-13. Invalid KG_ONLY lineage (wrong edge provenance) rejected
    bad_a52 = {**a52, "actual_evidence_paths": [{**a52["actual_evidence_paths"][0], "source_record_hashes": ["f" * 64]}]}
    f_kg = _fusion_stub("T-F04", "PowerShell", "Observed execution matching T1059.001.", [_sel_rec("ev-kg-1", "GRAPH_ONLY_TEXT", source="mitre_attack", role="reference_knowledge", origin="KG_ONLY", effective_graph=True)], kg_proj="kg_v2_runtime")
    r_bad = svc.ground_typed_detection_support(t, f_kg, a52_r2_result=bad_a52, runtime_graph=g, enable_graph_arm=True)
    assert r_bad["preflight"]["admitted_count"] == 0

    # 14. DUAL_ORIGIN with invalid graph support keeps flat support with verified_graph_support=False
    f_dual = _fusion_stub("T-F04", "PowerShell", "Observed execution matching T1059.001.", [_sel_rec("ev-kg-1", "FLAT_TEXT", source="mitre_attack", role="reference_knowledge", origin="DUAL_ORIGIN", effective_graph=True)], kg_proj="kg_v2_runtime")
    r_dual = svc.ground_typed_detection_support(t, f_dual, a52_r2_result=bad_a52, runtime_graph=g, enable_graph_arm=True)
    assert r_dual["preflight"]["admitted_count"] == 1
    assert r_dual["pre_generation_grounding_bundle"]["admitted_canonical_records"][0]["verified_graph_support"] is False

    # 15. M2 ignores runtime_graph with distinct EvidenceNode text!
    f_m2 = _fusion_stub("T-F04", "PowerShell", "Observed execution matching T1059.001.", [_sel_rec("ev-kg-1", "CATALOG_FLAT_TEXT", source="mitre_attack", role="reference_knowledge")])
    r_m2 = svc.ground_typed_detection_support(t, f_m2, runtime_graph=g, enable_graph_arm=False)
    assert r_m2["pre_generation_grounding_bundle"]["admitted_canonical_records"][0]["canonical_text"] == "CATALOG_FLAT_TEXT"

    # 16. Actual A5.3-R2 selected_records hydrate from evidence_catalog without invented fields
    a53_res = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=False)).fuse(
        t, flat_results=[RetrievalResult(evidence_id="ev-cat-1", source="cti_realm", evidence_type="detection", raw_value="PowerShell", normalized_value="PowerShell", raw_score=0.9, fused_score=0.9, rank=1, retrieval_method="hybrid_rrf", provenance={"source_record_id": "rec-1"}, metadata={"evidence_role": "observation", "source_record_id": "rec-1"})]
    )
    cat = {"ev-cat-1": {"evidence_id": "ev-cat-1", "source": "cti_realm", "source_record_id": "rec-1", "evidence_role": "observation", "raw_value": "PowerShell", "context": "Full hydrated context in process_creation CommandLine contains -nop"}}
    r_hyd = svc.ground_typed_detection_support(t, a53_res, evidence_catalog=cat, enable_graph_arm=False)
    assert "Full hydrated context" in r_hyd["pre_generation_grounding_bundle"]["admitted_canonical_records"][0]["canonical_text"]


def test_17_18_19_20_21_22_23_semantic_dedup_narrative_proposal_verification_and_determinism():
    svc = TypedPredicateGroundingServiceR1()
    t = _make_ticket("T-F05", "PowerShell", "Observed powershell.exe execution.")
    f = _fusion_stub("T-F05", "PowerShell", "Observed powershell.exe execution.", [
        _sel_rec("ev-1", "process_creation CommandLine contains -EncodedCommand", role="reference_knowledge"),
        _sel_rec("ev-2", "process_creation CommandLine contains -EncodedCommand", role="reference_knowledge"),
        _sel_rec("ev-narr", "Adversary often uses obfuscated PowerShell scripts to evade static inspection.", role="reference_knowledge"),
    ])
    g_res = svc.ground_typed_detection_support(t, f, enable_graph_arm=False)

    # 17. Equivalent semantic support across different evidence IDs deduplicated in canonical_support_keys
    assert g_res["canonical_support_keys"].count(("DETECTION_FIELD", "process_creation:CommandLine", "REFERENCE_GUIDANCE_ONLY")) == 1
    # 19 & 22. Narrative-only evidence eligible in pre_generation_grounding_bundle
    assert any(n["evidence_id"] == "ev-narr" and n["eligible_for_pregen_context"] for n in g_res["pre_generation_grounding_bundle"]["narrative_support_items"])
    assert g_res["pre_generation_grounding_bundle"]["eligible_for_llm_proposal"] is True

    # 20. Supported proposed DetectionSpecification passes offline verification
    good_spec = {
        "logsource": {"category": "process_creation"},
        "selections": [{"selection_id": "sel_1", "field": "CommandLine", "operator": "contains", "value": "-EncodedCommand", "evidence_ids": ["ev-1"]}],
    }
    assert svc.verify_proposed_detection_spec(t, g_res, good_spec)["verified"] is True

    # 21. Unsupported proposed predicate fails even when citing an admitted evidence_id
    bad_spec = {
        "logsource": {"category": "process_creation"},
        "selections": [{"selection_id": "sel_1", "field": "CommandLine", "operator": "contains", "value": "FABRICATED_PAYLOAD", "evidence_ids": ["ev-1"]}],
    }
    v_bad = svc.verify_proposed_detection_spec(t, g_res, bad_spec)
    assert v_bad["verified"] is False
    assert v_bad["selection_results"][0]["reason"] == "UNGROUNDED_PROPOSED_PREDICATE_IN_CITED_EVIDENCE"

    # 23. Determinism & lifecycle honesty
    g_res_2 = svc.ground_typed_detection_support(t, f, enable_graph_arm=False)
    assert g_res == g_res_2
    assert g_res["pre_generation_grounding_bundle"]["serialized_to_llm"] is False
    assert g_res["pre_generation_grounding_bundle"]["cited_in_output"] is False
    assert g_res["pre_generation_grounding_bundle"]["verified_contribution"] is False
