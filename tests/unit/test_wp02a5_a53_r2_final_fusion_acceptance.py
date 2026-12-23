"""AW09-WP02A.5-A5.3-R2 — Semantic Qualification & Final Fusion Acceptance Tests."""

from __future__ import annotations

from pathlib import Path
import pytest

from backend.fusion.complementary_kg_fusion_r2 import (
    ComplementaryFusionConfigR2,
    ComplementaryKGFusionServiceR2,
    QualificationStatus,
    SharedIDFReference,
    _boundary_match,
    _extract_knowledge_units_r2,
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
from backend.graph.knowledge_graph_builder import EvaluationLabelStore, RuntimeKnowledgeGraph
from backend.models.retrieval_result import RetrievalResult
from backend.tickets.enrichment.behavioral_entity_linker import (
    BehavioralEntityLinker,
    run_behavioral_linking_and_v2_traversal,
)
from backend.tickets.ticket_models import NormalizedObservable, ObservableRole
from tests.unit.test_wp02a5_a52_behavioral_entity_linking import _make_ticket

REPO_ROOT = Path(__file__).resolve().parents[2]


def _prov(rec_id: str = "stix-1", rec_hash: str = "a" * 64) -> EdgeProvenance:
    return EdgeProvenance(
        source_file="test.json",
        source_path="tests/test.json",
        source_collection="mitre_attack",
        source_record_id=rec_id,
        source_record_hash=rec_hash,
        loader_module="test_suite",
    )


def _make_flat(ev_id: str, raw_val: str, *, source: str = "cti_realm", score: float = 0.85, rank: int = 1, role: str | None = "observation", ev_type: str = "detection", method: str = "hybrid_rrf", src_rec_id: str | None = None) -> RetrievalResult:
    meta = {"source_record_id": src_rec_id or f"rec-{ev_id}"}
    if role is not None:
        meta["evidence_role"] = role
    return RetrievalResult(
        evidence_id=ev_id,
        source=source,
        evidence_type=ev_type,
        raw_value=raw_val,
        normalized_value=raw_val,
        context=raw_val,
        raw_score=score,
        fused_score=score,
        rank=rank,
        retrieval_method=method,
        provenance={"source_record_id": src_rec_id or f"rec-{ev_id}"},
        metadata=meta,
    )


def _make_real_graph_and_a52(ticket, *, ev_id: str = "ev-kg-real", ev_text: str = "Detect powershell.exe ScriptBlockText EncodedCommand execution", rel: RelationType = RelationType.DETECTS, ev_type: str = "analytic"):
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
        name="Real KG Evidence",
        source="mitre_attack",
        source_record_id="AN-REAL-01",
        node_type=NodeType.EVIDENCE,
        evidence_role="reference_knowledge",
        evidence_type=ev_type,
        raw_value=ev_text,
        normalized_value=ev_text,
        context=ev_text,
        provenance={"source_record_id": "AN-REAL-01"},
    )
    edge = KGEdge(
        edge_id="edge-real-1",
        source_id=seed.node_id,
        target_id=ev.node_id,
        relation_type=rel,
        graph_scope=GraphScope.OPERATIONAL,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        provenance=_prov("AN-REAL-01", "b" * 64),
    )
    g = RuntimeKnowledgeGraph(
        nodes={seed.node_id: seed, ev.node_id: ev},
        edges={edge.edge_id: edge},
        outgoing={seed.node_id: [edge]},
        incoming={ev.node_id: [edge]},
        evidence_by_id={ev_id: ev},
    )
    gs = GraphExpansionService(g)
    linker = BehavioralEntityLinker(runtime_graph=g, repo_root=REPO_ROOT)
    a52 = run_behavioral_linking_and_v2_traversal(ticket, repo_root=REPO_ROOT, linker=linker, graph_service=gs)
    return g, a52


def test_01_negated_and_unavailable_field_guidance():
    units = _extract_knowledge_units_r2(
        "ev-1",
        {"source": "cti_realm", "source_record_id": "r1", "evidence_role": "observation", "evidence_type": "detection", "raw_value": "PowerShell is installed. No CommandLine telemetry is available."},
        path_rec=None, enable_graph_units=False,
    )
    fld_units = [u for u in units if u["unit_type"] == "FIELD_GUIDANCE"]
    assert fld_units
    assert all(u["qualification_status"] == QualificationStatus.CONTRADICTED_OR_UNSUPPORTED.value for u in fld_units)
    assert all(u["knowledge_utility_eligible"] is False for u in fld_units)


def test_02_negated_logsource_mentions():
    units = _extract_knowledge_units_r2(
        "ev-2",
        {"source": "cti_realm", "source_record_id": "r2", "evidence_role": "observation", "evidence_type": "detection", "raw_value": "The report does not recommend process_creation."},
        path_rec=None, enable_graph_units=False,
    )
    ls_units = [u for u in units if u["unit_type"] == "LOGSOURCE_CATEGORY"]
    assert ls_units
    assert all(u["qualification_status"] == QualificationStatus.CONTRADICTED_OR_UNSUPPORTED.value for u in ls_units)
    assert all(u["knowledge_utility_eligible"] is False for u in ls_units)


def test_03_product_mention_vs_logsource_category():
    units = _extract_knowledge_units_r2(
        "ev-3",
        {"source": "cti_realm", "source_record_id": "r3", "evidence_role": "observation", "evidence_type": "note", "raw_value": "PowerShell is installed on corporate endpoints."},
        path_rec=None, enable_graph_units=False,
    )
    assert [u for u in units if u["unit_type"] == "LOGSOURCE_CATEGORY"] == []


def test_04_irrelevant_analytic_content():
    units = _extract_knowledge_units_r2(
        "ev-4",
        {"source": "mitre_attack", "source_record_id": "r4", "evidence_role": "reference_knowledge", "evidence_type": "analytic", "raw_value": "Unrelated printer hardware maintenance manual"},
        path_rec=None, enable_graph_units=False,
    )
    an_units = [u for u in units if u["unit_type"] == "ANALYTIC"]
    assert an_units
    assert an_units[0]["qualification_status"] == QualificationStatus.CONTRADICTED_OR_UNSUPPORTED.value
    assert an_units[0]["knowledge_utility_eligible"] is False


def test_05_unknown_role_not_grounded_incident():
    units = _extract_knowledge_units_r2(
        "ev-5",
        {"source": "cti_realm", "source_record_id": "r5", "evidence_role": None, "evidence_type": "detection", "raw_value": "Detect powershell.exe CommandLine"},
        path_rec=None, enable_graph_units=False,
    )
    assert units
    assert all(u["grounding_status"] == "UNKNOWN_ROLE" for u in units)
    assert all(u["qualification_status"] == QualificationStatus.INCOMPLETE_OR_UNVERIFIED.value for u in units)
    assert all(u["knowledge_utility_eligible"] is False for u in units)


def test_06_equivalent_knowledge_merged_across_evidence_ids():
    t = _make_ticket("T-R2-06", "PowerShell", "Observed powershell.exe execution.")
    flats = [
        _make_flat("ev-a", "Detect powershell.exe via CommandLine in process_creation", source="cti_realm", score=0.90, rank=1),
        _make_flat("ev-b", "Monitor powershell.exe with CommandLine under process_creation", source="digitalside", score=0.85, rank=2),
    ]
    res = ComplementaryKGFusionServiceR2().fuse(t, flat_results=flats)
    cmd_units = [u for u in res["merged_knowledge_units"] if u["unit_type"] == "FIELD_GUIDANCE" and "CommandLine" in u["canonical_key"]]
    assert len(cmd_units) == 1
    assert set(cmd_units[0]["supporting_evidence_ids"]) == {"ev-a", "ev-b"}


def test_07_distinct_qualified_knowledge_in_lexically_similar_text():
    t = _make_ticket("T-R2-07", "PowerShell", "Observed powershell.exe execution.")
    flats = [
        _make_flat("ev-1", "Detect powershell.exe execution using CommandLine in process_creation", rank=1, score=0.90),
        _make_flat("ev-2", "Detect powershell.exe execution using ScriptBlockText in scriptblock logging", rank=2, score=0.85),
    ]
    res = ComplementaryKGFusionServiceR2().fuse(t, flat_results=flats)
    assert len(res["qualified_detection_unit_ids"]) >= 4
    assert set(res["selected_evidence_ids"]) == {"ev-1", "ev-2"}


def test_08_same_common_relevance_across_m2_and_m3():
    t = _make_ticket("T-R2-08", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t, ev_text="Detect T1059.001 powershell.exe via ScriptBlockText")
    flats = [_make_flat("ev-f1", "powershell.exe execution observed")]
    idf_ref = SharedIDFReference.fixed_uniform()
    res_m2 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=False), idf_reference=idf_ref).fuse(t, flat_results=flats, runtime_graph=g)
    res_m3 = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=True), idf_reference=idf_ref).fuse(t, flat_results=flats, a52_r2_result=a52, runtime_graph=g)
    assert res_m2["selected_records"][0]["common_relevance"] == next(r for r in res_m3["selected_records"] if r["evidence_id"] == "ev-f1")["common_relevance"]


def test_09_missing_ticket_fingerprints_fails_closed():
    t = _make_ticket("T-R2-09", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t)
    bad_a52 = {**a52, "source_text_fingerprints": {}}
    with pytest.raises(ValueError, match="MISSING_TICKET_FINGERPRINTS"):
        ComplementaryKGFusionServiceR2().fuse(t, a52_r2_result=bad_a52, runtime_graph=g)


def test_10_conflicted_non_zero_hop_graph_seed_rejected():
    t = _make_ticket("T-R2-10", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t)
    bad_a52 = {**a52, "conflicted_abstained_node_ids": ["entity:attack_technique:T1059.001"]}
    res = ComplementaryKGFusionServiceR2().fuse(t, a52_r2_result=bad_a52, runtime_graph=g)
    assert res["selection_and_exclusion_reasons"]["ev-kg-real"] == "NON_ELIGIBLE_SEED"


def test_11_mismatched_edge_provenance_rejected():
    t = _make_ticket("T-R2-11", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t)
    bad_a52 = dict(a52)
    bad_a52["actual_evidence_paths"] = [{**a52["actual_evidence_paths"][0], "source_record_hashes": ["f" * 64]}]
    res = ComplementaryKGFusionServiceR2().fuse(t, a52_r2_result=bad_a52, runtime_graph=g)
    assert res["selection_and_exclusion_reasons"]["ev-kg-real"] == "INCOMPLETE_ACTUAL_PATH_LINEAGE"


def test_12_conflicting_evidence_metadata_rejected():
    t = _make_ticket("T-R2-12", "PowerShell", "powershell.exe")
    flats = [_make_flat("ev-conf", "powershell execution", src_rec_id="rec-1")]
    cat = {"ev-conf": {"evidence_id": "ev-conf", "source": "cti_realm", "source_record_id": "rec-2", "evidence_role": "observation", "raw_value": "powershell execution"}}
    res = ComplementaryKGFusionServiceR2().fuse(t, flat_results=flats, evidence_catalog=cat)
    assert res["selection_and_exclusion_reasons"]["ev-conf"] == "CONTRADICTORY_EVIDENCE_METADATA"


def test_13_14_sentence_ending_ioc_boundary_and_partial_mismatch():
    assert _boundary_match("10.0.0.1", "Connected to 10.0.0.1.") is True
    assert _boundary_match("10.0.0.1", "Connected to 10.0.0.10.") is False
    assert _boundary_match("10.0.0.1", "Connected to 10.0.0.1.2") is False


def test_15_irrelevant_graph_candidate_rejected_under_default_config():
    t = _make_ticket("T-R2-15", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t, ev_id="ev-printer", ev_text="Unrelated printer hardware maintenance manual", rel=RelationType.DETECTS)
    # Default config without threshold overrides!
    res = ComplementaryKGFusionServiceR2().fuse(t, flat_results=[], a52_r2_result=a52, runtime_graph=g)
    assert res["selection_and_exclusion_reasons"]["ev-printer"] == "BELOW_RELEVANCE_THRESHOLD"
    assert res["selected_evidence_ids"] == []


def test_16_genuine_relational_low_overlap_knowledge_admitted():
    t = _make_ticket("T-R2-16", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t, ev_text="Monitor EventID 4104 ScriptBlockText in sysmon analytic")
    res = ComplementaryKGFusionServiceR2().fuse(t, flat_results=[], a52_r2_result=a52, runtime_graph=g)
    assert "ev-kg-real" in res["selected_evidence_ids"]


def test_17_full_budget_kg_displacement_both_arms_fill_budget():
    t = _make_ticket("T-R2-17", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t, ev_text="Detect T1059.001 powershell.exe via ScriptBlockText EventID 4104 in powershell logsource")
    flats = [
        _make_flat("ev-f1", "Observed powershell execution via CommandLine in process_creation", rank=1, score=0.95),
        _make_flat("ev-f2", "Observed execution on endpoint host", rank=2, score=0.70),
    ]
    m2_res = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=False, max_supporting_evidence=2)).fuse(t, flat_results=flats, runtime_graph=g)
    m3_res = ComplementaryKGFusionServiceR2(ComplementaryFusionConfigR2(enable_graph_contribution=True, max_supporting_evidence=2)).fuse(t, flat_results=flats, a52_r2_result=a52, runtime_graph=g)
    assert len(m2_res["selected_evidence_ids"]) == 2
    assert len(m3_res["selected_evidence_ids"]) == 2
    assert set(m2_res["selected_evidence_ids"]) == {"ev-f1", "ev-f2"}
    assert "ev-kg-real" in m3_res["selected_evidence_ids"]
    assert "ev-f2" in m3_res["excluded_evidence_ids"]


def test_18_exact_anchor_direct_evidence_preserved():
    t = _make_ticket("T-R2-18", "Alert", "Connected to 198.51.100.42.")
    t.observables.append(NormalizedObservable(type="ipv4", raw_value="198.51.100.42", normalized_value="198.51.100.42", extraction_source="submitted"))
    flats = [_make_flat("ev-anchor", "Traffic to 198.51.100.42.", method="exact_match", rank=1, score=1.0)]
    res = ComplementaryKGFusionServiceR2().fuse(t, flat_results=flats)
    assert "ev-anchor" in res["selected_evidence_ids"]
    assert res["selected_records"][0]["is_exact_anchor"] is True


def test_19_20_honest_lifecycle_determinism_config_hash_and_isolation():
    c1 = ComplementaryFusionConfigR2(min_common_relevance=0.12)
    c2 = ComplementaryFusionConfigR2(min_common_relevance=0.25)
    assert c1.compute_config_hash() != c2.compute_config_hash()

    t = _make_ticket("T-R2-20", "PowerShell", "powershell.exe")
    flats = [_make_flat("ev-f1", "powershell.exe execution")]
    svc = ComplementaryKGFusionServiceR2(c1)
    r1 = svc.fuse(t, flat_results=flats)
    r2 = svc.fuse(t, flat_results=flats)
    assert r1 == r2
    assert r1["budget_consumption"]["actual_serialized_context_tokens"] is None
    assert r1["evidence_lifecycle"]["included_in_context"] is False
    assert r1["evidence_lifecycle"]["serialized_to_llm"] is False
    assert r1["evidence_lifecycle"]["cited_in_output"] is False
    assert r1["evidence_lifecycle"]["verified_contribution"] is False

    with pytest.raises(TypeError):
        svc.fuse(t, runtime_graph=EvaluationLabelStore())  # type: ignore[arg-type]
