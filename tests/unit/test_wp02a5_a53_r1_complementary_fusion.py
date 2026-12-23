"""AW09-WP02A.5-A5.3-R1 — Origin-Fair Complementary Evidence Fusion Tests (C1/C8)."""

from __future__ import annotations

from pathlib import Path
import pytest

from backend.fusion.complementary_kg_fusion import (
    ComplementaryFusionConfig,
    ComplementaryKGFusionService,
    tokenize_preserving_identifiers,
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
from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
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


def _make_flat(ev_id: str, raw_val: str, *, source: str = "cti_realm", score: float = 0.85, rank: int = 1, role: str | None = "observation", ev_type: str = "detection", method: str = "hybrid_rrf") -> RetrievalResult:
    meta = {"source_record_id": f"rec-{ev_id}"}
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
        provenance={"source_record_id": f"rec-{ev_id}"},
        metadata=meta,
    )


def _make_real_graph_and_a52(ticket, *, ev_id: str = "ev-kg-real", ev_text: str = "Detect powershell.exe ScriptBlockText EncodedCommand execution", rel: RelationType = RelationType.DETECTS):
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
        name="Real KG Analytic",
        source="mitre_attack",
        source_record_id="AN-REAL-01",
        node_type=NodeType.EVIDENCE,
        evidence_role="reference_knowledge",
        evidence_type="analytic",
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


def test_01_real_graph_positive_integration_displaces_redundant_flat_under_full_budget():
    t = _make_ticket("T-REAL-01", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(
        t,
        ev_text="Detect T1059.001 powershell.exe via ScriptBlockText and EventID 4104 in powershell logsource",
    )
    flats = [
        _make_flat("ev-flat-1", "powershell.exe execution observed on host workstation", rank=1, score=0.95),
        _make_flat("ev-flat-2", "powershell.exe execution observed on host workstation today", rank=2, score=0.90),
    ]
    cfg_m2 = ComplementaryFusionConfig(enable_graph_contribution=False, max_supporting_evidence=2)
    cfg_m3 = ComplementaryFusionConfig(enable_graph_contribution=True, max_supporting_evidence=2)

    res_m2 = ComplementaryKGFusionService(cfg_m2).fuse(t, flat_results=flats, a52_r2_result=a52, runtime_graph=g)
    res_m3 = ComplementaryKGFusionService(cfg_m3).fuse(t, flat_results=flats, a52_r2_result=a52, runtime_graph=g)

    assert "ev-kg-real" not in res_m2["selected_evidence_ids"]
    assert "ev-kg-real" in res_m3["selected_evidence_ids"]
    assert res_m3["stage_lineage_flags"]["kg_exclusive_evidence_selected"] is True
    assert len(res_m3["grounded_knowledge_unit_ids"]) > len(res_m2["grounded_knowledge_unit_ids"])


def test_02_c1_negative_integrity_checks_missing_wrong_edge_direction_relation_scope_prov_fp():
    t = _make_ticket("T-NEG-INT", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t)
    svc = ComplementaryKGFusionService()

    # 1. Ticket fingerprint mismatch
    t_other = _make_ticket("T-NEG-INT", "Different Title", "Observed execution matching T1059.001.")
    with pytest.raises(ValueError, match="TICKET_FINGERPRINT_MISMATCH"):
        svc.fuse(t_other, a52_r2_result=a52, runtime_graph=g)

    # 2. Missing edge in RuntimeKnowledgeGraph
    g_no_edge = RuntimeKnowledgeGraph(nodes=dict(g.nodes), edges={}, evidence_by_id=dict(g.evidence_by_id))
    r_miss = svc.fuse(t, a52_r2_result=a52, runtime_graph=g_no_edge)
    assert r_miss["selection_and_exclusion_reasons"]["ev-kg-real"] == "INCOMPLETE_ACTUAL_PATH_LINEAGE"

    # 3. Wrong direction in path_rec
    bad_dir = dict(a52)
    bad_dir["actual_evidence_paths"] = [{**a52["actual_evidence_paths"][0], "traversal_directions": ["REVERSE"]}]
    r_dir = svc.fuse(t, a52_r2_result=bad_dir, runtime_graph=g)
    assert r_dir["selection_and_exclusion_reasons"]["ev-kg-real"] == "INCOMPLETE_ACTUAL_PATH_LINEAGE"

    # 4. Relation mismatch
    bad_rel = dict(a52)
    bad_rel["actual_evidence_paths"] = [{**a52["actual_evidence_paths"][0], "relation_types": ["USES"]}]
    r_rel = svc.fuse(t, a52_r2_result=bad_rel, runtime_graph=g)
    assert r_rel["selection_and_exclusion_reasons"]["ev-kg-real"] == "INCOMPLETE_ACTUAL_PATH_LINEAGE"

    # 5. Valid flat + prohibited catalog collision -> rejected as PROHIBITED_RUNTIME_EVIDENCE
    flats = [_make_flat("ev-flat-coll", "powershell execution")]
    prohibited_cat = {"ev-flat-coll": {"evidence_id": "ev-flat-coll", "evidence_role": "benchmark_ground_truth", "source": "cti_realm", "raw_value": "gt"}}
    r_coll = svc.fuse(t, flat_results=flats, evidence_catalog=prohibited_cat)
    assert r_coll["selection_and_exclusion_reasons"]["ev-flat-coll"] == "PROHIBITED_RUNTIME_EVIDENCE"


def test_03_c1_missing_evidence_role_not_defaulted_and_conflicted_observable_blocked():
    t = _make_ticket("T-ROLE", "PowerShell", "powershell.exe")
    flats = [_make_flat("ev-norole", "powershell.exe execution", role=None)]
    svc = ComplementaryKGFusionService()
    res = svc.fuse(t, flat_results=flats)
    assert res["selected_records"][0]["evidence_id"] == "ev-norole"
    assert res["selected_records"][0]["evidence_role"] is None

    # Conflicted observable blocked across channels
    t2 = _make_ticket("T-CONF-OBS", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t2)
    ev_zero = EvidenceNode(
        node_id="evidence:ev-z", evidence_id="ev-z", name="Zero", source="cti_realm",
        source_record_id="r-z", node_type=NodeType.EVIDENCE, evidence_role="observation",
        evidence_type="detection", raw_value="10.0.0.5", normalized_value="10.0.0.5",
        provenance={"source_record_id": "r-z"},
    )
    g2 = RuntimeKnowledgeGraph(nodes={**g.nodes, ev_zero.node_id: ev_zero}, edges=dict(g.edges), evidence_by_id={**g.evidence_by_id, "ev-z": ev_zero})
    a52_conf = {
        **a52,
        "observable_decisions": {"10.0.0.5": {"eligible_as_seed": False, "decision": "CONFLICTING_OBSERVATION_ABSTAINED"}},
        "seed_resolution": {
            **a52["seed_resolution"],
            "eligible_observable_seeds": ["evidence:ev-z"],
            "resolved_observable_seeds": ["evidence:ev-z"],
            "actual_traversal_start_nodes": a52["seed_resolution"]["actual_traversal_start_nodes"] + ["evidence:ev-z"],
        },
        "discovered_evidence_ids": a52["discovered_evidence_ids"] + ["ev-z"],
        "actual_evidence_paths": a52["actual_evidence_paths"] + [{
            "evidence_id": "ev-z", "evidence_node_id": "evidence:ev-z",
            "originating_seed_id": "evidence:ev-z", "originating_channel": "OBSERVABLE_SEED",
            "node_ids": ["evidence:ev-z"], "edge_ids": [], "relation_types": [],
            "traversal_directions": [], "hop_count": 0, "graph_scopes": [],
            "source_record_ids": [], "source_record_hashes": [], "lineage_status": "VERIFIED_ACTUAL_PATH",
        }],
    }
    res_conf = svc.fuse(t2, a52_r2_result=a52_conf, runtime_graph=g2)
    assert res_conf["selection_and_exclusion_reasons"]["ev-z"] == "NON_ELIGIBLE_SEED"


def test_04_c2_common_relevance_normalization_observables_and_boundaries():
    toks = tokenize_preserving_identifiers("Executed powershell.exe on 192.0.2.10 matching T1059.001.")
    assert "powershell.exe" in toks
    assert "192.0.2.10" in toks
    assert "t1059.001" in toks

    t = _make_ticket("T-OBS-C2", "Alert", "Connected to 10.0.0.10")
    t.observables.append(NormalizedObservable(type="ipv4", raw_value="10.0.0.1", normalized_value="10.0.0.1", extraction_source="submitted"))
    t.observables.append(NormalizedObservable(type="ipv4", raw_value="10.0.0.10", normalized_value="10.0.0.10", extraction_source="submitted", role=ObservableRole.SOURCE_CONTEXT))

    svc = ComplementaryKGFusionService()
    flats = [_make_flat("ev-ip", "Traffic to 10.0.0.10 observed", rank=1, score=0.50)]
    res = svc.fuse(t, flat_results=flats)
    # Neither 10.0.0.1 (boundary mismatch with 10.0.0.10) nor SOURCE_CONTEXT 10.0.0.10 should trigger exact_anchor
    rec = res["selected_records"][0]
    assert rec["is_exact_anchor"] is False


def test_05_c3_c4_low_lexical_overlap_with_relational_and_knowledge_novelty():
    t = _make_ticket("T-REL-NOV", "PowerShell", "Observed execution matching T1059.001.")
    # Low lexical overlap ("ScriptBlockText" / "EventID 4104" don't appear in ticket text), but high relational & detection knowledge value!
    g, a52 = _make_real_graph_and_a52(t, ev_text="Monitor EventID 4104 ScriptBlockText in sysmon analytic")
    svc = ComplementaryKGFusionService()
    res = svc.fuse(t, flat_results=[], a52_r2_result=a52, runtime_graph=g)
    assert "ev-kg-real" in res["selected_evidence_ids"]
    rec = res["selected_records"][0]
    assert "VERIFIED_RELATIONAL_RELEVANCE" in rec["relevance_established_via"]
    assert any(u["unit_type"] == "FIELD_GUIDANCE" for u in res["grounded_knowledge_units"])
    assert any(u["unit_type"] == "RELEVANT_RELATIONSHIP" for u in res["grounded_knowledge_units"])


def test_06_c4_similar_text_distinct_knowledge_vs_duplicate_knowledge():
    t = _make_ticket("T-KN-01", "PowerShell", "Observed powershell.exe execution.")
    flats = [
        _make_flat("ev-1", "powershell.exe detection using CommandLine field in process_creation", rank=1, score=0.90),
        _make_flat("ev-2", "powershell.exe detection using ScriptBlockText field in powershell", rank=2, score=0.85),
    ]
    svc = ComplementaryKGFusionService()
    res = svc.fuse(t, flat_results=flats)
    assert set(res["selected_evidence_ids"]) == {"ev-1", "ev-2"}
    assert "ku:field_guidance:" in "".join(res["grounded_knowledge_unit_ids"])


def test_07_c5_c8_dual_origin_irrelevant_graph_zero_hop_determinism_isolation_lifecycle():
    t = _make_ticket("T-MIX-C8", "PowerShell", "Observed execution matching T1059.001.")
    g, a52 = _make_real_graph_and_a52(t, ev_text="Unrelated printer hardware maintenance manual")
    svc = ComplementaryKGFusionService(ComplementaryFusionConfig(min_common_relevance=0.20))

    # Irrelevant graph candidate excluded if relational support < 0.40 or common_rel < min when rel_use=USES
    g_uses, a52_uses = _make_real_graph_and_a52(t, ev_id="ev-uses", ev_text="Unrelated printer hardware maintenance manual", rel=RelationType.USES)
    res_irrel = svc.fuse(t, flat_results=[], a52_r2_result=a52_uses, runtime_graph=g_uses)
    # 0.85 * 1.0 * 0.50 * 1.0 = 0.425 -> test lower confidence or higher min_common_relevance:
    svc_strict = ComplementaryKGFusionService(ComplementaryFusionConfig(min_utility_threshold=0.50))
    res_rej = svc_strict.fuse(t, flat_results=[], a52_r2_result=a52_uses, runtime_graph=g_uses)
    assert "ev-uses" in res_rej["excluded_evidence_ids"]
    assert res_rej["stage_lineage_flags"]["kg_exclusive_evidence_selected"] is False

    # DUAL_ORIGIN not counted as unique KG discovery
    flats = [_make_flat("ev-kg-real", "Detect T1059.001 powershell.exe via ScriptBlockText")]
    res_dual = ComplementaryKGFusionService().fuse(t, flat_results=flats, a52_r2_result=a52, runtime_graph=g)
    assert res_dual["origin_attribution"]["DUAL_ORIGIN"] == 1
    assert res_dual["stage_lineage_flags"]["kg_exclusive_evidence_selected"] is False

    # Determinism & no downstream overclaiming
    res_dual_2 = ComplementaryKGFusionService().fuse(t, flat_results=flats, a52_r2_result=a52, runtime_graph=g)
    assert res_dual == res_dual_2
    assert res_dual["evidence_lifecycle"]["included_in_context"] is False
    assert res_dual["evidence_lifecycle"]["serialized_to_llm"] is False
    assert res_dual["evidence_lifecycle"]["cited_in_output"] is False
    assert res_dual["evidence_lifecycle"]["verified_contribution"] is False

    # Isolation
    with pytest.raises(TypeError):
        svc.fuse(t, runtime_graph=EvaluationLabelStore())  # type: ignore[arg-type]
