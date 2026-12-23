"""AW09-WP02A.5-A5.3 — Quality-Gated KG-Aware Evidence Fusion Tests (B6)."""

from __future__ import annotations

from pathlib import Path
import pytest

from backend.fusion.quality_gated_kg_fusion import (
    QualityGatedFusionConfig,
    QualityGatedKGFusionService,
)
from backend.graph.graph_schema import (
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
from tests.unit.test_wp02a5_a52_behavioral_entity_linking import _make_ticket

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_flat(ev_id: str, *, source: str = "cti_realm", raw_val: str = "powershell -nop", score: float = 0.85, rank: int = 1, role: str = "observation", ev_type: str = "detection") -> RetrievalResult:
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
        retrieval_method="hybrid_rrf",
        provenance={"source_record_id": f"rec-{ev_id}"},
        metadata={"evidence_role": role, "source_record_id": f"rec-{ev_id}"},
    )


def _make_ev_node(ev_id: str, raw_val: str, *, source: str = "mitre_attack", role: str = "reference_knowledge", ev_type: str = "analytic", src_rec_id: str | None = "AN0001") -> EvidenceNode:
    return EvidenceNode(
        node_id=f"evidence:{ev_id}",
        evidence_id=ev_id,
        name=f"Evidence {ev_id}",
        source=source,
        source_record_id=src_rec_id,
        node_type=NodeType.EVIDENCE,
        evidence_role=role,
        evidence_type=ev_type,
        raw_value=raw_val,
        normalized_value=raw_val,
        context=raw_val,
        provenance={"source_record_id": src_rec_id} if src_rec_id else None,
    )


def _make_a52_stub(
    *,
    start_nodes: list[str],
    eligible_beh: list[str] | None = None,
    eligible_obs: list[str] | None = None,
    rejected_obs: list[dict] | None = None,
    paths: list[dict] | None = None,
    incomplete: list[dict] | None = None,
    all_cands: list[dict] | None = None,
    obs_decisions: dict | None = None,
) -> dict:
    edges = []
    disc = []
    for p in (paths or []):
        if p.get("evidence_id") and p["evidence_id"] not in disc:
            disc.append(p["evidence_id"])
        for eid in p.get("edge_ids", []):
            edges.append({"edge_id": eid, "graph_scope": "OPERATIONAL"})
    return {
        "kg_projection": "kg_v2_runtime",
        "all_candidates": all_cands or [],
        "observable_decisions": obs_decisions or {},
        "seed_resolution": {
            "eligible_behavioral_seeds": eligible_beh or [],
            "resolved_behavioral_seeds": eligible_beh or [],
            "eligible_observable_seeds": eligible_obs or [],
            "resolved_observable_seeds": eligible_obs or [],
            "rejected_observable_seeds": rejected_obs or [],
            "actual_traversal_start_nodes": start_nodes,
        },
        "traversed_edges": edges,
        "discovered_evidence_ids": disc,
        "actual_evidence_paths": paths or [],
        "incomplete_or_unverified_evidence_lineage": incomplete or [],
    }


def _valid_path(ev_id: str, seed: str = "entity:attack_technique:T1059.001", hop: int = 1, rel: str = "DETECTS", edge_id: str = "e1", src_rec: str | None = "stix-1", src_hash: str | None = "a" * 64) -> dict:
    return {
        "evidence_id": ev_id,
        "evidence_node_id": f"evidence:{ev_id}",
        "originating_seed_id": seed,
        "originating_channel": "BEHAVIORAL_SEED" if hop >= 1 else "OBSERVABLE_SEED",
        "node_ids": [seed, f"evidence:{ev_id}"] if hop == 1 else [f"evidence:{ev_id}"],
        "edge_ids": [edge_id] if hop == 1 else [],
        "relation_types": [rel] if hop == 1 else [],
        "traversal_directions": ["REVERSE"] if hop == 1 else [],
        "hop_count": hop,
        "graph_scopes": ["OPERATIONAL"] if hop == 1 else [],
        "source_record_ids": [src_rec] if hop == 1 else [],
        "source_record_hashes": [src_hash] if hop == 1 else [],
        "lineage_status": "VERIFIED_ACTUAL_PATH",
        "contribution_eligible": True,
    }


def test_01_relevant_kg_only_evidence_qualifies_for_selection():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-KG-01", "PowerShell Encoded Command", "Adversary executed powershell.exe -EncodedCommand.")
    ev_kg = _make_ev_node("ev-kg-1", "Detect powershell.exe EncodedCommand execution via ScriptBlock logging", role="reference_knowledge", ev_type="analytic")
    g = RuntimeKnowledgeGraph(nodes={ev_kg.node_id: ev_kg}, edges={})
    a52 = _make_a52_stub(
        start_nodes=["entity:attack_technique:T1059.001"],
        eligible_beh=["entity:attack_technique:T1059.001"],
        paths=[_valid_path("ev-kg-1", rel="HAS_ANALYTIC")],
    )
    res = svc.fuse(t, flat_results=[_make_flat("ev-flat-1", raw_val="powershell process creation")], a52_r2_result=a52, runtime_graph=g)
    assert "ev-kg-1" in res["selected_evidence_ids"]
    assert res["selection_and_exclusion_reasons"]["ev-kg-1"] == "SELECTED_RELEVANT_KG_EVIDENCE"
    assert res["stage_lineage_flags"]["kg_exclusive_evidence_selected"] is True


def test_02_irrelevant_kg_evidence_excluded():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-KG-02", "PowerShell Encoded Command", "Adversary executed powershell.exe -EncodedCommand.")
    ev_irrel = _make_ev_node("ev-irrel", "Unrelated mainframe printer spooler maintenance note", source="default", role="observation", ev_type="note")
    g = RuntimeKnowledgeGraph(nodes={ev_irrel.node_id: ev_irrel}, edges={})
    a52 = _make_a52_stub(
        start_nodes=["entity:attack_technique:T1059.001"],
        eligible_beh=["entity:attack_technique:T1059.001"],
        paths=[_valid_path("ev-irrel", rel="USES")],
    )
    res = svc.fuse(t, flat_results=[], a52_r2_result=a52, runtime_graph=g)
    assert "ev-irrel" in res["excluded_evidence_ids"]
    assert res["selection_and_exclusion_reasons"]["ev-irrel"] == "BELOW_RELEVANCE_THRESHOLD"
    assert res["stage_lineage_flags"]["kg_exclusive_evidence_selected"] is False


def test_03_dual_origin_deduplication_and_flat_pool_vs_topk_boundary():
    cfg = QualityGatedFusionConfig(flat_top_k_boundary=1, max_supporting_evidence=5)
    svc = QualityGatedKGFusionService(config=cfg)
    t = _make_ticket("T-DUAL-01", "PowerShell", "Adversary executed powershell.exe.")
    ev_dual = _make_ev_node("ev-1", "powershell execution rule one")
    ev_outside_topk = _make_ev_node("ev-2", "powershell execution rule two outside top1")
    g = RuntimeKnowledgeGraph(nodes={ev_dual.node_id: ev_dual, ev_outside_topk.node_id: ev_outside_topk}, edges={})
    flats = [
        _make_flat("ev-1", raw_val="powershell execution rule one", rank=1, score=0.95),
        _make_flat("ev-2", raw_val="powershell execution rule two outside top1", rank=2, score=0.80),
    ]
    a52 = _make_a52_stub(
        start_nodes=["entity:attack_technique:T1059.001"],
        eligible_beh=["entity:attack_technique:T1059.001"],
        paths=[_valid_path("ev-1", edge_id="e1"), _valid_path("ev-2", edge_id="e2")],
    )
    res = svc.fuse(t, flat_results=flats, a52_r2_result=a52, runtime_graph=g)
    assert len(res["selected_evidence_ids"]) == len(set(res["selected_evidence_ids"]))
    assert res["origin_attribution"]["DUAL_ORIGIN"] == 2
    assert res["origin_attribution"]["KG_ONLY"] == 0
    rec2 = next(r for r in res["selected_records"] if r["evidence_id"] == "ev-2")
    assert rec2["in_flat_candidate_pool"] is True
    assert rec2["in_flat_top_k"] is False
    assert rec2["decision_reason"] == "SELECTED_DUAL_ORIGIN_EVIDENCE"


def test_04_incomplete_provenance_excluded():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-PROV-01", "PowerShell", "Adversary executed powershell.exe.")
    ev_noprov = _make_ev_node("ev-noprov", "Detect powershell.exe", src_rec_id=None)
    g = RuntimeKnowledgeGraph(nodes={ev_noprov.node_id: ev_noprov}, edges={})
    a52 = _make_a52_stub(
        start_nodes=["entity:attack_technique:T1059.001"],
        eligible_beh=["entity:attack_technique:T1059.001"],
        paths=[_valid_path("ev-noprov", src_rec=None, src_hash=None)],
    )
    res = svc.fuse(t, flat_results=[], a52_r2_result=a52, runtime_graph=g)
    assert res["selection_and_exclusion_reasons"]["ev-noprov"] == "INSUFFICIENT_SOURCE_PROVENANCE"
    assert res["selected_evidence_ids"] == []


def test_05_missing_actual_path_metadata_excluded():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-PATH-01", "PowerShell", "Adversary executed powershell.exe.")
    a52 = _make_a52_stub(
        start_nodes=["entity:attack_technique:T1059.001"],
        eligible_beh=["entity:attack_technique:T1059.001"],
        incomplete=[{"evidence_id": "ev-miss", "lineage_status": "INCOMPLETE", "reason": "MISSING_EXPANSION_PATH_METADATA"}],
    )
    res = svc.fuse(t, flat_results=[], a52_r2_result=a52)
    assert res["selection_and_exclusion_reasons"]["ev-miss"] == "INCOMPLETE_ACTUAL_PATH_LINEAGE"


def test_06_zero_hop_direct_observable_not_kg_exclusive():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-ZERO-01", "Network", "Host connected to 198.51.100.99.")
    ev_zero = _make_ev_node("ev-zero", "IP 198.51.100.99 observed in network connection", role="observation", ev_type="detection")
    g = RuntimeKnowledgeGraph(nodes={ev_zero.node_id: ev_zero}, edges={})
    a52 = _make_a52_stub(
        start_nodes=["evidence:ev-zero"],
        eligible_obs=["evidence:ev-zero"],
        paths=[_valid_path("ev-zero", seed="evidence:ev-zero", hop=0)],
    )
    res = svc.fuse(t, flat_results=[], a52_r2_result=a52, runtime_graph=g)
    assert "ev-zero" in res["consumer_eligibility_gate"]["zero_hop_direct_ids"]
    assert res["stage_lineage_flags"]["kg_exclusive_evidence_selected"] is False


def test_07_rejected_or_conflicted_seed_blocked():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-SEED-01", "Alert", "Conflict.")
    ev_bad = _make_ev_node("ev-bad", "Detect powershell.exe")
    g = RuntimeKnowledgeGraph(nodes={ev_bad.node_id: ev_bad}, edges={})
    a52 = _make_a52_stub(
        start_nodes=["entity:attack_technique:T1059.001"],
        eligible_beh=[],  # Not eligible!
        paths=[_valid_path("ev-bad")],
    )
    res = svc.fuse(t, flat_results=[], a52_r2_result=a52, runtime_graph=g)
    assert res["selection_and_exclusion_reasons"]["ev-bad"] == "NON_ELIGIBLE_SEED"
    assert res["selected_evidence_ids"] == []


def test_08_same_value_observable_type_role_collision_preserved():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-COLL-01", "Alert", "Host 10.0.0.5")
    a52 = _make_a52_stub(
        start_nodes=[],
        all_cands=[
            {"candidate_generation_channel": "EXISTING_GROUNDED_IOC_ENTITY", "observation_span": {"text": "10.0.0.5"}, "contextual_acceptance": {"role": "SOURCE_CONTEXT", "observable_type": "ipv4"}, "acceptance_decision": "INSUFFICIENT_BEHAVIORAL_SUPPORT"},
            {"candidate_generation_channel": "EXISTING_GROUNDED_IOC_ENTITY", "observation_span": {"text": "10.0.0.5"}, "contextual_acceptance": {"role": "INDICATOR", "observable_type": "domain"}, "acceptance_decision": "ACCEPTED_GROUNDED_LINK"},
        ],
    )
    gate = svc._validate_a52_r2_consumer_gate(a52, runtime_graph=None, evidence_catalog=None)
    keys = set(gate["observable_keyed_decisions"].keys())
    assert "10.0.0.5|ipv4|SOURCE_CONTEXT" in keys
    assert "10.0.0.5|domain|INDICATOR" in keys


def test_09_duplicate_and_redundant_kg_evidence_excluded():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-DUP-01", "PowerShell", "Adversary executed powershell.exe -EncodedCommand.")
    ev_1 = _make_ev_node("ev-1", "Detect powershell.exe EncodedCommand execution via ScriptBlock logging", source="mitre_attack")
    ev_dup = _make_ev_node("ev-dup", "Detect powershell.exe EncodedCommand execution via ScriptBlock logging", source="mitre_attack")
    ev_red = _make_ev_node("ev-red", "Detect powershell.exe EncodedCommand execution via ScriptBlock logging rules", source="mitre_attack")
    g = RuntimeKnowledgeGraph(nodes={ev_1.node_id: ev_1, ev_dup.node_id: ev_dup, ev_red.node_id: ev_red}, edges={})
    a52 = _make_a52_stub(
        start_nodes=["entity:attack_technique:T1059.001"],
        eligible_beh=["entity:attack_technique:T1059.001"],
        paths=[
            _valid_path("ev-1", rel="DETECTS", edge_id="e1"),
            _valid_path("ev-dup", rel="DETECTS", edge_id="e2"),
            _valid_path("ev-red", rel="DETECTS", edge_id="e3"),
        ],
    )
    res = svc.fuse(t, flat_results=[], a52_r2_result=a52, runtime_graph=g)
    assert "ev-1" in res["selected_evidence_ids"]
    assert res["selection_and_exclusion_reasons"]["ev-dup"] == "DUPLICATE_EVIDENCE"
    assert res["selection_and_exclusion_reasons"]["ev-red"] == "REDUNDANT_INFORMATION"


def test_10_budget_exhaustion_count_and_tokens():
    cfg = QualityGatedFusionConfig(max_supporting_evidence=2, max_context_tokens=35)
    svc = QualityGatedKGFusionService(config=cfg)
    t = _make_ticket("T-BUD-01", "PowerShell", "powershell.exe")
    flats = [
        _make_flat("ev-1", raw_val="powershell alpha one", rank=1, score=0.95),
        _make_flat("ev-2", raw_val="powershell beta two", rank=2, score=0.90),
        _make_flat("ev-3", raw_val="powershell gamma three", rank=3, score=0.85),
    ]
    res = svc.fuse(t, flat_results=flats)
    assert len(res["selected_evidence_ids"]) == 2
    assert res["selection_and_exclusion_reasons"]["ev-3"] == "BELOW_FUSION_BUDGET_CUTOFF"
    assert res["budget_consumption"]["evidence_count_used"] <= 2
    assert res["budget_consumption"]["estimated_tokens_used"] <= 35


def test_11_all_kg_rejected_and_flat_only_fallback():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-FALL-01", "PowerShell", "powershell.exe")
    flats = [_make_flat("ev-flat", raw_val="powershell.exe execution")]
    res = svc.fuse(t, flat_results=flats, a52_r2_result=None)
    assert res["selected_evidence_ids"] == ["ev-flat"]
    assert res["origin_attribution"]["FLAT_ONLY"] == 1
    assert res["stage_lineage_flags"]["kg_exclusive_evidence_selected"] is False


def test_12_determinism_and_no_downstream_overclaiming():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-DET-01", "PowerShell", "powershell.exe")
    flats = [_make_flat("ev-flat", raw_val="powershell.exe execution")]
    r1 = svc.fuse(t, flat_results=flats)
    r2 = svc.fuse(t, flat_results=flats)
    assert r1 == r2
    lc = r1["evidence_lifecycle"]
    assert lc["included_in_context"] is False
    assert lc["serialized_to_llm"] is False
    assert lc["cited_in_output"] is False
    assert lc["verified_contribution"] is False


def test_13_runtime_evaluation_isolation_fails_closed():
    svc = QualityGatedKGFusionService()
    t = _make_ticket("T-ISO-01", "PowerShell", "powershell.exe")
    with pytest.raises(TypeError):
        svc.fuse(t, runtime_graph=EvaluationLabelStore())  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Prohibited evaluation key"):
        svc.fuse(t, a52_r2_result={"nested": {"expected_attack_ids": ["T1059"]}})
