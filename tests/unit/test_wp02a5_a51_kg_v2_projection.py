"""AW09-WP02A.5-A5.1 — Authoritative KG V2 Projection, Isolation, Determinism & Traversal Tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader
from backend.graph.build_kg_v2_runtime import build_and_export_kg_v2_runtime
from backend.graph.graph_schema import GraphScope, RelationType
from backend.graph.knowledge_graph_builder import KnowledgeGraphBuilder

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_01_kg_v1_remains_byte_identical_and_default():
    assert RuntimeGraphLoader.DEFAULT_RUNTIME_DIR_REL == "outputs/kg_v1_runtime"
    v1_dir = REPO_ROOT / "outputs/kg_v1_runtime"
    assert hashlib.sha256((v1_dir / "runtime_manifest.json").read_bytes()).hexdigest() == "d8b9fcf8758ab9e4309850c8bf32b958a0c49dd8565b0a70c877eefa2e43b4be"
    assert hashlib.sha256((v1_dir / "runtime_nodes.jsonl").read_bytes()).hexdigest() == "c82a74f25788a72725a51bf315eb6d566f22c873257a856f0fe6edbd9af5553e"
    assert hashlib.sha256((v1_dir / "runtime_edges.jsonl").read_bytes()).hexdigest() == "55ab3b257fcd62dd8df3f45bf5000e044c3bdc926ae31fa9d27d3f3cb1c3c3b9"

    RuntimeGraphLoader.reset_cache()
    g1 = RuntimeGraphLoader.load_runtime_graph(repo_root=REPO_ROOT)
    assert len(g1.nodes) == 15200
    assert len(g1.edges) == 6640


def test_02_kg_v2_loads_cleanly_with_zero_leakage_and_zero_dangling():
    RuntimeGraphLoader.reset_cache()
    g2 = RuntimeGraphLoader.load_v2_runtime_graph(repo_root=REPO_ROOT)
    assert g2.stats["raw_artifact_physically_isolated"] is True
    assert g2.stats["raw_artifact_bgt_evidence_nodes"] == 0
    assert g2.stats["raw_artifact_scenario_nodes"] == 0
    assert g2.stats["evaluation_only_edges"] == 0
    for edge in g2.edges.values():
        assert edge.graph_scope != GraphScope.EVALUATION_ONLY
        assert edge.source_id in g2.nodes
        assert edge.target_id in g2.nodes
    assert "entity:threat_actor:t1041" not in g2.nodes


def test_03_authoritative_stix_materialization_and_relationships():
    RuntimeGraphLoader.reset_cache()
    g2 = RuntimeGraphLoader.load_v2_runtime_graph(repo_root=REPO_ROOT)

    for nid in (
        "strategy:DET0053",
        "analytic:AN0922",
        "strategy:DET0325",
        "strategy:DET0103",
        "entity:attack_technique:T1001",
        "entity:attack_technique:T1090.002",
        "entity:attack_technique:T1071",
        "entity:attack_tactic:TA0011",
        "entity:attack_technique:T1041",
        "entity:attack_technique:T1665",
        "entity:attack_technique:T1070.005",
    ):
        assert nid in g2.nodes, f"Missing expected V2 node: {nid}"

    edge_triples = {(e.source_id, e.relation_type, e.target_id) for e in g2.edges.values()}
    assert ("strategy:DET0053", RelationType.DETECTS, "entity:attack_technique:T1001") in edge_triples
    assert ("strategy:DET0325", RelationType.DETECTS, "entity:attack_technique:T1090.002") in edge_triples
    assert ("strategy:DET0103", RelationType.DETECTS, "entity:attack_technique:T1070.005") in edge_triples
    assert ("strategy:DET0325", RelationType.HAS_ANALYTIC, "analytic:AN0922") in edge_triples
    assert ("entity:attack_technique:T1071", RelationType.BELONGS_TO, "entity:attack_tactic:TA0011") in edge_triples

    # Evidence-to-object EVIDENCE_REFERS_TO links
    assert ("evidence:850021ee-995f-553b-ba1f-f9743381e122", RelationType.EVIDENCE_REFERS_TO, "strategy:DET0053") in edge_triples
    assert ("evidence:2a88917f-41b7-529b-a16c-862fb7181388", RelationType.EVIDENCE_REFERS_TO, "analytic:AN0922") in edge_triples
    assert ("evidence:ae640bf8-b7c7-5bea-a070-1e327f35fcbc", RelationType.EVIDENCE_REFERS_TO, "entity:attack_technique:T1041") in edge_triples
    assert ("evidence:54523049-f59c-53bc-829d-ff655fa7dd4c", RelationType.EVIDENCE_REFERS_TO, "entity:attack_technique:T1665") in edge_triples
    assert ("evidence:1d11ca96-b2c4-53b4-bc63-a470494cd202", RelationType.EVIDENCE_REFERS_TO, "entity:attack_tactic:TA0011") in edge_triples
    assert ("evidence:6a117e45-8231-5ef4-bc91-8a42c3257f20", RelationType.EVIDENCE_REFERS_TO, "telemetry:dc0084") in edge_triples


def test_04_bounded_graph_traversal_on_v2():
    RuntimeGraphLoader.reset_cache()
    svc = RuntimeGraphLoader.load_v2_graph_service(repo_root=REPO_ROOT)

    # Strategy evidence seed (DET0053)
    res_det = svc.expand(seed_evidence_ids=["850021ee-995f-553b-ba1f-f9743381e122"])
    assert any(n.node_id == "strategy:DET0053" for n in res_det.expanded_nodes)
    assert any(n.node_id == "entity:attack_technique:T1001" for n in res_det.expanded_nodes)

    # Analytic evidence seed (AN0922)
    res_an = svc.expand(seed_evidence_ids=["2a88917f-41b7-529b-a16c-862fb7181388"])
    assert any(n.node_id == "analytic:AN0922" for n in res_an.expanded_nodes)

    # Authoritative technique seed (T1071)
    res_tech = svc.expand(seed_node_ids=["entity:attack_technique:T1071"])
    assert any(n.node_id == "entity:attack_tactic:TA0011" for n in res_tech.expanded_nodes)

    # Benchmark-excluded & invalid seeds return 0 expanded nodes
    res_bgt = svc.expand(seed_evidence_ids=["96339f2e-f910-53d2-80cb-30a92c34db5d"])
    assert len(res_bgt.expanded_nodes) == 0
    res_inv = svc.expand(seed_node_ids=["entity:attack_technique:T999999"])
    assert len(res_inv.expanded_nodes) == 0


def test_05_two_independent_v2_builds_are_deterministic(tmp_path: Path):
    m1 = build_and_export_kg_v2_runtime(tmp_path / "b1")
    m2 = build_and_export_kg_v2_runtime(tmp_path / "b2")
    assert m1["nodes_file_hash"] == m2["nodes_file_hash"]
    assert m1["edges_file_hash"] == m2["edges_file_hash"]
    assert m1["deterministic_content_sha256"] == m2["deterministic_content_sha256"]
    assert m1["total_nodes"] == m2["total_nodes"]
    assert m1["total_edges"] == m2["total_edges"]


def test_06_default_v1_builder_unchanged():
    b_v1 = KnowledgeGraphBuilder(projection_version="v1")
    assert b_v1.projection_version == "v1"


def test_07_f01_technique_aliases_exclude_platforms_and_store_in_metadata():
    RuntimeGraphLoader.reset_cache()
    g2 = RuntimeGraphLoader.load_v2_runtime_graph(repo_root=REPO_ROOT)
    generic_platforms = {"Windows", "Linux", "macOS", "Network Devices", "Cloud", "SaaS", "IaaS", "Containers"}

    for nid in ("entity:attack_technique:T1041", "entity:attack_technique:T1071", "entity:attack_technique:T1665"):
        node = g2.get_node(nid)
        assert node is not None
        assert not (set(node.aliases) & generic_platforms), f"Platform leaked into aliases for {nid}: {node.aliases}"
        assert isinstance((node.metadata or {}).get("platforms"), list)


def test_08_f02_active_stix_index_and_quarantined_v1_identities():
    v2_man = json.loads((REPO_ROOT / "outputs/kg_v2_runtime/runtime_manifest.json").read_text(encoding="utf-8"))
    stix_stats = v2_man["stats"]["stix_loader_stats"]
    assert stix_stats["revoked_or_deprecated_skipped_count"] > 0
    assert stix_stats["quarantined_v1_identities_count"] >= 0

    RuntimeGraphLoader.reset_cache()
    g2 = RuntimeGraphLoader.load_v2_runtime_graph(repo_root=REPO_ROOT)
    # Non-STIX canonical entities are preserved, while misclassified t1041 is isolated
    assert "entity:threat_actor:t1041" not in g2.nodes
    assert any(getattr(n, "entity_type", None) in ("ipv4", "domain", "sha256") for n in g2.nodes.values())


def test_09_f03_evidence_refers_to_provenance_and_dual_key_rejection():
    from backend.graph.graph_schema import EvidenceNode
    from backend.graph.loaders.mitre_stix_loader import MITREAttackSTIXLoader, _compute_record_hash

    RuntimeGraphLoader.reset_cache()
    g2 = RuntimeGraphLoader.load_v2_runtime_graph(repo_root=REPO_ROOT)
    edges = [e for e in g2.get_outgoing("evidence:850021ee-995f-553b-ba1f-f9743381e122") if e.relation_type == RelationType.EVIDENCE_REFERS_TO]
    assert len(edges) == 1
    e = edges[0]
    assert e.metadata.get("derivation") == "exact_stix_id_and_external_id_match"
    assert e.metadata.get("derived_relationship_hash")
    assert e.provenance.source_record_hash != e.metadata["derived_relationship_hash"]

    # Recompute actual STIX object hash for DET0053
    stix = json.loads((REPO_ROOT / "datasets/attack-stix-data/enterprise-attack/enterprise-attack.json").read_text(encoding="utf-8"))
    det_obj = next(o for o in stix["objects"] if o.get("id") == e.provenance.source_record_id)
    assert e.provenance.source_record_hash == _compute_record_hash(det_obj)

    # Missing or conflicting dual-key must be excluded
    bad_ev_missing = EvidenceNode(
        node_id="evidence:bad-missing",
        evidence_id="bad-missing",
        evidence_role="reference_knowledge",
        evidence_type="detection",
        raw_value="DET0053",
        normalized_value="",
        source="mitre_attack",
        provenance={"source_record_id": det_obj["id"]},
    )
    bad_ev_mismatch = EvidenceNode(
        node_id="evidence:bad-mismatch",
        evidence_id="bad-mismatch",
        evidence_role="reference_knowledge",
        evidence_type="detection",
        raw_value="DET9999",
        normalized_value="DET9999",
        source="mitre_attack",
        provenance={"source_record_id": det_obj["id"]},
    )
    res = MITREAttackSTIXLoader(projection_version="v2", evidence_records=[bad_ev_missing, bad_ev_mismatch]).load()
    ev_edges = [x for x in res.edges if x.relation_type == RelationType.EVIDENCE_REFERS_TO]
    assert len(ev_edges) == 0
    assert res.stats["unmapped_mitre_evidence_count"] == 2


def test_10_f04_runtime_isolation_consistent_across_entrypoints():
    from backend.services.hybrid_retrieval_service import is_prohibited_runtime_evidence

    builder = KnowledgeGraphBuilder(projection_version="v2", deterministic_timestamp="2026-10-09T00:00:00+00:00")
    rt1 = builder.build_runtime_graph()
    rt2, eval_store = builder.build_runtime_and_evaluation()

    for rt in (rt1, rt2):
        assert len(rt.nodes) == len(rt1.nodes)
        assert len(rt.edges) == len(rt1.edges)
        bgt = [n for n in rt.nodes.values() if n.node_type.value == "evidence" and is_prohibited_runtime_evidence(n)]
        assert len(bgt) == 0
        assert all(e.graph_scope != GraphScope.EVALUATION_ONLY for e in rt.edges.values())
        # Legitimate non-ground-truth cti_realm evidence preserved
        assert any(getattr(n, "source", "") == "cti_realm" for n in rt.nodes.values() if n.node_type.value == "evidence")

    assert len(eval_store.evaluation_edges) > 0


def test_11_f05_manifest_counts_match_serialized_jsonl():
    v2_dir = REPO_ROOT / "outputs/kg_v2_runtime"
    man = json.loads((v2_dir / "runtime_manifest.json").read_text(encoding="utf-8"))
    nodes = [json.loads(line) for line in (v2_dir / "runtime_nodes.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    edges = [json.loads(line) for line in (v2_dir / "runtime_edges.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    assert man["total_nodes"] == len(nodes) == man["stats"]["total_nodes"]
    assert man["total_edges"] == len(edges) == man["stats"]["total_edges"]
    assert man["operational_edges"] == man["stats"]["operational_edges"]
    assert man["reference_edges"] == man["stats"]["reference_edges"]
    assert man["evaluation_only_edges"] == 0


def test_12_f06_protected_output_dir_guard_rejects_protected_paths():
    import pytest
    from backend.graph.build_kg_v2_runtime import validate_v2_output_dir

    for bad in (
        REPO_ROOT / "outputs/kg_v1_runtime",
        REPO_ROOT / "outputs/kg_v1_runtime/nested",
        REPO_ROOT / "outputs/kg_eval_labels",
        REPO_ROOT / "datasets/attack-stix-data",
        REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4",
    ):
        with pytest.raises(ValueError, match="PROTECTED_OUTPUT_DIRECTORY_FORBIDDEN"):
            validate_v2_output_dir(bad)
