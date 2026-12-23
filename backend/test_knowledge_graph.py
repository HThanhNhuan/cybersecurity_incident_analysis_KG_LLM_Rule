"""
Test script for KnowledgeGraphService.
Verifies building an in-memory NetworkX Knowledge Graph from verified CTI extraction results.
"""

import json
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.models.cti_extraction import CTIExtractionResult
from backend.models.knowledge_graph import NodeType
from backend.models.security_ticket import LLMClaim
from backend.services.cti_realm_loader import CTIRealmLoader
from backend.services.evidence_verification_service import EvidenceVerificationService
from backend.services.knowledge_graph_service import KnowledgeGraphService
from backend.services.llm_threat_extraction_service import (
    LLMThreatExtractionService,
    MockLLMClient,
)
from backend.services.mitre_attack_service import MITREAttackService


def test_knowledge_graph():
    # 1. Load real report (Report ID 2)
    loader = CTIRealmLoader()
    report = loader.get_report_by_id("2")
    assert report is not None, "Report ID 2 not found in CTI-REALM dataset"
    print(f"[*] Loaded CTI Report: [ID {report.id}] {report.title[:60]}...")

    # 2. Extract structured threat intelligence
    extraction_service = LLMThreatExtractionService(llm_client=MockLLMClient())
    extraction: CTIExtractionResult = extraction_service.extract(report)

    # Inject an UNVERIFIABLE claim to verify the graph strictly discards non-supported claims
    unverifiable_claim = LLMClaim(
        claim_id="CLM-UNVERIFIABLE-001",
        claim_type="technique_usage",
        subject="HallucinatedActor",
        relation="deploys_quantum_weapon",
        object="T9999",
        confidence=0.99,
        evidence_source="This ungrounded assertion never existed in the report.",
    )
    extraction.claims.append(unverifiable_claim)

    # 3. Verify all candidate claims
    mitre_service = MITREAttackService()
    verification_service = EvidenceVerificationService(mitre_service=mitre_service)
    verification_results = verification_service.verify_extraction(report, extraction)

    # 4. Construct Knowledge Graph
    kg_service = KnowledgeGraphService(mitre_service=mitre_service)
    kg_service.add_verified_extraction(report, extraction, verification_results)

    # -------------------------------------------------------------
    # 5. Assertions & Verification Checks
    # -------------------------------------------------------------

    # A. Unverifiable claim must NOT exist in the graph
    assert kg_service.get_node("threat_actor:hallucinatedactor") is None, (
        "Unverifiable subject node must NOT be present in Knowledge Graph"
    )
    assert kg_service.get_node("technique:T9999") is None, (
        "Unverifiable technique node must NOT be present in Knowledge Graph"
    )

    # B. Key entities must be present
    teamtnt_node = kg_service.get_node("threat_actor:teamtnt")
    assert teamtnt_node is not None, "ThreatActor TeamTNT node not found"
    assert teamtnt_node.node_type == NodeType.THREAT_ACTOR

    tech_node = kg_service.get_node("technique:T1036.003")
    assert tech_node is not None, "Technique T1036.003 node not found"
    assert tech_node.node_type == NodeType.ATTACK_TECHNIQUE
    assert "Rename Legitimate Utilities" in tech_node.name

    cve_node = kg_service.get_node("vulnerability:CVE-2021-25742")
    assert cve_node is not None, "CVE-2021-25742 node not found"
    assert cve_node.node_type == NodeType.VULNERABILITY

    report_node = kg_service.get_node("report:2")
    assert report_node is not None, "CTI Report node not found"
    assert report_node.node_type == NodeType.CTI_REPORT

    # C. IOC nodes must be present
    ioc_nodes = kg_service.find_nodes_by_type(NodeType.IOC)
    assert len(ioc_nodes) == 3, f"Expected 3 IOC nodes, got {len(ioc_nodes)}"
    ioc_values = {n.metadata.get("value") for n in ioc_nodes}
    assert "10.130.8.242" in ioc_values
    assert "ffe99296d0d826a4b27cc8812403965a" in ioc_values
    assert "CVE-2021-25742" in ioc_values

    # D. Deduplication check
    all_node_ids = list(kg_service._nodes.keys())
    assert len(all_node_ids) == len(set(all_node_ids)), "Duplicate node IDs detected in graph"

    # E. Check path from TeamTNT to T1036.003
    paths = kg_service.get_paths("threat_actor:teamtnt", "technique:T1036.003")
    assert len(paths) >= 1, "Expected directed path from TeamTNT to T1036.003"
    assert paths[0] == ["threat_actor:teamtnt", "technique:T1036.003"]

    # F. Check edge provenance
    teamtnt_edges = [
        e for e in kg_service._edges.values()
        if e.source_node_id == "threat_actor:teamtnt" and e.target_node_id == "technique:T1036.003"
    ]
    assert len(teamtnt_edges) == 1
    edge = teamtnt_edges[0]
    assert edge.relation == "uses_technique"
    assert edge.claim_id == "CLM-R2-002"
    assert edge.support_score == 1.0
    assert edge.verifier == "rule_based_baseline_v1"
    assert edge.evidence_source is not None and len(edge.evidence_source) > 0
    assert edge.report_id == "2"

    # -------------------------------------------------------------
    # 6. Print Summary Outputs
    # -------------------------------------------------------------
    print("\n" + "=" * 60)
    print("=== KNOWLEDGE GRAPH SUMMARY ===")
    print("=" * 60)
    print(f"Total Nodes: {kg_service.node_count()}")
    print(f"Total Edges: {kg_service.edge_count()}")

    print("\n--- NODES BY TYPE ---")
    for ntype in NodeType:
        nodes = kg_service.find_nodes_by_type(ntype)
        if nodes:
            print(f"[{ntype.value.upper()}] ({len(nodes)}):")
            for n in nodes:
                print(f"  - {n.node_id} (Name: '{n.name}')")

    print("\n--- EDGES ORIGINATING FROM TeamTNT ---")
    out_edges = [e for e in kg_service._edges.values() if e.source_node_id == "threat_actor:teamtnt"]
    for e in out_edges:
        print(f"  ({e.source_node_id}) -[{e.relation}]-> ({e.target_node_id})")
        print(f"    Claim ID:        {e.claim_id}")
        print(f"    Support Score:   {e.support_score}")
        print(f"    Verifier:        {e.verifier}")
        print(f"    Evidence Source: \"{e.evidence_source}\"")

    print(f"\n--- PATHS FROM TeamTNT TO T1036.003 ---")
    for p in paths:
        print(f"  Path: {' -> '.join(p)}")

    print("\n--- PARTIAL JSON EXPORT (FIRST 3 NODES & 3 EDGES) ---")
    export = kg_service.export_json()
    partial_export = {
        "node_count": export["node_count"],
        "edge_count": export["edge_count"],
        "nodes_sample": export["nodes"][:3],
        "edges_sample": export["edges"][:3],
    }
    print(json.dumps(partial_export, indent=2))

    print("\n=== TEST PASSED SUCCESSFULLY ===")


if __name__ == "__main__":
    test_knowledge_graph()

