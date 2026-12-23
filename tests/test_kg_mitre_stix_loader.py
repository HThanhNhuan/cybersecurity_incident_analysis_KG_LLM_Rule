"""Unit and Integration Tests for MITREAttackSTIXLoader (Phase KG-2).

Uses synthetic fixtures for isolated unit testing without depending on or contaminating
benchmark holdout sets (explicitly avoiding HOLDOUT-Q08).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from backend.graph.graph_schema import (
    EdgeConfidenceTier,
    NodeType,
    RelationType,
    build_analytic_node_id,
    build_entity_node_id,
    build_strategy_node_id,
)
from backend.graph.loaders.mitre_stix_loader import MITREAttackSTIXLoader


def _create_synthetic_stix_file(path: Path, objects: List[Dict[str, Any]]) -> Path:
    """Helper to write synthetic STIX 2.1 JSON."""
    doc = {
        "type": "bundle",
        "id": "bundle--synthetic-001",
        "objects": objects,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    return path


def test_synthetic_technique_to_tactic_belongs_to(tmp_path: Path) -> None:
    """Verify exact technique -> tactic BELONGS_TO extracted from kill_chain_phases."""
    file_path = tmp_path / "stix_belongs_to.json"
    objects = [
        {
            "type": "x-mitre-tactic",
            "id": "x-mitre-tactic--tac-1",
            "x_mitre_shortname": "credential-access",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "TA0006"}
            ],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--tech-1",
            "name": "Unsecured Credentials",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1552"}
            ],
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
            ],
        },
    ]
    _create_synthetic_stix_file(file_path, objects)

    loader = MITREAttackSTIXLoader(
        stix_path=file_path,
        canonical_entity_ids={"attack_technique:T1552", "attack_tactic:TA0006"},
    )
    result = loader.load()

    assert result.edge_count == 1
    edge = result.edges[0]
    assert edge.relation_type == RelationType.BELONGS_TO
    assert edge.source_id == "entity:attack_technique:T1552"
    assert edge.target_id == "entity:attack_tactic:TA0006"
    assert edge.confidence_tier == EdgeConfidenceTier.DETERMINISTIC
    assert edge.confidence == 1.0
    assert edge.provenance.is_deterministic is True
    assert result.stats["edges_by_relation"]["BELONGS_TO"] == 1


def test_synthetic_subtechnique_of(tmp_path: Path) -> None:
    """Verify subtechnique -> parent technique SUBTECHNIQUE_OF relation."""
    file_path = tmp_path / "stix_subtechnique.json"
    objects = [
        {
            "type": "attack-pattern",
            "id": "attack-pattern--sub-1",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1055.011"}
            ],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--parent-1",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1055"}
            ],
        },
        {
            "type": "relationship",
            "id": "relationship--rel-sub-1",
            "relationship_type": "subtechnique-of",
            "source_ref": "attack-pattern--sub-1",
            "target_ref": "attack-pattern--parent-1",
        },
    ]
    _create_synthetic_stix_file(file_path, objects)

    loader = MITREAttackSTIXLoader(
        stix_path=file_path,
        canonical_entity_ids={"attack_technique:T1055.011", "attack_technique:T1055"},
    )
    result = loader.load()

    assert result.edge_count == 1
    edge = result.edges[0]
    assert edge.relation_type == RelationType.SUBTECHNIQUE_OF
    assert edge.source_id == "entity:attack_technique:T1055.011"
    assert edge.target_id == "entity:attack_technique:T1055"
    assert edge.confidence_tier == EdgeConfidenceTier.DETERMINISTIC


def test_synthetic_actor_malware_tool_campaign_uses(tmp_path: Path) -> None:
    """Verify actor/malware/tool/campaign -> technique USES relationships."""
    file_path = tmp_path / "stix_uses.json"
    objects = [
        {
            "type": "intrusion-set",
            "id": "intrusion-set--act-1",
            "external_references": [{"source_name": "mitre-attack", "external_id": "G0007"}],
        },
        {
            "type": "malware",
            "id": "malware--mal-1",
            "external_references": [{"source_name": "mitre-attack", "external_id": "S0061"}],
        },
        {
            "type": "tool",
            "id": "tool--tool-1",
            "external_references": [{"source_name": "mitre-attack", "external_id": "S0039"}],
        },
        {
            "type": "campaign",
            "id": "campaign--camp-1",
            "external_references": [{"source_name": "mitre-attack", "external_id": "C0022"}],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--tech-1",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
        },
        {"type": "relationship", "id": "rel-1", "relationship_type": "uses", "source_ref": "intrusion-set--act-1", "target_ref": "attack-pattern--tech-1"},
        {"type": "relationship", "id": "rel-2", "relationship_type": "uses", "source_ref": "malware--mal-1", "target_ref": "attack-pattern--tech-1"},
        {"type": "relationship", "id": "rel-3", "relationship_type": "uses", "source_ref": "tool--tool-1", "target_ref": "attack-pattern--tech-1"},
        {"type": "relationship", "id": "rel-4", "relationship_type": "uses", "source_ref": "campaign--camp-1", "target_ref": "attack-pattern--tech-1"},
    ]
    _create_synthetic_stix_file(file_path, objects)

    loader = MITREAttackSTIXLoader(
        stix_path=file_path,
        canonical_entity_ids={
            "threat_actor:G0007",
            "malware:S0061",
            "tool:S0039",
            "campaign:C0022",
            "attack_technique:T1059",
        },
    )
    result = loader.load()

    assert result.edge_count == 4
    for edge in result.edges:
        assert edge.relation_type == RelationType.USES
        assert edge.target_id == "entity:attack_technique:T1059"

    sources = {e.source_id for e in result.edges}
    assert sources == {
        "entity:threat_actor:G0007",
        "entity:malware:S0061",
        "entity:tool:S0039",
        "entity:campaign:C0022",
    }


def test_synthetic_strategy_detects_technique(tmp_path: Path) -> None:
    """Verify DetectionStrategyNode -> technique DETECTS edge."""
    file_path = tmp_path / "stix_detects.json"
    objects = [
        {
            "type": "x-mitre-detection-strategy",
            "id": "x-mitre-detection-strategy--det-1",
            "name": "Audit Logging of Certificate Signing",
            "external_references": [{"source_name": "mitre-attack", "external_id": "DET0103"}],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--tech-1",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1552"}],
        },
        {
            "type": "relationship",
            "id": "relationship--det-rel-1",
            "relationship_type": "detects",
            "source_ref": "x-mitre-detection-strategy--det-1",
            "target_ref": "attack-pattern--tech-1",
        },
    ]
    _create_synthetic_stix_file(file_path, objects)

    loader = MITREAttackSTIXLoader(
        stix_path=file_path,
        canonical_entity_ids={"attack_technique:T1552"},
    )
    result = loader.load()

    assert result.node_count == 1
    assert result.nodes[0].node_id == "strategy:DET0103"
    assert result.nodes[0].node_type == NodeType.DETECTION_STRATEGY

    assert result.edge_count == 1
    edge = result.edges[0]
    assert edge.relation_type == RelationType.DETECTS
    assert edge.source_id == "strategy:DET0103"
    assert edge.target_id == "entity:attack_technique:T1552"
    assert edge.confidence_tier == EdgeConfidenceTier.DETERMINISTIC


def test_synthetic_has_analytic(tmp_path: Path) -> None:
    """Verify DetectionStrategyNode -> AnalyticNode HAS_ANALYTIC edge."""
    file_path = tmp_path / "stix_analytic.json"
    objects = [
        {
            "type": "x-mitre-detection-strategy",
            "id": "x-mitre-detection-strategy--det-1",
            "name": "Detection Strategy 0103",
            "external_references": [{"source_name": "mitre-attack", "external_id": "DET0103"}],
            "x_mitre_analytic_refs": ["x-mitre-analytic--an-1"],
        },
        {
            "type": "x-mitre-analytic",
            "id": "x-mitre-analytic--an-1",
            "name": "Analytic 0110",
            "external_references": [{"source_name": "mitre-attack", "external_id": "AN0110"}],
            "x_mitre_log_source_references": [{"name": "auditd:SYSCALL"}],
        },
    ]
    _create_synthetic_stix_file(file_path, objects)

    loader = MITREAttackSTIXLoader(
        stix_path=file_path,
        canonical_entity_ids=set(),
    )
    result = loader.load()

    assert result.node_count == 2
    strat_node = next(n for n in result.nodes if n.node_type == NodeType.DETECTION_STRATEGY)
    an_node = next(n for n in result.nodes if n.node_type == NodeType.ANALYTIC)
    assert strat_node.node_id == "strategy:DET0103"
    assert an_node.node_id == "analytic:AN0110"

    assert result.edge_count == 1
    edge = result.edges[0]
    assert edge.relation_type == RelationType.HAS_ANALYTIC
    assert edge.source_id == "strategy:DET0103"
    assert edge.target_id == "analytic:AN0110"


def test_synthetic_missing_canonical_entity_unresolved_no_dangling_edge(tmp_path: Path) -> None:
    """Verify that referencing an unindexed entity creates NO dangling edge and NO fabricated node."""
    file_path = tmp_path / "stix_missing.json"
    objects = [
        {
            "type": "x-mitre-detection-strategy",
            "id": "x-mitre-detection-strategy--det-1",
            "external_references": [{"source_name": "mitre-attack", "external_id": "DET0103"}],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--tech-unknown",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}],
        },
        {
            "type": "relationship",
            "id": "relationship--rel-1",
            "relationship_type": "detects",
            "source_ref": "x-mitre-detection-strategy--det-1",
            "target_ref": "attack-pattern--tech-unknown",
        },
    ]
    _create_synthetic_stix_file(file_path, objects)

    # Known canonical entities is empty (T9999 is missing)
    loader = MITREAttackSTIXLoader(
        stix_path=file_path,
        canonical_entity_ids=set(),
    )
    result = loader.load()

    # Strategy node loaded, but T9999 is NOT fabricated
    assert result.node_count == 1
    assert result.nodes[0].node_id == "strategy:DET0103"
    assert not any("T9999" in n.node_id for n in result.nodes)

    # Edge must NOT be created (zero dangling edges)
    assert result.edge_count == 0
    assert result.stats["unresolved_reference_count"] == 1


def test_synthetic_no_fuzzy_fallback(tmp_path: Path) -> None:
    """Verify strict exact matching: subtechnique T1552.001 is NOT fuzzily linked to parent T1552."""
    file_path = tmp_path / "stix_fuzzy.json"
    objects = [
        {
            "type": "x-mitre-detection-strategy",
            "id": "x-mitre-detection-strategy--det-1",
            "external_references": [{"source_name": "mitre-attack", "external_id": "DET0103"}],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--tech-sub",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1552.001"}],
        },
        {
            "type": "relationship",
            "id": "relationship--rel-1",
            "relationship_type": "detects",
            "source_ref": "x-mitre-detection-strategy--det-1",
            "target_ref": "attack-pattern--tech-sub",
        },
    ]
    _create_synthetic_stix_file(file_path, objects)

    # Only parent technique T1552 is known, NOT T1552.001
    loader = MITREAttackSTIXLoader(
        stix_path=file_path,
        canonical_entity_ids={"attack_technique:T1552"},
    )
    result = loader.load()

    # Zero edges: strict matching does NOT fall back to parent technique
    assert result.edge_count == 0
    assert result.stats["unresolved_reference_count"] == 1

def test_real_stix_disk_ingestion_deterministic_baseline() -> None:
    """Default KG baseline must resolve only DETERMINISTIC canonical entities."""
    loader = MITREAttackSTIXLoader()
    result = loader.load()

    assert result.stats["canonical_resolution_mode"] == "deterministic"
    assert result.stats["canonical_entities_indexed"] == 1412

    assert result.stats["strategies_loaded"] == 699
    assert result.stats["analytics_loaded"] == 1758
    assert result.node_count == 2457

    edges_by_rel = result.stats["edges_by_relation"]

    assert edges_by_rel["BELONGS_TO"] == 177
    assert edges_by_rel["SUBTECHNIQUE_OF"] == 45
    assert edges_by_rel["USES"] == 1216
    assert edges_by_rel["DETECTS"] == 140
    assert edges_by_rel["HAS_ANALYTIC"] == 1758

    assert result.edge_count == 3336
    assert result.stats["unresolved_reference_count"] == 17822

    for node in result.nodes:
        assert node.node_type in (
            NodeType.DETECTION_STRATEGY,
            NodeType.ANALYTIC,
        )


def test_real_stix_disk_ingestion_diagnostic_all_mode() -> None:
    """Diagnostic-only mode may resolve against all canonical entities."""
    loader = MITREAttackSTIXLoader(
        canonical_resolution_mode="all"
    )
    result = loader.load()

    assert result.stats["canonical_resolution_mode"] == "all"
    assert result.stats["canonical_entities_indexed"] == 3713

    edges_by_rel = result.stats["edges_by_relation"]

    assert edges_by_rel["BELONGS_TO"] == 910
    assert edges_by_rel["SUBTECHNIQUE_OF"] == 391
    assert edges_by_rel["USES"] == 14843
    assert edges_by_rel["DETECTS"] == 616
    assert edges_by_rel["HAS_ANALYTIC"] == 1758

    assert result.edge_count == 18518
    assert result.stats["unresolved_reference_count"] == 2640