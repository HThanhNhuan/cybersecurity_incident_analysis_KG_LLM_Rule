"""Unit and Integration Tests for CanonicalEntityLoader (Phase KG-2).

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
    GraphScope,
    NodeType,
    RelationType,
    build_entity_node_id,
    build_evidence_node_id,
    generate_deterministic_edge_id,
)
from backend.graph.loaders.canonical_entity_loader import CanonicalEntityLoader


def _create_synthetic_canonical_file(path: Path, items: List[Dict[str, Any]]) -> Path:
    """Helper to write synthetic canonical entity JSON."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=2)
    return path


def test_synthetic_deterministic_entity_loaded(tmp_path: Path) -> None:
    """Verify that DETERMINISTIC canonical entities are loaded with Tier 1 edges."""
    file_path = tmp_path / "canonical_sample.json"
    sample_data = [
        {
            "canonical_entity_id": "attack_technique:T1552",
            "entity_type": "attack_technique",
            "canonical_value": "T1552",
            "display_name": "Unsecured Credentials",
            "aliases": ["T1552"],
            "source_evidence_ids": ["ev-101", "ev-102"],
            "resolution_strength": "DETERMINISTIC",
            "resolution_basis": ["exact_normalized_indicator"],
        }
    ]
    _create_synthetic_canonical_file(file_path, sample_data)

    loader = CanonicalEntityLoader(
        canonical_entities_path=file_path,
        known_evidence_ids={"ev-101", "ev-102"},
        include_strong=False,
    )
    result = loader.load()

    assert result.node_count == 1
    assert result.edge_count == 2
    node = result.nodes[0]
    assert node.node_id == "entity:attack_technique:T1552"
    assert node.node_type == NodeType.CANONICAL_ENTITY
    assert node.canonical_value == "T1552"
    assert node.resolution_strength == "DETERMINISTIC"

    # Verify edge invariants
    for edge in result.edges:
        assert edge.relation_type == RelationType.EVIDENCE_REFERS_TO
        assert edge.confidence_tier == EdgeConfidenceTier.DETERMINISTIC
        assert edge.confidence == 1.0
        assert edge.provenance.is_deterministic is True
        assert edge.target_id == "entity:attack_technique:T1552"
        expected_id = generate_deterministic_edge_id(
            edge.source_id, RelationType.EVIDENCE_REFERS_TO, edge.target_id
        )
        assert edge.edge_id == expected_id


def test_synthetic_strong_excluded_by_default(tmp_path: Path) -> None:
    """Verify that STRONG entities are excluded by default in Tier 1 baseline."""
    file_path = tmp_path / "canonical_strong.json"
    sample_data = [
        {
            "canonical_entity_id": "attack_technique:T1552",
            "entity_type": "attack_technique",
            "canonical_value": "T1552",
            "display_name": "Unsecured Credentials",
            "aliases": [],
            "source_evidence_ids": ["ev-101"],
            "resolution_strength": "DETERMINISTIC",
        },
        {
            "canonical_entity_id": "domain:suspicious.org",
            "entity_type": "domain",
            "canonical_value": "suspicious.org",
            "display_name": "suspicious.org",
            "aliases": [],
            "source_evidence_ids": ["ev-201"],
            "resolution_strength": "STRONG",
        },
    ]
    _create_synthetic_canonical_file(file_path, sample_data)

    loader = CanonicalEntityLoader(
        canonical_entities_path=file_path,
        known_evidence_ids={"ev-101", "ev-201"},
        include_strong=False,
    )
    result = loader.load()

    assert result.node_count == 1
    assert result.nodes[0].canonical_entity_id == "attack_technique:T1552"
    assert result.stats["deterministic_entities_loaded"] == 1
    assert result.stats["strong_entities_skipped_baseline"] == 1
    assert result.stats["strong_entities_loaded"] == 0
    assert result.edge_count == 1
    assert result.edges[0].confidence_tier == EdgeConfidenceTier.DETERMINISTIC


def test_synthetic_strong_included_when_requested(tmp_path: Path) -> None:
    """Verify that STRONG entities are loaded with Tier 2 properties when include_strong=True."""
    file_path = tmp_path / "canonical_strong_inc.json"
    sample_data = [
        {
            "canonical_entity_id": "domain:suspicious.org",
            "entity_type": "domain",
            "canonical_value": "suspicious.org",
            "display_name": "suspicious.org",
            "aliases": [],
            "source_evidence_ids": ["ev-201"],
            "resolution_strength": "STRONG",
        }
    ]
    _create_synthetic_canonical_file(file_path, sample_data)

    loader = CanonicalEntityLoader(
        canonical_entities_path=file_path,
        known_evidence_ids={"ev-201"},
        include_strong=True,
    )
    result = loader.load()

    assert result.node_count == 1
    assert result.edge_count == 1
    edge = result.edges[0]
    assert edge.confidence_tier == EdgeConfidenceTier.STRONG
    assert edge.confidence == 0.90
    assert edge.provenance.is_deterministic is False
    assert result.stats["strong_entities_loaded"] == 1
    assert result.stats["strong_entities_skipped_baseline"] == 0


def test_synthetic_candidate_never_loaded(tmp_path: Path) -> None:
    """Verify that CANDIDATE items are never loaded into the runtime graph."""
    file_path = tmp_path / "canonical_candidate.json"
    sample_data = [
        {
            "canonical_entity_id": "malware:WiperVariant",
            "entity_type": "malware",
            "canonical_value": "WiperVariant",
            "display_name": "Wiper Variant",
            "aliases": [],
            "source_evidence_ids": ["ev-999"],
            "resolution_strength": "CANDIDATE",
        }
    ]
    _create_synthetic_canonical_file(file_path, sample_data)

    loader = CanonicalEntityLoader(
        canonical_entities_path=file_path,
        known_evidence_ids={"ev-999"},
        include_strong=True,  # even with include_strong=True
    )
    result = loader.load()

    assert result.node_count == 0
    assert result.edge_count == 0


def test_synthetic_none_unmatched_skipped_in_baseline(tmp_path: Path) -> None:
    """Verify that singleton NONE entities are skipped in baseline."""
    file_path = tmp_path / "canonical_none.json"
    sample_data = [
        {
            "canonical_entity_id": "url:https://singleton.local",
            "entity_type": "url",
            "canonical_value": "https://singleton.local",
            "display_name": "https://singleton.local",
            "aliases": [],
            "source_evidence_ids": ["ev-single"],
            "resolution_strength": "NONE",
        }
    ]
    _create_synthetic_canonical_file(file_path, sample_data)

    loader = CanonicalEntityLoader(
        canonical_entities_path=file_path,
        known_evidence_ids={"ev-single"},
        include_strong=False,
    )
    result = loader.load()

    assert result.node_count == 0
    assert result.edge_count == 0
    assert result.stats["none_entities_skipped"] == 1


def test_synthetic_evidence_refers_to_only_for_known_evidence(tmp_path: Path) -> None:
    """Verify that EVIDENCE_REFERS_TO edges are created ONLY for known evidence IDs."""
    file_path = tmp_path / "canonical_missing_ev.json"
    sample_data = [
        {
            "canonical_entity_id": "threat_actor:G0007",
            "entity_type": "threat_actor",
            "canonical_value": "G0007",
            "display_name": "APT28",
            "aliases": ["Fancy Bear"],
            "source_evidence_ids": ["ev-known-01", "ev-unknown-02"],
            "resolution_strength": "DETERMINISTIC",
        }
    ]
    _create_synthetic_canonical_file(file_path, sample_data)

    # Only ev-known-01 exists in the evidence registry
    loader = CanonicalEntityLoader(
        canonical_entities_path=file_path,
        known_evidence_ids={"ev-known-01"},
        include_strong=False,
    )
    result = loader.load()

    assert result.node_count == 1
    assert result.edge_count == 1
    assert result.edges[0].source_id == build_evidence_node_id("ev-known-01")

    # Unresolved evidence tracked, zero fabricated nodes
    assert "ev-unknown-02" in result.stats["unresolved_source_evidence_ids"]
    assert result.stats["unresolved_source_evidence_count"] == 1
    assert not any(n.node_id == build_evidence_node_id("ev-unknown-02") for n in result.nodes)


def test_synthetic_entity_type_counts_correct(tmp_path: Path) -> None:
    """Verify that type count breakdown matches loaded entity types."""
    file_path = tmp_path / "canonical_types.json"
    sample_data = [
        {
            "canonical_entity_id": "attack_technique:T1059",
            "entity_type": "attack_technique",
            "canonical_value": "T1059",
            "display_name": "Command and Scripting Interpreter",
            "aliases": [],
            "source_evidence_ids": ["ev-1"],
            "resolution_strength": "DETERMINISTIC",
        },
        {
            "canonical_entity_id": "ipv4:198.51.100.1",
            "entity_type": "ipv4",
            "canonical_value": "198.51.100.1",
            "display_name": "198.51.100.1",
            "aliases": [],
            "source_evidence_ids": ["ev-2"],
            "resolution_strength": "DETERMINISTIC",
        },
        {
            "canonical_entity_id": "malware:S0001",
            "entity_type": "malware",
            "canonical_value": "S0001",
            "display_name": "Trojan.Fake",
            "aliases": [],
            "source_evidence_ids": ["ev-3"],
            "resolution_strength": "DETERMINISTIC",
        },
    ]
    _create_synthetic_canonical_file(file_path, sample_data)

    loader = CanonicalEntityLoader(
        canonical_entities_path=file_path,
        known_evidence_ids={"ev-1", "ev-2", "ev-3"},
        include_strong=False,
    )
    result = loader.load()

    counts = result.stats["counts_by_entity_type"]
    assert counts["attack_technique"] == 1
    assert counts["ipv4"] == 1
    assert counts["malware"] == 1


def test_real_canonical_entities_disk_ingestion() -> None:
    """Integration test against actual repository canonical entities artifact."""
    loader = CanonicalEntityLoader(include_strong=False)
    result = loader.load()

    assert result.stats["canonical_entities_total_in_source"] == 3713
    assert result.stats["deterministic_entities_loaded"] == 1412
    assert result.stats["strong_entities_skipped_baseline"] == 35
    assert result.stats["none_entities_skipped"] == 2266
    assert result.stats["evidence_refers_to_edges_created"] == 3398
    assert result.stats["unresolved_source_evidence_count"] == 0

    assert result.node_count == 1412
    assert result.edge_count == 3398

    # Verify counts by entity type on real data
    types = result.stats["counts_by_entity_type"]
    assert types["attack_technique"] == 200
    assert types["attack_tactic"] == 6
    assert types["threat_actor"] == 103
    assert types["malware"] == 8
    assert types["tool"] == 11
    assert types["ipv4"] == 64
    assert types["domain"] == 23
    assert types["url"] == 119
    assert types["md5"] == 292
    assert types["sha1"] == 292
    assert types["sha256"] == 293
    assert types["cve"] == 1


def test_canonical_evidence_scope_classification(tmp_path: Path) -> None:
    """Verify benchmark ground-truth evidence is scoped EVALUATION_ONLY while observation evidence is OPERATIONAL."""
    file_path = tmp_path / "canonical_scopes.json"
    sample_data = [
        {
            "canonical_entity_id": "attack_technique:T1059",
            "entity_type": "attack_technique",
            "canonical_value": "T1059",
            "display_name": "Command and Scripting Interpreter",
            "aliases": ["T1059"],
            "source_evidence_ids": ["ev-gt-001", "ev-obs-001"],
            "resolution_strength": "DETERMINISTIC",
            "resolution_basis": ["exact_normalized_indicator"],
        }
    ]
    _create_synthetic_canonical_file(file_path, sample_data)

    evidence_roles = {
        "ev-gt-001": "benchmark_ground_truth",
        "ev-obs-001": "observation",
    }

    loader = CanonicalEntityLoader(
        canonical_entities_path=file_path,
        known_evidence_ids=evidence_roles,
        include_strong=False,
    )
    result = loader.load()

    assert result.edge_count == 2
    edges_by_src = {e.source_id: e for e in result.edges}

    # Benchmark Ground Truth evidence must be EVALUATION_ONLY and non-traversable
    gt_edge = edges_by_src["evidence:ev-gt-001"]
    assert gt_edge.graph_scope == GraphScope.EVALUATION_ONLY
    assert gt_edge.is_traversable is False
    assert gt_edge.metadata["evidence_role"] == "benchmark_ground_truth"

    # Runtime observation evidence must be OPERATIONAL and traversable
    obs_edge = edges_by_src["evidence:ev-obs-001"]
    assert obs_edge.graph_scope == GraphScope.OPERATIONAL
    assert obs_edge.is_traversable is True
    assert obs_edge.metadata["evidence_role"] == "observation"

