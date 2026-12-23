"""Tests for Knowledge Graph v1 CTI-REALM Loader.

Covers:
- Synthetic fixture testing without HOLDOUT-Q08
- Node ID uniqueness and deterministic edge IDs
- Correct scenario-to-evidence linkage
- Exact sample-to-answer joining
- Multiple telemetry sources and techniques per scenario
- Missing answer and missing evidence handling
- Strict exact matching without non-deterministic fallback (negative tests)
- Detection objective provenance answer hash verification
- Confidence tier enforcement (Tier 1 DETERMINISTIC only)
- Semantic technique synthesis prohibition in KG-1
- Provenance validation on all edges
- Prevention of duplicate logical edges
- Real CTI-REALM benchmark dataset integration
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
    generate_deterministic_edge_id,
)
from backend.graph.loaders.cti_realm_loader import CTIRealmGraphLoader, _compute_record_hash


@pytest.fixture
def synthetic_cti_realm_data(tmp_path: Path) -> Dict[str, Path]:
    """Construct synthetic CTI-REALM dataset fixtures.
    
    IMPORTANT: Does NOT use HOLDOUT-Q08. Uses synthetic identifiers.
    """
    samples_file = tmp_path / "synthetic_samples.jsonl"
    answers_file = tmp_path / "synthetic_answers.jsonl"
    catalog_file = tmp_path / "synthetic_catalog.json"

    # 1. Samples:
    # - synth_001: complete scenario with 2 telemetry sources and 2 techniques
    # - synth_002: scenario with missing answer and partial evidence
    # - synth_003: scenario with missing evidence in catalog
    samples = [
        {
            "id": "synth_001",
            "simulation": "synth_sim_alpha",
            "ground_truth": {
                "mitre_techniques": ["T1059", "T1078"],
                "data_sources": ["SysmonLinux", "Auditd"],
            },
        },
        {
            "id": "synth_002",
            "simulation": "synth_sim_beta",
            "ground_truth": {
                "mitre_techniques": ["T1003"],
                "data_sources": ["WindowsSecurity"],
            },
        },
        {
            "id": "synth_003",
            "simulation": "synth_sim_gamma",
            "ground_truth": {
                "mitre_techniques": ["T1566"],
                "data_sources": ["EmailGateway"],
            },
        },
    ]

    with open(samples_file, "w", encoding="utf-8") as f:
        for s in samples:
            f.write(json.dumps(s) + "\n")

    # 2. Answers:
    # synth_001 has answer; synth_002 is MISSING; synth_003 has answer
    answers = [
        {
            "id": "synth_001",
            "detection_description": "Detect malicious bash execution and account tampering.",
        },
        {
            "id": "synth_003",
            "detection_description": "Detect phishing email delivery with suspicious attachments.",
        },
    ]

    with open(answers_file, "w", encoding="utf-8") as f:
        for a in answers:
            f.write(json.dumps(a) + "\n")

    # 3. Evidence Catalog:
    records = [
        # synth_001 detection objective
        {
            "evidence_id": "00000000-0000-0000-0001-000000000001",
            "evidence_role": "benchmark_ground_truth",
            "evidence_type": "detection",
            "raw_value": "Detect malicious bash execution and account tampering.",
            "normalized_value": "detect malicious bash execution and account tampering.",
            "context": "Detection prompt for synth_001",
            "quality_flags": ["benchmark_objective_prompt"],
            "provenance": {
                "source_collection": "cti_realm_benchmark",
                "source_record_id": "synth_001",
                "source_file": "synthetic_samples.jsonl",
            },
        },
        # synth_001 telemetry 1
        {
            "evidence_id": "00000000-0000-0000-0001-000000000002",
            "evidence_role": "benchmark_ground_truth",
            "evidence_type": "telemetry",
            "raw_value": "SysmonLinux",
            "normalized_value": "sysmonlinux",
            "context": "Required telemetry for synth_001",
            "quality_flags": ["benchmark_data_source_requirement"],
            "provenance": {
                "source_collection": "cti_realm_benchmark",
                "source_record_id": "synth_001",
                "source_file": "synthetic_samples.jsonl",
            },
        },
        # synth_001 telemetry 2
        {
            "evidence_id": "00000000-0000-0000-0001-000000000003",
            "evidence_role": "benchmark_ground_truth",
            "evidence_type": "telemetry",
            "raw_value": "Auditd",
            "normalized_value": "auditd",
            "context": "Required auditd telemetry for synth_001",
            "quality_flags": ["benchmark_data_source_requirement"],
            "provenance": {
                "source_collection": "cti_realm_benchmark",
                "source_record_id": "synth_001",
                "source_file": "synthetic_samples.jsonl",
            },
        },
        # synth_001 attack mapping 1
        {
            "evidence_id": "00000000-0000-0000-0001-000000000004",
            "evidence_role": "benchmark_ground_truth",
            "evidence_type": "attack_mapping",
            "raw_value": "T1059",
            "normalized_value": "T1059",
            "context": "ATT&CK mapping for synth_001",
            "quality_flags": ["benchmark_ground_truth_label"],
            "provenance": {
                "source_collection": "cti_realm_benchmark",
                "source_record_id": "synth_001",
                "source_file": "synthetic_samples.jsonl",
            },
        },
        # synth_001 attack mapping 2
        {
            "evidence_id": "00000000-0000-0000-0001-000000000005",
            "evidence_role": "benchmark_ground_truth",
            "evidence_type": "attack_mapping",
            "raw_value": "T1078",
            "normalized_value": "T1078",
            "context": "ATT&CK mapping for synth_001",
            "quality_flags": ["benchmark_ground_truth_label"],
            "provenance": {
                "source_collection": "cti_realm_benchmark",
                "source_record_id": "synth_001",
                "source_file": "synthetic_samples.jsonl",
            },
        },
        # synth_002 telemetry (has telemetry but MISSING attack_mapping)
        {
            "evidence_id": "00000000-0000-0000-0002-000000000001",
            "evidence_role": "benchmark_ground_truth",
            "evidence_type": "telemetry",
            "raw_value": "WindowsSecurity",
            "normalized_value": "windowssecurity",
            "context": "Required security telemetry for synth_002",
            "quality_flags": ["benchmark_data_source_requirement"],
            "provenance": {
                "source_collection": "cti_realm_benchmark",
                "source_record_id": "synth_002",
                "source_file": "synthetic_samples.jsonl",
            },
        },
    ]

    with open(catalog_file, "w", encoding="utf-8") as f:
        json.dump({"records": records}, f)

    return {
        "samples": samples_file,
        "answers": answers_file,
        "catalog": catalog_file,
    }


# =====================================================================
# SYNTHETIC FIXTURE TESTS
# =====================================================================

def test_synthetic_fixture_loader_basic(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify basic extraction on synthetic CTI-REALM fixture."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    assert result.node_count > 0
    assert result.edge_count > 0
    assert result.stats["number_of_scenarios"] == 3


def test_unique_node_ids(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify all extracted nodes have globally unique deterministic node_ids."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    node_ids = [n.node_id for n in result.nodes]
    assert len(node_ids) == len(set(node_ids)), "Duplicate node_id detected!"


def test_deterministic_edge_ids(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify edge_ids are reproducible and unique."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    res1 = loader.load()
    res2 = loader.load()

    edges1 = {e.edge_id: (e.source_id, e.relation_type, e.target_id) for e in res1.edges}
    edges2 = {e.edge_id: (e.source_id, e.relation_type, e.target_id) for e in res2.edges}

    assert edges1 == edges2, "Edge IDs are not deterministic across multiple runs!"


def test_correct_scenario_to_evidence_linkage(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify explicit scenario-to-evidence links for complete scenario synth_001."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    scenario_id = "scenario:synth_001"

    # HAS_DETECTION_OBJECTIVE
    det_edges = [
        e for e in result.edges
        if e.source_id == scenario_id and e.relation_type == RelationType.HAS_DETECTION_OBJECTIVE
    ]
    assert len(det_edges) == 1
    assert det_edges[0].target_id == "evidence:00000000-0000-0000-0001-000000000001"

    # REQUIRES_TELEMETRY_EVIDENCE
    tel_edges = [
        e for e in result.edges
        if e.source_id == scenario_id and e.relation_type == RelationType.REQUIRES_TELEMETRY_EVIDENCE
    ]
    assert len(tel_edges) == 2
    tel_targets = {e.target_id for e in tel_edges}
    assert "evidence:00000000-0000-0000-0001-000000000002" in tel_targets
    assert "evidence:00000000-0000-0000-0001-000000000003" in tel_targets

    # MAPS_TO_TECHNIQUE_EVIDENCE
    tech_edges = [
        e for e in result.edges
        if e.source_id == scenario_id and e.relation_type == RelationType.MAPS_TO_TECHNIQUE_EVIDENCE
    ]
    assert len(tech_edges) == 2
    tech_targets = {e.target_id for e in tech_edges}
    assert "evidence:00000000-0000-0000-0001-000000000004" in tech_targets
    assert "evidence:00000000-0000-0000-0001-000000000005" in tech_targets

    # RELATED_TO_SCENARIO (reverse edges)
    rel_edges = [
        e for e in result.edges
        if e.target_id == scenario_id and e.relation_type == RelationType.RELATED_TO_SCENARIO
    ]
    assert len(rel_edges) == 5  # 1 det + 2 tel + 2 tech


def test_sample_answer_exact_join(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify exact sample-to-answer join and missing answer handling."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    # synth_001 and synth_003 have answers; synth_002 does NOT
    det_edges = [e for e in result.edges if e.relation_type == RelationType.HAS_DETECTION_OBJECTIVE]
    # synth_001 has detection evidence in catalog; synth_003 does NOT have detection evidence
    assert len(det_edges) == 1
    assert det_edges[0].source_id == "scenario:synth_001"

    # synth_002 should be in skipped_missing_answers
    assert "synth_002" in result.stats["skipped_missing_answers"]
    assert result.stats["skipped_missing_answers_count"] == 1


def test_multiple_telemetry_sources_per_scenario(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify scenarios with multiple telemetry data sources generate distinct edges."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    scenario_id = "scenario:synth_001"

    # Concept requirement edges
    req_concept_edges = [
        e for e in result.edges
        if e.source_id == scenario_id and e.relation_type == RelationType.REQUIRES_TELEMETRY
    ]
    assert len(req_concept_edges) == 2
    concept_targets = {e.target_id for e in req_concept_edges}
    assert "telemetry:sysmonlinux" in concept_targets
    assert "telemetry:auditd" in concept_targets


def test_multiple_techniques_per_scenario(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify scenarios with multiple techniques produce multiple technique evidence links."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    scenario_id = "scenario:synth_001"
    tech_ev_edges = [
        e for e in result.edges
        if e.source_id == scenario_id and e.relation_type == RelationType.MAPS_TO_TECHNIQUE_EVIDENCE
    ]
    assert len(tech_ev_edges) == 2


def test_missing_evidence_behavior(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify missing catalog evidence records are tracked cleanly in statistics."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    missing_ev = result.stats["skipped_missing_evidence"]
    assert len(missing_ev) > 0

    # synth_002 has no attack_mapping evidence
    missing_tasks = {m["task_id"] for m in missing_ev}
    assert "synth_002" in missing_tasks
    # synth_003 has no detection, telemetry, or attack_mapping evidence
    assert "synth_003" in missing_tasks


def test_no_candidate_or_strong_edges_in_tier_1_path(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify all generated edges are Tier 1 DETERMINISTIC with confidence=1.0."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    for edge in result.edges:
        assert edge.confidence_tier == EdgeConfidenceTier.DETERMINISTIC, (
            f"Edge {edge.edge_id} has non-deterministic tier: {edge.confidence_tier}"
        )
        assert edge.confidence == 1.0, f"Edge {edge.edge_id} confidence is not 1.0"
        assert edge.provenance.is_deterministic is True


def test_provenance_present_on_every_edge(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify granular provenance metadata exists on every edge."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    for edge in result.edges:
        assert edge.provenance is not None
        assert edge.provenance.source_file != ""
        assert edge.provenance.source_collection == "cti_realm_benchmark"
        assert edge.provenance.loader_module == "CTIRealmGraphLoader"
        assert edge.provenance.extracted_at != ""


def test_duplicate_logical_edges_prevented(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify zero duplicate logical (source_id, relation_type, target_id) edge keys."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    edge_keys = [(e.source_id, e.relation_type.value, e.target_id) for e in result.edges]
    assert len(edge_keys) == len(set(edge_keys)), "Duplicate logical edge key detected!"


# =====================================================================
# NEGATIVE TESTS & HARDENING VERIFICATION (KG-1.1)
# =====================================================================

def test_mismatched_telemetry_not_linked(tmp_path: Path) -> None:
    """Verify that when a scenario requires telemetry A, but catalog only has telemetry B,
    no REQUIRES_TELEMETRY_EVIDENCE or GROUNDED_IN_TELEMETRY edge is created (no fallback)."""
    samples_file = tmp_path / "mismatch_samples.jsonl"
    answers_file = tmp_path / "mismatch_answers.jsonl"
    catalog_file = tmp_path / "mismatch_catalog.json"

    with open(samples_file, "w", encoding="utf-8") as f:
        f.write(json.dumps({
            "id": "scen_mismatch_tel",
            "simulation": "sim_tel",
            "ground_truth": {
                "mitre_techniques": ["T1001"],
                "data_sources": ["AKSAudit"],  # requires AKSAudit
            },
        }) + "\n")

    with open(answers_file, "w", encoding="utf-8") as f:
        f.write(json.dumps({"id": "scen_mismatch_tel", "detection_description": "test detection"}) + "\n")

    # Catalog has a telemetry record, but for a DIFFERENT source "OtherTelemetry"
    records = [{
        "evidence_id": "99999999-9999-9999-9999-000000000001",
        "evidence_role": "benchmark_ground_truth",
        "evidence_type": "telemetry",
        "raw_value": "OtherTelemetry",
        "normalized_value": "othertelemetry",
        "provenance": {
            "source_collection": "cti_realm_benchmark",
            "source_record_id": "scen_mismatch_tel",
            "source_file": "mismatch_samples.jsonl",
        },
    }]

    with open(catalog_file, "w", encoding="utf-8") as f:
        json.dump({"records": records}, f)

    loader = CTIRealmGraphLoader(
        samples_path=samples_file,
        answers_path=answers_file,
        catalog_cache_path=catalog_file,
    )
    result = loader.load()

    # Scenario -> REQUIRES_TELEMETRY -> telemetry:aksaudit SHOULD be created (concept requirement)
    req_edges = [e for e in result.edges if e.relation_type == RelationType.REQUIRES_TELEMETRY]
    assert len(req_edges) == 1
    assert req_edges[0].target_id == "telemetry:aksaudit"

    # MUST NOT create REQUIRES_TELEMETRY_EVIDENCE edge to the mismatched evidence
    tel_ev_edges = [e for e in result.edges if e.relation_type == RelationType.REQUIRES_TELEMETRY_EVIDENCE]
    assert len(tel_ev_edges) == 0, "Mismatched telemetry evidence was erroneously linked!"

    # MUST NOT create GROUNDED_IN_TELEMETRY edge
    grounded_edges = [e for e in result.edges if e.relation_type == RelationType.GROUNDED_IN_TELEMETRY]
    assert len(grounded_edges) == 0, "Mismatched telemetry was erroneously grounded!"

    # Missing evidence must be logged in statistics
    skipped = result.stats["skipped_missing_evidence"]
    assert any(s["task_id"] == "scen_mismatch_tel" and s["missing_type"] == "telemetry" for s in skipped)


def test_mismatched_technique_not_linked(tmp_path: Path) -> None:
    """Verify that when a scenario maps to technique T1552, but catalog only has T1059,
    no MAPS_TO_TECHNIQUE_EVIDENCE edge is created (no fallback)."""
    samples_file = tmp_path / "mismatch_tech_samples.jsonl"
    answers_file = tmp_path / "mismatch_tech_answers.jsonl"
    catalog_file = tmp_path / "mismatch_tech_catalog.json"

    with open(samples_file, "w", encoding="utf-8") as f:
        f.write(json.dumps({
            "id": "scen_mismatch_tech",
            "simulation": "sim_tech",
            "ground_truth": {
                "mitre_techniques": ["T1552"],  # requires T1552
                "data_sources": ["AKSAudit"],
            },
        }) + "\n")

    with open(answers_file, "w", encoding="utf-8") as f:
        f.write(json.dumps({"id": "scen_mismatch_tech", "detection_description": "test detection"}) + "\n")

    # Catalog has an attack_mapping record for scen_mismatch_tech, but with value T1059
    records = [{
        "evidence_id": "88888888-8888-8888-8888-000000000001",
        "evidence_role": "benchmark_ground_truth",
        "evidence_type": "attack_mapping",
        "raw_value": "T1059",
        "normalized_value": "T1059",
        "provenance": {
            "source_collection": "cti_realm_benchmark",
            "source_record_id": "scen_mismatch_tech",
            "source_file": "mismatch_tech_samples.jsonl",
        },
    }]

    with open(catalog_file, "w", encoding="utf-8") as f:
        json.dump({"records": records}, f)

    loader = CTIRealmGraphLoader(
        samples_path=samples_file,
        answers_path=answers_file,
        catalog_cache_path=catalog_file,
    )
    result = loader.load()

    # MUST NOT create MAPS_TO_TECHNIQUE_EVIDENCE edge
    tech_ev_edges = [e for e in result.edges if e.relation_type == RelationType.MAPS_TO_TECHNIQUE_EVIDENCE]
    assert len(tech_ev_edges) == 0, "Mismatched technique evidence was erroneously linked!"

    # Missing evidence must be logged in statistics
    skipped = result.stats["skipped_missing_evidence"]
    assert any(s["task_id"] == "scen_mismatch_tech" and s["missing_type"] == "attack_mapping" for s in skipped)


def test_detection_objective_provenance_answer_hash(synthetic_cti_realm_data: Dict[str, Path]) -> None:
    """Verify that HAS_DETECTION_OBJECTIVE edge provenance records the canonical hash
    of the answer record, NOT the sample record."""
    loader = CTIRealmGraphLoader(
        samples_path=synthetic_cti_realm_data["samples"],
        answers_path=synthetic_cti_realm_data["answers"],
        catalog_cache_path=synthetic_cti_realm_data["catalog"],
    )
    result = loader.load()

    # Load raw answers to compute reference hash
    answers = [json.loads(line) for line in open(synthetic_cti_realm_data["answers"], encoding="utf-8")]
    answers_by_id = {a["id"]: a for a in answers}

    # Load raw samples to compute sample hash
    samples = [json.loads(line) for line in open(synthetic_cti_realm_data["samples"], encoding="utf-8")]
    samples_by_id = {s["id"]: s for s in samples}

    det_edges = [e for e in result.edges if e.relation_type == RelationType.HAS_DETECTION_OBJECTIVE]
    assert len(det_edges) > 0

    for edge in det_edges:
        task_id = edge.provenance.source_record_id
        assert task_id in answers_by_id

        expected_answer_hash = _compute_record_hash(answers_by_id[task_id])
        sample_hash = _compute_record_hash(samples_by_id[task_id])

        assert edge.provenance.source_file == synthetic_cti_realm_data["answers"].name
        assert edge.provenance.source_record_hash == expected_answer_hash
        assert edge.provenance.source_record_hash != sample_hash, "Provenance used sample hash instead of answer hash!"


def test_include_semantic_techniques_raises_not_implemented() -> None:
    """Verify that CTIRealmGraphLoader rejects premature semantic technique synthesis in Phase KG-1."""
    with pytest.raises(NotImplementedError, match="Semantic technique entity synthesis is disabled in Phase KG-1"):
        CTIRealmGraphLoader(include_semantic_techniques=True)


# =====================================================================
# REAL CTI-REALM BENCHMARK INTEGRATION TEST
# =====================================================================

def test_real_dataset_loader_integration() -> None:
    """Integration test verifying extraction on real stratified 50 CTI-REALM benchmark files.
    
    Verifies that real files produce consistent counts without errors or hardcoded logic.
    """
    loader = CTIRealmGraphLoader()
    result = loader.load()

    # Must find 50 scenarios
    assert result.stats["number_of_scenarios"] == 50
    assert len(result.get_nodes_by_type(NodeType.BENCHMARK_SCENARIO)) == 50

    # Operational statistics verification
    assert result.stats["number_of_detection_objective_edges"] == 50
    assert result.stats["number_of_telemetry_requirements"] == 74
    assert result.stats["number_of_telemetry_evidence_edges"] == 74
    assert result.stats["number_of_technique_mappings"] == 94
    assert result.stats["number_of_related_evidence_edges"] == 218
    assert result.stats["number_of_grounded_telemetry_edges"] == 74

    # Node totals
    evidence_nodes = result.get_nodes_by_type(NodeType.EVIDENCE)
    assert len(evidence_nodes) == 218

    telemetry_nodes = result.get_nodes_by_type(NodeType.TELEMETRY_SOURCE)
    assert len(telemetry_nodes) == 10

    # Total nodes = 50 + 218 + 10 = 278
    assert result.node_count == 278

    # Total edges = 50 + 74 + 74 + 94 + 218 + 74 = 584
    assert result.edge_count == 584

    # Zero missing data in real benchmark
    assert result.stats["skipped_missing_answers_count"] == 0
    assert result.stats["skipped_missing_evidence_count"] == 0

    # All edges are Tier 1 DETERMINISTIC
    for edge in result.edges:
        assert edge.confidence_tier == EdgeConfidenceTier.DETERMINISTIC
        assert edge.confidence == 1.0
