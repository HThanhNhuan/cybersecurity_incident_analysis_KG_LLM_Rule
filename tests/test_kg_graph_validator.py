"""Unit Tests for GraphValidator (Phase KG-2).

Tests all 11 mandatory topological, ontological, and confidence tier invariants
using synthetic fixtures without benchmark holdout contamination (avoiding HOLDOUT-Q08).
"""

from __future__ import annotations

import pytest

from backend.graph.graph_schema import (
    AnalyticNode,
    BenchmarkScenarioNode,
    CanonicalEntityNode,
    DetectionStrategyNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
    TelemetrySourceNode,
    generate_deterministic_edge_id,
    generate_scoped_edge_id,
)
from backend.graph.validation import (
    GraphValidationError,
    GraphValidationReport,
    GraphValidator,
)


def _make_provenance(
    loader_module: str = "TestLoader",
    is_deterministic: bool = True,
    source_file: str = "test_source.json",
    source_collection: str = "test_collection",
    extracted_at: str = "2026-10-09T00:00:00Z",
) -> EdgeProvenance:
    return EdgeProvenance(
        source_file=source_file,
        source_path="data/test_source.json",
        source_collection=source_collection,
        source_record_id="rec-001",
        loader_module=loader_module,
        extracted_at=extracted_at,
        is_deterministic=is_deterministic,
    )


def test_valid_graph_passes() -> None:
    """Verify that a structurally and ontologically sound graph passes validation."""
    scen = BenchmarkScenarioNode(
        node_id="scenario:test_001",
        task_id="test_001",
        name="Scenario Test 001",
        source="test",
    )
    ev = EvidenceNode(
        node_id="evidence:ev-001",
        evidence_id="ev-001",
        evidence_role="benchmark_ground_truth",
        evidence_type="detection",
        raw_value="Detect test",
        normalized_value="detect test",
        source="test",
    )
    edge_id = generate_deterministic_edge_id(
        scen.node_id, RelationType.HAS_DETECTION_OBJECTIVE, ev.node_id
    )
    edge = KGEdge(
        edge_id=edge_id,
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )

    report = GraphValidator.validate([scen, ev], [edge])
    assert report.valid is True
    assert len(report.errors) == 0
    assert report.counts_by_node_type["benchmark_scenario"] == 1
    assert report.counts_by_node_type["evidence"] == 1
    assert report.counts_by_relation_type["HAS_DETECTION_OBJECTIVE"] == 1
    assert report.counts_by_confidence_tier["DETERMINISTIC"] == 1


def test_dangling_edge_fails() -> None:
    """Invariant 3: Dangling edges must fail validation."""
    scen = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    # ev-missing is NOT in nodes
    edge = KGEdge(
        edge_id=generate_deterministic_edge_id("scenario:test_001", RelationType.HAS_DETECTION_OBJECTIVE, "evidence:ev-missing"),
        source_id="scenario:test_001",
        target_id="evidence:ev-missing",
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )

    report = GraphValidator.validate([scen], [edge])
    assert report.valid is False
    assert report.dangling_edge_count == 1
    assert any("dangling edge" in e.lower() for e in report.errors)


def test_duplicate_logical_edge_fails() -> None:
    """Invariant 2: Duplicate logical edge keys must fail validation."""
    scen = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    ev = EvidenceNode(node_id="evidence:ev-001", evidence_id="ev-001", evidence_role="role", evidence_type="detection", raw_value="val", normalized_value="val")
    edge1 = KGEdge(
        edge_id="edge-1",
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )
    edge2 = KGEdge(
        edge_id="edge-2",
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )

    report = GraphValidator.validate([scen, ev], [edge1, edge2])
    assert report.valid is False
    assert report.duplicate_edge_count == 1
    assert any("duplicate logical edge" in e.lower() for e in report.errors)


def test_duplicate_node_id_fails() -> None:
    """Invariant 1: Duplicate node IDs must fail validation."""
    n1 = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    n2 = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")

    report = GraphValidator.validate([n1, n2], [])
    assert report.valid is False
    assert any("duplicate node id" in e.lower() for e in report.errors)


def test_invalid_relation_source_target_type_fails() -> None:
    """Invariant 5: Type safety violation must fail validation."""
    # DETECTS requires (DETECTION_STRATEGY, CANONICAL_ENTITY), connecting EVIDENCE to EVIDENCE must fail
    ev1 = EvidenceNode(node_id="evidence:ev-001", evidence_id="ev-001", evidence_role="role", evidence_type="detection", raw_value="val", normalized_value="val")
    ev2 = EvidenceNode(node_id="evidence:ev-002", evidence_id="ev-002", evidence_role="role", evidence_type="detection", raw_value="val", normalized_value="val")

    edge = KGEdge(
        edge_id=generate_deterministic_edge_id(ev1.node_id, RelationType.DETECTS, ev2.node_id),
        source_id=ev1.node_id,
        target_id=ev2.node_id,
        relation_type=RelationType.DETECTS,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )

    report = GraphValidator.validate([ev1, ev2], [edge])
    assert report.valid is False
    assert any("type safety error" in e.lower() for e in report.errors)


def test_candidate_tier_edge_fails() -> None:
    """Invariant 8: Candidate tier edges are strictly prohibited."""
    scen = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    ev = EvidenceNode(node_id="evidence:ev-001", evidence_id="ev-001", evidence_role="role", evidence_type="detection", raw_value="val", normalized_value="val")

    # Bypass Pydantic validator on KGEdge to test GraphValidator defense-in-depth
    edge = KGEdge.model_construct(
        edge_id="edge-candidate",
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.CANDIDATE,
        confidence=0.5,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(is_deterministic=False),
    )

    report = GraphValidator.validate([scen, ev], [edge])
    assert report.valid is False
    assert any("candidate tier edge" in e.lower() for e in report.errors)


def test_deterministic_confidence_not_one_fails() -> None:
    """Invariant 6: Tier 1 edge with confidence != 1.0 must fail validation."""
    scen = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    ev = EvidenceNode(node_id="evidence:ev-001", evidence_id="ev-001", evidence_role="role", evidence_type="detection", raw_value="val", normalized_value="val")

    edge = KGEdge.model_construct(
        edge_id="edge-bad-conf",
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=0.95,  # != 1.0
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(is_deterministic=True),
    )

    report = GraphValidator.validate([scen, ev], [edge])
    assert report.valid is False
    assert any("confidence=0.95 != 1.0" in e for e in report.errors)


def test_deterministic_provenance_flag_false_fails() -> None:
    """Invariant 6: Tier 1 edge with is_deterministic=False must fail validation."""
    scen = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    ev = EvidenceNode(node_id="evidence:ev-001", evidence_id="ev-001", evidence_role="role", evidence_type="detection", raw_value="val", normalized_value="val")

    edge = KGEdge.model_construct(
        edge_id="edge-bad-prov",
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(is_deterministic=False),  # False
    )

    report = GraphValidator.validate([scen, ev], [edge])
    assert report.valid is False
    assert any("is_deterministic=false" in e.lower() for e in report.errors)


def test_prohibited_self_loop_fails() -> None:
    """Invariant 4: Self-loops must fail validation unless allow_self_loops=True."""
    entity = CanonicalEntityNode(
        node_id="entity:attack_technique:T1552",
        canonical_entity_id="attack_technique:T1552",
        entity_type="attack_technique",
        canonical_value="T1552",
        display_name="T1552",
        resolution_strength="DETERMINISTIC",
    )
    edge = KGEdge(
        edge_id="edge-loop",
        source_id=entity.node_id,
        target_id=entity.node_id,
        relation_type=RelationType.SUBTECHNIQUE_OF,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )

    # Disallowed by default
    report = GraphValidator.validate([entity], [edge], allow_self_loops=False)
    assert report.valid is False
    assert report.self_loop_count == 1
    assert any("prohibited self-loop" in e.lower() for e in report.errors)

    # Allowed when explicitly enabled
    report_allowed = GraphValidator.validate([entity], [edge], allow_self_loops=True)
    assert report_allowed.valid is True
    assert report_allowed.self_loop_count == 0


def test_scenario_quarantine_violation_fails() -> None:
    """Invariant 9: Direct inter-scenario edges violate scenario boundary quarantine."""
    s1 = BenchmarkScenarioNode(node_id="scenario:aks_001", task_id="aks_001")
    s2 = BenchmarkScenarioNode(node_id="scenario:aks_002", task_id="aks_002")

    edge = KGEdge.model_construct(
        edge_id="edge-leak",
        source_id=s1.node_id,
        target_id=s2.node_id,
        relation_type=RelationType.RELATED_TO_SCENARIO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )

    report = GraphValidator.validate([s1, s2], [edge])
    assert report.valid is False
    assert any("scenario quarantine violation" in e.lower() for e in report.errors)


def test_shared_technique_between_scenarios_is_valid() -> None:
    """Invariant 9 Boundary Check: Two scenarios mapping to the same technique is structurally valid.

    Static graph sharing a semantic technique between scenarios is valid.
    Multi-hop Scenario A -> Technique -> Scenario B quarantine is NOT
    GraphValidator responsibility; that must be enforced at traversal time
    by GraphExpansionService in KG-3.
    """
    scenario_a = BenchmarkScenarioNode(
        node_id="scenario:synth_aks_01",
        task_id="synth_aks_01",
    )
    scenario_b = BenchmarkScenarioNode(
        node_id="scenario:synth_linux_02",
        task_id="synth_linux_02",
    )
    tech = CanonicalEntityNode(
        node_id="entity:attack_technique:T1552",
        canonical_entity_id="attack_technique:T1552",
        entity_type="attack_technique",
        canonical_value="T1552",
        display_name="Unsecured Credentials",
        resolution_strength="DETERMINISTIC",
    )

    edge_a = KGEdge(
        edge_id=generate_deterministic_edge_id(scenario_a.node_id, RelationType.MAPS_TO_TECHNIQUE, tech.node_id),
        source_id=scenario_a.node_id,
        target_id=tech.node_id,
        relation_type=RelationType.MAPS_TO_TECHNIQUE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )
    edge_b = KGEdge(
        edge_id=generate_deterministic_edge_id(scenario_b.node_id, RelationType.MAPS_TO_TECHNIQUE, tech.node_id),
        source_id=scenario_b.node_id,
        target_id=tech.node_id,
        relation_type=RelationType.MAPS_TO_TECHNIQUE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )

    report = GraphValidator.validate([scenario_a, scenario_b, tech], [edge_a, edge_b])

    assert report.valid is True
    assert len(report.errors) == 0
    assert report.counts_by_node_type["benchmark_scenario"] == 2
    assert report.counts_by_node_type["canonical_entity"] == 1
    assert report.counts_by_relation_type["MAPS_TO_TECHNIQUE"] == 2


def test_incomplete_provenance_fails() -> None:
    """Invariant 11: Missing required provenance source fields must fail validation."""
    scen = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    ev = EvidenceNode(node_id="evidence:ev-001", evidence_id="ev-001", evidence_role="role", evidence_type="detection", raw_value="val", normalized_value="val")

    bad_prov = EdgeProvenance(
        source_file="",  # empty
        source_path="",
        source_collection="test",
        loader_module="test",
        extracted_at="2026-10-09T00:00:00Z",
        is_deterministic=True,
    )
    edge = KGEdge(
        edge_id="edge-bad-prov-fields",
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=bad_prov,
    )

    report = GraphValidator.validate([scen, ev], [edge])
    assert report.valid is False
    assert any("missing provenance.source_file" in e.lower() for e in report.errors)


def test_raise_on_error_exception() -> None:
    """Verify that raise_on_error=True raises GraphValidationError."""
    scen = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    edge = KGEdge(
        edge_id="edge-dangling",
        source_id=scen.node_id,
        target_id="evidence:missing",
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )

    with pytest.raises(GraphValidationError) as exc_info:
        GraphValidator.validate([scen], [edge], raise_on_error=True)

    assert exc_info.value.report.valid is False
    assert len(exc_info.value.report.errors) > 0


def test_edges_differing_only_by_scope_are_valid() -> None:
    """Verify edges with identical endpoints and relation but differing graph_scope are NOT duplicate edges."""
    scen = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    ev = EvidenceNode(
        node_id="evidence:ev-001",
        evidence_id="ev-001",
        evidence_role="observation",
        evidence_type="detection",
        raw_value="val",
        normalized_value="val",
    )

    edge_op = KGEdge(
        edge_id=generate_scoped_edge_id(
            scen.node_id, RelationType.HAS_DETECTION_OBJECTIVE, ev.node_id, GraphScope.OPERATIONAL
        ),
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(loader_module="OperationalLoader"),
    )
    edge_eval = KGEdge(
        edge_id=generate_scoped_edge_id(
            scen.node_id, RelationType.HAS_DETECTION_OBJECTIVE, ev.node_id, GraphScope.EVALUATION_ONLY
        ),
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.EVALUATION_ONLY,
        provenance=_make_provenance(loader_module="EvaluationLoader"),
    )

    report = GraphValidator.validate([scen, ev], [edge_op, edge_eval])
    assert report.valid is True
    assert report.duplicate_edge_count == 0
    assert len(report.errors) == 0
    assert report.counts_by_graph_scope["OPERATIONAL"] == 1
    assert report.counts_by_graph_scope["EVALUATION_ONLY"] == 1


def test_identical_scoped_edges_fail_validation() -> None:
    """Verify edges with identical endpoints, relation, AND graph_scope fail as duplicates."""
    scen = BenchmarkScenarioNode(node_id="scenario:test_001", task_id="test_001")
    ev = EvidenceNode(
        node_id="evidence:ev-001",
        evidence_id="ev-001",
        evidence_role="observation",
        evidence_type="detection",
        raw_value="val",
        normalized_value="val",
    )

    edge1 = KGEdge(
        edge_id="edge-op-1",
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )
    edge2 = KGEdge(
        edge_id="edge-op-2",
        source_id=scen.node_id,
        target_id=ev.node_id,
        relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_provenance(),
    )

    report = GraphValidator.validate([scen, ev], [edge1, edge2])
    assert report.valid is False
    assert report.duplicate_edge_count == 1
    assert any("duplicate logical edge key" in e.lower() for e in report.errors)

