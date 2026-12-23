"""Graph Invariant Validator for Knowledge Graph v1 (KG v1).

Validates topological and ontological invariants across graph node and edge collections:
1. Zero duplicate node IDs
2. Zero duplicate logical edge keys: (source_id, relation_type, target_id)
3. Zero dangling edges (all edge endpoints exist in node set)
4. Prohibited self-loops
5. Relation type safety matrix (source and target node type compliance)
6. Tier 1 deterministic edges have confidence=1.0 and is_deterministic=True
7. Tier 2 strong edges never claim deterministic provenance or confidence=1.0
8. Tier 3 candidate edges are strictly prohibited from runtime graph
9. Scenario-boundary quarantine enforcement (prohibits cross-scenario links)
10. Zero fabricated canonical entities (strict ontology type and authoritative ID checks)
11. Non-empty provenance source metadata on all edges

Design Reference: docs/KG_V1_DESIGN.md
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple, Union
from pydantic import BaseModel, Field

from backend.graph.graph_schema import (
    BaseGraphNode,
    CanonicalEntityNode,
    EdgeConfidenceTier,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
)
from backend.models.canonical_entity import SUPPORTED_ENTITY_TYPES

# Permitted source and target node types for each relation predicate
RELATION_TYPE_SAFETY_MATRIX: Dict[RelationType, Tuple[Set[NodeType], Set[NodeType]]] = {
    RelationType.RELATED_TO_SCENARIO: (
        {NodeType.EVIDENCE},
        {NodeType.BENCHMARK_SCENARIO},
    ),
    RelationType.HAS_DETECTION_OBJECTIVE: (
        {NodeType.BENCHMARK_SCENARIO},
        {NodeType.EVIDENCE},
    ),
    RelationType.REQUIRES_TELEMETRY_EVIDENCE: (
        {NodeType.BENCHMARK_SCENARIO},
        {NodeType.EVIDENCE},
    ),
    RelationType.MAPS_TO_TECHNIQUE_EVIDENCE: (
        {NodeType.BENCHMARK_SCENARIO},
        {NodeType.EVIDENCE},
    ),
    RelationType.GROUNDED_IN_TELEMETRY: (
        {NodeType.EVIDENCE},
        {NodeType.TELEMETRY_SOURCE},
    ),
    RelationType.EVIDENCE_REFERS_TO: (
        {NodeType.EVIDENCE},
        {
            NodeType.CANONICAL_ENTITY,
            NodeType.DETECTION_STRATEGY,
            NodeType.ANALYTIC,
            NodeType.TELEMETRY_SOURCE,
        },
    ),
    RelationType.REQUIRES_TELEMETRY: (
        {NodeType.BENCHMARK_SCENARIO},
        {NodeType.TELEMETRY_SOURCE},
    ),
    RelationType.MAPS_TO_TECHNIQUE: (
        {NodeType.BENCHMARK_SCENARIO},
        {NodeType.CANONICAL_ENTITY},
    ),
    RelationType.BELONGS_TO: (
        {NodeType.CANONICAL_ENTITY},
        {NodeType.CANONICAL_ENTITY},
    ),
    RelationType.SUBTECHNIQUE_OF: (
        {NodeType.CANONICAL_ENTITY},
        {NodeType.CANONICAL_ENTITY},
    ),
    RelationType.USES: (
        {NodeType.CANONICAL_ENTITY},
        {NodeType.CANONICAL_ENTITY},
    ),
    RelationType.DETECTS: (
        {NodeType.DETECTION_STRATEGY},
        {NodeType.CANONICAL_ENTITY},
    ),
    RelationType.HAS_ANALYTIC: (
        {NodeType.DETECTION_STRATEGY},
        {NodeType.ANALYTIC},
    ),
    RelationType.CORRELATED_WITH: (
        {NodeType.CANONICAL_ENTITY},
        {NodeType.CANONICAL_ENTITY},
    ),
}


class GraphValidationReport(BaseModel):
    """Structured report returned by GraphValidator."""

    valid: bool = Field(description="True if zero error invariants violated")
    errors: List[str] = Field(default_factory=list, description="Violation error messages")
    warnings: List[str] = Field(default_factory=list, description="Diagnostic warning messages")
    counts_by_node_type: Dict[str, int] = Field(default_factory=dict, description="Node count breakdown")
    counts_by_relation_type: Dict[str, int] = Field(default_factory=dict, description="Edge count breakdown")
    counts_by_confidence_tier: Dict[str, int] = Field(default_factory=dict, description="Tier breakdown")
    counts_by_graph_scope: Dict[str, int] = Field(default_factory=dict, description="Scope breakdown (OPERATIONAL, REFERENCE, EVALUATION_ONLY)")
    dangling_edge_count: int = Field(default=0, description="Number of edges with missing endpoints")
    duplicate_edge_count: int = Field(default=0, description="Number of duplicate logical edges")
    self_loop_count: int = Field(default=0, description="Number of prohibited self-loop edges")


class GraphValidationError(Exception):
    """Raised when graph validation fails under strict enforcement."""

    def __init__(self, report: GraphValidationReport) -> None:
        super().__init__(
            f"Graph validation failed with {len(report.errors)} errors: "
            + "; ".join(report.errors[:5])
            + (f" (...and {len(report.errors) - 5} more)" if len(report.errors) > 5 else "")
        )
        self.report = report


class GraphValidator:
    """Enforces structural, ontological, and tier invariants across graph nodes and edges."""

    @staticmethod
    def validate(
        nodes: Union[List[BaseGraphNode], Dict[str, BaseGraphNode]],
        edges: List[KGEdge],
        allowed_canonical_ids: Optional[Union[Set[str], List[str]]] = None,
        allow_self_loops: bool = False,
        raise_on_error: bool = False,
    ) -> GraphValidationReport:
        """Validate nodes and edges against all 11 mandatory invariants.

        Args:
            nodes: List or dict of graph nodes.
            edges: List of graph edges.
            allowed_canonical_ids: Optional authoritative canonical entity identifiers.
            allow_self_loops: Whether self-loops are permitted (default: False).
            raise_on_error: If True, raise GraphValidationError when errors exist.

        Returns:
            GraphValidationReport containing verification outcome and breakdown statistics.
        """
        errors: List[str] = []
        warnings: List[str] = []

        counts_by_node_type: Dict[str, int] = {}
        counts_by_relation_type: Dict[str, int] = {}
        counts_by_confidence_tier: Dict[str, int] = {}
        counts_by_graph_scope: Dict[str, int] = {}

        dangling_edge_count = 0
        duplicate_edge_count = 0
        self_loop_count = 0

        # Normalization of allowed canonical IDs if provided
        authoritative_canonical_set: Optional[Set[str]] = None
        if allowed_canonical_ids is not None:
            authoritative_canonical_set = set()
            for cid in allowed_canonical_ids:
                authoritative_canonical_set.add(cid)
                if cid.startswith("entity:"):
                    authoritative_canonical_set.add(cid[len("entity:"):])
                else:
                    authoritative_canonical_set.add(f"entity:{cid}")

        # -------------------------------------------------------------
        # INVARIANT 1: Zero duplicate node IDs & node indexing
        # -------------------------------------------------------------
        node_dict: Dict[str, BaseGraphNode] = {}
        node_list: List[BaseGraphNode] = list(nodes.values()) if isinstance(nodes, dict) else nodes

        for node in node_list:
            nid = node.node_id
            if nid in node_dict:
                errors.append(f"Invariant 1 violated: duplicate node ID detected: '{nid}'")
            else:
                node_dict[nid] = node

            ntype_str = node.node_type.value
            counts_by_node_type[ntype_str] = counts_by_node_type.get(ntype_str, 0) + 1

            # ---------------------------------------------------------
            # INVARIANT 10: Zero fabricated canonical nodes
            # ---------------------------------------------------------
            if node.node_type == NodeType.CANONICAL_ENTITY:
                if isinstance(node, CanonicalEntityNode):
                    if node.entity_type not in SUPPORTED_ENTITY_TYPES:
                        errors.append(
                            f"Invariant 10 violated: CanonicalEntityNode '{nid}' has unsupported entity_type '{node.entity_type}'"
                        )
                    if not node.canonical_entity_id:
                        errors.append(
                            f"Invariant 10 violated: CanonicalEntityNode '{nid}' missing canonical_entity_id"
                        )
                    if authoritative_canonical_set is not None:
                        if (
                            node.canonical_entity_id not in authoritative_canonical_set
                            and nid not in authoritative_canonical_set
                        ):
                            errors.append(
                                f"Invariant 10 violated: fabricated canonical entity '{nid}' ({node.canonical_entity_id}) not in authoritative set"
                            )
                else:
                    errors.append(
                        f"Invariant 10 violated: Node '{nid}' of type CANONICAL_ENTITY is not an instance of CanonicalEntityNode"
                    )

        # -------------------------------------------------------------
        # EDGE INVARIANTS: 2, 3, 4, 5, 6, 7, 8, 9, 11
        # -------------------------------------------------------------
        seen_logical_keys: Set[Tuple[str, str, str, str]] = set()

        for edge in edges:
            src_id = edge.source_id
            tgt_id = edge.target_id
            rel_type = edge.relation_type
            rel_str = rel_type.value
            tier = edge.confidence_tier
            tier_str = tier.value

            counts_by_relation_type[rel_str] = counts_by_relation_type.get(rel_str, 0) + 1
            counts_by_confidence_tier[tier_str] = counts_by_confidence_tier.get(tier_str, 0) + 1

            scope = getattr(edge, "graph_scope", GraphScope.OPERATIONAL)
            scope_str = scope.value if hasattr(scope, "value") else str(scope)
            counts_by_graph_scope[scope_str] = counts_by_graph_scope.get(scope_str, 0) + 1

            if scope == GraphScope.EVALUATION_ONLY and edge.is_traversable:
                errors.append(
                    f"Scope invariant violated: EVALUATION_ONLY edge '{edge.edge_id}' claims is_traversable=True"
                )

            # INVARIANT 2: Zero duplicate scoped logical edge keys
            scoped_logical_key = (
                src_id,
                rel_str,
                tgt_id,
                scope_str,
            )
            if scoped_logical_key in seen_logical_keys:
                duplicate_edge_count += 1
                errors.append(
                    f"Invariant 2 violated: duplicate logical edge key (scoped: {src_id}, {rel_str}, {tgt_id}, {scope_str}) on edge '{edge.edge_id}'"
                )
            else:
                seen_logical_keys.add(scoped_logical_key)

            # INVARIANT 3: Zero dangling edges
            src_node = node_dict.get(src_id)
            tgt_node = node_dict.get(tgt_id)

            if src_node is None:
                dangling_edge_count += 1
                errors.append(
                    f"Invariant 3 violated: dangling edge '{edge.edge_id}': source node '{src_id}' missing from nodes"
                )
            if tgt_node is None:
                dangling_edge_count += 1
                errors.append(
                    f"Invariant 3 violated: dangling edge '{edge.edge_id}': target node '{tgt_id}' missing from nodes"
                )

            # INVARIANT 4: Prohibited self-loops unless explicitly allowed
            if src_id == tgt_id and not allow_self_loops:
                self_loop_count += 1
                errors.append(
                    f"Invariant 4 violated: prohibited self-loop on edge '{edge.edge_id}' from '{src_id}' to itself"
                )

            # INVARIANT 5: Relation type safety matrix
            if src_node is not None and tgt_node is not None:
                allowed_types = RELATION_TYPE_SAFETY_MATRIX.get(rel_type)
                if allowed_types:
                    allowed_sources, allowed_targets = allowed_types
                    if src_node.node_type not in allowed_sources or tgt_node.node_type not in allowed_targets:
                        errors.append(
                            f"Invariant 5 violated: relation type safety error for '{rel_str}': "
                            f"cannot connect {src_node.node_type.value} ('{src_id}') to {tgt_node.node_type.value} ('{tgt_id}')"
                        )
                else:
                    warnings.append(f"No type safety matrix defined for relation '{rel_str}'")

            # INVARIANT 6: Tier 1 deterministic edges
            if tier == EdgeConfidenceTier.DETERMINISTIC:
                if edge.confidence != 1.0:
                    errors.append(
                        f"Invariant 6 violated: Tier 1 DETERMINISTIC edge '{edge.edge_id}' has confidence={edge.confidence} != 1.0"
                    )
                if not edge.provenance.is_deterministic:
                    errors.append(
                        f"Invariant 6 violated: Tier 1 DETERMINISTIC edge '{edge.edge_id}' has provenance.is_deterministic=False"
                    )

            # INVARIANT 7: Tier 2 strong edges never claim deterministic
            if tier == EdgeConfidenceTier.STRONG:
                if edge.provenance.is_deterministic:
                    errors.append(
                        f"Invariant 7 violated: Tier 2 STRONG edge '{edge.edge_id}' has provenance.is_deterministic=True"
                    )
                if edge.confidence >= 1.0:
                    errors.append(
                        f"Invariant 7 violated: Tier 2 STRONG edge '{edge.edge_id}' has confidence >= 1.0 ({edge.confidence})"
                    )

            # INVARIANT 8: Tier 3 candidate edges prohibited in runtime graph
            if tier == EdgeConfidenceTier.CANDIDATE or tier_str.upper() == "CANDIDATE":
                errors.append(
                    f"Invariant 8 violated: candidate tier edge '{edge.edge_id}' is strictly prohibited from runtime graph"
                )

            # INVARIANT 9: Scenario-boundary quarantine invariants
            if src_node is not None and tgt_node is not None:
                if (
                    src_node.node_type == NodeType.BENCHMARK_SCENARIO
                    and tgt_node.node_type == NodeType.BENCHMARK_SCENARIO
                ):
                    errors.append(
                        f"Invariant 9 violated: scenario quarantine violation: direct edge between '{src_id}' and '{tgt_id}'"
                    )

            # INVARIANT 11: Non-empty provenance source information
            prov = edge.provenance
            if not prov.source_file or not str(prov.source_file).strip():
                errors.append(f"Invariant 11 violated: edge '{edge.edge_id}' missing provenance.source_file")
            if not prov.source_collection or not str(prov.source_collection).strip():
                errors.append(f"Invariant 11 violated: edge '{edge.edge_id}' missing provenance.source_collection")
            if not prov.loader_module or not str(prov.loader_module).strip():
                errors.append(f"Invariant 11 violated: edge '{edge.edge_id}' missing provenance.loader_module")
            if not prov.extracted_at or not str(prov.extracted_at).strip():
                errors.append(f"Invariant 11 violated: edge '{edge.edge_id}' missing provenance.extracted_at")

        is_valid = len(errors) == 0
        report = GraphValidationReport(
            valid=is_valid,
            errors=errors,
            warnings=warnings,
            counts_by_node_type=dict(sorted(counts_by_node_type.items())),
            counts_by_relation_type=dict(sorted(counts_by_relation_type.items())),
            counts_by_confidence_tier=dict(sorted(counts_by_confidence_tier.items())),
            counts_by_graph_scope=dict(sorted(counts_by_graph_scope.items())),
            dangling_edge_count=dangling_edge_count,
            duplicate_edge_count=duplicate_edge_count,
            self_loop_count=self_loop_count,
        )

        if raise_on_error and not is_valid:
            raise GraphValidationError(report)

        return report

