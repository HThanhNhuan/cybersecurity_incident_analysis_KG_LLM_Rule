"""Graph Expansion Service for Post-Retrieval Context Enrichment (Phase KG-3).

Traverses validated Knowledge Graph v1 starting from seed nodes or evidence records
to discover related detection strategies, analytics, canonical entities, and operational evidence.

Enforces:
- Strict GraphScope isolation (EVALUATION_ONLY edges are never traversed)
- TraversalPolicy direction, tier, and relation constraints
- Multi-hop scenario boundary quarantine via origin_scenario_id
- Expansion budget limits and infinite loop prevention
- Granular, explainable transition path reconstruction for all discovered items

Design Reference: docs/KG_V1_DESIGN.md
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.graph.expansion.traversal_policy import TraversalPolicy
from backend.graph.graph_schema import (
    BaseGraphNode,
    EdgeConfidenceTier,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
    build_evidence_node_id,
)
from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph


@dataclass
class ExpansionResult:
    """Outcome of graph expansion containing discovered nodes, edges, and path explanations."""

    seed_nodes: List[BaseGraphNode] = field(default_factory=list)
    expanded_nodes: List[BaseGraphNode] = field(default_factory=list)
    traversed_edges: List[KGEdge] = field(default_factory=list)
    discovered_evidence_ids: List[str] = field(default_factory=list)
    path_explanations: List[str] = field(default_factory=list)
    expansion_stats: Dict[str, Any] = field(default_factory=dict)
    blocked_stats: Dict[str, int] = field(default_factory=dict)


class GraphExpansionService:
    """Service executing bounded, policy-governed graph traversals for retrieval expansion."""

    def __init__(self, graph: RuntimeKnowledgeGraph) -> None:
        """Initialize service with an in-memory RuntimeKnowledgeGraph.
        
        Requires a physically isolated RuntimeKnowledgeGraph (Phase KG-3.2).
        Broad BuiltKnowledgeGraph containing evaluation labels is strictly prohibited.
        """
        if not isinstance(graph, RuntimeKnowledgeGraph):
            raise TypeError(
                f"GraphExpansionService requires a RuntimeKnowledgeGraph, got {type(graph).__name__}. "
                "Broad or unpartitioned graph types containing evaluation labels are prohibited at runtime."
            )
        eval_edges = [e for e in graph.edges.values() if e.graph_scope == GraphScope.EVALUATION_ONLY]
        assert len(eval_edges) == 0, f"RuntimeKnowledgeGraph contains {len(eval_edges)} EVALUATION_ONLY edges"

        for nid, elist in graph.outgoing.items():
            for e in elist:
                assert e.graph_scope != GraphScope.EVALUATION_ONLY, (
                    f"Outgoing adjacency for node '{nid}' contains EVALUATION_ONLY edge '{e.edge_id}'"
                )
        for nid, elist in graph.incoming.items():
            for e in elist:
                assert e.graph_scope != GraphScope.EVALUATION_ONLY, (
                    f"Incoming adjacency for node '{nid}' contains EVALUATION_ONLY edge '{e.edge_id}'"
                )
        self.graph = graph

    def expand(
        self,
        seed_node_ids: Optional[List[str]] = None,
        seed_evidence_ids: Optional[List[str]] = None,
        policy: Optional[TraversalPolicy] = None,
    ) -> ExpansionResult:
        """Execute bounded BFS traversal from seed nodes or evidence records."""
        active_policy = policy or TraversalPolicy()

        # 1. Resolve initial seed node IDs
        resolved_seed_ids: List[str] = []
        if seed_node_ids:
            for nid in seed_node_ids:
                clean_nid = str(nid).strip()
                if clean_nid and clean_nid not in resolved_seed_ids:
                    resolved_seed_ids.append(clean_nid)

        if seed_evidence_ids:
            for evid in seed_evidence_ids:
                clean_evid = str(evid).strip()
                if clean_evid:
                    ev_node_id = build_evidence_node_id(clean_evid)
                    if ev_node_id not in resolved_seed_ids:
                        resolved_seed_ids.append(ev_node_id)

        # Stable sort on seeds for deterministic execution
        resolved_seed_ids.sort()

        seed_nodes: List[BaseGraphNode] = []
        for nid in resolved_seed_ids:
            node = self.graph.get_node(nid)
            if node is not None:
                seed_nodes.append(node)

        # Traversal tracking
        visited_nodes: Set[str] = set()
        visited_edges: Set[str] = set()

        # Queue items: (current_node_id, current_hop, path_string)
        queue: deque[Tuple[str, int, str]] = deque()
        for s_node in seed_nodes:
            visited_nodes.add(s_node.node_id)
            queue.append((s_node.node_id, 0, s_node.node_id))

        expanded_nodes: List[BaseGraphNode] = []
        traversed_edges: List[KGEdge] = []
        discovered_evidence_ids: List[str] = []
        path_explanations: List[str] = []

        # Blocked counters
        blocked_stats: Dict[str, int] = {
            "blocked_evaluation_only": 0,
            "blocked_cross_scenario": 0,
            "blocked_reverse_uses": 0,
            "blocked_tier": 0,
            "blocked_budget": 0,
            "blocked_disallowed_relation": 0,
            "blocked_direction": 0,
        }

        reverse_evidence_count = 0

        # Scenario normalization
        origin_scenario_norm: Optional[str] = None
        if active_policy.origin_scenario_id:
            raw_orig = active_policy.origin_scenario_id.strip()
            origin_scenario_norm = (
                raw_orig if raw_orig.startswith("scenario:") else f"scenario:{raw_orig}"
            )

        # 2. Execute Bounded Breadth-First Traversal
        while queue:
            curr_node_id, curr_hop, curr_path = queue.popleft()

            if curr_hop >= active_policy.max_hops:
                continue

            # Check global budget limits
            if len(expanded_nodes) >= active_policy.max_expanded_nodes:
                blocked_stats["blocked_budget"] += 1
                break
            if len(traversed_edges) >= active_policy.max_expanded_edges:
                blocked_stats["blocked_budget"] += 1
                break

            # ---------------------------------------------------------
            # A. Outgoing (Forward) Candidate Edges
            # ---------------------------------------------------------
            if active_policy.allow_forward:
                outgoing_edges = self.graph.get_outgoing(curr_node_id)
                for edge in outgoing_edges:
                    tgt_id = edge.target_id

                    # 1. Scope check (EVALUATION_ONLY is strictly prohibited)
                    if (
                        not edge.is_traversable
                        or edge.graph_scope == GraphScope.EVALUATION_ONLY
                        or not active_policy.is_scope_allowed(edge.graph_scope)
                    ):
                        blocked_stats["blocked_evaluation_only"] += 1
                        continue

                    # 2. Confidence tier check
                    if not active_policy.is_tier_allowed(edge.confidence_tier):
                        blocked_stats["blocked_tier"] += 1
                        continue

                    # 3. Allowed relation check
                    if not active_policy.is_relation_allowed(edge.relation_type):
                        blocked_stats["blocked_disallowed_relation"] += 1
                        continue

                    # 4. Scenario quarantine check
                    tgt_node = self.graph.get_node(tgt_id)
                    if (
                        tgt_node is not None
                        and tgt_node.node_type == NodeType.BENCHMARK_SCENARIO
                    ):
                        if (
                            origin_scenario_norm is not None
                            and tgt_id != origin_scenario_norm
                        ):
                            blocked_stats["blocked_cross_scenario"] += 1
                            continue

                    # Edge budget check
                    if len(traversed_edges) >= active_policy.max_expanded_edges:
                        blocked_stats["blocked_budget"] += 1
                        break

                    if edge.edge_id not in visited_edges:
                        visited_edges.add(edge.edge_id)
                        traversed_edges.append(edge)

                    if tgt_id not in visited_nodes:
                        if len(expanded_nodes) >= active_policy.max_expanded_nodes:
                            blocked_stats["blocked_budget"] += 1
                            break

                        visited_nodes.add(tgt_id)
                        next_path = f"{curr_path} -> {edge.relation_type.value} -> {tgt_id}"

                        if tgt_node is not None:
                            expanded_nodes.append(tgt_node)
                            path_explanations.append(next_path)

                            if isinstance(tgt_node, EvidenceNode):
                                discovered_evidence_ids.append(tgt_node.evidence_id)

                        queue.append((tgt_id, curr_hop + 1, next_path))

            # ---------------------------------------------------------
            # B. Incoming (Reverse) Candidate Edges
            # ---------------------------------------------------------
            incoming_edges = self.graph.get_incoming(curr_node_id)
            for edge in incoming_edges:
                src_id = edge.source_id

                # 1. Scope check (EVALUATION_ONLY is strictly prohibited)
                if (
                    not edge.is_traversable
                    or edge.graph_scope == GraphScope.EVALUATION_ONLY
                    or not active_policy.is_scope_allowed(edge.graph_scope)
                ):
                    blocked_stats["blocked_evaluation_only"] += 1
                    continue

                # 2. Confidence tier check
                if not active_policy.is_tier_allowed(edge.confidence_tier):
                    blocked_stats["blocked_tier"] += 1
                    continue

                # 3. Allowed relation check
                if not active_policy.is_relation_allowed(edge.relation_type):
                    blocked_stats["blocked_disallowed_relation"] += 1
                    continue

                # 4. Scenario quarantine check
                src_node = self.graph.get_node(src_id)
                if (
                    src_node is not None
                    and src_node.node_type == NodeType.BENCHMARK_SCENARIO
                ):
                    if (
                        origin_scenario_norm is not None
                        and src_id != origin_scenario_norm
                    ):
                        blocked_stats["blocked_cross_scenario"] += 1
                        continue

                # 5. Reverse traversal direction rules
                rel = edge.relation_type
                if rel == RelationType.DETECTS:
                    if not active_policy.allow_reverse_detects:
                        blocked_stats["blocked_direction"] += 1
                        continue
                elif rel == RelationType.SUBTECHNIQUE_OF:
                    if not active_policy.allow_reverse_subtechnique:
                        blocked_stats["blocked_direction"] += 1
                        continue
                elif rel == RelationType.EVIDENCE_REFERS_TO:
                    if not active_policy.allow_reverse_evidence_refers_to:
                        blocked_stats["blocked_direction"] += 1
                        continue
                    if reverse_evidence_count >= active_policy.reverse_evidence_budget:
                        blocked_stats["blocked_budget"] += 1
                        continue
                elif rel == RelationType.USES:
                    if not active_policy.allow_reverse_uses:
                        blocked_stats["blocked_reverse_uses"] += 1
                        continue
                else:
                    # Unrecognized / disallowed reverse relation
                    blocked_stats["blocked_direction"] += 1
                    continue

                # Edge budget check
                if len(traversed_edges) >= active_policy.max_expanded_edges:
                    blocked_stats["blocked_budget"] += 1
                    break

                if edge.edge_id not in visited_edges:
                    visited_edges.add(edge.edge_id)
                    traversed_edges.append(edge)

                if src_id not in visited_nodes:
                    if len(expanded_nodes) >= active_policy.max_expanded_nodes:
                        blocked_stats["blocked_budget"] += 1
                        break

                    visited_nodes.add(src_id)
                    next_path = f"{curr_path} <- {edge.relation_type.value} <- {src_id}"

                    if src_node is not None:
                        expanded_nodes.append(src_node)
                        path_explanations.append(next_path)

                        if isinstance(src_node, EvidenceNode):
                            reverse_evidence_count += 1
                            discovered_evidence_ids.append(src_node.evidence_id)

                    queue.append((src_id, curr_hop + 1, next_path))

        # 3. Assemble and sort result deterministically
        expansion_stats = {
            "seed_count": len(seed_nodes),
            "expanded_nodes_count": len(expanded_nodes),
            "traversed_edges_count": len(traversed_edges),
            "discovered_evidence_count": len(discovered_evidence_ids),
            "reverse_evidence_recovered": reverse_evidence_count,
            "max_hops": active_policy.max_hops,
        }

        return ExpansionResult(
            seed_nodes=seed_nodes,
            expanded_nodes=expanded_nodes,
            traversed_edges=traversed_edges,
            discovered_evidence_ids=discovered_evidence_ids,
            path_explanations=path_explanations,
            expansion_stats=expansion_stats,
            blocked_stats=blocked_stats,
        )
