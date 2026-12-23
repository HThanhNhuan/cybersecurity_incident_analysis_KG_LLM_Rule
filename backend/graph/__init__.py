"""Knowledge Graph v1 (KG v1) package.

Provides typed graph models, deterministic loaders, validation rules, and
post-retrieval context expansion for cyber threat intelligence.
"""

from backend.graph.graph_schema import (
    KG_EDGE_NAMESPACE,
    AnalyticNode,
    BaseGraphNode,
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
    build_analytic_node_id,
    build_entity_node_id,
    build_evidence_node_id,
    build_scenario_node_id,
    build_strategy_node_id,
    build_telemetry_node_id,
    generate_deterministic_edge_id,
    generate_scoped_edge_id,
)
from backend.graph.knowledge_graph_builder import (
    BuiltKnowledgeGraph,
    EvaluationLabelStore,
    KnowledgeGraphBuilder,
    RuntimeKnowledgeGraph,
)

__all__ = [
    "KG_EDGE_NAMESPACE",
    "AnalyticNode",
    "BaseGraphNode",
    "BenchmarkScenarioNode",
    "CanonicalEntityNode",
    "DetectionStrategyNode",
    "EdgeConfidenceTier",
    "EdgeProvenance",
    "EvidenceNode",
    "GraphScope",
    "KGEdge",
    "NodeType",
    "RelationType",
    "TelemetrySourceNode",
    "build_analytic_node_id",
    "build_entity_node_id",
    "build_evidence_node_id",
    "build_scenario_node_id",
    "build_strategy_node_id",
    "build_telemetry_node_id",
    "generate_deterministic_edge_id",
    "generate_scoped_edge_id",
    "BuiltKnowledgeGraph",
    "EvaluationLabelStore",
    "KnowledgeGraphBuilder",
    "RuntimeKnowledgeGraph",
]

