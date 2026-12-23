"""Base Graph Loader Contract for Knowledge Graph v1.

Defines the abstract interface for modular dataset loaders that extract
strongly-typed nodes and edges without external graph database dependencies.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from backend.graph.graph_schema import BaseGraphNode, KGEdge, NodeType, RelationType


class GraphLoaderResult(BaseModel):
    """Encapsulates the output of a Knowledge Graph loader."""

    nodes: List[BaseGraphNode] = Field(
        default_factory=list, description="Extracted graph nodes"
    )
    edges: List[KGEdge] = Field(
        default_factory=list, description="Extracted graph edges"
    )
    stats: Dict[str, Any] = Field(
        default_factory=dict, description="Loader operational statistics"
    )

    @property
    def node_count(self) -> int:
        """Return total number of loaded nodes."""
        return len(self.nodes)

    @property
    def edge_count(self) -> int:
        """Return total number of loaded edges."""
        return len(self.edges)

    def get_nodes_by_type(self, node_type: NodeType) -> List[BaseGraphNode]:
        """Filter nodes by ontological category."""
        return [n for n in self.nodes if n.node_type == node_type]

    def get_edges_by_relation(self, relation_type: RelationType) -> List[KGEdge]:
        """Filter edges by relational predicate."""
        return [e for e in self.edges if e.relation_type == relation_type]


class BaseGraphLoader(ABC):
    """Abstract base loader contract for cyber threat intelligence knowledge graph components."""

    @abstractmethod
    def load(self) -> GraphLoaderResult:
        """Execute extraction and return nodes, edges, and statistics."""
        pass

