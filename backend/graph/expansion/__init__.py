"""Graph Expansion Package for Knowledge Graph v1 (Phase KG-3).

Provides bounded, policy-controlled graph expansion services for cyber threat intelligence retrieval.
"""

from backend.graph.expansion.graph_expansion_service import (
    ExpansionResult,
    GraphExpansionService,
)
from backend.graph.expansion.traversal_policy import TraversalPolicy

__all__ = [
    "ExpansionResult",
    "GraphExpansionService",
    "TraversalPolicy",
]
