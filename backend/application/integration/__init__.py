"""Application research integration package for Phase APP-3.6A and APP-5.4.

Composes frozen research modules into production application workflows.
"""

from backend.application.integration.controlled_demo_llm_provider import (
    ControlledDemoLLMProvider,
)
from backend.application.integration.grounding_contract_adapter import GroundingContractAdapter
from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory
from backend.application.integration.research_runtime_factory import (
    ResearchRuntimeContainer,
    ResearchRuntimeFactory,
)
from backend.application.integration.retrieval_runtime_loader import RetrievalRuntimeLoader
from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader

__all__ = [
    "ControlledDemoLLMProvider",
    "GroundingContractAdapter",
    "LLMRuntimeFactory",
    "ResearchRuntimeContainer",
    "ResearchRuntimeFactory",
    "RetrievalRuntimeLoader",
    "RuntimeGraphLoader",
]
