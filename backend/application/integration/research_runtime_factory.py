"""Research Runtime Factory for Phase APP-3.6A.

Composes and manages the shared, read-only research dependencies:
- HybridRetrievalService (retrieval_runtime_loader)
- GraphExpansionService (runtime_graph_loader)
- GroundingContractAdapter (grounding_contract_adapter)
- LLMProvider (llm_runtime_factory)

Invariants:
- Thread-safe singleton lifecycle for expensive immutable research artifacts.
- Never puts database sessions inside the research runtime container.
- Clean isolation between application DI and research algorithms.
- Configurable activation toggle (RESEARCH_RUNTIME_ENABLED).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
from threading import RLock
from typing import Any, Dict, Optional

from backend.application.integration.grounding_contract_adapter import GroundingContractAdapter
from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory
from backend.application.integration.retrieval_runtime_loader import RetrievalRuntimeLoader
from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader
from backend.detection_spec.llm_provider import LLMProvider
from backend.graph.expansion.graph_expansion_service import GraphExpansionService
from backend.services.hybrid_retrieval_service import HybridRetrievalService


@dataclass
class ResearchRuntimeContainer:
    """Container holding instantiated, operational research runtime services."""

    retriever: HybridRetrievalService
    graph_service: GraphExpansionService
    grounding_adapter: GroundingContractAdapter
    llm_provider: Optional[LLMProvider] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class ResearchRuntimeFactory:
    """Singleton factory for managing the shared research runtime container."""

    _instance_lock: RLock = RLock()
    _cached_container: Optional[ResearchRuntimeContainer] = None
    _cached_repo_root: Optional[Path] = None
    _enabled_override: Optional[bool] = None

    @classmethod
    def is_enabled(cls) -> bool:
        """Check whether live research runtime injection is active."""
        if cls._enabled_override is not None:
            return cls._enabled_override
        return os.getenv("RESEARCH_RUNTIME_ENABLED", "false").lower() in ("true", "1", "yes")

    @classmethod
    def set_enabled(cls, enabled: Optional[bool]) -> None:
        """Explicitly override the enabled status (useful for tests)."""
        cls._enabled_override = enabled

    @classmethod
    def resolve_repo_root(cls, repo_root: Optional[Path] = None) -> Path:
        """Resolve repository root path."""
        if repo_root is not None:
            return Path(repo_root).resolve()
        return Path(__file__).resolve().parent.parent.parent.parent

    @classmethod
    def probe_retrieval_status(cls, repo_root: Optional[Path] = None) -> str:
        """Check retrieval component readiness without making external network calls."""
        if not cls.is_enabled():
            return "NOT_CONFIGURED"
        try:
            RetrievalRuntimeLoader.load_retrieval_service(repo_root=repo_root)
            return "AVAILABLE"
        except Exception:
            return "NOT_CONFIGURED"

    @classmethod
    def probe_graph_status(cls, repo_root: Optional[Path] = None) -> str:
        """Check knowledge graph component readiness without making external network calls."""
        if not cls.is_enabled():
            return "NOT_CONFIGURED"
        try:
            RuntimeGraphLoader.load_graph_service(repo_root=repo_root)
            return "AVAILABLE"
        except Exception:
            return "NOT_CONFIGURED"

    @classmethod
    def probe_grounding_status(cls, repo_root: Optional[Path] = None) -> str:
        """Check grounding adapter readiness."""
        if not cls.is_enabled():
            return "NOT_CONFIGURED"
        try:
            runtime = cls.get_research_runtime(repo_root=repo_root)
            if runtime.grounding_adapter is not None:
                return "AVAILABLE"
            return "NOT_CONFIGURED"
        except Exception:
            return "NOT_CONFIGURED"

    @classmethod
    def get_research_runtime(
        cls,
        repo_root: Optional[Path] = None,
        force_reload: bool = False,
        test_llm_provider: Optional[LLMProvider] = None,
        defer_llm_errors: bool = False,
    ) -> ResearchRuntimeContainer:
        """Retrieve the shared ResearchRuntimeContainer.

        Args:
            repo_root: Repository root path.
            force_reload: Whether to force re-instantiation of research services.
            test_llm_provider: Optional test LLM provider override.
            defer_llm_errors: If True, defer LLM configuration/selection failures to Stage 8 workflow execution.

        Returns:
            Configured ResearchRuntimeContainer instance.
        """
        root = cls.resolve_repo_root(repo_root)

        with cls._instance_lock:
            if (
                not force_reload
                and not defer_llm_errors
                and cls._cached_container is not None
                and cls._cached_repo_root == root
                and test_llm_provider is None
            ):
                return cls._cached_container

            # 1. Load HybridRetrievalService
            retriever = RetrievalRuntimeLoader.load_retrieval_service(
                repo_root=root,
                force_reload=force_reload,
            )

            # 2. Load GraphExpansionService backed by RuntimeKnowledgeGraph
            graph_service = RuntimeGraphLoader.load_graph_service(
                repo_root=root,
                force_reload=force_reload,
            )

            # 3. Instantiate GroundingContractAdapter
            grounding_adapter = GroundingContractAdapter()

            # 4. Resolve LLM provider
            llm_deferred = False
            if defer_llm_errors and test_llm_provider is None:
                try:
                    llm_provider = LLMRuntimeFactory.get_llm_provider(test_provider_override=None)
                except Exception:
                    llm_provider = None
                    llm_deferred = True
            else:
                llm_provider = LLMRuntimeFactory.get_llm_provider(
                    test_provider_override=test_llm_provider
                )

            container = ResearchRuntimeContainer(
                retriever=retriever,
                graph_service=graph_service,
                grounding_adapter=grounding_adapter,
                llm_provider=llm_provider,
                metadata={
                    "retrieval_active": True,
                    "kg_active": True,
                    "grounding_active": True,
                    "llm_live": LLMRuntimeFactory.is_live_enabled(),
                },
            )

            if test_llm_provider is None and not llm_deferred:
                cls._cached_container = container
                cls._cached_repo_root = root

            return container

    @classmethod
    def reset_cache(cls) -> None:
        """Reset all cached research runtime services and loaders."""
        with cls._instance_lock:
            cls._cached_container = None
            cls._cached_repo_root = None
            cls._enabled_override = None
            RetrievalRuntimeLoader.reset_cache()
            RuntimeGraphLoader.reset_cache()
