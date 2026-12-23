"""Retrieval Runtime Loader for Phase APP-3.6A.

Loads authentic threat evidence catalog and precomputed dense embeddings
from frozen research artifacts into an operational HybridRetrievalService.

Invariants:
- Reuses frozen cache outputs:
  * outputs/canonical_entities.json
  * outputs/retrieval_v1/evidence_catalog_cache.json
  * outputs/retrieval_v1/dense_cache.npz
- Strictly fail-closed: raises explicit error if mandatory artifacts are missing.
- Never reads quarantined evaluation labels (outputs/kg_eval_labels/).
- Reuses in-memory index via cached singleton to prevent expensive re-parsing.
"""

from __future__ import annotations

import os
from pathlib import Path
from threading import RLock
from typing import Any, Dict, List, Optional, Tuple

from backend.models.evidence import UnifiedEvidenceRecord
from backend.models.retrieval_result import RetrievalResult
from backend.services.bm25_retriever import BM25Retriever
from backend.services.dense_retriever import DenseRetriever
from backend.services.evidence_catalog_service import EvidenceCatalogService
from backend.services.exact_match_retriever import ExactMatchRetriever
from backend.services.hybrid_retrieval_service import HybridRetrievalService


class RetrievalRuntimeLoader:
    """Thread-safe runtime loader for HybridRetrievalService backed by frozen artifacts."""

    _instance_lock: RLock = RLock()
    _cached_retriever: Optional[HybridRetrievalService] = None
    _cached_repo_root: Optional[Path] = None

    DEFAULT_CATALOG_REL = "outputs/retrieval_v1/evidence_catalog_cache.json"
    DEFAULT_DENSE_REL = "outputs/retrieval_v1/dense_cache.npz"
    DEFAULT_CANONICAL_REL = "outputs/canonical_entities.json"

    @classmethod
    def resolve_repo_root(cls, repo_root: Optional[Path] = None) -> Path:
        """Resolve repository root path."""
        if repo_root is not None:
            return Path(repo_root).resolve()
        # Default: 4 levels up from this file (backend/application/integration/ -> repo_root)
        return Path(__file__).resolve().parent.parent.parent.parent

    @classmethod
    def load_retrieval_service(
        cls,
        repo_root: Optional[Path] = None,
        use_cache: bool = True,
        force_reload: bool = False,
    ) -> HybridRetrievalService:
        """Load and return an operational HybridRetrievalService.

        Args:
            repo_root: Repository root path.
            use_cache: Whether to use disk-cached embeddings and evidence.
            force_reload: Whether to bypass in-memory singleton cache.

        Returns:
            Configured HybridRetrievalService instance.

        Raises:
            FileNotFoundError: If mandatory research artifacts are missing.
            RuntimeError: If artifacts are corrupt or empty.
        """
        root = cls.resolve_repo_root(repo_root)

        # Ensure offline mode for sentence-transformers to use local model cache without network latency
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

        with cls._instance_lock:
            if not force_reload and cls._cached_retriever is not None and cls._cached_repo_root == root:
                return cls._cached_retriever

            catalog_path = root / cls.DEFAULT_CATALOG_REL
            dense_path = root / cls.DEFAULT_DENSE_REL
            canonical_path = root / cls.DEFAULT_CANONICAL_REL

            # Fail-closed artifact verification
            if not catalog_path.exists():
                raise FileNotFoundError(
                    f"Mandatory evidence catalog cache missing at '{catalog_path}'. "
                    "Cannot initialize runtime retrieval without frozen evidence catalog."
                )
            if not dense_path.exists():
                raise FileNotFoundError(
                    f"Mandatory dense embedding cache missing at '{dense_path}'. "
                    "Cannot initialize runtime retrieval without precomputed dense embeddings."
                )
            if not canonical_path.exists():
                raise FileNotFoundError(
                    f"Mandatory canonical entities missing at '{canonical_path}'."
                )

            # 1. Load evidence records from authentic disk cache
            catalog_svc = EvidenceCatalogService(workspace_root=str(root))
            records = catalog_svc.load_evidence_records(use_cache=use_cache)
            if not records:
                raise RuntimeError(
                    f"Evidence catalog cache at '{catalog_path}' is empty or invalid. "
                    "Failing closed to prevent zero-evidence retrieval."
                )

            # 2. Load canonical entities and build mapping
            canonical_entities = catalog_svc.load_canonical_entities()
            ev_to_can = catalog_svc.get_evidence_to_canonical_map(canonical_entities)
            can_map = {
                e["canonical_entity_id"]: e
                for e in canonical_entities
                if "canonical_entity_id" in e
            }

            # 3. Instantiate exact match retriever
            exact_retriever = ExactMatchRetriever(
                evidence_records=records,
                evidence_to_canonical_map=ev_to_can,
            )

            # 4. Instantiate BM25 lexical retriever
            bm25_retriever = BM25Retriever(
                evidence_records=records,
                evidence_to_canonical_map=ev_to_can,
                canonical_entities_map=can_map,
            )

            # 5. Instantiate Dense semantic retriever (reusing disk cache)
            dense_retriever = DenseRetriever(
                evidence_records=records,
                evidence_to_canonical_map=ev_to_can,
                canonical_entities_map=can_map,
                workspace_root=str(root),
                use_cache=use_cache,
            )

            # 6. Compose HybridRetrievalService
            service = HybridRetrievalService(
                exact_retriever=exact_retriever,
                bm25_retriever=bm25_retriever,
                dense_retriever=dense_retriever,
            )

            cls._cached_retriever = service
            cls._cached_repo_root = root
            return service

    @classmethod
    def reset_cache(cls) -> None:
        """Clear the in-memory singleton cache."""
        with cls._instance_lock:
            cls._cached_retriever = None
            cls._cached_repo_root = None
