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
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np

from backend.models.evidence import UnifiedEvidenceRecord
from backend.models.retrieval_result import RetrievalResult
from backend.services.bm25_retriever import BM25Retriever
from backend.services.dense_retriever import DenseRetriever, MockDenseEncoder, SentenceTransformerEncoder
from backend.services.evidence_catalog_service import EvidenceCatalogService
from backend.services.exact_match_retriever import ExactMatchRetriever
from backend.services.hybrid_retrieval_service import (
    HybridRetrievalService,
    is_prohibited_runtime_evidence,
    sanitize_canonical_entity_record,
)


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

    @staticmethod
    def verify_and_slice_dense_cache(
        dense_path: Path,
        safe_records: List[UnifiedEvidenceRecord],
    ) -> Tuple[np.ndarray, Dict[str, Any]]:
        """Verify strict 1:1 ID-to-vector alignment in dense_cache.npz and slice in-memory embeddings.

        Raises RuntimeError fail-closed if doc_ids/embeddings shapes conflict, IDs are duplicated,
        any kept runtime evidence_id is missing, or non-finite values appear. Never writes to disk.
        """
        with np.load(dense_path, allow_pickle=False) as npz:
            if "doc_ids" not in npz.files or "embeddings" not in npz.files:
                raise RuntimeError(
                    f"Corrupt dense cache at '{dense_path}': missing 'doc_ids' or 'embeddings'."
                )
            loaded_ids = npz["doc_ids"]
            loaded_embs = npz["embeddings"]
            if loaded_ids.ndim != 1 or loaded_embs.ndim != 2:
                raise RuntimeError(
                    f"Dense cache shape invalid at '{dense_path}': ids={loaded_ids.shape}, embs={loaded_embs.shape}."
                )
            if len(loaded_ids) != len(loaded_embs):
                raise RuntimeError(
                    f"Dense cache length mismatch at '{dense_path}': len(doc_ids)={len(loaded_ids)} != len(embeddings)={len(loaded_embs)}."
                )

            id_to_row: Dict[str, int] = {}
            for idx, raw_did in enumerate(loaded_ids.tolist()):
                did = str(raw_did)
                if did in id_to_row:
                    raise RuntimeError(
                        f"Dense cache integrity error at '{dense_path}': duplicate doc_id '{did}'."
                    )
                id_to_row[did] = idx

            dim = int(loaded_embs.shape[1])
            aligned = np.zeros((len(safe_records), dim), dtype=np.float32)
            missing_ids: List[str] = []
            for i, rec in enumerate(safe_records):
                row_idx = id_to_row.get(rec.evidence_id)
                if row_idx is None:
                    missing_ids.append(rec.evidence_id)
                else:
                    aligned[i] = np.asarray(loaded_embs[row_idx], dtype=np.float32)

            if missing_ids:
                raise RuntimeError(
                    f"Dense cache alignment failed at '{dense_path}': {len(missing_ids)} runtime evidence IDs missing (sample={missing_ids[:3]})."
                )
            if not np.isfinite(aligned).all():
                raise RuntimeError(
                    f"Dense cache at '{dense_path}' contains non-finite embedding values."
                )

        return aligned, {
            "raw_dense_cache_vectors": len(loaded_ids),
            "sliced_runtime_vectors": len(safe_records),
            "embedding_dim": dim,
            "dense_alignment_verified": True,
        }

    @classmethod
    def load_retrieval_service(
        cls,
        repo_root: Optional[Path] = None,
        use_cache: bool = True,
        force_reload: bool = False,
        allow_dense_unavailable_fallback: bool = False,
    ) -> HybridRetrievalService:
        """Load and return an operational, runtime-safe HybridRetrievalService.

        Enforces fail-closed in-memory runtime projection removing prohibited benchmark_ground_truth
        records BEFORE ExactMatch, BM25, and Dense indexing, sanitizes canonical entities, and
        verifies dense-cache ID/vector alignment without mutating disk caches or downloading models.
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
            if not dense_path.exists() and not allow_dense_unavailable_fallback:
                raise FileNotFoundError(
                    f"Mandatory dense embedding cache missing at '{dense_path}'. "
                    "Cannot initialize runtime retrieval without precomputed dense embeddings."
                )
            if not canonical_path.exists():
                raise FileNotFoundError(
                    f"Mandatory canonical entities missing at '{canonical_path}'."
                )

            # 1. Load evidence records & enforce fail-closed runtime projection before indexing
            catalog_svc = EvidenceCatalogService(workspace_root=str(root))
            raw_records = catalog_svc.load_evidence_records(use_cache=use_cache)
            if not raw_records:
                raise RuntimeError(
                    f"Evidence catalog cache at '{catalog_path}' is empty or invalid. "
                    "Failing closed to prevent zero-evidence retrieval."
                )

            prohibited_ids: Set[str] = {
                rec.evidence_id
                for rec in raw_records
                if is_prohibited_runtime_evidence(rec, strict_role_and_provenance=True)
            }
            safe_records: List[UnifiedEvidenceRecord] = [
                rec for rec in raw_records if rec.evidence_id not in prohibited_ids
            ]
            if not safe_records:
                raise RuntimeError(
                    "All evidence catalog records were excluded by runtime isolation filter."
                )
            safe_by_id: Dict[str, UnifiedEvidenceRecord] = {r.evidence_id: r for r in safe_records}

            # 2. Load canonical entities and strip prohibited references/aliases/derived metadata
            raw_canonical = catalog_svc.load_canonical_entities()
            sanitized_entities: List[Dict[str, Any]] = []
            dropped_entities = 0
            stripped_entities = 0
            for ce in raw_canonical:
                orig_len = len(ce.get("source_evidence_ids") or [])
                cleaned_ce = sanitize_canonical_entity_record(ce, prohibited_ids, safe_by_id)
                if cleaned_ce is None:
                    dropped_entities += 1
                    continue
                if len(cleaned_ce.get("source_evidence_ids") or []) < orig_len:
                    stripped_entities += 1
                sanitized_entities.append(cleaned_ce)

            ev_to_can = catalog_svc.get_evidence_to_canonical_map(sanitized_entities)
            can_map = {
                e["canonical_entity_id"]: e
                for e in sanitized_entities
                if "canonical_entity_id" in e
            }

            # 3. Instantiate exact match retriever strictly on projected safe records
            exact_retriever = ExactMatchRetriever(
                evidence_records=safe_records,
                evidence_to_canonical_map=ev_to_can,
            )

            # 4. Instantiate BM25 lexical retriever strictly on projected safe records
            bm25_retriever = BM25Retriever(
                evidence_records=safe_records,
                evidence_to_canonical_map=ev_to_can,
                canonical_entities_map=can_map,
            )

            # 5. Verify dense cache alignment and slice precomputed embeddings in memory
            dense_status = "AVAILABLE_ALIGNED"
            dense_meta: Dict[str, Any] = {}
            default_mode = "hybrid_rrf"
            try:
                if not dense_path.exists():
                    raise FileNotFoundError(f"Dense cache missing at '{dense_path}'")
                aligned_embs, dense_meta = cls.verify_and_slice_dense_cache(dense_path, safe_records)
                try:
                    encoder = SentenceTransformerEncoder()
                except Exception as enc_exc:
                    if not allow_dense_unavailable_fallback:
                        raise RuntimeError(
                            f"Local embedding model unavailable in offline mode: {enc_exc}"
                        ) from enc_exc
                    encoder = MockDenseEncoder()
                    dense_status = "UNAVAILABLE_ENCODER_OFFLINE"
                    aligned_embs = np.empty((0, encoder.embedding_dim), dtype=np.float32)
                    default_mode = "exact_bm25"

                dense_retriever = DenseRetriever(
                    evidence_records=[],
                    encoder=encoder,
                    evidence_to_canonical_map=ev_to_can,
                    canonical_entities_map=can_map,
                    workspace_root=str(root),
                    use_cache=False,
                )
                dense_retriever.evidence_records = safe_records
                dense_retriever.evidence_by_id = safe_by_id
                dense_retriever.doc_ids = [r.evidence_id for r in safe_records]
                dense_retriever.doc_embeddings = aligned_embs
            except Exception as dense_exc:
                if not allow_dense_unavailable_fallback:
                    raise
                dense_status = f"UNAVAILABLE:{dense_exc}"
                default_mode = "exact_bm25"
                encoder = MockDenseEncoder()
                dense_retriever = DenseRetriever(
                    evidence_records=[],
                    encoder=encoder,
                    evidence_to_canonical_map=ev_to_can,
                    canonical_entities_map=can_map,
                    workspace_root=str(root),
                    use_cache=False,
                )
                dense_retriever.doc_embeddings = np.empty((0, encoder.embedding_dim), dtype=np.float32)

            proj_meta = {
                "raw_catalog_records": len(raw_records),
                "prohibited_excluded_records": len(prohibited_ids),
                "runtime_indexed_records": len(safe_records),
                "raw_canonical_entities": len(raw_canonical),
                "runtime_canonical_entities": len(sanitized_entities),
                "canonical_entities_stripped_refs": stripped_entities,
                "canonical_entities_dropped": dropped_entities,
                "dense_component_status": dense_status,
                "default_retrieval_mode": default_mode,
                "raw_artifact_physically_isolated": len(prohibited_ids) == 0,
                "in_memory_projected_clean": True,
                **dense_meta,
            }

            # 6. Compose HybridRetrievalService with defense-in-depth runtime filter
            service = HybridRetrievalService(
                exact_retriever=exact_retriever,
                bm25_retriever=bm25_retriever,
                dense_retriever=dense_retriever,
                prohibited_evidence_ids=prohibited_ids,
                enforce_runtime_isolation=True,
                runtime_projection_metadata=proj_meta,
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
