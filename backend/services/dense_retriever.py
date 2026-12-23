"""Dense Semantic Retriever.

Implements dense embedding retrieval using sentence-transformers/all-MiniLM-L6-v2
as a baseline dense model.

Features:
- Embedding caching on disk (outputs/retrieval_v1/dense_cache.npz) keyed by evidence_id.
- Batch encoding with deterministic document IDs.
- Cosine similarity ranking via normalized dot products.
- Strict isolation behind BaseDenseEncoder interface with MockDenseEncoder fallback
  for environments without sentence_transformers / PyTorch.
- No external APIs, no LLM.
"""

from __future__ import annotations

import hashlib
import os
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

import numpy as np

from backend.models.evidence import UnifiedEvidenceRecord
from backend.models.retrieval_result import RetrievalResult


class BaseDenseEncoder(ABC):
    """Abstract interface for local dense text embedders."""

    @property
    @abstractmethod
    def model_name(self) -> str:
        """Name of the embedding model."""
        pass

    @property
    @abstractmethod
    def embedding_dim(self) -> int:
        """Dimensionality of embedding vectors."""
        pass

    @abstractmethod
    def encode(self, texts: List[str], batch_size: int = 64) -> np.ndarray:
        """Encode a list of text strings into normalized 2D numpy array (N, dim)."""
        pass


class SentenceTransformerEncoder(BaseDenseEncoder):
    """Local SentenceTransformer encoder for all-MiniLM-L6-v2."""

    DEFAULT_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"

    def __init__(self, model_name: str = DEFAULT_MODEL_NAME):
        self._model_name = model_name
        self._dim = 384
        try:
            from sentence_transformers import SentenceTransformer
            self.model = SentenceTransformer(self._model_name)
        except Exception as e:
            raise ImportError(f"Could not load SentenceTransformer '{self._model_name}': {e}")

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def embedding_dim(self) -> int:
        return self._dim

    def encode(self, texts: List[str], batch_size: int = 64) -> np.ndarray:
        if not texts:
            return np.empty((0, self._dim), dtype=np.float32)
        embeddings = self.model.encode(
            texts,
            batch_size=batch_size,
            show_progress_bar=False,
            normalize_embeddings=True,
        )
        return np.asarray(embeddings, dtype=np.float32)


class MockDenseEncoder(BaseDenseEncoder):
    """Deterministic hash-based dense mock encoder for testing and offline fallback."""

    def __init__(self, model_name: str = "mock-minilm-384", dim: int = 384):
        self._model_name = model_name
        self._dim = dim

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def embedding_dim(self) -> int:
        return self._dim

    def encode(self, texts: List[str], batch_size: int = 64) -> np.ndarray:
        if not texts:
            return np.empty((0, self._dim), dtype=np.float32)

        mat = np.zeros((len(texts), self._dim), dtype=np.float32)
        for i, text in enumerate(texts):
            vec = np.zeros(self._dim, dtype=np.float32)
            words = text.lower().split()
            for w in words:
                h = int(hashlib.md5(w.encode("utf-8")).hexdigest(), 16)
                idx = h % self._dim
                sign = 1.0 if (h // self._dim) % 2 == 0 else -1.0
                vec[idx] += sign
            norm = np.linalg.norm(vec)
            if norm > 0:
                vec /= norm
            mat[i] = vec
        return mat


class DenseRetriever:
    """Dense retriever over evidence catalog using cached dense representations."""

    CACHE_REL_PATH = "outputs/retrieval_v1/dense_cache.npz"

    def __init__(
        self,
        evidence_records: List[UnifiedEvidenceRecord],
        encoder: Optional[BaseDenseEncoder] = None,
        evidence_to_canonical_map: Optional[Dict[str, List[str]]] = None,
        canonical_entities_map: Optional[Dict[str, Dict[str, Any]]] = None,
        workspace_root: Optional[str] = None,
        use_cache: bool = True,
    ):
        if workspace_root is None:
            workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.workspace_root = workspace_root
        self.evidence_records = evidence_records
        self.evidence_by_id: Dict[str, UnifiedEvidenceRecord] = {r.evidence_id: r for r in evidence_records}
        self.evidence_to_canonical_map = evidence_to_canonical_map or {}
        self.canonical_entities_map = canonical_entities_map or {}
        self.cache_path = os.path.join(self.workspace_root, self.CACHE_REL_PATH)
        self.use_cache = use_cache

        # Select encoder (fallback to mock if SentenceTransformer unavailable)
        if encoder is not None:
            self.encoder = encoder
        else:
            try:
                self.encoder = SentenceTransformerEncoder()
            except Exception as e:
                print(f"[!] Falling back to MockDenseEncoder: {e}")
                self.encoder = MockDenseEncoder()

        self.doc_ids: List[str] = [r.evidence_id for r in evidence_records]
        self.doc_embeddings: Optional[np.ndarray] = None

        self._build_embeddings()

    def _build_doc_text(self, rec: UnifiedEvidenceRecord) -> str:
        """Compose document text representation for dense encoding."""
        parts = [rec.raw_value or "", rec.normalized_value or "", rec.context or ""]
        cids = self.evidence_to_canonical_map.get(rec.evidence_id, [])
        for cid in cids:
            cent = self.canonical_entities_map.get(cid)
            if cent:
                parts.append(cent.get("display_name", ""))
                parts.append(cent.get("canonical_value", ""))
                parts.extend(cent.get("aliases", []))
        return " ".join(p for p in parts if p)

    def _build_embeddings(self) -> None:
        """Load or encode document embeddings with persistent disk caching."""
        if not self.evidence_records:
            self.doc_embeddings = np.empty((0, self.encoder.embedding_dim), dtype=np.float32)
            return

        cached_vectors: Dict[str, np.ndarray] = {}
        if self.use_cache and os.path.exists(self.cache_path):
            try:
                npz = np.load(self.cache_path, allow_pickle=True)
                loaded_ids = npz["doc_ids"]
                loaded_embs = npz["embeddings"]
                if len(loaded_ids) == len(loaded_embs):
                    for did, emb in zip(loaded_ids, loaded_embs):
                        cached_vectors[str(did)] = emb
            except Exception as e:
                print(f"[!] Warning reading dense cache ({e}); re-encoding...")

        # Determine which docs need encoding
        missing_indices: List[int] = []
        missing_texts: List[str] = []

        embs = np.zeros((len(self.evidence_records), self.encoder.embedding_dim), dtype=np.float32)

        for i, rec in enumerate(self.evidence_records):
            eid = rec.evidence_id
            if eid in cached_vectors and cached_vectors[eid].shape[0] == self.encoder.embedding_dim:
                embs[i] = cached_vectors[eid]
            else:
                missing_indices.append(i)
                missing_texts.append(self._build_doc_text(rec))

        if missing_texts:
            encoded_missing = self.encoder.encode(missing_texts, batch_size=64)
            for local_idx, orig_idx in enumerate(missing_indices):
                vec = encoded_missing[local_idx]
                embs[orig_idx] = vec
                cached_vectors[self.evidence_records[orig_idx].evidence_id] = vec

            # Save updated cache to disk
            if self.use_cache:
                try:
                    os.makedirs(os.path.dirname(self.cache_path), exist_ok=True)
                    all_ids = np.array(list(cached_vectors.keys()))
                    all_mat = np.array(list(cached_vectors.values()), dtype=np.float32)
                    temp_cache = f"{self.cache_path}.tmp.npz"
                    np.savez_compressed(temp_cache, doc_ids=all_ids, embeddings=all_mat)
                    os.replace(temp_cache, self.cache_path)
                except Exception as e:
                    print(f"[!] Warning saving dense cache: {e}")

        self.doc_embeddings = embs

    def retrieve(self, query_text: str, top_k: int = 50) -> List[RetrievalResult]:
        """Rank indexed evidence records by cosine similarity to query_text."""
        if self.doc_embeddings is None or len(self.doc_embeddings) == 0 or not query_text.strip():
            return []

        q_vec = self.encoder.encode([query_text])[0]
        # Vectors are L2 normalized, so cosine similarity is dot product
        sims = np.dot(self.doc_embeddings, q_vec)

        # Get top-k indices
        num_results = min(top_k, len(sims))
        top_indices = np.argsort(sims)[::-1][:num_results]

        results: List[RetrievalResult] = []
        for rank, idx in enumerate(top_indices, start=1):
            score = float(sims[idx])
            eid = self.doc_ids[idx]
            rec = self.evidence_by_id[eid]
            prov = rec.provenance.model_dump() if rec.provenance else None

            res = RetrievalResult(
                evidence_id=eid,
                source=str(rec.source),
                evidence_type=str(rec.evidence_type),
                raw_value=rec.raw_value or "",
                normalized_value=rec.normalized_value or "",
                context=rec.context or "",
                canonical_entity_ids=self.evidence_to_canonical_map.get(eid, []),
                retrieval_method="dense",
                raw_score=round(score, 6),
                rank=rank,
                fused_score=round(score, 6),
                provenance=prov,
                quality_flags=list(rec.quality_flags),
                metadata={
                    "model_name": self.encoder.model_name,
                    "embedding_dim": self.encoder.embedding_dim,
                },
            )
            results.append(res)

        return results
