"""BM25 Lexical Retriever.

Implements Okapi BM25 ranking across the unified threat evidence catalog.

Indexed text fields per evidence record:
- raw_value
- normalized_value
- context
- canonical entity display names and aliases (where available)

Invariants:
- Deterministic, testable preprocessing (consistent tokenization and punctuation normalization).
- Pure-Python / NumPy implementation without external dependencies (no rank_bm25 required).
- Preserves complete provenance and quality flags in returned RetrievalResult objects.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Set

from backend.models.evidence import UnifiedEvidenceRecord
from backend.models.retrieval_result import RetrievalResult

# Standard stopword set for threat intelligence text
DEFAULT_STOPWORDS: Set[str] = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and",
    "any", "are", "aren't", "as", "at", "be", "because", "been", "before", "being",
    "below", "between", "both", "but", "by", "can't", "cannot", "could", "couldn't",
    "did", "didn't", "do", "does", "doesn't", "doing", "don't", "down", "during",
    "each", "few", "for", "from", "further", "had", "hadn't", "has", "hasn't",
    "have", "haven't", "having", "he", "he'd", "he'll", "he's", "her", "here",
    "here's", "hers", "herself", "him", "himself", "his", "how", "how's", "i",
    "i'd", "i'll", "i'm", "i've", "if", "in", "into", "is", "isn't", "it", "it's",
    "its", "itself", "let's", "me", "more", "most", "mustn't", "my", "myself",
    "no", "nor", "not", "of", "off", "on", "once", "only", "or", "other", "ought",
    "our", "ours", "ourselves", "out", "over", "own", "same", "shan't", "she",
    "she'd", "she'll", "she's", "should", "shouldn't", "so", "some", "such",
    "than", "that", "that's", "the", "their", "theirs", "them", "themselves",
    "then", "there", "there's", "these", "they", "they'd", "they'll", "they're",
    "they've", "this", "those", "through", "to", "too", "under", "until", "up",
    "very", "was", "wasn't", "we", "we'd", "we'll", "we're", "we've", "were",
    "weren't", "what", "what's", "when", "when's", "where", "where's", "which",
    "while", "who", "who's", "whom", "why", "why's", "with", "won't", "would",
    "wouldn't", "you", "you'd", "you'll", "you're", "you've", "your", "yours",
    "yourself", "yourselves",
}


def tokenize(text: str, stopwords: Optional[Set[str]] = None) -> List[str]:
    """Deterministic tokenizer preserving technical identifiers and threat indicators."""
    if not text:
        return []
    if stopwords is None:
        stopwords = DEFAULT_STOPWORDS

    # Extract alphanumeric words, hyphenated names, and dotted domains/techniques
    raw_tokens = re.findall(r"[a-zA-Z0-9_\-\.]+", text.lower())
    clean_tokens: List[str] = []
    for token in raw_tokens:
        t = token.strip(".-_")
        if len(t) >= 2 and t not in stopwords:
            clean_tokens.append(t)
    return clean_tokens


class BM25Retriever:
    """Okapi BM25 implementation for indexing and searching unified evidence records."""

    def __init__(
        self,
        evidence_records: List[UnifiedEvidenceRecord],
        evidence_to_canonical_map: Optional[Dict[str, List[str]]] = None,
        canonical_entities_map: Optional[Dict[str, Dict[str, Any]]] = None,
        k1: float = 1.5,
        b: float = 0.75,
        stopwords: Optional[Set[str]] = None,
    ):
        self.evidence_records = evidence_records
        self.evidence_by_id: Dict[str, UnifiedEvidenceRecord] = {r.evidence_id: r for r in evidence_records}
        self.evidence_to_canonical_map = evidence_to_canonical_map or {}
        self.canonical_entities_map = canonical_entities_map or {}
        self.k1 = k1
        self.b = b
        self.stopwords = stopwords if stopwords is not None else DEFAULT_STOPWORDS

        # Index data structures
        self.doc_ids: List[str] = []
        self.doc_lengths: List[int] = []
        self.avg_doc_len: float = 0.0
        self.doc_freqs: Dict[str, int] = Counter()
        self.inverted_index: Dict[str, List[Tuple[int, int]]] = {}  # term -> [(doc_idx, tf)]
        self.idf_cache: Dict[str, float] = {}

        self._build_index()

    def _build_index(self) -> None:
        """Tokenize documents and build inverted index with Okapi IDF weights."""
        total_len = 0
        N = len(self.evidence_records)

        for doc_idx, rec in enumerate(self.evidence_records):
            self.doc_ids.append(rec.evidence_id)

            # Build document text representation
            text_parts = [
                rec.raw_value or "",
                rec.normalized_value or "",
                rec.context or "",
            ]

            # Add canonical entity information if present
            cids = self.evidence_to_canonical_map.get(rec.evidence_id, [])
            for cid in cids:
                cent = self.canonical_entities_map.get(cid)
                if cent:
                    text_parts.append(cent.get("display_name", ""))
                    text_parts.append(cent.get("canonical_value", ""))
                    text_parts.extend(cent.get("aliases", []))

            doc_text = " ".join(p for p in text_parts if p)
            tokens = tokenize(doc_text, stopwords=self.stopwords)
            doc_len = len(tokens)
            self.doc_lengths.append(doc_len)
            total_len += doc_len

            term_counts = Counter(tokens)
            for term, count in term_counts.items():
                self.doc_freqs[term] += 1
                self.inverted_index.setdefault(term, []).append((doc_idx, count))

        self.avg_doc_len = (total_len / N) if N > 0 else 0.0

        # Precompute IDF values for all indexed terms
        for term, df in self.doc_freqs.items():
            self.idf_cache[term] = math.log((N - df + 0.5) / (df + 0.5) + 1.0)

    def retrieve(self, query_text: str, top_k: int = 50) -> List[RetrievalResult]:
        """Score indexed documents against query_text using Okapi BM25 formula."""
        query_tokens = tokenize(query_text, stopwords=self.stopwords)
        if not query_tokens:
            return []

        scores: Dict[int, float] = {}

        for term in query_tokens:
            if term not in self.inverted_index:
                continue
            idf = self.idf_cache[term]
            for doc_idx, tf in self.inverted_index[term]:
                doc_len = self.doc_lengths[doc_idx]
                denominator = tf + self.k1 * (1.0 - self.b + self.b * (doc_len / self.avg_doc_len)) if self.avg_doc_len > 0 else 1.0
                numerator = tf * (self.k1 + 1.0)
                term_score = idf * (numerator / denominator)
                scores[doc_idx] = scores.get(doc_idx, 0.0) + term_score

        if not scores:
            return []

        # Sort documents by score descending
        ranked_docs = sorted(scores.items(), key=lambda item: item[1], reverse=True)[:top_k]

        results: List[RetrievalResult] = []
        for rank, (doc_idx, score) in enumerate(ranked_docs, start=1):
            eid = self.doc_ids[doc_idx]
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
                retrieval_method="bm25",
                raw_score=round(score, 6),
                rank=rank,
                fused_score=round(score, 6),
                provenance=prov,
                quality_flags=list(rec.quality_flags),
                metadata={
                    "bm25_k1": self.k1,
                    "bm25_b": self.b,
                    "doc_length": self.doc_lengths[doc_idx],
                },
            )
            results.append(res)

        return results
