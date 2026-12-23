# Hybrid Evidence Retrieval Baseline (v1.0 & v1.1)

This document describes the design, indexing architecture, query formulation, and fusion algorithms of the hybrid evidence retrieval engine.

---

## 1. Retrieval Engine Architecture

Implemented in `backend/services/hybrid_retrieval_service.py`, the retrieval engine discovers grounded evidence records from the unified evidence catalog for incoming security tickets.

The engine combines three complementary search strategies:

1. **Exact Identifier & Indicator Matching:** Deterministic exact string lookup across normalized observable values, MITRE ATT&CK technique IDs, CVE identifiers, and canonical hashes.
2. **Lexical BM25 Search:** Ranked keyword retrieval using Okapi BM25 (`rank_bm25`) over tokenized security ticket summaries, descriptions, and candidate evidence metadata.
3. **Dense Semantic Embeddings:** Dense vector search using `sentence-transformers/all-MiniLM-L6-v2` (`all-MiniLM-L6-v2`) embeddings (384-dimensional cosine similarity) to capture narrative context and descriptive technique semantics.

---

## 2. Fusion Algorithms & Configurations

Multiple candidate combination strategies were implemented and evaluated across development phases:

- **Method A — BM25 Only:** Pure lexical search over ticket query text.
- **Method B — Dense Only:** Pure vector similarity search using sentence embeddings.
- **Method C — Exact + BM25:** High-priority exact indicator hits merged with ranked BM25 results.
- **Method D — Exact + Dense:** High-priority exact indicator hits merged with ranked dense semantic results.
- **Method E — Hybrid Reciprocal Rank Fusion (RRF):**
  Combines ranked lists from exact matching, BM25, and dense embedding using standard Reciprocal Rank Fusion ($k=60$):
  $$RRF\_Score(d) = \sum_{m \in M} \frac{w_m}{k + rank_m(d)}$$
- **Method F — Query-Aware Weighted Fusion:** Dynamically adjusts lexical and dense weights based on query classification (e.g. observable-dense vs narrative-dense).

---

## 3. Holdout Benchmark Correction & Consistency Audit

During initial retrieval benchmarking, several data quality issues were identified and corrected in the 10-query reference evaluation set (`pilot_retrieval_holdout_set.json`):

1. **APT28 vs. G0020 Disambiguation (HOLDOUT-Q06):** Corrected historical alias confusion to ensure query targets mapped strictly to MITRE ATT&CK Group G0007 (APT28), excluding unrelated groups (G0020).
2. **Kubernetes Certificate Approval Semantics (HOLDOUT-Q08):** Corrected simulation scenario `aks_002` to target `AKSAudit` telemetry and certificate approval PATCH operations rather than service account token access.
3. **Formal Consistency Verification:** Verified via `backend/analysis/retrieval_holdout_consistency_checker.py`:
   - 10 / 10 unique query and ticket identifiers.
   - 35 / 35 ground-truth targets verified present in the catalog.
   - Zero missing or unanchored evidence UUIDs.

---

## 4. Cross-References

- Benchmark Datasets: [DATA_SOURCES.md](file:///C:/CT502H/thesis-cti/docs/01_data/DATA_SOURCES.md)
- Comparative Staged Evaluation: [RETRIEVAL_EVALUATION.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_EVALUATION.md)
- Methodological Scope & Limitations: [RETRIEVAL_METHODOLOGY_NOTES.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_METHODOLOGY_NOTES.md)
- Knowledge Graph Augmentation: [KG_FOUNDATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_FOUNDATION.md)

