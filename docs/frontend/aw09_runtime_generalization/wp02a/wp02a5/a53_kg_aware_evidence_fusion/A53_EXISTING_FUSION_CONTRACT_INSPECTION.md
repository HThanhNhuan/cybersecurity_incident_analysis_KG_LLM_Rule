# AW09-WP02A.5-A5.3 — Checkpoint B0: Existing Fusion & Attribution Contract Inspection

- **Work Package:** `AW09-WP02A.5-A5.3`
- **Scope:** Targeted inspection of existing retrieval, graph-aware scoring, evidence fusion, attribution, lifecycle, and context-budget contracts prior to A5.3 implementation.

## 1. Inspected Modules & Contracts

| Module | Key Symbols | Role |
|---|---|---|
| [fusion_config.py](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_config.py) | `EvidenceFusionConfig`, `DEFAULT_SOURCE_RELIABILITY_POLICY` | Deterministic fusion weights (`w_retrieval=0.40`, `w_graph=0.25`, `w_source=0.20`, `w_ticket=0.15`), `max_supporting_evidence=10`, source reliability map, runtime isolation flags. |
| [fusion_models.py](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_models.py) | `CandidateOrigin` (`FLAT`, `GRAPH_DISCOVERED`, `DUAL`), `FusedEvidenceItem`, `ScoreTrace`, `GraphContextItem`, `DetectionContext`, `EvidenceBundle` | Bounded `[0.0, 1.0]` score trace, origin enum, runtime-safe graph context (`EVALUATION_ONLY` rejected), provenance summary. |
| [score_normalizer.py](file:///c:/CT502H/thesis-cti/backend/fusion/score_normalizer.py) | `ScoreNormalizer`, `tokenize_text` | Rank-decayed retrieval normalization (`1 / (1 + 0.10 * (rank - 1))`), exact-match boost (`1.0`), bounded `[0.0, 1.0]` component scoring. |
| [evidence_fusion_service.py](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py) | `EvidenceFusionService.fuse` | Fail-closed isolation (`EvaluationLabelStore`, forbidden ground-truth keys), `evidence_id` deduplication, `EvidenceBundle` synthesis. |
| [graph_candidate_scorer.py](file:///c:/CT502H/thesis-cti/backend/graph/adaptive/graph_candidate_scorer.py) | `GraphCandidateScorer`, `RELATION_PRIORS` | A3 graph-aware relevance scoring (`w_query=0.40`, `w_seed=0.35`, `w_relation=0.25`, `hop_penalty_rate=0.15`), relation priors (`DETECTS=1.00`, `HAS_ANALYTIC=0.95`, `SUBTECHNIQUE_OF=0.85`, `BELONGS_TO=0.75`, `EVIDENCE_REFERS_TO=0.70`, `USES=0.50`). |
| [joint_candidate_reranker.py](file:///c:/CT502H/thesis-cti/backend/graph/adaptive/joint_candidate_reranker.py) | `JointCandidateReranker.rerank`, `RerankedCandidateItem`, `JointRerankResult` | Unified flat + graph candidate pooling, corroboration tracking, deterministic ranking before fixed budget truncation. |
| [hybrid_retrieval_service.py](file:///c:/CT502H/thesis-cti/backend/services/hybrid_retrieval_service.py) | `is_prohibited_runtime_evidence` | Runtime evidence isolation checking `evidence_role`, `quality_flags`, `graph_scope`, and provenance validity. |
| [context_builder_service.py](file:///c:/CT502H/thesis-cti/backend/services/context_builder_service.py) | `ContextBuilderService` (`DEFAULT_TOP_K=10`, `DEFAULT_MAX_CONTEXT_CHARS=4000`) | Deterministic lexical deduplication and context budget enforcement. |

## 2. Identified Gaps Relative to A5.3 Requirements

1. **A5.2-R2 Consumer Gate:** `EvidenceFusionService` and `JointCandidateReranker` do not consume A5.2-R2 `seed_resolution`, `observable_decisions`, or `actual_evidence_paths` / `incomplete_or_unverified_evidence_lineage`, nor do they separate zero-hop direct observable seeds from traversed KG discoveries.
2. **Candidate-Pool vs Top-K Origin Attribution:** `CandidateOrigin` (`FLAT`, `GRAPH_DISCOVERED`, `DUAL`) exists, but A5.3 requires explicit `FLAT_ONLY` / `KG_ONLY` / `DUAL_ORIGIN` attribution distinguishing full flat candidate-pool membership from flat top-K membership.
3. **Quality + Novelty + Token/Count Budget Selection:** `EvidenceFusionService` does not enforce a dedicated KG relevance/novelty gate, content redundancy filtering, token budget accounting, or explicit `DISCOVERED -> SELECTED` lifecycle tracking without downstream overclaiming.

## 3. Proposed Extension Strategy

Create an isolated, non-invasive A5.3 orchestrator [quality_gated_kg_fusion.py](file:///c:/CT502H/thesis-cti/backend/fusion/quality_gated_kg_fusion.py) that reuses `EvidenceFusionConfig`, `ScoreNormalizer`, `GraphCandidateScorer`, `RELATION_PRIORS`, `is_prohibited_runtime_evidence`, `EvaluationLabelStore`, and `_scan_forbidden_keys_recursive` without altering `EvidenceFusionService`, `JointCandidateReranker`, KG V1, or KG V2.
