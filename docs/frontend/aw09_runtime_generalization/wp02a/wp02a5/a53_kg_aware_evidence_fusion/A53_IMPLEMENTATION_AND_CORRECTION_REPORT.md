# AW09-WP02A.5-A5.3 — Quality-Gated KG-Aware Evidence Fusion Report

- **Work Package:** `AW09-WP02A.5-A5.3`
- **Status:** `AW09_WP02A5_A53_KG_AWARE_EVIDENCE_FUSION_READY_FOR_REVIEW`
- **Authorization Scope:** Offline implementation, verification, and diagnostic comparison only (`LIVE_AUTHORIZATION: NOT_GRANTED`, `DEFAULT_RUNTIME_PROJECTION: KG_V1`, `CONTINUATION_BUDGET: 1/5 USED, 4/5 REMAINING`, `P03–P06: DEFERRED_NOT_AUTHORIZED`, `NEXT_WORK_PACKAGE: A5.4_NOT_AUTHORIZED`).

## 1. Architecture & Contract Reuse (`B1`–`B5`)

Implemented [quality_gated_kg_fusion.py](file:///c:/CT502H/thesis-cti/backend/fusion/quality_gated_kg_fusion.py) (`QualityGatedKGFusionService`, `QualityGatedFusionConfig`), reusing:
- `EvidenceFusionConfig` & `ScoreNormalizer` (`w_retrieval=0.40`, `w_graph=0.25`, `w_source=0.20`, `w_ticket=0.15`)
- `GraphCandidateScorer` & `RELATION_PRIORS`
- `is_prohibited_runtime_evidence` (`strict_role_and_provenance=False` for role/scope/flag check, separated from source provenance sufficiency)
- `EvaluationLabelStore` & `_scan_forbidden_keys_recursive`

Key guarantees:
- **B1 Consumer Eligibility Gate:** Verifies actual start nodes against eligible resolved seeds, preserves typed/role-keyed observable decisions without overwriting collisions, verifies actual traversal path integrity, separates `PROHIBITED_RUNTIME_EVIDENCE` from `INSUFFICIENT_SOURCE_PROVENANCE`, marks zero-hop observable lookups as non-KG-exclusive (`is_zero_hop_direct=True`), and preserves behavioral hypothesis semantics (`DETERMINISTIC_RETRIEVAL_HYPOTHESIS_NOT_EXECUTION_PROOF`).
- **B2 Origin Attribution:** Deduplicates by `evidence_id`, distinguishes `FLAT_ONLY`, `KG_ONLY`, and `DUAL_ORIGIN`, and separates `in_flat_candidate_pool` from `in_flat_top_k`.
- **B3–B4 Quality, Novelty & Budget Selection:** Enforces `min_kg_ticket_match=0.15`, `min_kg_quality_score=0.30`, `redundancy_jaccard_threshold=0.85` (within same source), `max_supporting_evidence=10`, and `max_context_tokens=2000`.
- **B5 Lifecycle:** Tracks `DISCOVERED -> SELECTED` while keeping `included_in_context=False`, `serialized_to_llm=False`, `cited_in_output=False`, and `verified_contribution=False`.

## 2. Offline Flat vs KG Diagnostics (`B7`)

| Case | Flat Disc | KG Disc | Elig KG | Rej KG | Selected (Flat Only) | Selected (KG Assisted) | KG-Exclusive Selected |
|---|---:|---:|---:|---:|---:|---:|---:|
| `DEV-EXPLICIT-01` | 20 | 9 | 9 | 0 | 10 | 10 (`4` DUAL) | 0 |
| `DEV-NL-01` | 20 | 7 | 7 | 0 | 10 | 10 (`3` DUAL) | 0 |
| `DEV-NONSTIX-01` | 20 | 12 | 12 | 0 | 10 | 10 | 0 |
| `P01` | 20 | 9 | 9 | 0 | 10 | 10 (`2` DUAL) | 0 |
| `P02` | 20 | 0 | 0 | 0 | 10 | 10 | 0 |
| `DEV-AMBIG-01`..`DEV-INVALID-01` (6 cases) | 20 | 0 | 0 | 0 | 10 | 10 | 0 |

**Honest Bottleneck Analysis:** On `DEV-EXPLICIT-01`, `DEV-NL-01`, and `P01`, the highest-relevance KG-discovered MITRE detection items are already retrieved by flat hybrid retrieval (`SELECTED_DUAL_ORIGIN_EVIDENCE`), while the remaining `KG_ONLY` items are excluded by `BELOW_RELEVANCE_THRESHOLD`, `REDUNDANT_INFORMATION`, or `BELOW_FUSION_BUDGET_CUTOFF`. In controlled fixture `test_01_relevant_kg_only_evidence_qualifies_for_selection`, a valid relevant `KG_ONLY` analytic absent from flat retrieval is legitimately selected (`SELECTED_RELEVANT_KG_EVIDENCE`).
