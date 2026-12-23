# AW09-WP02A.5-A5.3-R2 — Semantic Qualification & Final Fusion Acceptance Report

- **Work Package:** `AW09-WP02A.5-A5.3-R2`
- **Status:** `AW09_WP02A5_A53_R2_FINAL_FUSION_ACCEPTANCE_READY_FOR_REVIEW`
- **Authorization Scope:** Offline implementation, verification, and reconciliation only (`LIVE_AUTHORIZATION: NOT_GRANTED`, `DEFAULT_RUNTIME_PROJECTION: KG_V1`, `CONTINUATION_BUDGET: 1/5 USED, 4/5 REMAINING`, `P03–P06: DEFERRED_NOT_AUTHORIZED`, `NEXT_WORK_PACKAGE: A5.4_NOT_AUTHORIZED`).

## 1. Summary of Targeted Corrections (`R2-F01`–`R2-F07`)

Implemented in [complementary_kg_fusion_r2.py](file:///c:/CT502H/thesis-cti/backend/fusion/complementary_kg_fusion_r2.py) (`ComplementaryKGFusionServiceR2`, `ComplementaryFusionConfigR2`, `SharedIDFReference`) while preserving [complementary_kg_fusion.py](file:///c:/CT502H/thesis-cti/backend/fusion/complementary_kg_fusion.py) (`R1`) and [quality_gated_kg_fusion.py](file:///c:/CT502H/thesis-cti/backend/fusion/quality_gated_kg_fusion.py) (`M1`) untouched.

| Finding | Correction Implemented | Verification Artifact |
|---|---|---|
| **R2-F01** | Added `QualificationStatus` (`MENTION_ONLY`, `SOURCE_GROUNDED_REFERENCE`, `DETECTION_RELEVANT_KNOWLEDGE`, `INCOMPLETE_OR_UNVERIFIED`, `CONTRADICTED_OR_UNSUPPORTED`). Negated/unavailable field/logsource clauses, product-only mentions (`PowerShell is installed`), irrelevant `analytic` items (`printer hardware maintenance manual`), and unknown roles (`UNKNOWN_ROLE`) are ineligible for positive knowledge utility. | [A53_R2_KNOWLEDGE_UNIT_QUALIFICATION_TRACE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a53_r2_final_fusion_acceptance/A53_R2_KNOWLEDGE_UNIT_QUALIFICATION_TRACE.json) |
| **R2-F02** | Canonicalized unit IDs with schema/logsource context (`{schema_ctx}:{field}`) and source record IDs, separated `is_relational_unit` (`RELEVANT_RELATIONSHIP`) from detection knowledge novelty, and merged `supporting_evidence_ids` + `source_provenance_list` for equivalent units. | [A53_R2_KNOWLEDGE_UNIT_QUALIFICATION_TRACE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a53_r2_final_fusion_acceptance/A53_R2_KNOWLEDGE_UNIT_QUALIFICATION_TRACE.json) |
| **R2-F03** | Default relational relevance gate requires `relational_support >= 0.40`, `relation_prior >= 0.70`, security/detection semantics (`SECURITY_DETECTION_CUE_RE`), and >=1 qualified unit. Irrelevant printer manuals are rejected under default config while genuine low-overlap detection analytics remain eligible. | [A53_R2_RELATIONAL_RELEVANCE_TRACE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a53_r2_final_fusion_acceptance/A53_R2_RELATIONAL_RELEVANCE_TRACE.json) |
| **R2-F04** | Enforces non-empty `title_sha256`/`body_sha256`, `kg_projection` consistency, `conflicted_abstained_node_ids` across all start nodes, exact `source_record_id`/`source_record_hash` equality on edges, and cross-channel metadata conflict rejection (`CONTRADICTORY_EVIDENCE_METADATA`). | [A53_R2_CONSUMER_INTEGRITY_TRACE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a53_r2_final_fusion_acceptance/A53_R2_CONSUMER_INTEGRITY_TRACE.json) |
| **R2-F05** | Shared `SharedIDFReference` from runtime-safe `evidence_catalog_cache.json` (`doc_count` + `corpus_sha256`) ensures identical `common_relevance` across M2/M3. Fixed `_boundary_match()` for sentence-ending dots (`10.0.0.1.` -> `True`, `10.0.0.10.` -> `False`). | [A53_R2_SHARED_RELEVANCE_VERIFICATION.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a53_r2_final_fusion_acceptance/A53_R2_SHARED_RELEVANCE_VERIFICATION.json) |
| **R2-F06 / R2-F07** | Full config hash, preserved `None` raw scores/ranks, and honest reconciliation of R1's 29 raw additional units. | [A53_R2_KG_CONTRIBUTION_RECONCILIATION.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a53_r2_final_fusion_acceptance/A53_R2_KG_CONTRIBUTION_RECONCILIATION.json) |

## 2. R1 vs R2 Knowledge Reconciliation (`R2-F07`)

| Case | R1 Additional Units | R2 Raw Additional | R2 Qualified Detection Gain | R2 Relational Added | R2 Reference Added | Shared Relevance Identical |
|---|---:|---:|---:|---:|---:|---|
| `DEV-EXPLICIT-01` | 9 | 0 | 0 | 0 | 0 | `True` |
| `DEV-NL-01` | 7 | 2 | 0 | 1 | 1 | `True` |
| `DEV-NONSTIX-01` | 3 | 1 | 0 | 1 | 0 | `True` |
| `P01` | 10 | 0 | 0 | 0 | 0 | `True` |
| `P02` & 6 negative controls | 0 | 0 | 0 | 0 | 0 | `True` |

R1's 29 raw additional units resulted from unqualified relational/reference/regex matches and candidate-union IDF drift. Under R2's semantic qualification and shared IDF reference, net qualified detection-knowledge gain on the current development cases is honestly `0`, while controlled positive fixtures (`test_16`, `test_17`) verify that genuinely qualified KG detection analytics can enter and displace weaker redundant flat evidence under a full budget.
