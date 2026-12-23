# A5.4-R1 Final Grounding Correctness Report

**Work Package:** `AW09-WP02A.5-A5.4-R1`  
**Stop Gate:** `AW09_WP02A5_A54_R1_FINAL_GROUNDING_CORRECTNESS_READY_FOR_REVIEW`  
**Mode:** Offline only (`LIVE_AUTHORIZATION: NOT_GRANTED`, `DEFAULT_RUNTIME_PROJECTION: KG_V1`, `CONTINUATION_BUDGET: 1/5 USED, 4/5 REMAINING`, `P03-P06: DEFERRED_NOT_AUTHORIZED`, `NEXT_WORK_PACKAGE: A5.5_NOT_AUTHORIZED`)

## 1. Executive Summary

`TypedPredicateGroundingServiceR1` (`backend/detection_spec/typed_predicate_grounding_r1.py`) resolves the five correctness, lineage, and boundary defects (F01–F05) identified in the A5.4 review while preserving `TypedPredicateGroundingService` (A5.4) and `ComplementaryKGFusionServiceR2` (A5.3-R2) untouched.

| Finding | Resolution in `TypedPredicateGroundingServiceR1` | Verification |
|---|---|---|
| **F01** — Cross-field/value combinatorial cross-product | `ATOMIC_PREDICATE_RE` binds each `Field Operator Value` tuple atomically in original source order without recombining separate lists. | `test_01_02` + `A54_R1_ATOMIC_PREDICATE_BINDING_TRACE.json` |
| **F02** — Compatibility & claim-class conflation | Propagates `INCOMPATIBLE_SCHEMA` and `INCOMPLETE_SUPPORT` from logsource/field to atomic predicates; separates `OBSERVED_INCIDENT`, `SOURCE_CLAIM`, `DERIVED`, and `REFERENCE_GUIDANCE`; respects `observable_decisions` and `conflicted_abstained_node_ids`. | `test_03_04_05` + `A54_R1_COMPATIBILITY_PROPAGATION_TRACE.json` |
| **F03** — Quoted multi-word values & boolean condition distortion | Preserves multi-word quoted values (`"alpha beta"`) and boolean `and` / `or` / `and not` condition semantics; `neg_guidance_re` skips negated guidance without dropping `AND NOT` filters. | `test_06_07_08` + `A54_R1_VALUE_AND_CONDITION_TRACE.json` |
| **F04** — Incomplete consumer preflight & M2/M3 arm isolation | Validates `ticket_id`, `title_sha256`, `body_sha256`, `kg_projection`, `eligible_starts`, edge endpoints/directions/relations/scope/provenance; hydrates from `evidence_catalog`; enforces strict M2 no-KG isolation (`runtime_graph` never accessed when `enable_graph_arm=False`). | `test_09_10_11_12_13` + `A54_R1_CONSUMER_INTEGRITY_AND_ISOLATION_TRACE.json` |
| **F05** — Pre-generation vs. post-generation LLM reasoning boundary | Produces `pre_generation_grounding_bundle` (valid narrative items remain eligible with `eligible_for_llm_proposal=True` even when `incident_verified_predicates_count=0`) and `verify_proposed_detection_spec()` offline post-gen verification adapter. | `test_14_15_16` + `A54_R1_PROPOSAL_VERIFICATION_TRACE.json` |

## 2. Offline Diagnostic Summary (11 Cases: 9 Dev + P01 + P02)

Running `run_a54_r1_diagnostics.py` across the 9 development cases and historical P01/P02 with normalized `EvidenceSource` strings yielded:

- `DEV-EXPLICIT-01`: `m2_adm=10`, `m3_adm=10`, `m2_narr=10`, `m3_narr=10`, `kg_rel=4`, `bneck=H_ADDITIONAL_VALID_GRAPH_RELATIONSHIPS_ON_SHARED_EVIDENCE`
- `DEV-NL-01`: `m2_adm=10`, `m3_adm=10`, `m2_narr=10`, `m3_narr=10`, `kg_rel=4`, `bneck=E_NARRATIVE_REFERENCE_WITHOUT_BOUNDED_REGEX_PREDICATE`
- `DEV-NONSTIX-01`: `m2_adm=10`, `m3_adm=10`, `m2_narr=10`, `m3_narr=10`, `kg_rel=2`, `bneck=E_NARRATIVE_REFERENCE_WITHOUT_BOUNDED_REGEX_PREDICATE`
- `P01`: `m2_adm=9`, `m3_adm=10`, `m2_narr=9`, `m3_narr=10`, `kg_rel=1`, `bneck=H_ADDITIONAL_VALID_GRAPH_RELATIONSHIPS_ON_SHARED_EVIDENCE`
- `DEV-AMBIG-01`, `DEV-GENERIC-01`, `DEV-NEG-01`, `DEV-HYP-01`, `DEV-BENIGN-01`, `DEV-INVALID-01`, `P02`: `kg_rel=0`, `bneck=B_ABSENT_FROM_KG_TRAVERSAL_OR_ABSTAINED`

Every admitted narrative item remains available in `pre_generation_grounding_bundle["narrative_support_items"]` (`eligible_for_llm_proposal=True`) for future A5.5 proposal generation, while zero synthetic or ungrounded predicates are fabricated.
