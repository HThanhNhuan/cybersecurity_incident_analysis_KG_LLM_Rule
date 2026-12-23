# WP03-A Paired Scientific Experiment Readiness Report

**Work Package:** `AW09-WP03-A`  
**Stop Gate:** `AW09_WP03_A_SCIENTIFIC_EXPERIMENT_READINESS_READY_FOR_REVIEW`  
**Authorization State:** `LIVE_AUTHORIZATION: NOT_GRANTED`, `DEFAULT_RUNTIME_PROJECTION: KG_V1`, `CONTINUATION_BUDGET: 1/5 USED, 4/5 REMAINING`, `P03-P06: DEFERRED_NOT_AUTHORIZED`, `NEXT_WORK_PACKAGE: WP03-B_LIVE_PAIRED_CAMPAIGN_NOT_AUTHORIZED`

## 1. Executive Summary

All eight readiness requirements (`WP03-A1` through `WP03-A8`) are complete offline with zero external LLM dispatches and zero credential accesses:

- **WP03-A1 (Integrated Safety Gate Closure):** `verify_and_compile_controlled_proposal()` now gates compilation strictly on `identity_ok`, `require_verified_integration_status(c0_ver)`, and `DetectionSpecValidator().validate_detailed(...) == VERIFIED` (never trusting self-declared `proposed_spec.validation_status`). Multi-source or filtered Boolean conditions return `INCOMPLETE_SUPPORT`, sequential identifier replacement is replaced with single-pass regex substitution, `GraphContextItem` preserves actual `graph_scope`/`confidence_tier`/`confidence`/`provenance`, and `serialize_prompt_offline()` verifies exact structured prompt inclusion (`evidence_inclusion_details` + `included_graph_path_records`).
- **WP03-A2 (A5.5 Artifact Reconciliation):** Re-ran all 11 development/pilot cases under WP03-A1 corrections (`m2_sel=87`, `m3_sel=88`, `m2_adm=87`, `m3_adm=88`, `m2_prm=87`, `m3_prm=88`, `disc=37`, `kg_rel=11`, `dual=9`, `kg_only=2`), preserving exact negative-control parity across all 7 zero-discovery cases.
- **WP03-A3 (Held-Out Dataset Inventory):** Identified `16` non-overlapping held-out incidents (`12` positive + `4` negative/ambiguous/benign controls) from `data/runtime/app_working.db::security_tickets`, strictly excluding all 9 dev cases and P01/P02 (`WP03_A_HELDOUT_DATASET_INVENTORY.json`, `WP03_A_DATASET_OVERLAP_AND_LEAKAGE_AUDIT.json`).
- **WP03-A4 & WP03-A7 (Frozen Intervention & Paired Offline Requests):** Prepared `32` alternating-order paired offline requests (`16` M2 + `16` M3, `120,435` estimated input tokens, `dispatched_to_llm=False`, `0` leakage findings) in `WP03_A_PAIRED_OFFLINE_REQUEST_MANIFEST.json`.
- **WP03-A5, WP03-A6 & WP03-A8:** Froze the two-level evaluation rubric, pre-registered co-primary/secondary metrics and paired analysis plan, and live campaign authorization plan (`32` planned requests, separate human authorization required before `WP03-B`).
