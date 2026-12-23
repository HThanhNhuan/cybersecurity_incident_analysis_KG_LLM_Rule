# FINAL05D-R5 Benchmark Final Correction Report

## 1. Modified Files
- `backend/application/seed/frozen_e2_replay_loader.py` — Added `candidate_alias_to_id`, `candidate_id_to_alias`, `model_selected_aliases`, `model_selected_original_ids`, `model_selected_canonical_ids`, and `compiled_canonical_ids` to `get_m3_case_detail()`, and reconciled artifact integrity statuses (`RESPONSE_CONTENT_VERIFIED`, `IDENTITY_VERIFIED`, `VERIFIED_SHA256`, `NOT_APPLICABLE_PREFLIGHT_ABSTENTION`).
- `backend/api/schemas/cases.py` & `frontend/src/types/cases.ts` — Extended `FrozenE2CaseDetail` with alias-map, model-selection, compiled-predicate, and artifact-integrity fields.
- `frontend/src/components/cases/BenchmarkCaseDetailModal.vue` — Applied R5-A through R5-F corrections:
  - **R5-A:** Added `overflow-x: hidden` on `.modal-body`, `min-width: 0` on cards/tiles, `overflow-wrap: anywhere` on long telemetry strings, and reorganized Historical Model & Verification into a responsive 3-column `.verif-three-col` grid with readable behavioral verification labels.
  - **R5-B:** Enriched Behavioral Requirement cards with support classifications and candidate aliases, and replaced raw mapping JSON with a structured Requirement-to-Candidate Mapping table resolving aliases via `candidate_alias_to_id`.
  - **R5-C:** Separated `Selected by Historical Model` / `Not Selected by Model` / `Selection Not Recorded` from `Compiled Predicate` in the Candidate Registry table.
  - **R5-D:** Implemented a recursive Boolean AST parser (`parseConditionAst`) preserving `AND`, `OR`, `NOT`, and nested parentheses `(A AND B) OR C` / `A AND (B OR C)`, with safe predicate-table fallback for unsupported conditions (`1 of selection*`).
  - **R5-E:** Relabeled `Inspect` to `Inspect Extracted Summary` and displayed accurate verification statuses.
  - **R5-F & R5-G:** Clarified historical experiment dispatch (`NEW_LIVE_REQUEST`) vs read-only inspection and verified `activeInvestigationStore` remains isolated (`UNRESOLVED` untouched).
- `frontend/src/__tests__/final05dR5Corrections.spec.ts`, `final05dR3BenchmarkModal.spec.ts`, `tests/integration/test_final05d_r3_frozen_e2_detail.py` — Added/updated R5 regression tests.

## 2. Service Restart Requirement
- **FastAPI restart required** so `http://127.0.0.1:8000` serves the new `candidate_alias_to_id`, `model_selected_canonical_ids`, `compiled_canonical_ids`, `RESPONSE_CONTENT_VERIFIED`, and `IDENTITY_VERIFIED` fields.
