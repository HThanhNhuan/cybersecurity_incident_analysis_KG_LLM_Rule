# TASK 03I-D — Offline Recovery Decision & Scientific Reconciliation Report

## 1. Frozen First-Pass Empirical Summary (Preserved Untouched)

- **Manifest SHA-256**: `372838bbf4437d1975347ad9f59b395e126c7fd40be1edab058aea1150dcd54d`
- **Execution Integrity**: 48 completed cells, 38 unique live requests (38/38 OK), 4 identical-batch reuses, 6 deterministic preflight abstentions, `additional_llm_inference_executed = 0`.
- **First-Pass Coverage**: `M2_A = 12/15 (80.0%)`, `M3 = 11/15 (73.33%)`, `M2_B = 10/15 (66.67%)`.
- **M3 First-Pass Metrics**: `TP=11, FP=1, TN=16, FN=4`, conditional `Precision=91.67%`, conditional `Recall=73.33%`, conditional `F1=81.48%`, end-to-end attack recall `64.71%` (`11/17`).

---

## 2. Reconciled Findings Across P20–P24 & Paired Comparison

### P20 & P21 — Claim-Scope Reconciliation vs Model Omission
- See [TASK03I_D_CLAIM_SCOPE_ROOT_CAUSE.md](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_d_scientific_reconciliation/TASK03I_D_CLAIM_SCOPE_ROOT_CAUSE.md).
- Isolated offline claim-scope reconciliation (`backend/services/task03i_d_claim_scope_reconciliation.py`) recovers **only** `pub_01__M3` and `pub_01__M2_B` (`PARTIAL_DNF_BRANCH_ONLY` on disjunctive same-field `CommandLine` siblings `Download` vs `transfer` anchored by global `Image endswith \bitsadmin.exe`), while strictly retaining `PENDING_REVIEW` on `pub_07__M3`, `pub_07__M2_B` (P21 model omission of `-Exec`), `syn_01__M2_B` (`-encoded` token), and `syn_07__M2_A` (`C0_REJECTED`).

### P22 — Case-Level Semantic Review
- All 45 positive cells are documented in `TASK03I_D_CASE_LEVEL_REVIEW.csv` and all 15 `M3` positive cells in `TASK03I_D_M3_SEMANTIC_REVIEW.csv`, with full incident descriptions, authorized observations, generated objectives, final Sigma YAML, typed predicates, DNF branches, provenance, and machine-assisted behavioral scope notes kept strictly separate from `researcher_semantic_acceptance = PENDING_RESEARCHER_REVIEW`.

### P23 — Corrected KG Attribution (`TASK03I_D_CORRECTED_KG_ATTRIBUTION.csv`)
- Reconstructed directly from raw decisions and frozen `alias_maps`:
  - `M3` graph reference availability: `36`
  - `M3` candidate attributions: `43 FLAT_ONLY`, `11 BOTH`, `3 GRAPH_ONLY`
  - `M3` raw graph citation occurrences: `11` across `8` `M3` cells (all `11` aliases authorized in `graph_alias_to_item`)
  - `M3` selected predicate entries: `22 FLAT_ONLY`, `13 BOTH`, `0 GRAPH_ONLY` (all `35` selected entries have `FLAT_SHARED_BM25_DENSE_RRF` representative retrieval origin)
  - `M3` compiled (`SUCCEEDED`) entries: `19 FLAT_ONLY`, `11 BOTH`, `0 GRAPH_ONLY`
  - `graph_exclusive_causal_contribution = NOT_ESTABLISHED` (citation does not imply causal contribution).

### P24 — Scientific Accounting Correction (`TASK03I_D_COMPLETE_EVENT_LEDGER.csv`, `TASK03I_D_RECONCILED_METRICS.csv`)
- Reconstructed the complete **171-row** event ledger (`57` GT events × `3` configs), preserving `syn_08_insufficient_evidence_ctrl` (`2` events × `3` = `6` rows) as `CONTROL_CASE` (`CONTROL_ABSTAINED`), separate from the `165` positive-case rows (`55` × `3`).
- Independently verified `TP, FP, TN, FN` directly from `sied_v1_traces` (`MATCH`/`NO_MATCH`) and GT `final_label`:
  - `M2_A`: `TP=11, FP=1, TN=18, FN=2`, `UNKNOWN=2, INDETERMINATE=1, SKIPPED=8, ERROR=0, MISSING=0, NO_RULE=12` (sum = `55`); benign `3/8` (`TN=5`, `FPR=0.375`).
  - `M3`: `TP=11, FP=1, TN=16, FN=4`, `UNKNOWN=2, INDETERMINATE=1, SKIPPED=7, ERROR=0, MISSING=0, NO_RULE=13` (sum = `55`); benign `3/8` (`TN=5`, `FPR=0.375`).
  - `M2_B`: `TP=8, FP=1, TN=14, FN=4`, `UNKNOWN=2, INDETERMINATE=1, SKIPPED=6, ERROR=0, MISSING=0, NO_RULE=19` (sum = `55`); benign `2/4` (`TN=2`, `FPR=0.5`).
- Corrected historical milestone accounting in `TASK03I_D_RECONCILED_METRICS.csv` using actual frozen Task 03G (`M3 F1=0.7619`, `e2e=0.4706`) and Task 03H-C (`M3 F1=0.80`, `e2e=0.5882`) outputs.

### Section 8 — Paired Milestone Comparison (Task 03H-C vs Task 03I)
- `syn_03_regsvr32_squiblydoo`: Replay improved across all 3 configs from `(1,0,2,1)` in Task 03H-C to `(2,0,2,0)` in Task 03I.
- `syn_04_lsass_procdump`: `M2_B` recovered from `ABSTAINED` to `SUCCEEDED (1,0,2,1)`; `M3` changed from `(1,1,1,1)` to `(1,0,2,1)` (eliminating 1 FP).
- `syn_07_startup_folder_drop`: `M3` recovered from `ABSTAINED` to `SUCCEEDED (0,0,2,2)`, while `M2_A` regressed from `SUCCEEDED (0,0,2,2)` to `C0_REJECTED (OBJECTIVE_COMPATIBILITY_PENDING_REVIEW)` due to an unsafe `.bat` branch.
- `pub_01_otrf_bitsadmin_download`: `M3` and `M2_B` changed from `SUCCEEDED (0,0,1,0)` in 03H-C to `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` (`PARTIAL_DNF_BRANCH_ONLY`) in 03I due to 2-branch disjunction with flat `required_detection_claims`.
- `pub_07_splunk_encoded_powershell`: `M2_A` recovered from `ABSTAINED` to `SUCCEEDED (0,0,3,0)`, while `M3` and `M2_B` regressed to `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` (`-Exec` omission).
- Per scientific discipline, individual shared methodology changes are not assigned single-factor causal credit without ablation.

---

## 3. Recommended Final Research Decision: **Option B**

Recommend **Option B: Add a separately reported, scientifically justified offline reconciliation result**, while keeping Task 03I first-pass results frozen:

| Reporting Layer | M2_A Coverage | M3 Coverage | M2_B Coverage | M3 Cond. F1 | M3 E2E Recall |
|---|---:|---:|---:|---:|---:|
| **TASK03I_FIRST_PASS_FROZEN** | `12/15 (80.0%)` | `11/15 (73.33%)` | `10/15 (66.67%)` | `81.48%` (`11,1,16,4`) | `64.71%` (`11/17`) |
| **TASK03I_OFFLINE_RECONCILIATION** | `12/15 (80.0%)` | `12/15 (80.0%)` | `11/15 (73.33%)` | `81.48%` (`11,1,17,4`) | `64.71%` (`11/17`) |

- This decision does **not** force the `13/15` target (`M3` remains `12/15` even after offline reconciliation), does **not** inject unselected predicates (`pub_07` `-Exec` remains `PENDING_REVIEW_RETAINED`), and preserves complete separation between frozen first-pass empirical metrics and semantics-preserving offline claim-scope reconciliation.
