# FINAL-03: Scientific Accounting & Reporting Reconciliation (P78–P81)

- **Additional LLM Inference Executed:** `0`
- **Governance:** All original frozen E2, Task 04A–04B, FINAL-01, FINAL-02, and Task 05B artifacts remain unmodified. All semantic judgments remain `PENDING_RESEARCHER_REVIEW`.

---

## 1. P78 — Algorithmic Diagnoses vs. Retrospective Case-Level Root-Cause Judgments
- **Algorithmically Established Diagnoses (Persisted in Frozen Runtime/Evaluation Artifacts):**
  - E2 LLM contract/verification rejections (`5/39` calls): `MISSING_MODEL_GLOBAL_REQUIREMENT`, `MODEL_REQUIREMENT_ID_COLLISION`, `UNGROUNDED_ALTERNATIVE_GROUP_ALIAS`, `INVALID_REQUIREMENT_COVERAGE_ALIASES`, `OBJECTIVE_OVERCLAIM` (persisted in E2 checkpoint verification payloads).
  - Task 05B `C0_V41_REJECTED` (`10` cells): `EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED:IMAGE_ONLY_BRANCH` (persisted in `c0_v41.violations`).
  - Task 05B `BEHAVIORAL_VERIFICATION_REJECTED` (`4` cells): `omitted_v2_requirements` (`REQ_02:HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater` for `PUB06`; `REQ_04:bypass` for `PUB07`, persisted in `final_behavioral_verification`).
- **Retrospective Case-Level Root-Cause Judgments (Pending Researcher Acceptance):**
  - `FINAL-02` earliest-loss attribution (`35/50` upstream extraction/candidate construction vs `5/50` candidate construction) and `TASK05B_REJECTION_ROOT_CAUSE.csv` stage attributions (`CLAIM_EXTRACTION` vs `VERIFICATION_LEXICAL_MISMATCH`) are analytical diagnoses derived by comparing frozen inputs/outputs, not emitted directly by the runtime verifiers.

## 2. P79 — Full and Partial Successful Compilation Statuses
- **Primary E2:** Successful compilation is `SUCCEEDED` (`57/80` cells across 5 configs, including `13/15` positive in `M3`, `12/15` in `D-A`/`D-G`, `10/15` in `M2_A`/`M2_B`). `FINAL-01` & `FINAL-02` distinguish **structural coverage** (`10/15` in `M3`) from **partial scope** (`3/15` in `M3`) among compiled rules.
- **Task 05B BP-EGDG:** Recognizes both `SUCCEEDED_FULL_REPRESENTED` (`8/15` per config) and `SUCCEEDED_PARTIAL_REPRESENTED` (`0/15` in Task 05B), while explicitly flagging `extraction_completeness_established = False` so `SUCCEEDED_FULL_REPRESENTED` is never equated with full ticket semantic completeness.

## 3. P80 — Benign Event Reconciliation & Non-Evaluated Outcome Preservation
- **SIED Event Accounting (`285` E2 rows; `114` Task 05B rows):** Missing rules (`NO_RULE_AVAILABLE`), negative-control cells (`NEGATIVE_CONTROL`), `SKIPPED`, `INDETERMINATE`, `ERROR`, `MISSING_TRACE`, and `UNKNOWN_LABEL` events are **preserved explicitly** in [FINAL01_285_EVENT_LEDGER.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_285_EVENT_LEDGER.csv) and [TASK05B_114_EVENT_LEDGER.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/TASK05B_114_EVENT_LEDGER.csv) and are **never** counted as True Negatives (`TN`).
- **Benign Robustness Event Identities:** Reconciled by exact `event_id` (`t03_ben_*`) in [FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv) and [TASK05B_BENIGN_ROBUSTNESS_LEDGER.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/TASK05B_BENIGN_ROBUSTNESS_LEDGER.csv).
  - *Note on Benign Coverage Difference:* E2 `M3`/`D-A`/`D-G` evaluated `8` benign events (`pub_05` = `4`, `syn_01` = `4`, yielding `3 FP / 8 = 0.375`), whereas Task 05B evaluated `10` benign events (`pub_05` = `4`, `syn_01` = `4`, plus `syn_06` = `2` newly compiled, yielding `3 FP / 10 = 0.300`). This denominator shift (`8` vs `10`) is explicitly preserved rather than obscured.

## 4. P81 — Identical Core Behavioral Alignment Criteria Across E2 and Task 05B
- Both E2 (`FINAL-02`) and Task 05B ([TASK05B_COMPILED_RULE_SEMANTIC_REVIEW.md](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/TASK05B_COMPILED_RULE_SEMANTIC_REVIEW.md)) apply the same frozen rubric ([TASK03H_SEMANTIC_REVIEW_RUBRIC.md](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_b_revision_preflight/TASK03H_SEMANTIC_REVIEW_RUBRIC.md)):
  - Actor-only `dns_query` rules (`pub_04`, `syn_06` in Task 05B) fail core behavioral alignment (`0` domain/C2/listener constraints).
  - Under this uniform criterion, provisional core behavioral alignment is **`6/15`** in E2 `M3`, **`6/15`** in E2 `D-A`/`D-G`, and **`6/15`** in Task 05B `D-A_BP`/`D-G_BP` (all pending researcher approval).
