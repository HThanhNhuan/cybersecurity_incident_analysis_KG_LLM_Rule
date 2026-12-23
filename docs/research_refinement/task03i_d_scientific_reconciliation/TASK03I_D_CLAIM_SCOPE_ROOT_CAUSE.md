# TASK 03I-D — P20 Claim-Scope Root Cause & P21 Model Selection Omission

## 1. Frozen Baseline Context

- **Frozen Manifest SHA-256**: `372838bbf4437d1975347ad9f59b395e126c7fd40be1edab058aea1150dcd54d`
- **Additional LLM Inference Executed**: `0`
- **First-Pass Generation Coverage**: `M2_A = 12/15`, `M3 = 11/15`, `M2_B = 10/15`

---

## 2. P20 — Claim-Scope Representation Investigation

### 2.1 Observed Failure (`pub_01_otrf_bitsadmin_download` in `M3` and `M2_B`)

For both `pub_01_otrf_bitsadmin_download__M3` and `pub_01_otrf_bitsadmin_download__M2_B`:
- `decision_valid = true`
- `materialization_status = MATERIALIZED`
- `c0_accepted = true` (`GROUNDED_LEXICAL_OVERLAP`, both branches supported by `obs-pub01_gen_01`)
- `predicate_groups = [["C03", "C01"], ["C03", "C02"]]` where:
  - `C03`: `Image endswith \bitsadmin.exe`
  - `C01`: `CommandLine contains Download`
  - `C02`: `CommandLine contains transfer`
- `required_detection_claims = ["C03", "C01", "C02"]`
- `errors = ["C01:PARTIAL_DNF_BRANCH_ONLY", "C02:PARTIAL_DNF_BRANCH_ONLY"]`

### 2.2 Root Cause: Four-Way Claim-Scope Distinction

The current structured schema represents `required_detection_claims` as a flat list of strings, and `reconcile_structured_required_claims` enforces a strict **global-intersection** contract (every listed claim must appear in every DNF branch). That verifier is **correctly enforcing its current contract**, while the flat schema conflates four distinct claim scopes:

1. **Global mandatory claims**: Must hold in every DNF branch (e.g., `C03` `Image endswith \bitsadmin.exe`).
2. **Alternative behavioral claims**: Disjunctive same-field siblings representing alternative behavioral manifestations of the same incident intent across DNF branches (e.g., `C01` `CommandLine contains Download` in branch 0 vs `C02` `CommandLine contains transfer` in branch 1), when `detection_objective` does not globally mandate both literals simultaneously.
3. **Branch-local claims without a sibling partition**: A claim appearing in one branch while another branch omits that behavioral dimension altogether (must remain `PENDING_REVIEW` unless justified).
4. **Unsupported narrative / omitted mandatory claims**: Claims mandated by `detection_objective` that are absent from `predicate_groups` (e.g., `pub_07` `-Exec`, or `syn_07__M2_A` `C03` `.bat` violating C0 objective compatibility).

### 2.3 Justification for Isolated Offline Claim-Scope Reconciliation

For `pub_01` (`M3` and `M2_B`), existing raw structured decisions and incident evidence justify a generalizable, semantics-preserving offline diagnostic reconciliation (`backend/services/task03i_d_claim_scope_reconciliation.py`):
- `c0_accepted == True` and `materialization_status == "MATERIALIZED"` (never weakens C0).
- `errors` consist exclusively of `*:PARTIAL_DNF_BRANCH_ONLY`.
- `audit_objective_predicate_consistency(..., structured_claims=None)` is `CONSISTENT` (so `detection_objective` does not globally mandate an omitted flag).
- Every claim in `required_detection_claims` resolves to a compiled selection, there is at least one global mandatory anchor (`C03`), and every branch omitting a `PARTIAL_DNF_BRANCH_ONLY` claim contains a same-field (`CommandLine`) alternative selected claim (`C01` vs `C02`).

When applied across all non-SUCCEEDED cells:
- `pub_01_otrf_bitsadmin_download__M3` -> `OFFLINE_RECONCILIATION_ALIGNED` (offline replay: `TP=0, FP=0, TN=1, FN=0`).
- `pub_01_otrf_bitsadmin_download__M2_B` -> `OFFLINE_RECONCILIATION_ALIGNED` (offline replay: `TP=0, FP=0, TN=1, FN=0`).
- `pub_07_splunk_encoded_powershell__M3` & `M2_B` -> `PENDING_REVIEW_RETAINED` (`NON_BRANCH_SCOPE_ERRORS_PRESENT`).
- `syn_01_certutil_decode__M2_B` -> `PENDING_REVIEW_RETAINED` (`NON_BRANCH_SCOPE_ERRORS_PRESENT`; `-encoded` token matched from hyphenated `"Base64-encoded"` in `detection_objective`).
- `syn_07_startup_folder_drop__M2_A` -> `NOT_APPLICABLE` (`prior_status=C0_REJECTED`).

---

## 3. P21 — Model Selection Omission (`pub_07_splunk_encoded_powershell` in `M3` and `M2_B`)

### 3.1 Observed Evidence

In both `pub_07_splunk_encoded_powershell__M3` and `pub_07_splunk_encoded_powershell__M2_B`:
- **Candidate Availability**: The frozen canonical registry explicitly provides execution-policy bypass predicates:
  - `C04`: `Image endswith \powershell.exe`
  - `C01`: `CommandLine contains -enc`
  - `C02`: `CommandLine contains -exec`
  - `C03`: `CommandLine contains exec bypass`
- **Model Decision**: `predicate_groups = [["C04", "C01"]]` — the model selected only `\powershell.exe` and `-enc`, omitting `C02` and `C03`.
- **Objective Inconsistency**: Meanwhile, the model's own `detection_objective` explicitly requires `-Exec bypass` (*"Detect PowerShell executions that use the `-Exec bypass` flag in combination with Base64-encoded (`-enc`) command lines"* / *"Detect encoded PowerShell execution with the -Exec bypass flag..."*), causing `audit_objective_predicate_consistency` to reject with `errors = ["-Exec"]`.
- **Contrast with `M2_A`**: `pub_07__M2_A` selected `[["C04", "C01", "C02"]]` and `SUCCEEDED`.

### 3.2 Classification & Non-Recovery Verdict

- **Root Cause**: Genuine **Model Selection Omission** coupled with **Objective-Selection Inconsistency** (not missing candidate availability, and not case normalization).
- **Recovery Requirement**: Recovering `pub_07__M3` or `pub_07__M2_B` would require injecting unselected predicates (`C02`/`C03`) or executing a **genuine new model decision**. Both are prohibited offline; therefore `pub_07__M3` and `pub_07__M2_B` remain `PENDING_REVIEW_RETAINED`.
