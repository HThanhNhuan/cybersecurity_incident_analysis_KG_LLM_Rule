# SIGMAGEN — TASK 03 CONTRACT RECONCILIATION REPORT

## 1. Executive Summary

The completed Task 03 live batch (**3/9** generation coverage, **7** unique live requests on `gpt-oss:20b`) is preserved **untouched** as an immutable experimental result.

Post-hoc deterministic offline reprocessing (`llm_inference_executed: 0`) via [task03_claim_reconciliation.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/task03_claim_reconciliation.py) and [run_task03_offline_reconciliation.py](file:///c:/CT502H/thesis-cti/scripts/run_task03_offline_reconciliation.py) resolved the confirmed interface mismatch on `pub_05_splunk_schtasks` (`M2_A`, `M3`, `M2_B`): the LLM had emitted valid selected candidate aliases (`C46`, `C01`, `C02`) in `required_detection_claims`, which Task 01's token-based screener could not parse. Resolving those exact aliases through the original request-local candidate registry and DNF branch semantics reconciled `PUB05` from `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` to `CONSISTENT` -> `VERIFIED` -> `COMPILED` -> `pySigma VALID` (**6/9** post-hoc reprocessed coverage, **2/3** per configuration), while preserving `SYN01` (`3/3` `SUCCEEDED`) and `SYN06` (`3/3` `ABSTAINED`).

> [!IMPORTANT]
> The **3/9** live-batch coverage remains the official primary live outcome; the **6/9** coverage is reported strictly as **post-hoc deterministic offline reprocessing** of the frozen live responses. Neither the original coverage drop nor the post-hoc recovery is solely a model failure or solely a methodological improvement—it reflects an interface contract mismatch between alias-valued structured claims and indicator-token objective screening.

---

## 2. Root Cause of the Confirmed Interface Mismatch (`PUB05`)

- **`PUB05` `M2_A`:** `predicate_groups: [["C46", "C01"]]`, `required_detection_claims: ["C46", "C01"]` (`Image endswith \schtasks.exe`, `CommandLine contains /CREATE`).
- **`PUB05` `M3`:** `predicate_groups: [["C02", "C46"]]`, `required_detection_claims: ["C02", "C46"]` (`CommandLine contains /Create`, `Image endswith \schtasks.exe`).
- **`PUB05` `M2_B`:** `predicate_groups: [["C46", "C02"]]`, `required_detection_claims: ["C46", "C02"]` (`Image endswith \schtasks.exe`, `CommandLine contains /Create`).
- Because `C01`/`C02`/`C46` contain no CLI flags or executable extensions, Task 01's `audit_objective_predicate_consistency` treated them as mandatory claims without extractable technical tokens and blocked compilation (`PENDING_REVIEW`).

---

## 3. Offline Reprocessing Results (All 9 Cells, Zero LLM Calls)

From [TASK03_OFFLINE_REPROCESSED_RESULTS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03_reconciliation/TASK03_OFFLINE_REPROCESSED_RESULTS.csv):

| Case ID | Config | Orig Live Status | Orig -> Resolved Claims | Reconciled Status | Orig -> Canon (Pred/Br) | SIED V1 (TP/FP/TN/FN) | Benign (FP/TN) | Graph Sel / Comp |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| `pub_05_splunk_schtasks` | `M2_A` | `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` | `C46; C01` -> `Image endswith \schtasks.exe; CommandLine contains /CREATE` | `SUCCEEDED` | `2/1` -> `2/1` | `1 / 0 / 2 / 0` | `2 / 2` | `0 / 0` |
| `pub_05_splunk_schtasks` | `M3` | `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` | `C02; C46` -> `CommandLine contains /Create; Image endswith \schtasks.exe` | `SUCCEEDED` | `2/1` -> `2/1` | `1 / 0 / 2 / 0` | `2 / 2` | `0 / 0` |
| `pub_05_splunk_schtasks` | `M2_B` | `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` | `C46; C02` -> `Image endswith \schtasks.exe; CommandLine contains /Create` | `SUCCEEDED` | `2/1` -> `2/1` | `1 / 0 / 2 / 0` | `2 / 2` | `0 / 0` |
| `syn_01_certutil_decode` | `M2_A` | `SUCCEEDED` | Free-text (`\certutil.exe`, `-decode`) | `SUCCEEDED` | `4/2` -> `2/1` | `3 / 0 / 2 / 0` | `1 / 3` | `0 / 0` |
| `syn_01_certutil_decode` | `M3` | `SUCCEEDED` | Free-text (`-decode`, `\certutil.exe`) | `SUCCEEDED` | `4/2` -> `2/1` | `3 / 0 / 2 / 0` | `1 / 3` | `0 / 0` |
| `syn_01_certutil_decode` | `M2_B` | `SUCCEEDED` | Free-text (`certutil.exe`, `-decode`) | `SUCCEEDED` | `8/4` -> `2/1` | `3 / 0 / 2 / 0` | `1 / 3` | `0 / 0` |
| `syn_06_dns_dga_beacon` | `M2_A` | `ABSTAINED` | `""` (empty registry) | `ABSTAINED` | `0/0` -> `0/0` | `N/A` | `N/A` | `0 / 0` |
| `syn_06_dns_dga_beacon` | `M3` | `ABSTAINED` | `""` (reused from `M2_A`) | `ABSTAINED` | `0/0` -> `0/0` | `N/A` | `N/A` | `0 / 0` |
| `syn_06_dns_dga_beacon` | `M2_B` | `ABSTAINED` | `""` (reused from `M2_A`) | `ABSTAINED` | `0/0` -> `0/0` | `N/A` | `N/A` | `0 / 0` |

---

## 4. Regression & Verification Summary

- **Unit Tests:** `.\.venv\Scripts\python.exe -m pytest tests/unit/test_task02_kg_refinement.py tests/unit/test_task03_pipeline.py tests/unit/test_task03_claim_reconciliation.py -v` passed **17/17 in 0.91s**.
- **Reference-ID Graph Provenance:** Verified directly via `selected_predicates[*].reference_knowledge_id` and `selection_conditions[*].evidence_ids`: `graph_supported_selected = 0`, `graph_supported_compiled = 0` across all 9 cells (despite graph citations in `M3`).
- **Benign Robustness (Post-Hoc `PUB05` + `SYN01`):**
  - `PUB05` (`4` benign events): `TN=2, FP=2` (`t03_ben_pub05_02` and `t03_ben_pub05_04` both execute `schtasks.exe /Create` for legitimate maintenance/cleanup).
  - `SYN01` (`4` benign events): `TN=3, FP=1` (`t03_ben_syn01_04` executes legitimate PKI `certutil.exe -decode`).

**Status:** `TASK03_OFFLINE_RECONCILIATION_READY`
