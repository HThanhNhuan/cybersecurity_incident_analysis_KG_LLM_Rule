# SIGMAGEN — TASK 03 FINAL EXPERIMENT REPORT

## 1. Execution Summary & Integrity

- **Manifest:** [TASK03_FINAL_EXECUTION_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK03_FINAL_EXECUTION_MANIFEST.json) (`SHA-256: d6e58ea751610f285de958a03f92398d7125d062eb9f486cfcb01f2c8919d165`).
- **Model & Configuration:** Local Ollama `gpt-oss:20b` (pinned digest `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `MXFP4`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`, `timeout=1800s`, `retries=0`, no fallback/repair).
- **Executed Requests:** **7 unique live requests** across 9 configuration cells (`pub_05_splunk_schtasks`: 3; `syn_01_certutil_decode`: 3; `syn_06_dns_dga_beacon`: 1 live request `M2_A` reused identically across `M3` and `M2_B` after verifying identical request payload SHA-256 `7303a184...`).
- **Preserved Artifacts:** Gate 5 (`SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip`), Task 01, Task 02, preparation manifest ([TASK03_EXECUTION_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK03_EXECUTION_MANIFEST.json)), and historical SIED V1 datasets/ground truth remain untouched.

---

## 2. Per-Cell Pipeline & Replay Outcomes

| Case ID | Config | Origin | Cands | Valid / Abstain | Overall Status | Obj Screen | Narr Audit | Orig -> Canon (Pred/Br) | C0 V2 / Val / Sigma / pySigma | SIED V1 (TP/FP/TN/FN) | Benign (FP/TN) | Prompt / Out Tok | Lat (s) |
| :--- | :--- | :--- | ---: | :---: | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | ---: |
| `pub_05_splunk_schtasks` | `M2_A` | `LIVE` | 47 | `True` / `False` | `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` | `PENDING_REVIEW` | `AUDITED` | `2/1` -> `0/0` | `True` / `NOT_RUN` / `NOT_RUN` / `NOT_RUN` | `N/A` | `N/A` | 6,499 / 794 | 237.875 |
| `pub_05_splunk_schtasks` | `M3` | `LIVE` | 48 | `True` / `False` | `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` | `PENDING_REVIEW` | `AUDITED` | `2/1` -> `0/0` | `True` / `NOT_RUN` / `NOT_RUN` / `NOT_RUN` | `N/A` | `N/A` | 7,051 / 953 | 257.781 |
| `pub_05_splunk_schtasks` | `M2_B` | `LIVE` | 48 | `True` / `False` | `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` | `PENDING_REVIEW` | `AUDITED` | `2/1` -> `0/0` | `True` / `NOT_RUN` / `NOT_RUN` / `NOT_RUN` | `N/A` | `N/A` | 6,759 / 1,079 | 264.454 |
| `syn_01_certutil_decode` | `M2_A` | `LIVE` | 8 | `True` / `False` | `SUCCEEDED` | `CONSISTENT` | `AUDITED` | `4/2` -> `2/1` | `True` / `VERIFIED` / `COMPILED` / `VALID` | `3 / 0 / 2 / 0` | `1 / 3` | 2,562 / 1,176 | 167.594 |
| `syn_01_certutil_decode` | `M3` | `LIVE` | 8 | `True` / `False` | `SUCCEEDED` | `CONSISTENT` | `AUDITED` | `4/2` -> `2/1` | `True` / `VERIFIED` / `COMPILED` / `VALID` | `3 / 0 / 2 / 0` | `1 / 3` | 2,966 / 1,190 | 150.047 |
| `syn_01_certutil_decode` | `M2_B` | `LIVE` | 8 | `True` / `False` | `SUCCEEDED` | `CONSISTENT` | `AUDITED` | `8/4` -> `2/1` | `True` / `VERIFIED` / `COMPILED` / `VALID` | `3 / 0 / 2 / 0` | `1 / 3` | 2,785 / 1,613 | 190.734 |
| `syn_06_dns_dga_beacon` | `M2_A` | `LIVE` | 0 | `True` / `True` | `ABSTAINED` | `NOT_RUN` | `AUDITED` | `0/0` -> `0/0` | `False` / `NOT_RUN` / `ABSTAINED` / `NOT_RUN` | `N/A` | `N/A` | 1,662 / 685 | 95.484 |
| `syn_06_dns_dga_beacon` | `M3` | `REUSED` | 0 | `True` / `True` | `ABSTAINED` | `NOT_RUN` | `AUDITED` | `0/0` -> `0/0` | `False` / `NOT_RUN` / `ABSTAINED` / `NOT_RUN` | `N/A` | `N/A` | 1,662 / 685 | 95.484 |
| `syn_06_dns_dga_beacon` | `M2_B` | `REUSED` | 0 | `True` / `True` | `ABSTAINED` | `NOT_RUN` | `AUDITED` | `0/0` -> `0/0` | `False` / `NOT_RUN` / `ABSTAINED` / `NOT_RUN` | `N/A` | `N/A` | 1,662 / 685 | 95.484 |

---

## 3. Protocol A & B Comparison and Key Findings

### Generation Coverage vs. Conditional Detection Performance
- **Generation Coverage:** **3/9 cells overall (1/3 per configuration: `M2_A`, `M3`, `M2_B`)**, vs. 4/6 in historical V3. The drop is **not** a model-quality failure; it is the intended fail-closed behavior of Task 01 objective screening:
  - In `pub_05_splunk_schtasks` (`M2_A`, `M3`, `M2_B`), the LLM selected valid predicates (`\schtasks.exe` + `/Create`) that passed `C0 V2`, but emitted candidate alias IDs (`"C46"`, `"C01"`, `"C02"`) in `required_detection_claims` instead of extractable technical tokens. Because Task 01 requires every mandatory claim to resolve to typed predicates and blocks claims without extractable technical tokens, all 3 `PUB05` cells halted at `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` with `compilation_status=NOT_RUN`.
  - In `syn_06_dns_dga_beacon`, empty candidate registries (`0` candidates) produced justified schema-enforced abstentions (`ABSTAINED`, not counted as attack detection).
- **Conditional Detection Performance (Compiled Rules = `SYN01` across `M2_A`, `M3`, `M2_B`):**
  - **SIED V1 Replay:** `TP=3, FP=0, TN=2, FN=0`, `Precision=1.0`, `Recall=1.0`, `Exact-Repeat=1/1`, `Unseen-Variant=2/2`, `Unknown=1` (excluded from binary CM).
  - **DNF Canonicalization:** Collapsed redundant DNF branches in every `SYN01` arm (`4/2 -> 2/1` in `M2_A` and `M3`; `8/4 -> 2/1` in `M2_B`) with identical replay outcomes (`Image | endswith | \certutil.exe AND CommandLine | contains | -decode`).

### Protocol A (`M2_A` vs `M3`) & Protocol B (`M2_B` vs `M3`) KG Contribution
- **Additive KG (`M2_A` vs `M3`):** `M3` admitted `2` compatible analytics on `PUB05` (`+1` `GRAPH_ONLY` candidate: `ParentImage | contains | cmd.exe`), `2` on `SYN01` (`0` `GRAPH_ONLY`), and `0` on `SYN06`.
- **Graph Citations vs. Graph-Supported Predicates:** Although `gpt-oss:20b` cited graph evidence in `M3` (`2` aliases on `PUB05`, `1` on `SYN01`), it **never selected** the `PUB05` `GRAPH_ONLY` candidate (`graph_supported_selected_predicates=0`, `graph_supported_compiled_predicates=0` across all 9 cells).
- **Equal-Reference-Budget (`M2_B` vs `M3`):** Both `M2_B` and `M3` held `14` references on `PUB05` and `SYN01`, yet `M3` consumed more prompt tokens (`7,051` vs `6,759` on `PUB05`; `2,966` vs `2,785` on `SYN01`), confirming that equal record counts do not imply equal token budgets. Neither `M3` nor `M2_B` outperformed `M2_A` on detection metrics.

### Benign Robustness Evaluation (`10`-Event Cohort)
- Evaluated on the 3 compiled `SYN01` rules (`4` `SYN01` benign events each): **`benign_tn = 3, benign_fp = 1`** (`FPR = 0.25`).
- The single FP (`t03_ben_syn01_04`: legitimate PKI `certutil.exe -decode` of an authorized CA bundle) demonstrates an honest limitation of command-line flag signatures for dual-use utilities: `certutil.exe -decode` cannot distinguish authorized PKI staging paths from malicious payload decoding without deeper file-origin or parent-context constraints.

---

## 4. Artifacts & Traceability

- [TASK03_FINAL_EXECUTION_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK03_FINAL_EXECUTION_MANIFEST.json)
- [TASK03_LIVE_RESULTS.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK03_LIVE_RESULTS.json)
- [TASK03_PAIRED_EXPERIMENT_RESULTS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK03_PAIRED_EXPERIMENT_RESULTS.csv)
- [TASK03_EVENT_LEVEL_REPLAY.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK03_EVENT_LEVEL_REPLAY.json)
- [TASK03_KG_CONTRIBUTION_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK03_KG_CONTRIBUTION_MATRIX.csv)
- [TASK03_BENIGN_ROBUSTNESS_RESULTS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK03_BENIGN_ROBUSTNESS_RESULTS.csv)
- Per-request/response/spec/YAML/trace artifacts under `docs/research_refinement/task03_live_run/`

**Status:** `TASK03_LIVE_EXPERIMENT_RESULTS_READY`
