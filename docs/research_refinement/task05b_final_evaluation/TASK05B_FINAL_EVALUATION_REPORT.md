# SIGMAGEN — TASK 05B ACTUAL GENERATION RESULT EVALUATION REPORT

- **Decision Gate:** **`TASK05B_MIXED_RESULTS`**
- **Frozen Manifest SHA-256:** `d5ce17b47a76a2ca13aec4d776876b14cc25c7505f9cd57506e88b54c3de65c5`
- **Preserved E2 Manifest SHA-256:** `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`
- **Additional LLM Inference Executed:** `0`
- **Researcher Acceptance Status:** `PENDING_RESEARCHER_REVIEW`

---

## 1. Execution Integrity Verification

Verified via [TASK05B_EXECUTION_INTEGRITY.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/TASK05B_EXECUTION_INTEGRITY.json):
- Exact frozen manifest SHA-256 matches `d5ce17b47a76a2ca13aec4d776876b14cc25c7505f9cd57506e88b54c3de65c5`.
- Preserved E2 manifest SHA-256 matches `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`.
- **32** unique `(config, case_id)` cells verified (**16** in `D-A_BP`, **16** in `D-G_BP`), matching `TASK05B_GENERATION_SUMMARY.json` with `0` source, input, paired-observation, or artifact hash mismatches.
- All **16** compiled rule instances (`8` per configuration) have valid Sigma YAML, `c0_v41_accepted = true`, and `yaml_reconciled = true`.

---

## 2. Rejection Root-Cause Analysis (14 Rejected Cells)

Full per-cell trace: [TASK05B_REJECTION_ROOT_CAUSE.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/TASK05B_REJECTION_ROOT_CAUSE.csv).
All **14** rejections (`7` tickets × `2` identical-outcome configurations) stem from **implementation defects** in the v1.2 prototype rather than genuine absence of behavioral evidence in the tickets/observations:

### 2.1 Five `C0_V41_REJECTED` Tickets (`10` cells: `PUB02`, `PUB03`, `SYN02`, `SYN05`, `SYN07`)
- **Exact C0-V4.1 Violation (all 10 cells):** `EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED:IMAGE_ONLY_BRANCH`.
- **Earliest Proven Failure Stage:** `CLAIM_EXTRACTION` (`extract_typed_behavioral_claims_v31`).
- **Mechanism:** `extract_typed_behavioral_claims_v31` extracted only the process `Image` claim (and an abstract `Persistence` concept for `SYN07`), omitting the essential command-line action / target-filename claims (`advfirewall`/`add rule`, `/y`/`ntds`/`SAM`, `.hta`/`http`, `Shadowcopy Delete`, `\Start Menu\Programs\Startup\`). Even when non-Image candidates were admitted (`SYN05`: `CommandLine contains Shadowcopy Delete`; `SYN07`: `TargetFilename contains \Start Menu\Programs\Startup\`), the feasibility solver only covered extracted claims and emitted an `Image`-only `process_creation` branch, which `C0-V4.1` properly caught and rejected.
- **Classification:** `IMPLEMENTATION_DEFECT_CLAIM_EXTRACTION` (C0-V4.1 behaved as designed).

### 2.2 Two `BEHAVIORAL_VERIFICATION_REJECTED` Tickets (`4` cells: `PUB06`, `PUB07`)
- **`pub_06_otrf_registry_run_key` (`D-A_BP`, `D-G_BP`):**
  - **Omitted v2 Requirement:** `REQ_02:HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater`.
  - **Root Cause:** Corresponding claim `CLM_03` (`\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\`) and candidate `obs_da4e2dd8a0` (`TargetObject|contains: \SOFTWARE\Microsoft\Windows\CurrentVersion\Run\`) **exist and were selected**. Rejection is caused by naive substring matching in `verify_task05_final_behavioral_v32` checking the full v2 span (`HKLM\...\Run\Updater`) against the generalized predicate value.
  - **Classification:** `IMPLEMENTATION_DEFECT_VERIFICATION_LEXICAL_MISMATCH`.
- **`pub_07_splunk_encoded_powershell` (`D-A_BP`, `D-G_BP`):**
  - **Omitted v2 Requirement:** `REQ_04:bypass`.
  - **Root Cause:** `powershell.exe`, `-exec`, and `-enc` were extracted and selected, but the `-exec` argument value `bypass` was omitted from both v3.1 claims and admitted candidates.
  - **Classification:** `IMPLEMENTATION_DEFECT_CLAIM_AND_CANDIDATE_OMISSION`.

---

## 3. Controlled Replay Evaluation (Corrected FINAL-01 Protocol)

Ledgers: [TASK05B_114_EVENT_LEDGER.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/TASK05B_114_EVENT_LEDGER.csv) (`114` rows) and [TASK05B_BENIGN_ROBUSTNESS_LEDGER.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/TASK05B_BENIGN_ROBUSTNESS_LEDGER.csv) (`20` rows). Missing rules, skipped events, and negative controls are never counted as true negatives.

| Metric | `D-A_BP` | `D-G_BP` | Frozen `D-A` | Frozen `D-G` | Frozen `E2 M3` |
|---|---:|---:|---:|---:|---:|
| Positive generation coverage | **8/15** (53.3%) | **8/15** (53.3%) | 12/15 (80.0%) | 12/15 (80.0%) | 13/15 (86.7%) |
| Full represented-claim coverage (BP gate) | 8/15 | 8/15 | N/A | N/A | N/A |
| Partial represented-claim coverage (BP gate) | 0/15 | 0/15 | N/A | N/A | N/A |
| Provisional core behavioral alignment | **6/15** | **6/15** | 6/15 | 6/15 | 6/15 |
| Provisional full semantic completeness | **1/15** | **1/15** | 3/15 | 3/15 | 3/15 |
| Negative-control outcome (`syn_08`) | `VALID_ABSTENTION` | `VALID_ABSTENTION` | `VALID_ABSTENTION` | `VALID_ABSTENTION` | `VALID_ABSTENTION` |
| SIED Determinate Evaluated | 22 | 22 | 32 | 32 | 36 |
| `TP / FP / TN / FN` | **9 / 0 / 11 / 2** | **9 / 0 / 11 / 2** | 11 / 2 / 17 / 2 | 11 / 2 / 17 / 2 | 11 / 2 / 19 / 4 |
| Conditional Precision | **1.000000** | **1.000000** | 0.846154 | 0.846154 | 0.846154 |
| Conditional Recall | 0.818182 | 0.818182 | 0.846154 | 0.846154 | 0.733333 |
| Conditional F1 | **0.900000** | **0.900000** | 0.846154 | 0.846154 | 0.785714 |
| Conditional FPR | **0.000000** | **0.000000** | 0.105263 | 0.105263 | 0.095238 |
| End-to-End Attack Recall (`17` events) | **0.529412** (9/17) | **0.529412** (9/17) | 0.647059 (11/17) | 0.647059 (11/17) | 0.647059 (11/17) |
| Exact-Repeat E2E Recall (`7` events) | 0.571429 (4/7) | 0.571429 (4/7) | 0.714286 (5/7) | 0.714286 (5/7) | 0.714286 (5/7) |
| Unseen-Variant E2E Recall (`10` events) | 0.500000 (5/10) | 0.500000 (5/10) | 0.600000 (6/10) | 0.600000 (6/10) | 0.600000 (6/10) |
| Benign Robustness (`FP / Evaluated = FPR`) | **3 / 10 = 0.300000** | **3 / 10 = 0.300000** | 3 / 8 = 0.375000 | 3 / 8 = 0.375000 | 3 / 8 = 0.375000 |

---

## 4. Paired Comparative Analysis

1. **`D-G_BP` vs `D-A_BP`:**
   - **Boolean Detection Logic:** **100% identical** across all 8 compiled tickets (`normalized_dnf` identical in every cell) and identical rejection outcomes across all 7 rejected tickets.
   - **Evidence Provenance:** Only `pub_01_otrf_bitsadmin_download` differs in provenance (`obs_5e3db12caf` `OBSERVED_SUPPORTED` vs `beh_a209892bf2c2` `JOINTLY_SUPPORTED` for `Image|endswith: \bitsadmin.exe`).
   - **KG Benefit:** **Zero measurable detection or semantic benefit** from KG augmentation in Task 05B; all behavioral shifts relative to E2 came from `OBSERVED_SUPPORTED` admission and multi-observation branch synthesis.
2. **`D-A_BP` / `D-G_BP` vs Frozen `D-A`, `D-G`, and `E2 M3`:**
   - **Actual Behavioral Improvements (`2` tickets):**
     - `syn_03_regsvr32_squiblydoo`: Upgraded from generic `.dll & \regsvr32.exe` to specific `scrobj.dll & \regsvr32.exe`.
     - `syn_04_lsass_procdump`: Upgraded from single-branch `lsass.exe & \procdump.exe` to multi-observation OR branch `(lsass.exe & \procdump.exe) OR (lsass.exe & \procdump64.exe)`.
     - Conditional Precision improved to **1.000** (`0` SIED FPs, down from `2` in E2) and Conditional F1 to **0.900**.
   - **Newly Compiled Tickets (`2` tickets — NOT genuine behavioral recovery):**
     - `pub_04_otrf_psh_httplistener` and `syn_06_dns_dga_beacon` compiled only as actor-only `dns_query` rules (`\powershell.exe` and `\cmd.exe or \powershell.exe`) without domain/C2 constraints, because `C0-V4.1` only blocks `IMAGE_ONLY_BRANCH` on `process_creation`.
   - **Lost Previously Compiled Tickets (`6` vs `D-A`/`D-G`; `7` vs `M3`):**
     - `pub_02`, `pub_03`, `pub_06`, `pub_07`, `syn_02`, `syn_05` (and `syn_07` vs `M3`) were lost to v1.2 claim-extraction omissions and the `pub_06` v2 lexical verification mismatch, reducing positive generation coverage from `12/15` (`13/15` in `M3`) to **8/15**, end-to-end attack recall from `11/17` (`64.7%`) to **9/17** (`52.9%`), and provisional full semantic completeness from `3/15` to **1/15**.
   - **Narrowing Regression (`1` ticket):**
     - `pub_08_splunk_rundll32_temp_dll` added `\local\` alongside incidental filename `tmp12345.dll` (E2 used `.dll`).

---

## 5. Decision Gate & Recommendation

- **Decision Gate:** **`TASK05B_MIXED_RESULTS`**
- **Justification:** BP-EGDG v1.2 demonstrated genuine, verifiable behavioral improvements on `syn_03` (`scrobj.dll`), `syn_04` (multi-observation `procdump.exe` OR `procdump64.exe`), and conditional replay precision (`1.000`, `0` SIED FPs), while preserving `syn_08` abstention. However, overall generation coverage (`8/15`), end-to-end attack recall (`9/17`), and provisional full semantic completeness (`1/15`) regressed due to deterministic claim-extraction omissions (`pub_02`, `pub_03`, `pub_07`, `syn_02`, `syn_05`, `syn_07`), over-strict v2 lexical verification (`pub_06`), and `C0-V4.1` permitting actor-only `dns_query` rules (`pub_04`, `syn_06`).
- **Recommendation:** Further targeted refinement is justified **only** if the researcher wishes to resolve the three isolated v1.2 defects (non-Image claim extraction, lexical abstraction in v2-vs-v3.1 verification, and extending `IMAGE_ONLY_BRANCH` to `dns_query`). No new methodology is implemented here; awaiting researcher review.
