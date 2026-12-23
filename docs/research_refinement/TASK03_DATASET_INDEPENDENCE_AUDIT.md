# SIGMAGEN — TASK 03 DATASET INDEPENDENCE AUDIT

## 1. Audit Scope & Purpose

This audit evaluates all 16 cases in `datasets/sigmagen_sied_v1/cases` and historical experiment artifacts under `docs/frontend/aw09_runtime_generalization/wp03/` to determine which cases (if any) qualify as **genuinely independent held-out evaluation** versus **broader benchmark evaluation** (prior exposure during method development, prompt/candidate/verification design, or threshold/configuration decisions).

---

## 2. Historical Ground Truth & Exposure Matrix (All 16 SIED V1 Cases)

Source ground truth: `docs/frontend/aw09_runtime_generalization/wp03/sied_v1_balanced_eval/SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json` (`57` total evaluation events: `17` attack [`7` exact-repeat positive, `10` unseen positive variant], `24` benign, `16` unknown).

| Case ID | Platform / Logsource | Gen / Eval Events | Historical Runs Observed | Development / Design Exposure | Independence Classification |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `pub_01_otrf_bitsadmin_download` | `windows` / `process_creation` | 1 / 3 | `balanced_eval`, `corrective_validation`, `final_eval` | Used in SIED V1 balanced & corrective validation | **Broader benchmark (exposed)** |
| `pub_02_otrf_netsh_firewall` | `windows` / `process_creation` | 1 / 3 | `balanced_eval`, `corrective_validation`, `final_eval` | Used in SIED V1 balanced & corrective validation (`PUB02` GT fix) | **Broader benchmark (exposed)** |
| `pub_03_otrf_esentutl_sam_copy` | `windows` / `process_creation` | 1 / 2 | `balanced_eval`, `corrective_validation`, `final_eval` | Used in SIED V1 balanced & corrective validation | **Broader benchmark (exposed)** |
| `pub_04_otrf_psh_httplistener` | `windows` / `dns_query` | 1 / 2 | `balanced_eval`, `corrective_validation`, `final_eval` | Used in SIED V1 balanced & corrective validation | **Broader benchmark (exposed)** |
| `pub_05_splunk_schtasks` | `windows` / `process_creation` | 1 / 3 | `balanced_eval`, `corrective_validation`, `final_eval`, `gate2`, `gate3_v1..v3`, `gate4`, `task01`, `task02` | Primary development case for V3 prompt/schema, Task 01, Task 02 | **Development case (exposed)** |
| `pub_06_otrf_registry_run_key` | `windows` / `registry_event` | 1 / 2 | `balanced_eval`, `corrective_validation`, `final_eval` | `\CurrentVersion\Run` pattern encoded in `gsel_v2.py` | **Broader benchmark (exposed)** |
| `pub_07_splunk_encoded_powershell` | `windows` / `process_creation` | 1 / 3 | `balanced_eval`, `corrective_validation`, `final_eval` | Used in SIED V1 balanced & corrective validation | **Broader benchmark (exposed)** |
| `pub_08_splunk_rundll32_temp_dll` | `windows` / `process_creation` | 1 / 1 | `balanced_eval`, `corrective_validation`, `final_eval` | `.dll` / `rundll32` patterns in `gsel_v2.py` | **Broader benchmark (exposed)** |
| `syn_01_certutil_decode` | `windows` / `process_creation` | 2 / 6 | `balanced_eval`, `corrective_validation`, `final_eval`, `gate2`, `gate4`, `task01`, `task02` | Primary development case for Gate 4, Task 01, Task 02 | **Development case (exposed)** |
| `syn_02_mshta_remote_hta` | `windows` / `process_creation` | 2 / 5 | `balanced_eval`, `corrective_validation`, `final_eval` | `.hta` marker encoded in `gsel_v2.py` | **Broader benchmark (exposed)** |
| `syn_03_regsvr32_squiblydoo` | `windows` / `process_creation` | 2 / 5 | `balanced_eval`, `corrective_validation`, `final_eval` | `.sct` marker encoded in `gsel_v2.py` | **Broader benchmark (exposed)** |
| `syn_04_lsass_procdump` | `windows` / `process_creation` | 2 / 5 | `balanced_eval`, `final_eval` | Used in `balanced_eval` and `final_eval` | **Broader benchmark (exposed)** |
| `syn_05_wmic_shadowcopy_delete` | `windows` / `process_creation` | 2 / 5 | `balanced_eval`, `corrective_validation`, `final_eval` | `shadowcopy delete` marker encoded in `gsel_v2.py` | **Broader benchmark (exposed)** |
| `syn_06_dns_dga_beacon` | `windows` / `dns_query` | 2 / 5 | `balanced_eval`, `corrective_validation`, `final_eval`, `gate2`, `gate4`, `task01`, `task02` | Primary abstention/compatibility development case (Gate 4, Task 01, Task 02) | **Development case (exposed)** |
| `syn_07_startup_folder_drop` | `windows` / `file_event` | 2 / 5 | `balanced_eval`, `corrective_validation`, `final_eval` | `\Start Menu\Programs\Startup\` marker encoded in `gsel_v2.py` | **Broader benchmark (exposed)** |
| `syn_08_insufficient_evidence_ctrl` | `windows` / `unknown` | 0 / 2 | `balanced_eval`, `corrective_validation`, `final_eval`, `gate2` | Negative abstention control in `gate2` & `balanced_eval` | **Broader benchmark (exposed)** |

---

## 3. Audit Conclusions & Designation

1. **Zero genuinely unexposed SIED V1 cases:** All 16 cases in `datasets/sigmagen_sied_v1/cases` appeared in `sied_v1_balanced_eval` and `sied_v1_final_eval`, and 15/16 appeared in `sied_v1_corrective_validation`. Additionally, file/registry/CLI patterns from `pub_06`, `pub_08`, `syn_02`, `syn_03`, `syn_05`, and `syn_07` appear directly in `backend/detection_spec/gsel_v2.py`.
2. **Required Terminology:** Because independence cannot be claimed for any of the remaining 13 SIED V1 cases, any evaluation on them MUST be designated **broader benchmark evaluation** (never "independent held-out evaluation").
3. **Recommended Task 03 Evaluation Cohorts:**
   - **Development Evaluation (3 cases, 9 requests max before dedup / 7 unique serialized requests):** `pub_05_splunk_schtasks`, `syn_01_certutil_decode`, `syn_06_dns_dga_beacon` across Refined M2-A, Refined M3, and Refined M2-B.
   - **Benign Robustness Evaluation (zero new LLM calls when replaying rules compiled in Development Evaluation, or paired against compiled rules):** Separately maintained legitimate administrative events (`docs/research_refinement/task03_benign_robustness_events.jsonl`) for `schtasks.exe`, `certutil.exe`, and `dns_query` CDN/update activity.
   - **Broader Benchmark Evaluation (optional expansion after Development Evaluation, not authorized in initial batch unless approved):** Remaining 13 SIED V1 cases (e.g., `pub_01`–`pub_04`, `pub_06`–`pub_08`, `syn_02`–`syn_05`, `syn_07`–`syn_08`), explicitly labeled **broader benchmark evaluation**.
   - **True Independent Held-Out Cohort (future work):** Requires newly ingested, source-backed incident scenarios (e.g., new OTRF/Splunk Attack Data/DFIR-Report incidents not present in `datasets/sigmagen_sied_v1` and not inspected during Task 01–03 development) with frozen generation inputs and separate ground-truth labels prior to execution.
4. **Leakage Prevention:** All evaluation labels (`SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json` and `task03_benign_robustness_events.jsonl`) and target ATT&CK technique labels are strictly excluded from ST-1/ST-2, retrieval, candidate construction, and LLM prompts, and are loaded only during Stage 11 diagnostic replay.
