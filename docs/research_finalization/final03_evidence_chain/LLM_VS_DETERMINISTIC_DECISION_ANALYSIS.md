# LLM vs. Deterministic Decision Analysis (`M2_A` vs `D-A` & `M3` vs `D-G`)

- **Additional LLM Inference Executed:** `0`
- **Core Boundary:** Deterministic extraction (`GselV2`, `extract_behavioral_requirements_v2`), verification (`C0`, `task03j_e2_brgdg_v1`), and Sigma compilation (`DeterministicSigmaCompiler`) are **never** attributed to LLM reasoning. Universal LLM superiority is **not** established.

---

## 1. Role Separation: Upstream Analysis vs. E2 Structured Selection
- **Deterministically Established Before LLM Inference:** Normalized `observed_facts`, hybrid retrieval + KG `reference_guidance`, `GselV2` `canonical_candidates` (`canonical_candidate_count`, `unique_predicate_count`, `evidence_support_record_count`), `BehavioralRequirementBundle`, preflight feasibility (`DISPATCH_LIVE` vs `DETERMINISTIC_PREFLIGHT_ABSTENTION`), and `alias_maps` (`C01..Ck` -> `beh_*`).
- **Information Supplied to the LLM:** Bounded JSON prompt (`requests/{case_id}__{config}.json`) containing ticket summary, `BehavioralRequirementBundle`, and candidate aliases (`C01..Ck`, `R01..Rm`, `G01..Gn`).
- **Actual LLM Structured Decision:** `BrgdgSelectionDecision` JSON (`selected_aliases`, `predicate_groups`, `global_required_claims`, `requirement_coverage_claims`, `requirement_to_candidate_mappings`, `detection_objective`), emitted by pinned Ollama `gpt-oss:20b` (`f38aa0c5...`). Across `48` LLM cells, `37` unique responses were generated (`2` reused for `syn_03` across `M3`/`M2_B` = `39` response-backed cells; `5` behavioral rejection cells + `1` C0 rejection cell).

---

## 2. Paired Comparisons (`M3` vs `D-G` & `M2_A` vs `D-A`)

### `M3` (LLM + KG) vs. `D-G` (Deterministic + KG)
- **Compilation Outcomes (`15` positive tickets + `1` negative control `syn_08`):**
  - `M3` compiled **`13/15`** (`86.67%`) positive tickets (`0` rejections, `2` deterministic abstentions: `pub_04`, `syn_06`; `1` negative-control abstention: `syn_08`).
  - `D-G` compiled **`12/15`** (`80.00%`) positive tickets (`1` behavioral rejection: `syn_07`, `2` deterministic abstentions: `pub_04`, `syn_06`; `1` negative-control abstention: `syn_08`).
- **Exact Mutually Compiled DNF Comparison (`12` mutually compiled tickets):**
  - **`10` identical normalized DNF:** `pub_01`, `pub_05`, `pub_06`, `pub_07`, `pub_08`, `syn_01`, `syn_02`, `syn_03`, `syn_04`, `syn_05`.
  - **`2` changed normalized DNF:**
    - `pub_02_otrf_netsh_firewall`: `M3` emitted a `3`-branch OR (`advfirewall firewall` OR `firewall` OR `firewall add`) vs `D-G` `1`-branch (`advfirewall firewall`).
    - `pub_03_otrf_esentutl_sam_copy`: `M3` emitted a `2`-branch OR (`/d` OR `/y`) vs `D-G` `1`-branch (`/d`).
  - **Compiled only in `M3` (`1` ticket):** `syn_07_startup_folder_drop` (`file_event|image|endswith|\powershell.exe & file_event|targetfilename|contains|\start menu\programs\startup\`), which scored `0 TP / 0 FP / 2 TN / 2 FN` in SIED replay (`SYN07_EVAL_01` exact-repeat `FN`), yielding **`M3` Conditional Exact-Repeat Recall = `5/6` (`83.33%`)** and **End-to-End Exact-Repeat Recall = `5/7` (`71.43%`)** vs `D-G` Conditional Exact-Repeat Recall = `5/5` (`100.00%`) and E2E = `5/7` (`71.43%`).

### `M2_A` (LLM Flat) vs. `D-A` (Deterministic Flat)
- **Compilation Coverage:** `D-A` compiled **`12/15`** (`80.00%`) vs `M2_A` **`10/15`** (`66.67%`).
- **Exact Mutually Compiled DNF Comparison (`9` mutually compiled tickets):**
  - **`8` identical normalized DNF:** `pub_01`, `pub_05`, `pub_06`, `pub_07`, `syn_01`, `syn_03`, `syn_04`, `syn_05`.
  - **`1` changed normalized DNF:** `pub_02_otrf_netsh_firewall` (`M2_A` `3`-branch OR vs `D-A` `1`-branch `advfirewall firewall`).
- **Lost vs. Gained Tickets:**
  - `M2_A` **lost `3` previously compiled tickets** relative to `D-A`: `pub_03_otrf_esentutl_sam_copy` (`1` `C0_REJECTED` cell), `pub_08_splunk_rundll32_temp_dll` (`BEHAVIORAL_VERIFICATION_REJECTED`), and `syn_02_mshta_remote_hta` (`BEHAVIORAL_VERIFICATION_REJECTED`).
  - `M2_A` **gained `1` ticket** relative to `D-A`: `syn_07_startup_folder_drop` (`0 TP / 0 FP / 2 TN / 2 FN`).
- **Replay Consequences:** `D-A` achieved higher Conditional F1 (`84.62%` vs `81.82%`) and higher End-to-End Attack Recall (`11/17 = 64.71%` vs `9/17 = 52.94%`) at **zero LLM inference cost** (vs `3884.39 s` / `78,879` tokens for `M2_A`).
