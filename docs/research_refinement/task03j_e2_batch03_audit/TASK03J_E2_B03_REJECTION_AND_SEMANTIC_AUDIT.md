# Task 03J-E2 Batch 03 Rejection, Semantic & KG Audit

## 1. Batch 03 Cell Outcomes (10 New Live Requests)
- **Compiled & pySigma-valid (`7 / 10`):**
  - `pub_07_splunk_encoded_powershell__M3` (`COMPILED_STRUCTURALLY_COVERED`, `TN=3`, `comp_flat_only=3, comp_both=1, comp_graph_only=0`)
  - `pub_07_splunk_encoded_powershell__M2_B` (`COMPILED_STRUCTURALLY_COVERED`, `TN=3`)
  - `pub_08_splunk_rundll32_temp_dll__M3` (`COMPILED_STRUCTURALLY_COVERED`, `TP=1`, `comp_flat_only=1, comp_both=1, comp_graph_only=0`)
  - `pub_08_splunk_rundll32_temp_dll__M2_B` (`COMPILED_STRUCTURALLY_COVERED`, `TP=1`)
  - `syn_01_certutil_decode__M2_A` (`COMPILED_PARTIAL_SCOPE`, `TP=3, TN=2, SKIPPED=1`, Benign `FP=1, TN=3`)
  - `syn_02_mshta_remote_hta__M2_B` (`COMPILED_STRUCTURALLY_COVERED`, `TP=1, FP=1, TN=1, FN=1, SKIPPED=1`)
  - `syn_04_lsass_procdump__M2_A` (`COMPILED_STRUCTURALLY_COVERED`, `TP=1, TN=2, FN=1, SKIPPED=1`)
- **Behavioral Verification Rejections (`3 / 10`, genuine model output defects — NOT implementation defects):**
  1. `pub_08_splunk_rundll32_temp_dll__M2_A`: `MISSING_MODEL_GLOBAL_REQUIREMENT:REQ_02` — model omitted mandatory `REQ_02` from `global_required_claims` / selected predicates.
  2. `syn_01_certutil_decode__M2_B`: `MODEL_REQUIREMENT_ID_COLLISION:REQ_02` — model reused deterministic requirement ID `REQ_02` as a model-identified requirement ID.
  3. `syn_02_mshta_remote_hta__M2_A`: `UNGROUNDED_ALTERNATIVE_GROUP_ALIAS:REQ_01` — model placed requirement ID `REQ_01` instead of candidate alias (`C01`, etc.) inside `alternative_claim_groups`.

## 2. Semantic Comparison vs. Frozen Deterministic Baseline (`PUB07`, `PUB08`, `SYN01`, `SYN02`, `SYN04`)
Inspecting Security Tickets, authorized observations, and canonicalized Sigma specifications shows that on **all 5 tickets** where the LLM (`gpt-oss:20b`) compiled a valid rule in Batch 03, it produced **canonicalized predicates identical to the frozen Task 04A deterministic baseline (`D-A` / `D-G`)**:
- **`PUB07` (`pub_07_splunk_encoded_powershell`):** `Image endswith \powershell.exe AND CommandLine contains -enc AND -exec AND exec bypass` — identical to `D-G` (actor + flags covered; scope appropriate).
- **`PUB08` (`pub_08_splunk_rundll32_temp_dll`):** `Image endswith \rundll32.exe AND CommandLine contains .dll` — identical to `D-G`; **overly broad** because it omits `\temp\` directory specificity described in the ticket, while `M2_A` failed behavioral verification (`MISSING_MODEL_GLOBAL_REQUIREMENT:REQ_02`).
- **`SYN01` (`syn_01_certutil_decode`):** `(\certutil.exe AND -decode)` across both observations — identical to `D-A` (`TP=3, Benign FP=1/4`), while `M2_B` failed (`MODEL_REQUIREMENT_ID_COLLISION:REQ_02`).
- **`SYN02` (`syn_02_mshta_remote_hta`):** `(\mshta.exe AND .hta)` across both observations — identical to `D-A`; **overly broad** because it omits remote URL (`http://`) specificity (`FP=1, FN=1`), while `M2_A` failed (`UNGROUNDED_ALTERNATIVE_GROUP_ALIAS:REQ_01`).
- **`SYN04` (`syn_04_lsass_procdump`):** `(\procdump.exe AND lsass.exe)` — identical to `D-A`; **overly narrow** on renamed ProcDump / PID-dump variants (`FN=1`).

> [!NOTE]
> Structural coverage (`EXTRACTED_HINTS_STRUCTURALLY_COVERED`) does **not** guarantee full semantic correctness (e.g., `PUB08` and `SYN02` are structurally covered yet omit key ticket qualifiers). All semantic acceptance statuses remain **pending researcher review**.

## 3. Cumulative KG Provenance Trace (41 Completed Checkpoints)
- `M2_A` & `M2_B` (flat baselines): `0` retrieved graph refs, `0` `BOTH` or `GRAPH_ONLY` candidates/compiled predicates (`24` `FLAT_ONLY` compiled each).
- `M3` (KG-augmented): `31` retrieved graph references, `9` `BOTH` + `3` `GRAPH_ONLY` candidates available -> **`21` `FLAT_ONLY`, `10` `BOTH`, and `0` `GRAPH_ONLY` compiled predicates**. Thus, `M3`'s `10` graph-provenance compiled predicates represent joint (`BOTH`) overlap with flat retrieval rather than exclusive (`GRAPH_ONLY`) contribution.
