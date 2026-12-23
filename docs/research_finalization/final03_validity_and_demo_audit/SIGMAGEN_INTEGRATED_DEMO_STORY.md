# SigmaGen Integrated End-to-End Demo Story (Frozen E2 `M3` Artifacts)

- **Purpose:** Concrete, zero-fabrication 5-phase walkthrough for thesis defense using frozen E2 `M3` artifacts (`task03j_e2_brgdg_v1`), keeping `Research & Experiments` as a separate comparative workspace.
- **Transparency Label:** All E2 `M3` outputs below are **replayed frozen research results** (`gpt-oss:20b`, `0` new LLM calls), **not** live `GenerationWorkflowService` runs until `FINAL-04` integration is completed.

---

## 1. Primary Walkthrough: Successful Source-Grounded Case (`syn_01_certutil_decode`, `M3`)
- **Phase 1 (Incident Intake):** Ticket `syn_01_certutil_decode` (`Certutil Base64 Payload Decoding`, `process_creation`) + normalized observations `obs-syn01_gen_01`, `obs-syn01_gen_02` (`certutil.exe -decode ...`).
- **Phase 2 (Intelligence & Evidence):**
  - `14` retrieved references (`R01..R14`) + `2` KG paths (`strategy:DET0382 -> T1055.012 -> analytic:AN1076`, `strategy:DET0298 -> T1560.001 -> analytic:AN0831`).
  - `BehavioralRequirementBundle`: `REQ_01:certutil.exe` (`ACTOR`), `REQ_02:decode` (`ACTION`); `5` canonical candidates (`2 BOTH`, `2 FLAT_ONLY`, `1 GRAPH_ONLY`).
- **Phase 3 (LLM-Assisted Detection Generation):** Frozen `gpt-oss:20b` response (`5e1bca73...json`, `454a9159...`) selects `C01` (`CommandLine|contains: -decode`, `FLAT_ONLY`) and `C02` (`Image|endswith: \certutil.exe`, `BOTH`), `predicate_groups: [["C01","C02"]]`.
- **Phase 4 (Verification & Sigma Compilation):** `C0 = True`, `behavioral_status = BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE`, `pySigma = VALID`; compiled YAML (`condition: can_343e1f5752 and can_6c5dfd8356`).
- **Phase 5 (Detection Evaluation):** SIED replay = **`3 TP / 0 FP / 2 TN / 0 FN`** (`FINAL-02` provisional: `FULL` / `APPROPRIATE`); Benign robustness = `1 FP / 4` (explicitly shown as a dual-use limitation).

---

## 2. Paired KG & LLM Comparison Case (`pub_03_otrf_esentutl_sam_copy`)
- **Phase 2–4 Contrast:** `M3` (`16` refs, `4` KG paths: `DET0586 -> T1003.003 -> AN1611`, `DET0365 -> T1547.001 -> AN1032`) compiled `(can_2a7e6f425f and can_55a1c466b8) or (can_55a1c466b8 and can_bb2acf2a42)` (`/d` OR `/y` with `\esentutl.exe`), whereas `M2_A` (`12` refs) failed `C0_REJECTED` and `M2_B` (`16` refs) failed `BEHAVIORAL_VERIFICATION_REJECTED`. Crucially, all `3` compiled `M3` predicates are `FLAT_ONLY` (`0` `GRAPH_ONLY`).

---

## 3. Partial-Coverage & Abstention Cases
- **Partial Coverage (`pub_08_splunk_rundll32_temp_dll`, `M3`):** Upstream requirement extraction omitted `\AppData\Local\Temp\` (`REQ_02:.dll`), yielding `rundll32.exe & .dll` (`1 TP / 0 FP` in SIED, `FINAL-02` provisional: `PARTIAL` / `OVERLY_BROAD`).
- **Safe Abstention (`syn_08_insufficient_evidence_ctrl`, `M3`):** Empty `observed_facts` + `logsource_category: unknown` triggers `DETERMINISTIC_PREFLIGHT_ABSTENTION` at Phase 2 (`0` LLM tokens spent, `0` fabricated rules).

*(Comparative 5-configuration metrics remain in the separate `Research & Experiments` view.)*
