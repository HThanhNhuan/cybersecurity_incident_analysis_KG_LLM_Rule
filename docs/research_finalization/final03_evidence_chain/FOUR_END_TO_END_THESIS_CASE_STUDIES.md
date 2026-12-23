# Four End-to-End Thesis Case Studies (Corrected Forensic Lineage)

- **Additional LLM Inference Executed:** `0`
- **Scope Separation:** Historical upstream experiments (e.g., Retrieval v1.1 `10`-query holdout, `LLM12_LIVE_PILOT` `gpt-6-luna` smoke fixture) are strictly separated from the frozen E2 structured selection experiment (`task03j_e2_brgdg_v1`, `gpt-oss:20b`). Deterministic extraction, verification, and compilation are never attributed to LLM inference.

---

## Case Study A: Successful Source-Grounded Behavioral Translation (`syn_01_certutil_decode`, `M3`)
- **Original Security Ticket & Normalized Observations:** `Certutil Base64 Payload Decoding: Inert synthetic scenario: certutil.exe used to decode an encoded payload on disk.` (`process_creation`); `obs-syn01_gen_01`, `obs-syn01_gen_02`.
- **Retrieval & KG Paths:** `14` retrieved references (`R01..R14`, including `relationship--921c2a85...`, `analytic:AN0767` in flat retrieval, and `analytic:AN0831`, `analytic:AN1076` via KG); `2` KG paths: `strategy:DET0382 -[DETECTS]-> T1055.012 -[HAS_ANALYTIC]-> analytic:AN1076`; `strategy:DET0298 -[DETECTS]-> T1560.001 -[HAS_ANALYTIC]-> analytic:AN0831`.
- **Behavioral Requirements & Canonical Registry:** `REQ_01:certutil.exe` (`ACTOR`), `REQ_02:decode` (`ACTION`); `33` original candidates -> `5` canonical candidates (`2 BOTH`, `2 FLAT_ONLY`, `1 GRAPH_ONLY`).
- **Frozen Prompt & Raw LLM Response:** Request SHA-256 `f78aa5d0b63fd71e0e2c391df976a769d651027f79df3571006237ca7782e45e`; Response `5e1bca730e3a49885600f96fa558b0440e965278383f28284c285b31d617ba4e.json` (`454a9159...`). LLM selected `C01` (`beh_2c33360de8ac` -> `canon_f2241a61a1da` -> `can_343e1f5752`: `CommandLine|contains: -decode`, `FLAT_ONLY`) and `C02` (`beh_a4b78424b965` -> `canon_0e05d1d95051` -> `can_6c5dfd8356`: `Image|endswith: \certutil.exe`, `BOTH` with `analytic:AN0831`); `graph_evidence_used: false`.
- **Verification & Actual Sigma YAML:** `c0_accepted = True`, `behavioral_status = BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE`, `original_incident_coverage = EXTRACTED_HINTS_STRUCTURALLY_COVERED`. YAML (`condition: can_343e1f5752 and can_6c5dfd8356`) verified against `final_spec_dict`.
- **Semantic Review (Retrospective, Pending) & Replay:** `FINAL-02` provisional: `FULL` / `APPROPRIATE`. SIED replay: **`3 TP / 0 FP / 2 TN / 0 FN`**. Benign robustness: `1 FP / 4` (`t03_ben_syn01_04`).

---

## Case Study B: Paired KG Augmentation & LLM Decision Comparison (`pub_03_otrf_esentutl_sam_copy`)
- **Original Security Ticket & Normalized Observations:** `Esentutl VSS SAM Hive Copy` (`process_creation`); `obs-pub03_gen_01`.
- **Retrieval & KG Paths:** `M3` & `M2_B` = `16` refs (`M2_A` = `12` refs); `4` KG paths in `M3`: `strategy:DET0586 -[DETECTS]-> T1003.003 -[HAS_ANALYTIC]-> analytic:AN1611`; `strategy:DET0365 -[DETECTS]-> T1547.001 -[HAS_ANALYTIC]-> analytic:AN1032`.
- **Behavioral Requirements & Canonical Registry:** `REQ_01:esentutl.exe`; `8` original -> `3` canonical candidates (`3 FLAT_ONLY`).
- **Paired LLM Decisions:**
  - `M3` (`9f189422...json`, `05eeade7...`): Selected `C03` (`beh_b073e5caed1a` -> `canon_92789431670b` -> `can_55a1c466b8`: `Image|endswith: \esentutl.exe`, bound to `REQ_01`), `C01` (`beh_789468f33f25` -> `canon_b6fe4c4fe707` -> `can_2a7e6f425f`: `/d`, `UNRESOLVED_REQUIREMENT_BINDING`), and `C02` (`beh_b111050d85bb` -> `canon_d11b82a17738` -> `can_bb2acf2a42`: `/y`, `UNRESOLVED_REQUIREMENT_BINDING`); `predicate_groups = [["C03","C01"],["C03","C02"]]`.
  - `M2_A`: `C0_REJECTED` (`c0_accepted = False`). `M2_B`: `BEHAVIORAL_VERIFICATION_REJECTED`.
- **Verification, YAML & Replay:** `M3` `c0_accepted = True`, `behavioral_status = BEHAVIORAL_COVERAGE_VERIFIED_REDUCED_SCOPE`; YAML (`(can_2a7e6f425f and can_55a1c466b8) or (can_55a1c466b8 and can_bb2acf2a42)`). `FINAL-02` provisional: `PARTIAL` / `OVERLY_BROAD`; SIED replay: `0/0/0/0`. All `3` compiled `M3` predicates are `FLAT_ONLY` (`0` `GRAPH_ONLY`).

---

## Case Study C: Partial Behavioral Alignment with Identifiable Information Loss (`pub_08_splunk_rundll32_temp_dll`, `M3`)
- **Original Security Ticket & Normalized Observations:** `Rundll32 Executing DLL from User Temp Directory` (`process_creation`); `obs-pub08_gen_01`.
- **Retrieval & KG Paths:** `14` refs, `2` KG paths (`DET0389 -> T1055.001 -> AN1095`; `DET0005 -> T1036.003 -> AN0012`).
- **Behavioral Requirements & Canonical Registry:** `REQ_01:rundll32.exe`, `REQ_02:.dll` (Temp/Local directory qualifier lost upstream in deterministic extraction); `18` original -> `2` canonical candidates (`1 BOTH`, `1 FLAT_ONLY`).
- **LLM Decision & Verification:** Response `43f15d74...json` (`b10bf490...`) selected `C01` (`beh_d69719313d03` -> `canon_f32ef56c90bf` -> `can_6e14813104`: `.dll`, `FLAT_ONLY`) and `C02` (`beh_1d383044926d` -> `canon_c1797e9b62d1` -> `can_c146a4d727`: `\rundll32.exe`, `BOTH` with `analytic:AN0012`). `behavioral_status = BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE` (because `REQ_01` and `REQ_02` were satisfied, even though `\Local\` was never extracted!).
- **Semantic Review & Replay:** `FINAL-02` provisional: `PARTIAL` / `OVERLY_BROAD`; SIED replay: `1 TP / 0 FP / 0 TN / 0 FN`.

---

## Case Study D: Appropriate Abstention (`syn_08_insufficient_evidence_ctrl`, `M3`)
- **Original Security Ticket & Observations:** `Vague Anomaly Alert Without Telemetry (Abstention Control)` (`logsource_category: unknown`); `observed_facts = []`.
- **Retrieval & KG Paths:** `12` refs, `0` KG paths, `0` canonical candidates.
- **Behavioral Requirements & Preflight Gate:** `REQ_01:Generic user report of slow workstation performance`, `REQ_02:zero observed telemetry or indicators`. `dispatch_action = DETERMINISTIC_PREFLIGHT_ABSTENTION`, `response_file = NOT_APPLICABLE`, `sigma_compiled = False`.
- **Outcome:** `VALID_ABSTENTION` across all `5` E2 configurations and Task 05B (`0` LLM tokens spent).
