# WP03 — Knowledge Graph Contribution Case Studies

Each case study separates **KG exposure**, **KG citation**, **semantic support**, **specification quality**, **verified rule contribution**, and **detection effectiveness**.

---

## 1. `TKT-8840` — Malicious macro activity in Office document (KG-Exclusive Cited)
- **KG Exposure:** M3 received `1` KG-exclusive item (`e799d6a0-51f4-5035-b308-32afa80cb86c`) and `2` graph relations (`DETECTS`, `EVIDENCE_REFERS_TO`).
- **M2 vs. M3 Specification:**
  - **M2 (`LOC-02-M2`):** `log_source.category="processes"`, `sel_1: CommandLine regex "(?i)(winword\\.exe|powershell\\.exe|bitsadmin\\.exe)"`, `condition="sel_1"`, `attack_techniques=["T1059.001","T1177"]`.
  - **M3 (`LOC-02-M3`):** `log_source.category="process_creation"`, `sel_1: process.name equals "powershell.exe"`, `sel_2: process.parent.name equals "WINWORD.EXE"`, `condition="sel_1 and sel_2"`, `attack_techniques=["T1059.001"]`.
- **KG Citation:** M3 cited `e799d6a0-51f4-5035-b308-32afa80cb86c` across `attack_techniques`, `sel_1`, `sel_2`, and top-level `evidence_ids`.
- **Verification & Effectiveness:** Both `VERIFICATION_REJECTED` (`INCOMPATIBLE_SCHEMA`, missing authoritative `required_fields`/`required_log_sources`); `0` Sigma rules compiled; replay `NOT_EVALUATED`.
- **Separation:** Positive KG citation and clearer parent-child structural representation in raw M3 draft, but **unverified** and **no** measured detection improvement.

## 2. `TKT-8839` — C2 Beaconing over Non-Standard Port (2 KG-Exclusive Cited)
- **KG Exposure:** M3 received `2` KG-exclusive items (`014af587-7bc3-5f2d-89e5-201d8aece41d`, `861550a8-29d2-5a45-b1b1-e6fa2fb89bbb`) and `3` graph relations.
- **M2 vs. M3 Specification:**
  - **M2 (`LOC-04-M2`):** `network_traffic`, `sel_1: destination_port equals "8443"`, `sel_2: destination_hostname contains "c2-update-service.top"`, `condition="sel_1 and sel_2"`.
  - **M3 (`LOC-04-M3`):** `firewall`, `sel_1: dest_domain contains "c2-update-service.top"`, `condition="sel_1"`, citing both KG-exclusive IDs in `sel_1` (`top_level evidence_ids=[]`).
- **Verification & Effectiveness:** Both `VERIFICATION_REJECTED`; `0` Sigma rules compiled; replay `NOT_EVALUATED`.
- **Separation:** KG-exclusive items were cited at component level, yet M3 dropped the port predicate (`8443`) and omitted top-level `evidence_ids`.

## 3. `TICKET-RC1-GEN-001` — DLL Execution via Rundll32 (KG-Exclusive Cited in ATT&CK)
- **KG Exposure:** M3 received `1` KG-exclusive item (`cae807a6-7457-5936-9991-a8b7dbea3b72`) and `4` graph relations.
- **M2 vs. M3 Specification:**
  - **M2 (`LOC-16-M2`):** `process_creation`, `sel_1: process_name equals "rundll32.exe"`, `sel_2: command_line contains "/s malicious.dll"`, `attack_techniques=[]`.
  - **M3 (`LOC-16-M3`):** `process_creation`, `sel_1: process.name equals "rundll32.exe"`, `sel_2: process.command_line contains "/s malicious.dll"`, `attack_techniques=["T1218.011","T1129"]`, citing `cae807a6-7457-5936-9991-a8b7dbea3b72` in `attack_techniques` and `top_level`.
- **Verification & Effectiveness:** Both `VERIFICATION_REJECTED`; `0` compiled; replay `NOT_EVALUATED`.

## 4. `TKT-8841` — Encoded PowerShell Credential Access (KG-Exclusive Not Cited)
- **KG Exposure:** M3 received `1` KG-exclusive item (`e799d6a0-51f4-5035-b308-32afa80cb86c`) and `2` graph relations (`DETECTS`, `EVIDENCE_REFERS_TO`).
- **M2 vs. M3 Specification:** M2 (`process`, `Image equals "powershell.exe"`, `CommandLine contains "-enc"`, `T1213.006`); M3 (`sysmon`, `image equals "powershell.exe"`, `process_command_line contains "enc "`, `attack_techniques=[]`, `top_ev=[]`).
- **KG Citation:** **0** KG-exclusive items cited by M3. Both `VERIFICATION_REJECTED`.

## 5. `TICKET-ST2-002` — Scheduled Task Persistence (KG-Exclusive Not Cited)
- **KG Exposure:** M3 received `1` KG-exclusive item and `8` graph relations; `4` items replaced (`added=4, removed=4`).
- **M2 vs. M3 Specification:** M2 (`process_name equals "schtasks.exe"`); M3 (`CommandLine contains "schtasks.exe"`, `top_ev=['1e2acb63...','451a3fa4...']`).
- **KG Citation:** **0** KG-exclusive items cited by M3. Both `VERIFICATION_REJECTED`.

## 6. `TICKET-LLM-001` — Evidence Replacement Without `KG_ONLY` Items
- **KG Exposure:** `0` `KG_ONLY` items, `4` graph relations, yet `2` admitted items were replaced (`added=2, removed=2`) via KG-assisted ranking/fusion.
- **M2 vs. M3 Specification:** M2 (`process`, `CommandLine contains "base64"`); M3 (`process_creation`, `command_line regex "base64\\s+\\w.*\\|\\s*(bash|sh|zsh)"`). Both `VERIFICATION_REJECTED`.
- **Separation:** Demonstrates that M3-minus-M2 context differences can arise from **ranking/replacement** even when `KG_ONLY == 0`.

## 7. `TICKET-LIVE-NET-001` — Identical-Context Pair (Stochastic Variance Control)
- **KG Exposure:** `0` `KG_ONLY` items, `0` graph relations; **byte-for-byte identical prompts and contexts** (`identical_context_and_prompt=true`).
- **M2 vs. M3 Specification:** M2 emitted `network_traffic`, `destination_ip equals "198.51.100.42" and destination_port equals 443`, `T1071.001`; M3 emitted empty `log_source.category=""`, `sel_1 or sel_2 or sel_3` with `payload regex ".*"`, `attack_techniques=[]`.
- **Separation:** Proves large structural differences occur purely from **stochastic LLM generation**, warning against attributing every M2/M3 difference to KG.

## 8. `LOC-13-M3` (`TICKET-LIVE-E2E-003` M3) — Safe Model Abstention
- **M2 (`LOC-13-M2`):** Emitted `CommandLine regex "certutil.*-urlcache.*-split"` citing truncated non-admitted IDs (`90e61e9a`, `bef043fd`, `7f93a1e6`) -> `VERIFICATION_REJECTED` (`CITED_EVIDENCE_NOT_ADMITTED`, `6` `UNKNOWN_EVIDENCE_ID` messages).
- **M3 (`LOC-13-M3`):** Emitted `selection_conditions: []` (`MODEL_ABSTENTION`), stating *"No telemetry schema defined; rule cannot be implemented until a log source is available."*

## 9. `GSEL-POS-01` — Controlled Feasibility Pair (Live + Offline Recovery + Replay)
- **Exposure:** Identical base predicate registry (`pred_ba1f5799153c`, `pred_a3645bb7430c` from `SGD212_001`); M3 additionally received `ref-v21-t1059-001` (`T1059.001`) + `DETECTS` relation.
- **Live Result:** Both `MATERIALIZATION_REJECTED` (`MISSING_LOG_SOURCE_CATEGORY`).
- **Offline Recovery (`deterministic_v1`):** Both `VERIFIED_AND_COMPILED` (`C0` + `DetectionSpecValidator` + `SigmaCompiler` + `pySigma PASS`).
- **KG Contribution:** **0** structured KG citations or ATT&CK mappings in M3 (`attack_techniques: []`); **identical** replay (`TP=2, FP=0, TN=3, FN=0`, `5` indeterminate, `2` skipped, `2` boundary no-match).
