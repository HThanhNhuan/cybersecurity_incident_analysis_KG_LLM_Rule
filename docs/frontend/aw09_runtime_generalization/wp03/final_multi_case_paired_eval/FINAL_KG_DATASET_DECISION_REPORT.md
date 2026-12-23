# Final KG Scientific Dataset Expansion & Evaluability Gate — Decision Report

**Campaign ID:** `WP03_FINAL_MULTI_CASE_PAIRED_KG_EVAL_V1`  
**Manifest SHA-256:** `0e4ef7271496bda47b20142ece5aa0e75a430f0417a2be35718ab92d4a145727`  
**Authorization Status:** `NOT_GRANTED` (Checkpoint — Zero Live Inference)

---

## Executive Decision Summary (16 Required Keys)

- **EXISTING_DATASET_SUFFICIENCY:** `INSUFFICIENT_FOR_KG_GENERALIZATION_CLAIM` — `0/16` original baseline cases contain authoritative observed telemetry (`0` grounded atomic predicates), and the `3` synthetic `APP44D` controlled cases (`45` events total) contain exact-repeat positives only (`0` unseen positive variants), only `2`, `2`, and `1` selectable grounded predicates respectively, and identical M2/M3 observed predicate registries.
- **ACTUALLY_ACCESSED_DATASETS:**
  1. `datasets/app44d_splunk_parity/controlled_events.jsonl` (`45` events across `3` synthetic controlled cases: `case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection`).
  2. Public repository metadata inspected via web search only (not downloaded into workspace):
     - `OTRF/Security-Datasets` (`https://github.com/OTRF/Security-Datasets`, MIT License, JSON/CSV/PCAP malicious + benign events mapped to ATT&CK).
     - `splunk/attack_data` (`https://github.com/splunk/attack_data`, Apache-2.0 License, curated attack replay datasets).
     - `sbousseaden/EVTX-ATTACK-SAMPLES` (`https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES`, GPL-3.0 License, `.evtx` Windows Event Log attack samples).
- **PUBLIC_TELEMETRY_CANDIDATES:**
  1. `OTRF/Security-Datasets` (MIT License) — primary recommended public source for Sysmon/Windows JSON telemetry with paired malicious and benign events mapped to MITRE ATT&CK techniques.
  2. `splunk/attack_data` (Apache-2.0 License) — secondary public source for curated attack replay telemetry across diverse ATT&CK techniques.
  3. `sbousseaden/EVTX-ATTACK-SAMPLES` (GPL-3.0 License) — `.evtx` Windows Event Log attack samples (requires EVTX-to-JSON normalization and separate benign background telemetry).
- **RECOMMENDED_EVALUATION_COHORT:**
  - **Current Offline-Ready Controlled & Abstention Cohort (`10` prepared requests):**
    - `6` `GENERATION_ELIGIBLE` synthetic controlled requests (`case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection` × `M2`, `M3`).
    - `4` `ABSTENTION_CONTROL_ONLY` baseline requests (`TICKET-LIVE-E2E-003`, `TKT-8840` × `M2`, `M3`), gated behind explicit `allow_abstention_controls` opt-in.
  - **Recommended Scientific Expansion Cohort (Pending Dataset Acquisition & Researcher Review):** Multi-technique public telemetry cohort (`OTRF/Security-Datasets` + `splunk/attack_data`) normalized to `E_gen` (observed incident seed event) vs `E_eval` (unseen positive variants + realistic benign negatives), where M3 KG enrichment surfaces behavior-level variants/co-occurring fields beyond the single `E_gen` observation.
- **GENERATION_ELIGIBLE_CASES_COUNT:** `3` (`case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection`; `6` requests across `M2`/`M3`).
- **REPLAY_ELIGIBLE_CASES_COUNT:** `3` (`case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection`, evaluated on `E_eval` excluding `E_gen` source observations `SGD212_001`, `SGD212_016`, `SGD212_031`).
- **UNSEEN_VARIANT_CASES_COUNT:** `0` (`0/3` controlled cases contain unseen positive variants; all `3` `POSITIVE` events per case in `controlled_events.jsonl` repeat identical field values).
- **ABSTENTION_CONTROL_CASES_COUNT:** `2` (`TICKET-LIVE-E2E-003`, `TKT-8840`; `4` requests across `M2`/`M3`).
- **KG_INFLUENCE_OPPORTUNITY_CASES_COUNT:** `3` (`case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection` for ATT&CK reference hydration in M3 only; `0` cases currently differentiate M2 vs M3 selectable predicate registries).
- **GROUND_TRUTH_VERIFICATION_STATUS:** `PENDING_RESEARCHER_REVIEW_FOR_EXPANDED_PUBLIC_COHORT` — Synthetic `APP44D` controlled cases have deterministic synthetic labels (`POSITIVE`/`NEGATIVE`/`BOUNDARY`/`WRONG_LOGSOURCE`/`TYPE_SEMANTICS`), while `0/16` original baseline cases have authoritative observed telemetry and no public dataset has been ingested or researcher-verified yet.
- **OFFLINE_MOCKED_RUNNER_READINESS:** `PASSED_ALL_UNIT_TESTS` (`tests/unit/test_wp03_final_multi_case_eval.py`: `3 passed in 16.51s`, `0` failed, `0` skipped using mocked Ollama HTTP transport and zero live inference).
  - Note on `case_03_c2_network_connection`: `obs_recs` for `case_03` required `evidence_type = "telemetry"` (rather than `"indicator"`) so `DetectionSpecValidator` does not compare the full Sysmon narrative against the raw IP literal (`exact_ip_mismatch`). In replay, `case_03` only has `1` grounded predicate (`DestinationIp = '198.51.100.25'`), so `SGD212_035` (`NEGATIVE`, same IP, `DestinationPort = 80`) evaluates as a false positive (`tp=2, fp=1, tn=2, fn=0`).
- **REPLAY_VERIFICATION_READINESS:** `VERIFIED_ON_CONTROLLED_SYNTHETIC_DATASET` (`case_01`: `tp=2, fp=0, tn=3, fn=0`; `case_02`: `tp=2, fp=0, tn=3, fn=0`; `case_03`: `tp=2, fp=1, tn=2, fn=0`; `E_gen` source observations excluded).
- **METHODOLOGY_LIMITATIONS:**
  1. Exact-repeat positives only in `controlled_events.jsonl` (`0` unseen behavioral variants).
  2. Identical M2/M3 selectable predicate registries across all `3` controlled cases (`KG` currently hydrates ATT&CK reference context only, not additional grounded predicates).
  3. `case_03_c2_network_connection` has only `1` grounded predicate (`DestinationIp`), omitting `DestinationPort = 443` and causing an expected FP on `SGD212_035`.
  4. `0/16` original baseline tickets contain authoritative observed telemetry.
- **LIVE_CALLS_EXECUTED:** `0` (`FINAL_PAIRED_AUTHORIZATION_PENDING.json` remains `live_authorization: "NOT_GRANTED"`).
- **RECOMMENDED_NEXT_ACTION:** Download and normalize a multi-technique public telemetry cohort (`OTRF/Security-Datasets` + `splunk/attack_data`) into `E_gen` vs `E_eval` with unseen positive variants and researcher-reviewed ground truth before requesting live Ollama authorization; or explicitly authorize the `6`-request controlled feasibility run only as an engineering check.
- **DATASET_AND_EXECUTION_BLOCKERS:**
  1. No external public telemetry dataset (`OTRF/Security-Datasets`, `splunk/attack_data`, `EVTX-ATTACK-SAMPLES`) is downloaded or normalized in the workspace yet.
  2. `0` unseen positive variants exist in the current `controlled_events.jsonl` dataset, blocking generalizable M2-vs-M3 KG superiority claims.
  3. Live Ollama authorization (`FINAL_PAIRED_AUTHORIZATION_PENDING.json`) is `NOT_GRANTED`.

---

## Supporting Artifacts in `final_multi_case_paired_eval/`

- `FINAL_PAIRED_CAMPAIGN_MANIFEST.json` (`10` requests: `6` `GENERATION_ELIGIBLE`, `4` `ABSTENTION_CONTROL_ONLY`)
- `FINAL_PAIRED_AUTHORIZATION_PENDING.json` (`live_authorization: "NOT_GRANTED"`)
- `FINAL_MULTI_CASE_DATASET_AUDIT.csv`
- `FINAL_MULTI_CASE_ELIGIBILITY_MATRIX.csv`
- `FINAL_KG_CONTRIBUTION_OPPORTUNITY_MATRIX.csv`
- `FINAL_GENERATION_REPLAY_DATA_SEPARATION.json`
- `FINAL_PAIRED_REPLAY_MANIFEST.json`
- `FINAL_PAIRED_EXPERIMENT_PROTOCOL.md`
- `FINAL_MULTI_CASE_ACCEPTANCE_REPORT.md`
