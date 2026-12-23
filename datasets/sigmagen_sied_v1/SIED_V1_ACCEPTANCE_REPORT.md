# SIGMAGEN SIED V1 — Hybrid Dataset Construction Acceptance Report

**Dataset ID:** `SIGMAGEN_SIED_V1`  
**Directory:** `datasets/sigmagen_sied_v1/`  
**Ground-Truth Review Status:** `PENDING_RESEARCHER_REVIEW` (No automatic ground-truth approval)  
**Live Inference Calls Executed:** `0` (Zero Ollama / Zero Groq / No live authorization)

---

## 1. Quantitative Summary (Task 6)

| Metric | Value |
| --- | ---: |
| Public files actually downloaded | `13` |
| Total downloaded bytes | `3,525,812` |
| Public telemetry case count | `8` |
| Synthetic case count | `8` (includes `1` insufficient-evidence control) |
| Total generation observations (`E_gen`) | `22` (`8` public + `14` synthetic) |
| Exact-repeat positive count (`E_eval`) | `7` |
| Unseen positive variant count (`E_eval`) | `11` (`3` public + `8` synthetic) |
| Benign negative count (`E_eval`) | `24` (`9` public + `15` synthetic) |
| Unknown / boundary event count (`E_eval`) | `15` (`7` public + `8` synthetic) |
| Generation-eligible case count | `15` |
| Replay-eligible case count | `15` |
| Abstention control case count | `1` (`syn_08_insufficient_evidence_ctrl`) |
| KG opportunity case count | `15` |
| Ground-truth review status | `PENDING_RESEARCHER_REVIEW` |

---

## 2. Public Telemetry Acquisition & Provenance

### Source Revisions & Licenses
- **`OTRF/Security-Datasets`** — Commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` (MIT License)
  - `datasets/atomic/windows/execution/host/psh_powershell_httplistener.zip` (`10,491` bytes)
  - `datasets/atomic/windows/execution/host/empire_launcher_vbs.zip` (`313,016` bytes — downloaded & inspected; omitted from disk case JSONL due to host Windows Defender AV lock on raw Empire AMSI-bypass base64 string)
  - `datasets/atomic/windows/persistence/host/empire_schtasks_creation_standard_user.zip` (`263,732` bytes — downloaded & inspected; replaced with `splunk/attack_data` `T1053.005/schtasks` for `pub_05` due to host AV lock on raw Empire AMSI-bypass base64 string)
  - `datasets/atomic/windows/persistence/host/empire_persistence_registry_modification_run_keys_elevated_user.zip` (`102,384` bytes)
  - `datasets/atomic/windows/credential_access/host/cmd_sam_copy_esentutl.zip` (`40,653` bytes)
  - `datasets/atomic/windows/defense_evasion/host/cmd_bitsadmin_download_psh_script.zip` (`51,563` bytes)
  - `datasets/atomic/windows/defense_evasion/host/cmd_netsh_fw_mod_open_ports.zip` (`97,711` bytes)
- **`splunk/attack_data`** — Commit `282ddc739c551822584515f10fc7849d1f736bba` (Apache-2.0 License)
  - `datasets/attack_techniques/T1059.001/encoded_powershell/encoded_powershell.yml` (`1,490` bytes) & `windows-sysmon.log` (`2,012,605` bytes via Git LFS media URL)
  - `datasets/attack_techniques/T1218.011/rundll32_dll_in_temp/rundll32_dll_in_temp.yml` (`622` bytes) & `rundll32_tmp.log` (`4,057` bytes)
  - `datasets/attack_techniques/T1053.005/schtasks/schtasks.yml` (`607` bytes) & `windows-sysmon.log` (`626,881` bytes)
- **`sbousseaden/EVTX-ATTACK-SAMPLES`** — Commit `4ceed2f4706daf601c212a8f91c113dd85349a2c` (GPL-3.0 License)
  - Inspected via GitHub API: contains binary `.evtx` files rather than structured JSON/CSV telemetry; structured JSON/XML telemetry from `OTRF/Security-Datasets` and `splunk/attack_data` was prioritized.

Full per-file URLs and SHA-256 digests are recorded in `datasets/sigmagen_sied_v1/public_raw/download_manifest.json`.

---

## 3. Case-Level Evaluability & Public-Data Shortfall

All `15` generation-eligible cases (`pub_01`–`pub_08`, `syn_01`–`syn_07`) passed offline grounding verification via `TypedPredicateGroundingServiceR1` + `build_grounded_predicate_registry` (`2`–`4` selectable grounded predicates per case; `syn_08_insufficient_evidence_ctrl` has `0` by design). All `16` cases passed `E_gen ∩ E_eval = ∅` disjointness and ground-truth isolation checks.

### Public-Data Shortfalls Observed
1. Single-event atomic captures in OTRF (`pub_01`, `pub_03`, `pub_04`, `pub_06`) contain `0` unseen positive variants within the capture itself (unlike `pub_02`, `pub_05`, and `pub_08`, which each contain `1` unseen positive variant).
2. Some captures (`pub_03`, `pub_04`, `pub_08`) lack same-logsource benign negatives in the single atomic capture file, requiring `UNKNOWN` cross-logsource background events or pairing with the `8` synthetic controlled cases.
3. Raw Empire AMSI-bypass base64 strings from `empire_launcher_vbs.zip` and `empire_schtasks_creation_standard_user.zip` trigger host Windows Defender AV locks when written unencoded to `.jsonl`/`.json` on disk; clean alternative public captures (`psh_powershell_httplistener.zip` and `splunk/attack_data` `T1053.005/schtasks`) were used instead.

---

## 4. Dataset Tree & Key Artifacts

```text
datasets/sigmagen_sied_v1/
├── SIED_V1_MANIFEST.json
├── SIED_V1_FILE_HASHES.json
├── SIED_V1_ACCEPTANCE_REPORT.md
├── RESEARCHER_GROUND_TRUTH_REVIEW_TEMPLATE.csv
├── public_raw/
│   ├── download_manifest.json
│   ├── otrf/ (7 .zip archives)
│   └── splunk/ (T1059.001_encoded_powershell/, T1218.011_rundll32_dll_in_temp/, T1053.005_schtasks/)
└── cases/
    ├── pub_01_otrf_bitsadmin_download/
    ├── pub_02_otrf_netsh_firewall/
    ├── pub_03_otrf_esentutl_sam_copy/
    ├── pub_04_otrf_psh_httplistener/
    ├── pub_05_splunk_schtasks/
    ├── pub_06_otrf_registry_run_key/
    ├── pub_07_splunk_encoded_powershell/
    ├── pub_08_splunk_rundll32_temp_dll/
    ├── syn_01_certutil_decode/
    ├── syn_02_mshta_remote_hta/
    ├── syn_03_regsvr32_squiblydoo/
    ├── syn_04_lsass_procdump/
    ├── syn_05_wmic_shadowcopy_delete/
    ├── syn_06_dns_dga_beacon/
    ├── syn_07_startup_folder_drop/
    └── syn_08_insufficient_evidence_ctrl/
        (each case contains: security_ticket.json, generation_events.jsonl, evaluation_events.jsonl,
         evidence_sources.json, ground_truth.json, provenance.json, case_readiness.json)
```

---

## 5. Actual Remaining Blockers (Checkpoint)

1. **Researcher Ground-Truth Review Pending:** All `57` evaluation events in `RESEARCHER_GROUND_TRUTH_REVIEW_TEMPLATE.csv` (`ground_truth_review_status: "PENDING_RESEARCHER_REVIEW"`) require researcher verification before any live M2/M3 run.
2. **KG Predicate-Level Differentiation:** In the current offline grounding pipeline, `M3` hydrates ATT&CK technique references (`15` KG opportunity cases) while `M2` and `M3` selectable predicate counts remain identical (`2`–`4` predicates). Measuring KG superiority beyond reference hydration requires KG-derived predicate expansion or query-level M3 prompt evaluation after researcher review.
3. **No Live Authorization Granted:** Zero Ollama/Groq calls have been executed.
