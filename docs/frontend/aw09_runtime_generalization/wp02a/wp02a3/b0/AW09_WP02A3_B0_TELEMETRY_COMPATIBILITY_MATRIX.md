# AW09-WP02A.3-B0 — End-to-End Telemetry Capability Matrix

**Companion Data:** [wp02a3_b0_capability_matrix.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/wp02a3_b0_capability_matrix.json)  
**Verified Toolchain Versions:** `pySigma 1.5.1`, `pySigma-backend-splunk 2.1.0`, `jsonschema 4.26.0`, `PyYAML 6.0.3`

---

## 1. Six-Category Pipeline Support Matrix

| Stage / Module | `process_creation` | `network_connection` | `file_event` | `registry_event` | `dns_query` | `process_access` |
|---|---|---|---|---|---|---|
| **ST-1 Extractor / Normalizer** | **Partial Defect**: `.exe`/script names extracted as `domain` & rejected as structural filenames | **Partial**: IPv4/port/URL work; domains collide with non-listed file extensions | **Defective**: `.dll` rejected; `.hta`/`.lnk` accepted as `domain`; bare paths untyped | **Missing**: zero extraction for `HKLM\...\Run` keys | **Collision**: domains trigger `network_connection` instead of `dns_query` | **Missing / Collision**: `lsass.exe` rejected as `domain`; `GrantedAccess`/`SourceImage`/`TargetImage` unextracted |
| **ST-2 Ticket Enrichment** | **Supported** (`RuntimeEvidenceIndex` filters BGT) | **Supported** | **Limited** (no file-path observable seeding) | **Limited** (no registry key seeding) | **Supported for domain** | **Limited** |
| **Stage 4 Hybrid Retrieval** | **Leaks BGT** (`5/10` on `linux_060` query, `7/10` on `T1059` query) | **Leaks BGT** if CTI-REALM scenario matches | **Leaks BGT** (`74` BGT telemetry records unexcluded) | **Leaks BGT** | **Leaks BGT** | **Leaks BGT** |
| **Stage 5–7 KG / Fusion / Context** | **Enforced** (Stage 6 excludes BGT in `excluded_candidates`; Stage 7 filters BGT) | **Enforced** (Stage 6/7); Stage 4 wasted `top_k` slots | **Enforced** (Stage 6/7) | **Enforced** (Stage 6/7) | **Enforced** (Stage 6/7) | **Enforced** (Stage 6/7) |
| **Stage 7 `GroundingContractAdapter`** | **Supported** (`Image`, `CommandLine`); drops secondary network | **Shadowed** (`DestinationIp`, `DestinationPort` via `elif`) | **Missing** (empty schema or misrouted to `network_connection`) | **Missing** (`[]` -> `APPLICATION_INTEGRATION_BLOCKER`) | **Missing** (routed to `network_connection`) | **Missing** (`[]` -> `APPLICATION_INTEGRATION_BLOCKER`) |
| **`PromptBuilder`** | **Buggy `service` hint**: instructs `"service": "<sysmon \| powershell \| ...>"` | **Same `service` bug** | **Same `service` bug** | **Same `service` bug** | **Same `service` bug** | **Same `service` bug** |
| **Validator `C1–C10`** | **Supported** (`C10` allows `CommandLine`, `Image`, `ParentImage`, `ProcessName`); `C8` blocks prompt-induced `service` & ungrounded `dataset` | **Partial** (`C10` checks `DestinationIp`, `SourceIp`, `DestinationHostname`, `DestinationPort` only) | **Blocked upstream** (adapter gives no schema; `C10` generic token fallback only) | **Blocked upstream** | **Blocked upstream** | **Blocked upstream** (`GrantedAccess` has no type check) |
| **`DeterministicSigmaCompiler`** | **Supported** except `EXISTS` rejected as `UNSUPPORTED_OPERATOR` | **Supported** except `EXISTS` | **Supported syntax** (once spec verified) | **Supported syntax** | **Supported syntax** | **Supported syntax** |
| **`ExternalSigmaValidator` (pySigma)** | **PASS** (Windows & Linux) | **PASS** | **PASS** | **PASS** | **PASS** | **PASS** |
| **`SplunkBackendAdapter` (`none` / `sysmon` / `splunk_windows`)** | **PASS** (`sysmon` adds `EventID=1`) | **PASS** (`sysmon` adds `EventID=3`) | **PASS** (`sysmon` adds `EventID=11`) | **PASS** (`sysmon` adds `EventID IN (12,13,14)`) | **PASS** (`sysmon` adds `EventID=22`) | **PASS** (`sysmon` adds `EventID=10`) |
| **`SplunkBackendAdapter` (`splunk_cim`)** | **PASS** (`Processes.*`) | **UNSUPPORTED** (pySigma CIM raises unsupported error) | **PASS** (`Filesystem.*`) | **PASS** (`Registry.*`) | **UNSUPPORTED** (pySigma CIM raises unsupported error) | **UNSUPPORTED** (pySigma CIM raises unsupported error) |
| **Replay / MDE Normalization** | **Supported** (`DeviceProcessEvents` via `app44d_mde_mapping.py`) | **Controlled Fixture Only** (`controlled_events.jsonl` `EventID=3`) | **Missing** (`DeviceFileEvents` 83,318 rows on disk, yet replay defaults to `deviceprocessevents.jsonl`) | **Missing** (no normalizer & no MDE table on disk) | **Missing** (no normalizer & no MDE table on disk) | **Case-04 Pre-Normalized Only** (`benchmark_v2/labeled_events.jsonl` 12 rows; runtime replay broken) |
| **Evaluation (`EvaluationWorkflowService`)** | **Frozen cases only** (`case_01`, `case_02`); custom rules return `GROUND_TRUTH_UNAVAILABLE` | **Frozen `case_03` only** | **Unavailable** (`GROUND_TRUTH_UNAVAILABLE`) | **Unavailable** (`GROUND_TRUTH_UNAVAILABLE`) | **Unavailable** (`GROUND_TRUTH_UNAVAILABLE`) | **`case_04_prospective_eval` harness only** (runtime returns unavailable) |

---

## 2. Empirical `pySigma` & `SplunkBackendAdapter` Probe Output

Direct execution across synthetic Sigma rules confirms that **downstream Sigma validation and SPL compilation are NOT the bottleneck** — upstream ticket extraction, `GroundingContractAdapter`, `PromptBuilder`, and `ReplayWorkflowService` are:

- **`ExternalSigmaValidator` (official SigmaHQ JSON Schema + 31 pySigma validators):**
  - Generic category rules (`process_creation` [Windows/Linux], `file_event`, `registry_event`, `network_connection`, `dns_query`, `process_access`) and `windows/powershell` all return **`PASS`** (`0` errors, `0` warnings).
  - `windows/security` (`EventID: 4688`) emits **`WARNING`** (`SpecificInsteadOfGenericLogsourceIssue: Usage of specific instead of generic log source`).
- **`SplunkBackendAdapter` (`pySigma-backend-splunk 2.1.0`):**
  - Default (`None`), `sysmon`, and `splunk_windows` pipelines return **`PASS`** across all 9 probes (emitting `EventID=1`, `3`, `10`, `11`, `12/13/14`, `22` cleanly under `sysmon`).
  - `splunk_cim` returns **`PASS`** for `process_creation`, `file_event`, `registry_event`, and **`UNSUPPORTED`** (`Rule type not yet supported by the Splunk data model CIM pipeline!`) for `network_connection`, `dns_query`, `process_access`, `security`, and `powershell`.

---

## 3. Telemetry Datasets Verified on Disk

| Dataset Path | Record Count | Key Schema / ActionTypes Observed |
|---|---|---|
| `datasets/inspect_evals/src/inspect_evals/cti_realm/.hf_cache/cti_realm/kusto_data/deviceprocessevents.jsonl` | `75,989` | `ActionType=ProcessCreated`; `FolderPath`, `FileName`, `ProcessCommandLine`, `InitiatingProcess*` |
| `datasets/inspect_evals/src/inspect_evals/cti_realm/.hf_cache/cti_realm/kusto_data/devicefileevents.jsonl` | `83,318` | `ActionType` (`FileCreated`, `FileModified`, `FileRenamed`, `FileDeleted`); `FolderPath`, `FileName`, `PreviousFolderPath`, `PreviousFileName`, `InitiatingProcess*` |
| `datasets/app44d_splunk_parity/controlled_events.jsonl` | `45` | Pre-normalized `CommandLine`, `Image`, `EventID` (`1`, `3`) |
| `outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl` | `12` | Pre-normalized `CommandLine`, `GrantedAccess`, `Image`, `SourceImage`, `TargetImage` across 12 `case_04` scenarios |
| Missing MDE endpoint tables in `cti_realm/kusto_data/` | `0` | No `deviceregistryevents.jsonl`, `devicenetworkevents.jsonl`, `devicednsevents.jsonl`, or Sysmon XML/JSONL files exist on disk (only Azure/M365/Entra cloud audit tables alongside process/file events) |
