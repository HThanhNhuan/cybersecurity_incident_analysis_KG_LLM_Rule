# Core Behavioral Alignment Researcher Acceptance Dossier

> All classifications remain **`PENDING_RESEARCHER_REVIEW`**. `Additional LLM inference = 0`.

## 1. Primary `M3` Evaluation Summary (15 Positive Security Tickets)
From [M3_15_TICKET_BEHAVIORAL_ALIGNMENT.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/core_behavioral_alignment/M3_15_TICKET_BEHAVIORAL_ALIGNMENT.csv):
- **Valid Rule Generation Coverage:** **`13 / 15`** (`2` `NO_RULE_AVAILABLE`: `pub_04_otrf_psh_httplistener`, `syn_06_dns_dga_beacon`).
- **`CORE_BEHAVIOR_ALIGNED`:** **`6 / 13`** compiled (`6 / 15 = 40.0%` of positive tickets):
  - `pub_01_otrf_bitsadmin_download`: `\bitsadmin.exe AND 'transfer'` (LOLBin transfer action covered; remote URL/Temp omitted -> `PARTIAL` / `OVERLY_BROAD`).
  - `pub_05_splunk_schtasks`: `\schtasks.exe AND '/create'` (task creation covered; persistence intent unobservable in CLI -> `PARTIAL` / `OVERLY_BROAD`).
  - `pub_06_otrf_registry_run_key`: `registry_event: \powershell.exe AND '\currentversion\run'` (Run-key persistence covered; `\Updater` omitted -> `PARTIAL` / `OVERLY_BROAD`).
  - `pub_07_splunk_encoded_powershell`: `\powershell.exe AND '-enc' AND '-exec' AND 'exec bypass'` (`FULL` / `APPROPRIATE`).
  - `syn_01_certutil_decode`: `\certutil.exe AND '-decode'` (`FULL` / `APPROPRIATE`).
  - `syn_05_wmic_shadowcopy_delete`: `\wmic.exe AND 'shadowcopy delete'` (`FULL` / `APPROPRIATE`).
- **`PARTIALLY_CORE_ALIGNED`:** **`7 / 13`** compiled (`7 / 15 = 46.7%` of positive tickets):
  - `pub_02` (omits modification verb `add`/`allow` and port `450`), `pub_03` (omits `/vss` and `SAM` target), `pub_08` (omits `AppData\Local\Temp` directory), `syn_02` (omits remote `http://`/`https://` URL -> `MIXED_SCOPE`), `syn_03` (replaces `scrobj.dll` + `/i:http` with generic `.dll`), `syn_04` (omits `procdump64.exe`), `syn_07` (omits `wscript.exe` observation branch).
- **`CORE_BEHAVIOR_MISMATCH`:** `0`.

## 2. Five-Configuration Comparison ([FIVE_CONFIGURATION_CORE_BEHAVIOR_COMPARISON.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/core_behavioral_alignment/FIVE_CONFIGURATION_CORE_BEHAVIOR_COMPARISON.csv))
| Config | Compiled (`/15`) | `CORE_BEHAVIOR_ALIGNED` (of compiled / of 15) | `PARTIALLY_CORE_ALIGNED` | `FULL` Semantic Completeness | Scope (`APP` / `BROAD` / `NARROW` / `MIXED`) | E2E Attack Recall |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| `D-A` | 12 / 15 | 6 / 12 (`50.0%`) / **6 / 15 (`40.0%`)** | 6 | 3 / 15 | `3 / 7 / 1 / 1` | `11/17` (`64.71%`) |
| `D-G` | 12 / 15 | 6 / 12 (`50.0%`) / **6 / 15 (`40.0%`)** | 6 | 3 / 15 | `3 / 7 / 1 / 1` | `11/17` (`64.71%`) |
| `M2_A` | 10 / 15 | 6 / 10 (`60.0%`) / **6 / 15 (`40.0%`)** | 4 | 3 / 15 | `3 / 5 / 2 / 0` | `9/17` (`52.94%`) |
| `M3` | **13 / 15** | 6 / 13 (`46.15%`) / **6 / 15 (`40.0%`)** | 7 | 3 / 15 | `3 / 7 / 2 / 1` | `11/17` (`64.71%`) |
| `M2_B` | 10 / 15 | 5 / 10 (`50.0%`) / **5 / 15 (`33.33%`)** | 5 | 2 / 15 | `2 / 6 / 1 / 1` | `7/17` (`41.18%`) |

## 3. Information-Loss Attribution ([BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/core_behavioral_alignment/BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv))
Across `50` missing-qualifier × config pairs: `23` were lost at `DETERMINISTIC_REQUIREMENT_EXTRACTION_AND_CANDIDATE_CONSTRUCTION`, `12` at `DETERMINISTIC_REQUIREMENT_EXTRACTION` (candidates existed in `GselV2` but were not extracted), `5` at `CANDIDATE_CONSTRUCTION`, `7` `NOT_COMPILED_REJECTED_OR_ABSTAINED`, and `3` `NOT_LOST`. Thus, `M3`'s higher compilation rate (`13/15` vs `12/15` deterministic) did not raise `CORE_BEHAVIOR_ALIGNED` (`6/15` across `D-A`, `D-G`, `M2_A`, and `M3`) because upstream extraction and candidate construction omitted key behavioral qualifiers.
