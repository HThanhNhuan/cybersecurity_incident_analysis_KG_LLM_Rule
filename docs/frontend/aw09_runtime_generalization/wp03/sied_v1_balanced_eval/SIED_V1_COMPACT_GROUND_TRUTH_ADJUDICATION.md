# SIED V1 Compact Ground-Truth Adjudication Package

**Status:** `PENDING_RESEARCHER_REVIEW` (Zero auto-approved labels)  
**Purpose:** Concise researcher adjudication of priority public held-out positives (`PUB02_EVAL_01`, `PUB05_EVAL_01`, `PUB08_EVAL_01`) and all `9` public benign events, clarifying detection objective scope vs potential ambiguity.

---

## 1. Priority Public Held-Out Positive Variants (`3` Events)

### `PUB02_EVAL_01` (`pub_02_otrf_netsh_firewall`)
- **Case Detection Objective:** Detect `netsh.exe` modifying Windows Defender Firewall rules for port `450` (generation seed `PUB02_GEN_01`: `netsh advfirewall firewall add rule name="atomic testing" action=allow dir=in protocol=TCP localport=450`).
- **Source Excerpt:** `Image = C:\Windows\System32\netsh.exe` | `CommandLine = netsh  advfirewall firewall delete rule name="atomic testing" protocol=TCP localport=450 `
- **Proposed Label:** `ATTACK` (`UNSEEN_POSITIVE_VARIANT`)
- **Justification & Scope Note:** Second `netsh.exe` firewall rule modification from the same OTRF scenario (`cmd_netsh_fw_mod_open_ports.zip`). **Scope caveat:** `delete rule` is cleanup of the atomic test rule rather than opening a port; if the researcher narrows the detection objective strictly to *inbound port opening (`add rule`)*, this event should be adjudicated `BENIGN` or `UNKNOWN` instead of `ATTACK`.
- **Decision:** `PENDING`

### `PUB05_EVAL_01` (`pub_05_splunk_schtasks`)
- **Case Detection Objective:** Detect `schtasks.exe /Create` configuring scheduled task persistence (generation seed `PUB05_GEN_01`: `"C:\Windows\System32\schtasks.exe" /Create /F /TN "Disk Diag" /TR "explorer.exe C:\Users\Public\Weber0.js" /SC Minute /MO 6`).
- **Source Excerpt:** `Image = C:\Windows\System32\schtasks.exe` | `CommandLine = "C:\Windows\System32\schtasks.exe"  /Create /F /TN "SoundIentifier" /TR "wmic process call create "C:\Users\Public\Disk1...`
- **Proposed Label:** `ATTACK` (`UNSEEN_POSITIVE_VARIANT`)
- **Justification & Scope Note:** Within detection objective scope (`schtasks.exe /Create` persistence using a different task name and payload).
- **Decision:** `PENDING`

### `PUB08_EVAL_01` (`pub_08_splunk_rundll32_temp_dll`)
- **Case Detection Objective:** Detect `rundll32.exe` executing a DLL from `AppData\Local\Temp` (generation seed `PUB08_GEN_01`: `rundll32.exe C:\Users\ADMINI~1\AppData\Local\Temp\tmp12345.dll,MessageBoxThread`).
- **Source Excerpt:** `Image = C:\Windows\System32\rundll32.exe` | `CommandLine = rundll32.exe  C:\Users\ADMINI~1\AppData\Local\Temp\tmp12345.dll`
- **Proposed Label:** `ATTACK` (`UNSEEN_POSITIVE_VARIANT`)
- **Justification & Scope Note:** Within detection objective scope (same Temp DLL execution without `,MessageBoxThread` export).
- **Decision:** `PENDING`

---

## 2. All `9` Public Benign Events

| Event UID | Case ID | Source Excerpt (`Image` / Key Field) | Proposed Label | Independent Justification | Ambiguity / Scope Note | Decision |
| --- | --- | --- | --- | --- | --- | --- |
| `PUB01_EVAL_01` | `pub_01_otrf_bitsadmin_download` | `svchost.exe` / `C:\windows\System32\svchost.exe -k netsvcs -p -s BITS` | `BENIGN` | Standard Windows BITS service host process. | Hosts BITS service, not `bitsadmin.exe` CLI transfer. | `PENDING` |
| `PUB02_EVAL_02` | `pub_02_otrf_netsh_firewall` | `svchost.exe` / `C:\windows\system32\svchost.exe -k netsvcs -p -s gpsvc` | `BENIGN` | Standard Windows Group Policy service host. | None. | `PENDING` |
| `PUB05_EVAL_02` | `pub_05_splunk_schtasks` | `splunk-MonitorNoHandle.exe` | `BENIGN` | SplunkUniversalForwarder monitoring helper binary. | Lab telemetry forwarder helper, not general enterprise app. | `PENDING` |
| `PUB05_EVAL_03` | `pub_05_splunk_schtasks` | `splunk-admon.exe` | `BENIGN` | SplunkUniversalForwarder AD monitor helper binary. | Lab telemetry forwarder helper. | `PENDING` |
| `PUB06_EVAL_01` | `pub_06_otrf_registry_run_key` | `svchost.exe` / `HKLM\System\CurrentControlSet\Services\W32Time\Config\LastKnownGoodTime` | `BENIGN` | Routine Windows Time service registry update (non-Run key). | Same `registry_event` logsource; unrelated to `CurrentVersion\Run`. | `PENDING` |
| `PUB06_EVAL_02` | `pub_06_otrf_registry_run_key` | `svchost.exe` / `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\VFUProvider\StartTime` | `BENIGN` | Routine Windows VFUProvider timestamp update (non-Run key). | Same `registry_event` logsource; unrelated to `CurrentVersion\Run`. | `PENDING` |
| `PUB07_EVAL_01` | `pub_07_splunk_encoded_powershell` | `splunk-netmon.exe` | `BENIGN` | SplunkUniversalForwarder network monitor helper. | Lab telemetry forwarder helper. | `PENDING` |
| `PUB07_EVAL_02` | `pub_07_splunk_encoded_powershell` | `splunk-powershell.exe` | `BENIGN` | SplunkUniversalForwarder PowerShell input helper (no `-enc` flag). | Contains `powershell` in filename; tests against overly broad filename rules. | `PENDING` |
| `PUB07_EVAL_03` | `pub_07_splunk_encoded_powershell` | `splunk-regmon.exe` | `BENIGN` | SplunkUniversalForwarder registry monitor helper. | Lab telemetry forwarder helper. | `PENDING` |

*(All remaining `15` `UNKNOWN` cross-logsource/boundary events and `30` synthetic events remain `PENDING_RESEARCHER_REVIEW` in `SIED_V1_GROUND_TRUTH_REVIEW_TEMPLATE.csv`.)*
