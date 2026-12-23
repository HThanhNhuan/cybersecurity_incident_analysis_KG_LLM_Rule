# SIGMAGEN — Proposed Application Evaluation Fixture for Run 003 (`TKT-FINAL04C-SMOKE-003`)

**Status:** `APPLICATION_EVALUATION_DATASET_APPROVAL_REQUIRED`  
**Target Rule:** `dba23720-bc8b-4679-bfb4-e5905f314087` (Sigma UUID `1df7adf8-87f0-54c9-80e0-b89a00013cb6`)  
**Generation Run:** `4b388066-3ed8-4ed0-8f16-5f69cc3bb568` (`task03j_e2_brgdg_v1`)  
**Additional Real LLM Inference:** `0`

---

## 1. Existing Dataset Audit
- `datasets/app44d_splunk_parity/controlled_events.jsonl`: `0` `-WindowStyle` events (covers only the 3 frozen baseline cases).
- `datasets/sigmagen_sied_v1/cases/*/evaluation_events.jsonl`: `0` `-WindowStyle` events (covers the 16 SIED cases).
- `datasets/inspect_evals/.../deviceprocessevents.jsonl`: `66` `windowstyle` occurrences, **unlabeled** (zero row-level ground-truth labels).
- `EvaluationWorkflowService`: Fails closed with `GROUND_TRUTH_UNAVAILABLE` for new custom rules outside `EXACT_LOGICAL_RULE_TO_CASE`.

Because no existing independently labeled dataset covers **Hidden Window PowerShell execution**, an explicit synthetic application evaluation fixture is proposed below for researcher approval prior to execution.

---

## 2. Proposed Synthetic Application Evaluation Fixture (`app_eval_smoke003_hidden_window_v1`)
All labels are defined **independently** from the generated rule's match logic based on the original incident objective (*"powershell.exe executing with Hidden Window behavior"*):

| Event ID | Category / Role | `Image` | `CommandLine` | Independent Expected Label | Rationale |
|---|---|---|---|---|---|
| `EV-01` | Target Behavior | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `powershell.exe -NoProfile -WindowStyle Hidden -Command Get-Process` | `POSITIVE` | Explicit Hidden Window PowerShell execution |
| `EV-02` | Target Behavior (short flag/case) | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `powershell.exe -windowstyle hidden -ExecutionPolicy Bypass` | `POSITIVE` | Case-insensitive Hidden Window execution |
| `EV-03` | Near-Neighbor Non-Target (`Normal`) | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `powershell.exe -WindowStyle Normal -Command Get-Date` | `NEGATIVE` | Uses `-WindowStyle Normal`, NOT Hidden Window (tests broader `-WindowStyle` FP risk) |
| `EV-04` | Near-Neighbor Non-Target (`Minimized`) | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `powershell.exe -WindowStyle Minimized -File C:\scripts\audit.ps1` | `NEGATIVE` | Uses `-WindowStyle Minimized`, NOT Hidden Window (tests broader `-WindowStyle` FP risk) |
| `EV-05` | Near-Neighbor Different Binary | `C:\Windows\System32\cmd.exe` | `cmd.exe /c powershell.exe -WindowStyle Hidden` | `NEGATIVE` | Parent/outer `Image` is `cmd.exe`, not `powershell.exe` |
| `EV-06` | Ordinary Benign PowerShell | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `powershell.exe -NoLogo -Command Write-Host ok` | `NEGATIVE` | Ordinary benign PowerShell without `-WindowStyle` |
| `EV-07` | Ordinary Benign Non-PowerShell | `C:\Windows\System32\svchost.exe` | `svchost.exe -k netsvcs` | `NEGATIVE` | Unrelated Windows service host |
| `EV-08` | Missing-Field Case | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | *(missing `CommandLine`)* | `NEGATIVE` (or `NON_DETERMINATE` if field-missing) | Tests missing `CommandLine` handling without fabricating true negatives |

---

## 3. Expected Behavioral-Scope Diagnostic
Because the existing rule uses `CommandLine|contains: -WindowStyle` (without `Hidden`), executing this fixture is expected to classify `EV-03` (`-WindowStyle Normal`) and `EV-04` (`-WindowStyle Minimized`) as **False Positives** under the independent Hidden Window objective — directly quantifying the semantic scope gap without modifying the rule.
