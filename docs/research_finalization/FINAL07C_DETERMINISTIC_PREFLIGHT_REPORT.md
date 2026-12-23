# FINAL07C — Deterministic Preflight Report (C1 & C2)

## 1. Group A & B Isolated Pipeline Runs (Dispatch Blocked)

| Ticket ID | Run ID | Status | Abstention Origin / Reason | Observed Count | Platform / Logsource Grounding | Feasibility | Dispatches |
|---|---|---|---|---|---|---|---|
| `TKT-FINAL07C-NEG-01` | `f3ad64ac-7a6a-43e3-bf63-33680a1d8bc2` | `ABSTAINED` | `PREFLIGHT_FEASIBILITY` / `INSUFFICIENT_EVIDENCE` | `0` | `UNKNOWN / UNKNOWN` | `INSUFFICIENT_EVIDENCE` (`False`) | `0` |
| `TKT-FINAL07C-NEG-02` | `bb6af5f1-252a-49a1-b070-9f2ead48c367` | `ABSTAINED` | `PREFLIGHT_FEASIBILITY` / `INSUFFICIENT_EVIDENCE` | `0` | `UNKNOWN / UNKNOWN` | `INSUFFICIENT_EVIDENCE` (`False`) | `0` |
| `TKT-FINAL07C-PRE-01` | `5a4039c7-38d8-4ab4-92bc-f2afbf49b978` | `ABSTAINED` | `PREFLIGHT_FEASIBILITY` / `INSUFFICIENT_EVIDENCE` | `0` | `UNKNOWN / UNKNOWN` | `INSUFFICIENT_EVIDENCE` (`False`) | `0` |

### Note on `PRE-01` Expectation Difference
- In the isolated `GenerationWorkflowService` run (`5a4039c7...`), `stage7_diagnostics.adapter_diagnostics.st1_extracted_count` was `0`, yielding `observed_records_count = 0` (`UNKNOWN / UNKNOWN`) rather than `1` narrative observation (`Image: schtasks.exe`).
- As expected, `PRE-01` abstained deterministically (`INSUFFICIENT_EVIDENCE`, `0` dispatches) without modifying inputs, references, or feasibility rules.

## 2. `POS-01` Deterministic Preflight Gate (Passed Before Dispatch)
- **Ticket**: `TKT-FINAL07C-POS-01` (`raw_hash = 33f52ec64c3deb13da127eb63a3ccd2a0c07132322232d38b8bd6846ff2dc5aa`)
- **Authorized Observation**: `OBS-01` (`STRUCTURED_TELEMETRY`, `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `CommandLine: powershell.exe -WindowStyle Hidden`, `0` narrative observables).
- **Platform / Logsource**: `windows` / `process_creation` (`EXPLICIT` / `EXPLICIT`).
- **Retrieval & Candidates**: `10` `FLAT` references from `HybridRetrievalService` + `GraphService`; `2` canonical candidates (`C01`, `C02`); `REQ_01 (ACTOR)` = `SUPPORTED`, `REQ_02 (ACTION)` = `SUPPORTED`.
- **Feasibility**: `FEASIBLE` (`deterministic_feasible = true`, `complete_c0_feasible = true`).
