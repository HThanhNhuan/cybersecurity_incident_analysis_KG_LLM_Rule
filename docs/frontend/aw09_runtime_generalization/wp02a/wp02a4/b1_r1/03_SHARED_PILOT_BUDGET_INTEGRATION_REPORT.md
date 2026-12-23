# AW09-WP02A.4-B1-R1 — Shared Pilot-Budget Integration Report

## 1. Architecture (`PilotExecutionContext` + `SharedPilotBudgetGuard`)

- **Intra-Process Enforcement:** `SharedPilotBudgetGuard` uses `threading.Lock` (explicitly single-process; cross-process safety is not claimed).
- **Mandatory Caps Enforced at Transport Boundary:**
  - `max_primary = 6` (`SPEC_DRAFT` attempt 1)
  - `max_repair = 2` (`SPEC_REPAIR` attempt 1)
  - `max_retry = 2` (`attempt_number > 1`)
  - `max_dispatches = 10` total
- **Fail-Closed Pilot Mode:** `GroqProvider(..., pilot_mode=True)` without `PilotExecutionContext` / `SharedPilotBudgetGuard` raises `GroqBudgetGuardMissingError` (`PILOT_BUDGET_GUARD_MISSING`) with `0` dispatches.
- **No Reset on Reconstruction:** Reconstructing `GroqProvider` with the same `PilotExecutionContext` preserves `used_dispatches` and `breakdown`.
- **P06 (Gemini) Exclusion:** Because `backend/detection_spec/gemini_provider.py` is outside the B1-R1 allowlist and does not share `SharedPilotBudgetGuard`, **P06 is excluded from the authorized pilot** rather than weakening the total budget.
