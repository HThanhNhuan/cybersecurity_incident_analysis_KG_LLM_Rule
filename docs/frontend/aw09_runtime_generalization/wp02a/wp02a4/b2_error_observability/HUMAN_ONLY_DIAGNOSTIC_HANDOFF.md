# Human-Only Single-Dispatch Diagnostic Handoff (NOT AUTHORIZED YET)

**Current Status:** `LIVE_EXECUTION_AUTHORIZATION_NOT_GRANTED`. Do **not** execute until explicit reviewer authorization is granted.

## 1. Proposed Dedicated Diagnostic Runner Design (For Reviewer Approval)

Rather than modifying `run_wp02a4_b2_pilot_r2.py`, a separate single-dispatch diagnostic script (to be approved before creation/use) would:
1. Snapshot `data/app.db` into a fresh unique staging directory (`$env:TEMP\wp02a4_b2_diag_stage\run_<UTC>_<hex>\`).
2. Enforce `SharedPilotBudgetGuard(max_dispatches=1, max_primary=1, max_repair=0, max_retry=0)` and `active_isolation_guards(allow_groq_https=True, allowed_sqlite_db=staging_db)`.
3. Execute **only** `P01` (`TICKET-LIVE-E2E-005`, `09fa08ae-f267-47fe-a9b5-ecf5e6c1e3cc`, `raw_hash`: `990a16bb73a505606a030ca08edfaa95c6d162bc41ad8cc379aed8a454bee23c`) with the exact locked configuration (`groq`, `openai/gpt-oss-20b`, `external_strict`, `json_object`, `strict=false`, `timeout=45s`, `0` repair, `0` retry).
4. Record `provider_error_type`, `provider_error_code`, `provider_error_param`, `diagnostic_availability_status`, `provider_request_id`, and sanitized `sanitized_error_message` to a new result file (`diag_p01_result.json`), never touching `live_pilot_result_r2.json`.

## 2. Human-Only Execution Template (After Reviewer Authorization)

- **Exact Working Directory:** `C:\CT502H\thesis-cti`
- **Command (with explicit confirmation & secure key clearing):**
  ```powershell
  Set-Location C:\CT502H\thesis-cti
  $confirm = Read-Host "Type EXECUTE_SINGLE_P01_DIAGNOSTIC after explicit reviewer authorization"
  if ($confirm -ne "EXECUTE_SINGLE_P01_DIAGNOSTIC") { throw "Diagnostic aborted by operator." }
  $sec = Read-Host "Enter GROQ_API_KEY" -AsSecureString
  $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
  try {
      $env:GROQ_API_KEY = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
      .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_error_observability/run_p01_single_diagnostic.py `
          --execute-live `
          --confirm-human-live-authorization `
          --staging-root "$env:TEMP\wp02a4_b2_diag_stage" `
          --out docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_error_observability/diag_p01_result.json
  }
  finally {
      [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
      Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
  }
  ```
