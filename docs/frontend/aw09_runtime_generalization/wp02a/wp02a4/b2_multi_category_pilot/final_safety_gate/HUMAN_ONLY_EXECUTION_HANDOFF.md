# AW09-WP02A.4-B2 — Human-Only Execution Handoff (Final Safety Gate)

> [!CAUTION]
> Live execution is **NOT AUTHORIZED** until explicit reviewer approval is granted.
> Pilot-specific configuration (`max_retries=0` passed explicitly by `run_multi_category_pilot.py`) is distinct from ordinary `LLMRuntimeFactory` behavior (where `GroqProvider` defaults `max_retries=1` and no `GROQ_MAX_RETRIES` env var is wired).

## 1. Verify Reviewed File Hashes

```powershell
cd C:\CT502H\thesis-cti
Get-FileHash -Algorithm SHA256 `
  docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/run_multi_category_pilot.py, `
  docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/CURRENT_RUNTIME_CONFIGURATION.json, `
  docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/PILOT_CASE_MANIFEST.json, `
  docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/REQUEST_FINGERPRINT_MANIFEST.json, `
  tests/unit/test_wp02a4_b2_multi_category_pilot.py | Format-Table -AutoSize
```

Compare against `final_safety_gate/LOCKED_FILE_SHA256_MANIFEST.json`.

## 2. Run Offline Verification Without Credentials

```powershell
.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/run_multi_category_pilot.py --preflight-only
```

## 3. Inspect Preflight Result

```powershell
Get-Content docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/OFFLINE_PREFLIGHT_RESULT.json
```

Verify `configured_readiness: true`, `verified_external_execution: false`, `fingerprints_verified_count: 6`, `global_budget_reservations: 0`, and `global_budget_dispatches: 0`.

## 4–6. Eventual Manual Live Execution with `try / finally` Credential Cleanup (After Reviewer Approval Only)

```powershell
$sec = Read-Host "Enter GROQ_API_KEY (process-scoped)" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    $env:GROQ_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    $env:SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM = "YES_EXECUTE_MULTI_CATEGORY_PILOT"

    .\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/run_multi_category_pilot.py --execute-live
}
finally {
    Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
    Remove-Item Env:SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM -ErrorAction SilentlyContinue
}
```

When prompted interactively, type `EXECUTE_6_CASE_PILOT` and press Enter. Press `Ctrl+C` to safely interrupt; partial evidence is preserved in `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/live_runs/run_<timestamp>_<id>/LIVE_MULTI_CATEGORY_PILOT_RESULT.json`.
