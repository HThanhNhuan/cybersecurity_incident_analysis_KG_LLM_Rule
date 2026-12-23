# AW09-WP02A.4-B2 — Human-Only Live Execution Handoff (`groq_strict_schema_v2`)

**Current Authorization:** `ADDITIONAL_LIVE_EXECUTION_NOT_AUTHORIZED`  
**Stop Gate:** `AW09_WP02A4_B2_STRICT_SCHEMA_V2_OFFLINE_READY_FOR_REVIEW`  
**Expected Canonical Request Fingerprint (`SHA-256`):** `48d1e44d7d00719b353f2835834e2fc6d6cfc5e0085e733f7f73f368cf420be2`

## 1. Offline Preflight Command (Safe, Zero External Calls)
```powershell
$PreflightRoot = Join-Path $env:TEMP "wp02a4_b2_strict_v2_preflight"
.\.venv\Scripts\python.exe docs\frontend\aw09_runtime_generalization\wp02a\wp02a4\b2_strict_schema_v2\run_p01_strict_schema_v2.py --preflight-only --staging-root $PreflightRoot
```

## 2. Future Human-Only Single-Dispatch Command (Requires Explicit Reviewer Authorization)
```powershell
$StagingRoot = Join-Path $env:TEMP "wp02a4_b2_strict_v2_live_stage"
$env:GROQ_API_KEY = "<USER_SUPPLIED_GROQ_API_KEY>"
try {
    .\.venv\Scripts\python.exe docs\frontend\aw09_runtime_generalization\wp02a\wp02a4\b2_strict_schema_v2\run_p01_strict_schema_v2.py `
        --execute-live `
        --confirm-human-live-authorization `
        --staging-root $StagingRoot
}
finally {
    Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
}
```
Interactive confirmation phrase: `EXECUTE_SINGLE_P01_STRICT_SCHEMA_V2`.
