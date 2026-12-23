# AW09-WP02A.4-B2 — Human-Only Live Execution Handoff (`groq_strict_schema_v1`, R1)

**Current Authorization:** `ADDITIONAL_LIVE_EXECUTION_NOT_AUTHORIZED`  
**Stop Gate:** `AW09_WP02A4_B2_STRICT_SCHEMA_V1_R1_READY_FOR_REVIEW`

> [!IMPORTANT]
> Do **not** execute `--execute-live` until the reviewer explicitly grants single-dispatch live authorization. All actual external LLM executions must be performed manually by the human operator through the VS Code PowerShell terminal.

---

## 1. Locked Configuration (`strict_schema_manifest.json`)
- **Configuration Version:** `groq_strict_schema_v1`
- **Provider / Model:** `groq` / `openai/gpt-oss-20b`
- **Execution Policy:** `external_strict`
- **Structured Output Mode:** `json_schema` (`strict: true`)
- **Timeout:** `45` seconds
- **Budget Contract:** `max_primary=1`, `max_repair=0`, `max_retry=0`, `max_total=1`
- **Target Ticket:** `TICKET-LIVE-E2E-005` (`09fa08ae-f267-47fe-a9b5-ecf5e6c1e3cc`, `raw_hash=990a16bb73a505606a030ca08edfaa95c6d162bc41ad8cc379aed8a454bee23c`)
- **Expected Canonical Request Fingerprint:** `d5bfa0910c44fc556cc4b01d9f313fda8947fae8858ad3b88de117c8315a37fb`

---

## 2. Offline Preflight Command (Safe, Zero External Calls)
```powershell
$PreflightRoot = Join-Path $env:TEMP "wp02a4_b2_strict_v1_preflight"
.\.venv\Scripts\python.exe docs\frontend\aw09_runtime_generalization\wp02a\wp02a4\b2_strict_schema_v1\run_p01_strict_schema.py --preflight-only --staging-root $PreflightRoot
```

---

## 3. Future Human-Only Single-Dispatch Command (Requires Explicit Reviewer Authorization)
Uses process-scoped credential injection, explicit temporary staging root, and `try/finally` cleanup:
```powershell
$StagingRoot = Join-Path $env:TEMP "wp02a4_b2_strict_v1_live_stage"
$env:GROQ_API_KEY = "<USER_SUPPLIED_GROQ_API_KEY>"
try {
    .\.venv\Scripts\python.exe docs\frontend\aw09_runtime_generalization\wp02a\wp02a4\b2_strict_schema_v1\run_p01_strict_schema.py `
        --execute-live `
        --confirm-human-live-authorization `
        --staging-root $StagingRoot
}
finally {
    Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
}
```
When prompted on the interactive terminal, enter the exact confirmation phrase: `EXECUTE_SINGLE_P01_STRICT_SCHEMA_V1`.

---

## 4. Built-In Fail-Closed Safety Controls
- Rejects execution without `--execute-live` and `--confirm-human-live-authorization`.
- Requires interactive TTY + exact phrase `EXECUTE_SINGLE_P01_STRICT_SCHEMA_V1` (rejects non-TTY, wrong phrase, EOF, Ctrl+C).
- Pre-dispatch canonical fingerprint gate blocks SDK/transport dispatch and budget reservation on any missing, invalid, or mismatched fingerprint against `d5bfa0910c44fc556cc4b01d9f313fda8947fae8858ad3b88de117c8315a37fb`.
- Isolated unique staging directory & SQLite database under explicit `$StagingRoot`; uses exclusive `"x"` file creation so existing output paths fail closed.
- `evidence_scope = "INTEGRATION_DIAGNOSTIC_ONLY"` and `scientific_cohort_eligible = false` (even if a future authorized live request succeeds).
- No webhook, no fallback, no retries (`max_retries=0`), no repair (`enable_single_turn_llm_repair=False`), max `1` dispatch.
