# AW09-WP02A.4-B2 — Pilot Execution, Budget & Stop-Condition Contract

## 1. Locked Configuration (Process-Scoped Overrides; `.env` Untouched)

```powershell
$env:LLM_PROVIDER="groq"
$env:LLM_EXECUTION_POLICY="external_strict"
$env:GROQ_LIVE_ENABLED="true"
$env:GROQ_MODEL="openai/gpt-oss-20b"
$env:GROQ_BASE_URL="https://api.groq.com/openai/v1"
$env:GROQ_STRUCTURED_OUTPUT_MODE="json_object"
$env:GROQ_STRUCTURED_OUTPUT_STRICT="false"
$env:GROQ_TIMEOUT_SECONDS="45"
$env:GEMINI_LIVE_ENABLED="false"
$env:OPENAI_LIVE_ENABLED="false"
$env:CONTROLLED_LLM_ENABLED="false"
```

- **Sampling Policy:** `provider_default_sampling` (`temperature` unset).
- **Output-Token Limit:** `max_output_tokens=None` (Groq default ceiling).
- **Real Credential Injection:** Supply `$env:GROQ_API_KEY` only in the authorized live execution shell (never saved in repo files or artifacts).

## 2. Exact Windows PowerShell Execution Commands

- **Sanitized Preflight Check (0 external calls):**
  ```powershell
  .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight/run_wp02a4_b2_pilot.py --preflight-only --staging-dir "C:\Temp\wp02a4_b2_pilot" --out "C:\Temp\wp02a4_b2_pilot\sanitized_preflight_result.json"
  ```
- **Authorized Live Pilot Execution (Only After Explicit Reviewer Authorization):**
  ```powershell
  # Set $env:GROQ_API_KEY in the active shell first
  .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight/run_wp02a4_b2_pilot.py --execute-live --staging-dir "C:\Temp\wp02a4_b2_pilot" --out "C:\Temp\wp02a4_b2_pilot\pilot_result.json"
  ```

## 3. Expected Evidence Paths

- Staging SQLite DB: `C:\Temp\wp02a4_b2_pilot\pilot_app.db`
- Experiment outputs: `C:\Temp\wp02a4_b2_pilot\outputs`
- Execution summary: `C:\Temp\wp02a4_b2_pilot\pilot_result.json`

## 4. Dispatch Budget & Stop Conditions

- **Budget:** Single controlled process, `<= 6` primary, `<= 2` repair, `<= 2` retry, `<= 10` total (`P06` Gemini excluded; `N01` negative control expected `0` external dispatches).
- **Automatic Stop Conditions:** Missing/invalid credentials, 401/403/404 auth/permission/model failure, quota exhaustion, unsupported structured-output mode, `model_mismatch`, unverified transport/response provenance, budget exhaustion (`>= 10`), protected artifact modification (`882/882`), unexpected network destination, or secret-scan match.
