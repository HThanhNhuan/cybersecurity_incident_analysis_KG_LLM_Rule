# AW09-WP02A.4-B2-PREFLIGHT-R1 — Effective Config, Isolation & Commands

## 1. Locked Configuration & Residual Limitations

- **Provider / Model:** `LLM_PROVIDER=groq`, `LLM_EXECUTION_POLICY=external_strict`, `GROQ_MODEL=openai/gpt-oss-20b`, `GROQ_BASE_URL=https://api.groq.com/openai/v1`, `GROQ_STRUCTURED_OUTPUT_MODE=json_object`, `GROQ_STRUCTURED_OUTPUT_STRICT=false`, `GROQ_TIMEOUT_SECONDS=45`, `WEBHOOK_ENABLED=false`, `GEMINI_LIVE_ENABLED=false`, `OPENAI_LIVE_ENABLED=false`, `CONTROLLED_LLM_ENABLED=false`.
- **Sampling & Output Limits:** `provider_default_sampling` (`temperature` unset) and `max_output_tokens=None` (Groq default ceiling); reported explicitly as provider defaults, not deterministic settings.
- **Residual Limitations:** Live Groq account quota, model availability, and actual `json_object` compliance remain `NOT_VERIFIED` until authorized live execution. `ResearchRuntimeFactory` readiness in `/capabilities` checks `REPO_ROOT/outputs/kg_v1_runtime` read-only.

## 2. Exact Windows PowerShell Commands

- **Sanitized Preflight Check (0 external calls):**
  ```powershell
  .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r1/run_wp02a4_b2_pilot_r1.py --preflight-only
  ```
- **Authorized Live Pilot Execution (Only After Explicit Reviewer Authorization):**
  ```powershell
  # Set $env:GROQ_API_KEY in the active shell only (never saved in repo)
  .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r1/run_wp02a4_b2_pilot_r1.py --execute-live
  ```

## 3. Evidence Output Paths (Unique Per Run)

- Staging root: `C:\Temp\wp02a4_b2_pilot_runs\run_<YYYYMMDDTHHMMSSZ>_<uuid8>\`
- Staging SQLite snapshot: `...\pilot_app.db`
- Staging outputs: `...\outputs\`
- Execution summary JSON: `...\pilot_execution_result.json`
