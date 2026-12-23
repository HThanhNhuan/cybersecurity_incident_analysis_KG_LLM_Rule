# AW09-WP02A.4-B2-PREFLIGHT-R2 — Pilot Safety & Scientific Contract

## 1. Locked Pilot Configuration & Budget Contract

From `wp02a4_b2_pilot_manifest_r2.json`:

- **Provider / Model:** `groq` / `openai/gpt-oss-20b`
- **Execution Policy:** `external_strict` (`NO_SILENT_CROSS_VENDOR_FALLBACK`)
- **Base URL:** `https://api.groq.com/openai/v1`
- **Structured Output:** `json_object` (`strict=false`), timeout `45s`
- **Budget Contract:** `max_primary=6`, `max_repair=2`, `max_retry=2`, `max_total=10`, `gemini_p06_excluded=true`
- **Authoritative Ticket (`P01` & `P05`):** `TICKET-LIVE-E2E-005` (`09fa08ae-f267-47fe-a9b5-ecf5e6c1e3cc`, `raw_hash`: `990a16bb73a505606a030ca08edfaa95c6d162bc41ad8cc379aed8a454bee23c`)

## 2. Fail-Closed Safety Gates

1. **Offline-by-Default Runner:** `run_pilot_cases(..., allow_live_groq_network=False)` blocks all non-loopback network calls. CLI live execution requires both `--execute-live` and `--confirm-human-live-authorization`.
2. **N01 Zero-Dispatch Gate:** `N01` runs first under `SharedPilotBudgetGuard(max_dispatches=1, max_primary=0, max_repair=0, max_retry=0)`. Any dispatch attempt, unexpected exception, or error code other than `APPLICATION_INTEGRATION_BLOCKER` aborts the pilot before `P01`..`P05`.
3. **Isolation Guards:** Active process-level monkeypatch guards block writes/deletes/renames/copies to protected paths, `sqlite3.connect` to `data/app.db` or any non-staging DB, and `socket.connect`/`connect_ex` outside loopback (or non-443 ports when `allow_groq_https=True`).
4. **Telemetry & Provenance:** `provider_telemetry.py` fails closed on non-boolean `external_execution_verified`, uncorroborated `groq` invocations, proxy/custom-mount/redirect/TLS-disabled flags, and `model_mismatch=True`.

## 3. Human-Only Live Execution Command (VS Code PowerShell)

> **Security Note:** Never echo, log, or paste `GROQ_API_KEY` into plain command arguments or shell history. Use `Read-Host -AsSecureString` in your local VS Code PowerShell terminal, and clear `$env:GROQ_API_KEY` immediately in `finally`.

```powershell
# Run in VS Code PowerShell from C:\CT502H\thesis-cti
$sec = Read-Host "Enter GROQ_API_KEY" -AsSecureString
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    $env:GROQ_API_KEY = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py `
        --execute-live `
        --confirm-human-live-authorization `
        --staging-root "$env:TEMP\wp02a4_b2_live_stage" `
        --out docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/live_pilot_result_r2.json
}
finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
}
```
