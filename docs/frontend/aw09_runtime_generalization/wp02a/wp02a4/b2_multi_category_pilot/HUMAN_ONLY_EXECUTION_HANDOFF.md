# AW09-WP02A.4-B2 — Human-Only Execution Handoff (Multi-Category Pilot)

> [!CAUTION]
> Live execution is **NOT AUTHORIZED** until explicit reviewer approval is granted. Do NOT execute the live command until authorized.

## 1. Offline Preflight (Safe, Zero External Calls, No API Key)

```powershell
cd C:\CT502H\thesis-cti
.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/run_multi_category_pilot.py --preflight-only
```

Outputs:
- `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/OFFLINE_PREFLIGHT_RESULT.json`
- `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/CASE_GROUNDING_PREFLIGHT.json`
- `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/REQUEST_FINGERPRINT_MANIFEST.json`

## 2. Eventual Human-Only Manual Live Execution (After Reviewer Approval Only)

### Step A — Secure Process-Scoped Credential Injection (No `.env` Write)

```powershell
cd C:\CT502H\thesis-cti
$sec = Read-Host "Enter GROQ_API_KEY (process-scoped)" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
$env:GROQ_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
$env:SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM = "YES_EXECUTE_MULTI_CATEGORY_PILOT"
```

### Step B — Execute Live Pilot (Interactive Confirmation Required)

```powershell
.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/run_multi_category_pilot.py --execute-live
```

When prompted: type `EXECUTE_6_CASE_PILOT` and press Enter.

- **Safe Interruption**: Press `Ctrl+C` at any time; staging DB writes are isolated to a temporary directory (`wp02a4_b2_mc_pilot_*`) and never touch historical/production DBs.
- **Output Path**: `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/LIVE_MULTI_CATEGORY_PILOT_RESULT.json`

### Step C — Mandatory Credential Cleanup

```powershell
Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
Remove-Item Env:SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM -ErrorAction SilentlyContinue
```
