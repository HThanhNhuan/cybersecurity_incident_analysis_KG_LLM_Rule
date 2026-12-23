# AW09-WP02A.4-B2 — Human-Only Continuation Handoff

> **IMPORTANT:** This document is for **human operator execution only** after separate reviewer live authorization. Do **not** run automatic loops, quota polling, or automatic dispatches after waiting.

## 1. Verify All Locked Files in `LOCKED_CONTINUATION_FILE_SHA256_MANIFEST.json`

Verify every file listed in `LOCKED_CONTINUATION_FILE_SHA256_MANIFEST.json` plus the original staging DB before any action:

```powershell
Set-Location C:\CT502H\thesis-cti
.\.venv\Scripts\python.exe -c "
import hashlib, json
from pathlib import Path
man = json.loads(Path('docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation/LOCKED_CONTINUATION_FILE_SHA256_MANIFEST.json').read_text(encoding='utf-8'))
bad = []
for f in man['files']:
    p = Path(f['relative_path'])
    actual = hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else 'MISSING'
    ok = (actual == f['sha256'])
    print(('OK  ' if ok else 'FAIL'), f['relative_path'], actual[:16])
    if not ok: bad.append(f['relative_path'])
db = Path(r'C:\Users\Legion\AppData\Local\Temp\wp02a4_b2_mc_pilot_5e74229d_4w6mhzs8\pilot_staging.db')
db_sha = hashlib.sha256(db.read_bytes()).hexdigest() if db.exists() else 'MISSING'
db_ok = (db_sha == 'b33aaac80b330f2977f8a2593eea6ff0be61627ac22cd38f27e0b4f5b5d5cbb6')
print(('OK  ' if db_ok else 'FAIL'), str(db), db_sha[:16])
assert not bad and db_ok, f'Integrity mismatch: {bad}'
"
```

## 2. One-Time Ledger Initialization (And Missing-Ledger Warning)

Run `--init-ledger` **exactly once** before the first continuation execution:

```powershell
.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation/run_quota_aware_continuation.py --init-ledger
```

> **CRITICAL WARNING:** **NEVER** reinitialize or recreate a missing `continuation_budget_ledger.json` after campaign initialization. If the ledger disappears while `continuation_budget_ledger.campaign_marker.json` or `continuation_runs/` exists, `--init-ledger` will fail closed (`CAMPAIGN_ALREADY_INITIALIZED_LEDGER_MISSING`); stop immediately and request manual reviewer recovery.

## 3. Offline Preflight & Status Inspection (Zero Dispatches, Zero Keys)

```powershell
.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation/run_quota_aware_continuation.py --preflight-only
.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation/run_quota_aware_continuation.py --status
```

## 4. Human-Only Single-Case Live Execution (`P02`..`P06` One at a Time)

Wait manually for a sufficient cooldown (**>= 60 seconds** between slots) so the Groq `8000` TPM window has reset before starting a single slot. Never echo or persist `$env:GROQ_API_KEY`.

```powershell
$slot = "P02"  # Choose one unexecuted slot from P02..P06 after manual cooldown
$secureKey = Read-Host "Enter GROQ_API_KEY" -AsSecureString
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureKey)
try {
    $env:GROQ_API_KEY = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    $env:SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM = "YES_EXECUTE_MULTI_CATEGORY_PILOT"
    $env:SIGMAGEN_QUOTA_READY_CONFIRM = "YES_QUOTA_AVAILABLE"

    .\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation/run_quota_aware_continuation.py --execute-live --case-slot $slot
    Write-Host "Runner exit code: $LASTEXITCODE"
}
finally {
    Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
    Remove-Item Env:SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM -ErrorAction SilentlyContinue
    Remove-Item Env:SIGMAGEN_QUOTA_READY_CONFIRM -ErrorAction SilentlyContinue
    if ($bstr -ne [IntPtr]::Zero) {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}
```

When prompted interactively:
1. Type `QUOTA_READY` to confirm the Groq `8000` TPM quota window is available.
2. Type `EXECUTE_<SLOT>` (e.g., `EXECUTE_P02`) to authorize that single slot.

## 5. Stop Instructions by Exit Code / Outcome

- **Exit code `0` (`COMPLETED_RULE_READY`):** Inspect concise result below, verify `post_execution_integrity.ok == true`, and wait manually >=60s before deciding whether to run the next slot.
- **Exit code `1` (Case-level JSON/semantic/compiler/timeout failure):** Do **not** rerun the consumed slot; record the outcome for reviewer inspection.
- **Exit code `2` (`HTTP_429_QUOTA_EXHAUSTED`):** **STOP.** Do **not** retry or run another slot until the quota window has recovered and you manually confirm readiness.
- **Exit code `3` (`PROVIDER_AUTH_REJECTION` / `PROVIDER_CONFIGURATION_REJECTION`):** **STOP IMMEDIATELY.** The campaign ledger is automatically halted (`campaign_halted = true`); do not run any further slots until a separate reviewer decision.
- **Exit code `4` (Integrity / budget / ledger / authorization violation):** **STOP IMMEDIATELY.** Inspect the error and contact the reviewer; never delete or reinitialize the ledger or marker.

## 6. Concise Result Extraction (Staging DB, Fingerprints, Provenance & Post-Execution Integrity)

```powershell
.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation/run_quota_aware_continuation.py --status

$latest = Get-ChildItem "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation/continuation_runs" -Recurse -Filter "CONTINUATION_*_RESULT.json" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
.\.venv\Scripts\python.exe -c "import json, sys; d=json.load(open(sys.argv[1], encoding='utf-8')); keys=['selected_slot','execution_mode','http_status','provider_request_id','transport_provenance','actual_external_execution_verified','requested_model','runtime_model','expected_request_fingerprint_sha256','observed_request_fingerprint_sha256','persisted_request_fingerprint_sha256','staging_db_path','output_file','persisted_generation_status','persisted_current_stage','final_spec_status','sigma_compilation_status','sigma_conformance_status','rule_id','rule_artifact_sha256','actual_external_dispatches','responses_received','outcome_classification','post_execution_integrity']; print(json.dumps({k: d.get(k) for k in keys}, indent=2))" $latest.FullName
```
