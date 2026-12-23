# Human-Only Single-Dispatch Diagnostic Execution Handoff

**Live Execution Authorization:** `NOT_GRANTED`. Run **only** after explicit reviewer authorization.

## 1. Repository & Python Environment Verification
```powershell
Set-Location C:\CT502H\thesis-cti
.venv\Scripts\python.exe --version
git status --short
```

## 2. Source Fingerprint Verification
```powershell
.venv\Scripts\python.exe -c "import hashlib; from pathlib import Path; expected={'docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_single_dispatch_diagnostic/run_p01_single_diagnostic.py':'fa9a6e617fc684e2c765924a1a0a27a0b4d89a3726deb71bf06c1f093deb687e','docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_single_dispatch_diagnostic/diag_p01_manifest.json':'f38afca91df60808ec7606523cc09b55e3387254e6dcac511b9bae71cd7a8215','backend/detection_spec/groq_provider.py':'25e45889450f70bf1518b5547c956f869841f0e68959e1360d6a967446e9d23a','backend/detection_spec/provider_telemetry.py':'73bbdf51023f3f6c5e3d0048c05c897392e2346bad308e89470e1eb5fd8a64c6'}; [print(p, hashlib.sha256(Path(p).read_bytes()).hexdigest()==h) for p,h in expected.items()]"
```

## 3. Offline Preflight (Non-Interactive, Zero External Calls, Unique Staging Output)
```powershell
.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_single_dispatch_diagnostic/run_p01_single_diagnostic.py `
    --preflight-only `
    --staging-root "$env:TEMP\wp02a4_b2_diag_preflight"
```

## 4–7. Secure Key Entry, Single-Dispatch Execution (Interactive Runner Prompt) & Cleanup
> Note: `run_p01_single_diagnostic.py` itself prompts interactively for `EXECUTE_SINGLE_P01_DIAGNOSTIC` in the terminal and writes the immutable result to `$env:TEMP\wp02a4_b2_diag_stage\run_<UTC>_<hex>\diag_p01_result.json` (`result_path` is printed in the sanitized JSON output).

```powershell
Set-Location C:\CT502H\thesis-cti
$sec = Read-Host "Enter GROQ_API_KEY" -AsSecureString
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    $env:GROQ_API_KEY = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_single_dispatch_diagnostic/run_p01_single_diagnostic.py `
        --execute-live `
        --confirm-human-live-authorization `
        --staging-root "$env:TEMP\wp02a4_b2_diag_stage"
}
finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
}
```

## 8. Sanitized Result Inspection (From Unique Staging Output)
```powershell
$latest = Get-ChildItem "$env:TEMP\wp02a4_b2_diag_stage" -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Get-Content "$($latest.FullName)\diag_p01_result.json"
```
