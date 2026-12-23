# AW09-WP03 — Pair-Specific Protocol Amendment Test Execution Evidence (A09)

## Focused Acceptance Test Command

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe -m pytest `
  tests/unit/test_wp03_pair_specific_amendment.py `
  tests/unit/test_wp03_b1_p0_execution_adapter.py `
  tests/unit/test_wp03_b0_final_dispatch_preflight.py -v
```

## Observed Result

- **Exit Code:** `0`
- **Summary:** `21 passed in 39.15s` (`0` failed, `0` skipped)
- **Scenarios Covered (Tests A–G in `test_wp03_pair_specific_amendment.py`):**
  - `test_a_amended_manifest_integrity`: PASSED
  - `test_b_scientific_payload_preservation`: PASSED (all 32 contexts verified via `FrozenRequestContextResolver`)
  - `test_c_pair_budget_binding`: PASSED
  - `test_d_actual_provider_adapter_binding`: PASSED (`[2176, 2176, 4224, 4224, 1536, 1536]`)
  - `test_e_authorization_fail_closed`: PASSED (amended pending blocked, original `GRANTED` blocked on amended & active campaign, budget mismatch blocked)
  - `test_f_canonical_budget_preservation`: PASSED
  - `test_g_final_cli_dry_run`: PASSED (`32` planned requests, `0` dispatches, `is_amended_manifest=True`)
- **External LLM Dispatches:** `0` | **Credential Accesses:** `0` | **Provider Connectivity Tests:** `0`
