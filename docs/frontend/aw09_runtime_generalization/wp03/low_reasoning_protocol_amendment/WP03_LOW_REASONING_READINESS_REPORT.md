# AW09-WP03 — Low-Reasoning Protocol Amendment Readiness Report

**Stop Gate:** `AW09_WP03_LOW_REASONING_READY_FOR_BOUNDED_FEASIBILITY`
**New Reservations:** `0` | **New External LLM Dispatches:** `0`
**Cumulative Consumed Reservations:** `3` (`REQ-R1-02-M3`, `REQ-R1-02-M2`, `REQ-R1-03-M2`)
**Remaining Logical Campaign Budget:** `29`
**Credential Accesses:** `0` | **Provider Connectivity Tests:** `0`
**Historical Continuation Budget:** `1/5 USED` | **DEFAULT_RUNTIME_PROJECTION:** `KG_V1`
**P03–P06:** `DEFERRED_NOT_AUTHORIZED` | **Low-Reasoning Live Authorization:** `NOT_GRANTED`

---

## 1. Protocol Transition & Manifest Fingerprints

- **Parent Manifest (`WP03_PAIR_SPECIFIC_AMENDED_CAMPAIGN_MANIFEST.json`):** `ae472d668df9071c51537ee9f1e9a407b267316bdde075cfe9398c484407af6f`
- **New Low-Reasoning Manifest (`WP03_LOW_REASONING_PROTOCOL_MANIFEST.json`):**
  - Canonical body SHA-256: `9e8a40ddf49fef82e6d9a90caa65757458a2e0ce27ac32bd325c151d4e897404`
  - Raw file-bytes SHA-256: `16ce222efdded56dfa6f41b6c961152514b0fa43fcc83d7ba747f259d80cf03d`
- **Post-Failure Amendment Notice:** This amendment (`reasoning_effort="low"`, `strict_json_schema=false`) is informed by observed operational failures on the first 3 attempts and was not part of the original preregistration.
- **Canonical WAL Transition:** `_load_wal_ledger_state(...)` validates historical WAL records against `allowed_historical_manifest_sha256s` when `parent_manifest_sha256` matches, preserving all `3` existing reservations untouched, continuing attempt numbering at `4`, and blocking unauthorized manifest transitions.

## 2. Bounded Feasibility Plan (Max 4 Requests — `TKT-8841` & `TKT-8840` Excluded)

- **Deferred Incomplete Pair:** `REQ-R1-03-M3` (`TKT-8840`, `M3`) remains accounted for as `DEFERRED_INCOMPLETE_PAIR_PRESERVED`.
- **Phase F1 (`TKT-8839`, 2 requests, stop & review before F2):**
  1. `REQ-R1-04-M3` (`M3`): `5,677` est. input + `2,048` cap = `7,725` (`275` headroom vs `8,000` TPM)
  2. `REQ-R1-04-M2` (`M2`): `5,300` est. input + `2,048` cap = `7,348` (`652` headroom vs `8,000` TPM)
- **Phase F2 (`TKT-8838`, 2 requests, review for final feasibility decision):**
  1. `REQ-R1-05-M2` (`M2`): `5,320` est. input + `2,304` cap = `7,624` (`376` headroom vs `8,000` TPM)
  2. `REQ-R1-05-M3` (`M3`): `5,320` est. input + `2,304` cap = `7,624` (`376` headroom vs `8,000` TPM)

## 3. Focused Offline Verification Results

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe -m pytest `
  tests/unit/test_wp03_low_reasoning_protocol.py `
  tests/unit/test_wp02a4_b1_groq_and_transport.py -v
```
- **Observed Result:** `11 passed in 17.99s` (`0` failed, `0` skipped).
- Confirmed: `reasoning_effort="low"` in SDK `chat.completions.create` kwargs for new protocol, omitted for historical configs, prompts/schemas unchanged, 3 prior reservations preserved, remaining budget `29`, unauthorized transitions & pending/old authorizations fail closed, `WP03_LOW_REASONING_PREFLIGHT.py` exits `0`.

## 4. Host-Machine Manual Execution Preparation (NOT EXECUTED)

- **Compact Preflight Command:**
  ```powershell
  $env:PYTHONPATH = "."
  .\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp03/low_reasoning_protocol_amendment/WP03_LOW_REASONING_PREFLIGHT.py
  ```
- **First Feasibility Request (`REQ-R1-04-M3`, `TKT-8839`, `M3`, `max_completion_tokens=2048`, est. `7,725 <= 8,000` TPM):**
  *(Execute only after signing `authorization_record.low_reasoning.json` with `live_authorization: "GRANTED"`; wait >= 65 seconds between individual requests when reliable reset telemetry is unavailable.)*
  ```powershell
  $env:PYTHONPATH = "."
  .\.venv\Scripts\python.exe scripts/run_wp03_live_campaign.py `
    --manifest docs/frontend/aw09_runtime_generalization/wp03/low_reasoning_protocol_amendment/WP03_LOW_REASONING_PROTOCOL_MANIFEST.json `
    --out-dir docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/session_01/feasibility_f1_01 `
    --mode live `
    --authorize-live `
    --authorization-manifest-sha256 9e8a40ddf49fef82e6d9a90caa65757458a2e0ce27ac32bd325c151d4e897404 `
    --human-approval-file docs/frontend/aw09_runtime_generalization/wp03/researcher_sign_off/human_approval.json `
    --authorization-file <PATH_TO_SIGNED_LOW_REASONING_AUTH_JSON> `
    --session-max-dispatches 1
  ```
- **Read-Only Result Extraction Command:**
  ```powershell
  .\.venv\Scripts\python.exe -c "import json; from pathlib import Path; led = [json.loads(l) for l in Path('docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/campaign_state/WP03_B_PAIRED_M2_VS_M3/campaign_ledger.jsonl').read_text(encoding='utf-8').splitlines() if l.strip()]; print(json.dumps(led[-1], indent=2))"
  ```
