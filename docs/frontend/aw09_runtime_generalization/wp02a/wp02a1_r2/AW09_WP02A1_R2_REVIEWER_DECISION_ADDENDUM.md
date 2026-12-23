# AW09-WP02A.1-R2 — Reviewer Decision & Residual Limitations Register Addendum

**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**Reviewer Decision Status:** `AW09_WP02A1_R2_CONDITIONALLY_ACCEPTED`  
**Preservation Notice:** Original R2 deliverables and archive [AW09_WP02A1_R2_REVIEW.zip](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/AW09_WP02A1_R2_REVIEW.zip) (`SHA-256: df65e24eccfef1adbff74a4dc65f753f9d8f79cba9cc27e777e942e3111265f`, `34` files, `287,171` bytes) remain unmodified.

---

## 1. Recorded Conditional Acceptance Baseline

The reviewer conditionally accepts `AW09-WP02A.1-R2` within its offline implementation and targeted verification scope:

- Backend targeted test executions: **`158 / 158 PASS`** (`31/31` WP02A.1+R1+R2 + `68/68` core/trace/controlled/no-KG + `59/59` env-isolated factory/capabilities/fail-closed/Stage 8 DB/fresh-ticket/API)
- Frontend targeted tests: **`88 / 88 PASS`** across `13` suites (`5` spec files)
- Official frontend production build: **`PASS`** (`7.04s`, C03 manifest `71/72` historical + `1/1` operational delta)
- Reported protected data/output integrity: **`389 / 389`** unchanged (and **`396 / 396`** directory-scan invariant in isolation runner)
- Actual external LLM calls during R2: **`0`**
- Actual external vendor execution: **`NOT_EXECUTED`**
- Full legacy regression: **`UNVERIFIED_IN_R2`**

---

## 2. Residual Limitations Register (`RES-01` – `RES-06`)

| ID | Residual Limitation | Resolution Scope / Disposition |
|---|---|---|
| **RES-01** | Incomplete frontend readiness metadata may still produce inferred `CONFIGURED_UNVERIFIED` states (e.g. `AVAILABLE` combined with `external_execution_verified === false` and non-verified `readiness_state`). | Deferred to **`WP02C`** frontend readiness & UI cleanup. |
| **RES-02** | Positive actual external vendor execution remains unverified offline (`NOT_EXECUTED`). | Deferred to **`WP02A.4`** live integration pilot. |
| **RES-03** | Scope reconciliation between **`389`** manifest-recorded files and **`396`** isolation-runner files (exact membership below). | **Reconciled in Section 3** below. |
| **RES-04** | Broad directory/root legacy test suites (`tests/test_rule_*.py`, `tests/test_app*.py`, `tests/api/test_api_phase4_evidence.py`, `tests/integration/test_app2_stability_regression.py`, `tests/experiments/`, and unexecuted Vitest specs) were not run under R2 and remain **`UNVERIFIED_IN_R2`**. | Preserved explicitly as **`UNVERIFIED_IN_R2`**. |
| **RES-05** | Sequential reused-exception tests and 8-thread concurrent independent-failure tests do not establish exhaustive concurrent shared-exception mutation safety when distinct worker threads share one mutable exception instance simultaneously. | Documented offline concurrency boundary (`WP02A.4` hardening target if multi-worker shared exceptions occur). |
| **RES-06** | Before executing live external vendor calls, effective request transport selection — including `httpx` mounts, proxies, effective endpoint URL, and response provenance — must be verified beyond default transport class identity alone. | Precondition gate prior to **`WP02A.4`** live vendor pilot. |

---

## 3. Exact Reconciliation of `389` vs. `396` Protected Files (`RES-03`)

The **`7`-file difference** (`396 - 389 = 7`) arises solely from the explicit path filter used when writing [wp02a1_r2_protected_before.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_protected_before.json) versus the full recursive directory scan used by `r2_isolated_runner.py`:

1. **`wp02a1_r2_protected_before.json` / `wp02a1_r2_protected_after.json` (`389` files):**
   - Explicitly selected `2` authoritative database files:
     1. `data/app.db` (`1,445,888` bytes)
     2. `data/staging/prospective_staging_exp-prosp-01.db` (`1,445,888` bytes)
   - Plus all **`387`** files discovered recursively under `outputs/**` (`2 + 387 = 389`).
2. **`r2_isolated_runner.py` (`396` files):**
   - Recursively scanned all **`9`** files under `data/**` plus all **`387`** files under `outputs/**` (`9 + 387 = 396`).
   - Exact membership of the `7` additional `data/` files checked by `r2_isolated_runner.py`:
     1. `data/app_demo.db` (`1,445,888` bytes)
     2. `data/backups/app_20261106_121712.db` (`253,952` bytes)
     3. `data/backups/app_thesis_rc1_20261106.db` (`1,056,768` bytes)
     4. `data/demo_isolated.db` (`1,445,888` bytes)
     5. `data/runtime/app_working.db` (`1,437,696` bytes)
     6. `data/sigmagen.db` (`0` bytes)
     7. `data/staging/prospective_staging_exp-prosp-02.db` (`1,445,888` bytes)

Both sets remained `100%` unchanged (`0` modifications, `0` additions, `0` deletions, `0` write violations).

---

## 4. Authorized Next Step

Only **`AW09-WP02A.2-B0`** (Targeted Investigation and Design Gate for KG Contribution, Prompt Exposure & Evidence Lineage) is authorized to proceed under read-only design constraints.
