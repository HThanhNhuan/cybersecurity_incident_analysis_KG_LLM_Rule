# AW09-WP02A.1-R2 — Regression & Protected Integrity Report

**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**Gate:** `AW09-WP02A.1-R2`  
**Recommended Decision:** `AW09_WP02A1_R2_READY_FOR_REVIEW`

---

## 1. Protected Execution Isolation Architecture (`R2-05`)

Unlike `R1` (where broad repository sweeps triggered transient writes to `data/app.db` and `outputs/` that required post-hoc restoration), **all `AW09-WP02A.1-R2` backend tests executed strictly inside an isolated scratch harness (`r2_isolated_runner.py`) with zero writes or restorations on protected paths:**

1. **Identified Write Paths:**
   - Default SQLite database: `backend/persistence/database.py::DEFAULT_DB_PATH` (`data/app.db`), used by FastAPI `create_app()` lifespan (`test_fresh_ticket_workflow.py`) unless overridden by `APP_DATABASE_URL`.
   - Historical benchmark outputs: `outputs/rule_execution/**` and `outputs/rule_evaluation/**` targeted by `ReplayRunner` and `EvaluationRunner`.
2. **Disposable Database & Output Isolation:**
   - Created a disposable SQLite copy (`disposable_app.db`) per test suite inside `scratch/r2_isolated/<suite>/` and bound `APP_DATABASE_URL=sqlite:///.../disposable_app.db`.
   - Created an isolated scratch `outputs/` folder via `SIGMAGEN_ISOLATED_OUTPUT_DIR`.
3. **Runtime Write & Network Guards:**
   - Blocked `builtins.open`, `io.open`, `os.open` write flags, and writable `sqlite3.connect` against repo `data/` and `outputs/` (raising `PermissionError` and recording any violation as a failure exit `2`).
   - Blocked non-localhost TCP `socket.socket.connect` across every backend test run (`127.0.0.1` loopback allowed exclusively for local offline HTTP simulation tests).
4. **Before/After Protected Fingerprinting:**
   - Audited all **`389`** protected files (`data/app.db`, `data/staging/prospective_staging_exp-prosp-01.db`, and all `387` files under `outputs/**`): [wp02a1_r2_protected_before.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_protected_before.json) vs. [wp02a1_r2_protected_after.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_protected_after.json) confirmed **`0` modified, `0` added, `0` removed, `0` write violations**.

---

## 2. Executed Isolated Regression Suites (`0` Failures)

| Suite | Scope | Passed / Total | Duration | Exit | Artifacts |
|---|---|---:|---:|---:|---|
| **WP02A.1 + R1 + R2 Offline Suite** | Selection, telemetry, R1 fixes, R2 loopback/endpoint/identity/null/historical/workflow/API | **`31 / 31`** | `25.90s` | `0` | [wp02a1_r2_pytest_results.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_pytest_results.xml) |
| **Core Provider, Controlled, Trace, Draft Persistence & No-KG** | OpenAI provider (`20`), Gemini stability (`13`), Controlled demo (`18`), ResearchTrace builder & isolation (`12`), Draft persistence (`4`), No-KG (`1`) | **`68 / 68`** | `17.14s` | `0` | [wp02a1_r2_regression_core.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_regression_core.xml) |
| **Env-Isolated Factory, Capabilities, Fail-Closed, Stage 8 DB, Fresh Ticket & API Suite** | `LLM_PROVIDER="openai"`, `GEMINI_LIVE_ENABLED="false"` covering factory (`5`), capabilities (`7`), fail-closed (`4`), Case-02 smoke (`1`), controlled scientific validity (`8`), failed run trace (`2`), Stage 8 + `test_protected_database_checksum_unmodified` (`7`), `test_fresh_ticket_workflow.py` on disposable DB (`4`), API generation/provenance/trace/system/claim-boundaries (`21`) | **`59 / 59`** | `30.67s` | `0` | [wp02a1_r2_regression_env_isolated.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_regression_env_isolated.xml) |
| **Frontend Targeted Vitest (`5` specs)** | `wp02a1Readiness.spec.ts` (`5`), `aw08C03Research.spec.ts` (`14`), `systemStatus.spec.ts` (`26`), `systemStore.spec.ts` (`10`), `webhooks.spec.ts` (`33`) | **`88 / 88`** (`13` suites) | — | `0` | [wp02a1_r2_vitest_results.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_vitest_results.json) |
| **Official Frontend Production Build** | `cd frontend; npm run build` (`vue-tsc --noEmit && vite build` + C03 manifest prebuild `71/72` historical + `1/1` delta) | **PASS** | `7.04s` | `0` | Build verified |

---

## 3. Explicit Scope Boundary & Unexecuted / Historical Suites (`AC-R2-11`)

In strict compliance with `R2-05` ("Do not run broad regression sweeps against the authoritative database or historical output directories" and "report the relevant failures as unverified historical classifications rather than asserting zero new regressions"):

- **Executed in R2:** `158` backend tests across all provider, factory, capabilities, Stage 8/9, DTO, ResearchTrace, API, controlled demonstrator, No-KG, and WP02A.1+R1+R2 tests (`158/158 PASS`), plus `88/88` targeted Vitest tests and `npm run build` (`PASS`).
- **Explicitly Unexecuted / Unverified in R2 (`UNVERIFIED_IN_R2`):**
  - Historical `test_rule_execution.py` / `test_rule_evaluation.py` and broad root/directory sweeps (`tests/test_*.py`, unrelated `tests/unit/`, `tests/api/test_api_phase4_evidence.py`, `tests/integration/test_app2_stability_regression.py`), whose previously reported historical failures in R1 remain **unverified historical classifications** in R2 because executing mutating legacy suites against authoritative paths is disallowed and baseline reproduction is out of scope.
  - `tests/experiments/` scripts (not executed).
  - Full frontend Vitest directory beyond the `5` targeted readiness/system/research/webhooks suites (`AW-08 C03` baseline regression suite not re-run outside those `5` specs).

---

## 4. Protected Integrity Verification (`wp02a1_r2_diff_audit.json`)

- **Protected DB (`data/app.db`):** `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5` (`MATCH=True`, untouched throughout).
- **Protected R1 Archive (`AW09_WP02A1_R1_REVIEW.zip`):** `6ab6976d62787ec7ea44b72b8b611436edf8f2956876fc88146c8d63957cb12a` (`MATCH=True`).
- **Thesis Manuscript (`ThesisTemplate (2).docx`):** `722668bfd1da58a34d14b3a7d70d284fc186e777b515fd79ca920e19dd278f87` (`MATCH=True`).
- **Repository Diff Audit:** `14` authorized modified files, `2` authorized new files, `0` unexpected modifications, `0` unexpected new files, `0` missing files.
