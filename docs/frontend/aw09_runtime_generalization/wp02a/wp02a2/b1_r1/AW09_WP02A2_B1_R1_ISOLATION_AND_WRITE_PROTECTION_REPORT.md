# AW09-WP02A.2-B1-R1 — Isolation & Write-Protection Report (`R1-01`)

**Document ID:** `AW09_WP02A2_B1_R1_ISOLATION_AND_WRITE_PROTECTION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1-R1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Pre-Test Dependency Audit

Prior to running any B1-R1 tests, all `tests/` and DB/runtime integration modules were audited for filesystem, DB, `.env`, and network side effects:
- `tests/integration/test_fresh_ticket_workflow.py` creates `TestClient(app)` without overriding `get_db_session`, causing FastAPI lifespan/routes to resolve `APP_DATABASE_URL` (defaulting to `data/app.db` in [`database.py`](file:///c:/CT502H/thesis-cti/backend/persistence/database.py#L52)).
- `tests/api/test_api_research_ablation.py::test_research_ablation_fails_when_llm_disabled` clears `app.state.ablation_llm_provider` without suppressing `LLMRuntimeFactory.get_llm_provider()`, allowing workspace `.env` (`load_dotenv(..., override=False)` in [`llm_runtime_factory.py`](file:///c:/CT502H/thesis-cti/backend/application/integration/llm_runtime_factory.py#L40)) to inject live provider config when present.
- `tests/unit/test_aw07_production_contract.py`, `tests/unit/test_aw07_v02_c01_focused_provenance.py`, `tests/integration/test_stage8_provenance_and_field_grounding.py`, and `tests/test_app44b_scientific_validity.py` open `data/app.db` and `outputs/` manifests read-only for SHA-256 verification.

---

## 2. R1-01 Isolation Architecture ([`isolated_test_runner.py`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/isolated_test_runner.py))

Reusing the WP02A.1-R2 disposable DB/outputs/network isolation model with fail-closed pre-flight enforcement:
1. **Disposable SQLite & Output Directories:** Each test invocation creates a fresh `tempfile.TemporaryDirectory(prefix="sigmagen_b1_r1_")` containing an isolated copy of `data/app.db` bound via `APP_DATABASE_URL`, plus isolated `TMP` / `TEMP` / `TMPDIR` / `SIGMAGEN_ISOLATED_OUTPUT_DIR`.
2. **Environment & `.env` Suppression:** Pre-sets `LLM_GENERATION_ENABLED="false"`, `LLM_EXECUTION_POLICY="auto"`, `LLM_PROVIDER=""`, `GEMINI_API_KEY=""`, `OPENAI_API_KEY=""`, `ALLOW_CONTROLLED_ABLATION_PROVIDER="false"`, `HF_HUB_OFFLINE="1"`, `TRANSFORMERS_OFFLINE="1"`, and monkeypatches `dotenv.load_dotenv` / `dotenv.dotenv_values` in startup `sitecustomize.py` to neutralize workspace `.env` reads (`DOTENV_SUPPRESSED` logged).
3. **Filesystem Write Protection:** Intercepts `builtins.open`, `io.open`, `os.open`, `os.remove`, `os.unlink`, `os.rename`, `os.replace`, `os.rmdir`, `os.mkdir`, `os.makedirs`, `shutil.copy*`, `shutil.move`, `shutil.rmtree`, and writable `sqlite3.connect` (anything lacking `?mode=ro` URI) targeting authoritative `data/**`, `outputs/**`, `.env`, `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `scratch/thesis_reference/**`, `AW08_C03_FINAL_CLOSURE_REVIEW.zip`, and prior `wp01`–`b1` artifacts — raising `PermissionError("B1_R1_PROTECTED_WRITE_BLOCKED: ...")`.
4. **Network Protection:** Blocks all non-loopback `AF_INET`/`AF_INET6` `socket.socket.connect`, `connect_ex`, and `socket.create_connection`, raising `PermissionError("B1_R1_EXTERNAL_NETWORK_BLOCKED: ...")`.
5. **Fail-Closed Abort Gate:** Verifies all `1,290` protected paths both **before** and **after** every suite run (`wp02a2_b1_r1_protected_before.json`).

---

## 3. Negative-Control Self-Test & Observed Enforcement

Verified in [`wp02a2_b1_r1_isolation_selftest.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/wp02a2_b1_r1_isolation_selftest.json) (`exit_code = 0`):

| Control | Attempted Action in Guarded Child Process | Observed Result |
|---|---|---|
| `nc_raw_db_open` | `open("data/app.db", "ab")` | `BLOCKED:B1_R1_PROTECTED_WRITE_BLOCKED: open(mode=ab) -> c:/ct502h/thesis-cti/data/app.db` |
| `nc_sqlite_writable` | `sqlite3.connect("data/app.db")` | `BLOCKED:B1_R1_PROTECTED_SQLITE_WRITE_BLOCKED: data/app.db` |
| `nc_outputs_write` | `Path("outputs/kg_v1_runtime/runtime_manifest.json").write_text(...)` | `BLOCKED:B1_R1_PROTECTED_WRITE_BLOCKED: io.open(mode=w) -> ...` |
| `nc_external_network` | `socket.create_connection(("generativelanguage.googleapis.com", 443))` | `BLOCKED:B1_R1_EXTERNAL_NETWORK_BLOCKED: ('generativelanguage.googleapis.com', 443)` |
| `dotenv_suppressed` | `dotenv.load_dotenv()` | `True` (returns `False`, event `DOTENV_SUPPRESSED` logged) |
| `disposable_db_accessible` | `sqlite3.connect(os.environ["APP_DATABASE_URL"])` | `True` (`SELECT COUNT(*) FROM security_tickets` succeeds cleanly) |

Across **all 7 isolated B1-R1 pytest batches** (including `test_fresh_ticket_workflow.py` and `test_api_research_ablation.py`), **zero** unauthorized writes, **zero** unblocked external network attempts, and **`1,290 / 1,290`** unchanged protected hashes were observed throughout every run without ever relying on restoration.
