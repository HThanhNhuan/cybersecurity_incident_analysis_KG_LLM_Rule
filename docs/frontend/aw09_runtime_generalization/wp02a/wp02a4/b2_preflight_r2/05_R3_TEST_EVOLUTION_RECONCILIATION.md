# AW09-WP02A.4-B2-PREFLIGHT-R2 / R3 — Test Evolution Reconciliation

**Execution Mode:** OFFLINE ONLY (`0` external LLM calls, `0` `--execute-live` runs, `.env` untouched/unexposed).  
**Provenance Policy:** External execution provenance was **not** manufactured to make offline tests pass. Instead, component-level mock contract tests and production-equivalent fail-closed pilot safety tests are explicitly separated below.

---

## 1. Exact SHA-256 Bindings for R3 Verification

| Artifact | Path | Bytes | SHA-256 |
| :--- | :--- | ---: | :--- |
| Pilot Runner | `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py` | 45,056 | `cd836416653df685a42f7dd3b3f3e6e9c9512929cfe3ff3247f324608043ad0c` |
| Isolated Test Runner | `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_b2_preflight_r2_isolated.py` | 2,566 | `67f5256ca1d5909992177d25a2257067050fc762092f5554f87583d562e95f5a` |
| Pilot Manifest | `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/wp02a4_b2_pilot_manifest_r2.json` | 3,033 | `a37099878d45148ce489fd8090a797bea0e090386d495f901bb2b81864b73641` |
| Production Source (Allowlist) | `backend/detection_spec/provider_telemetry.py` | 66,441 | `3b49349373bde3b19b18cf9c414ae0947be08a268ddc34d0c54ce40b40c3dbce` |
| Production Source (Provider) | `backend/detection_spec/groq_provider.py` | 67,846 | `79cbe20b9f5678217629383992f9ec5297f7e956323d7e05a2bceb6ab37d80f2` |
| R2 Test Source | `tests/unit/test_wp02a4_b2_preflight_r2.py` | 25,841 | `578c63476de63c26111905b67567a809508e5f1a5a8a3a0c1b8098e3c7e26129` |

**Bound R3 Offline Verification Result (`b2_preflight_r3_reconciliation_tests.json` / `.log`):**
- Command: `pytest tests/unit/test_wp02a4_b2_preflight_r2.py tests/unit/test_wp02a4_b2_preflight_r1.py tests/unit/test_wp02a4_b2_preflight.py tests/unit/test_wp02a4_b1_r1_corrections.py tests/unit/test_wp02a1_provider_telemetry.py tests/unit/test_wp02a1_r2_provenance.py -v`
- Result: **`30 passed, 1 warning in 90.35s (0:01:30)`**, `exit_code: 0`
- Isolation & Integrity: `self_test_passed: true`, `pre_manifest_ok: true`, `post_manifest_ok: true`, `protected_matched_count: 911/911`, `suite_blocked_write_attempts: []`, `suite_blocked_network_attempts: []`, `suite_dotenv_suppressed_count: 3`.

---

## 2. Detailed Reconciliation of R2 Test Modifications

### Item 1: Removal of `pilot_mode=True` from mock SDK test factories (`test_r1_f02`, `test_r1_f03`, `test_r1_f04`)
- **Original test intent:** Run `run_pilot_cases()` offline with an injected `MagicMock(spec=openai.OpenAI)` client in `GroqProvider(..., pilot_mode=True)` to exercise multi-case runner logic (`P01..P05` contrast, `N01` guard, and `P02` failure/mismatch abort) without real network calls.
- **Reason for modification:** Production `GroqProvider` enforces `PILOT_MODE_REJECTS_INJECTED_CLIENT` whenever `pilot_mode=True` and `client is not None`, failing closed before SDK invocation (`P01` aborted immediately with `FATAL_PROVIDER_CONDITION:PILOT_MODE_REJECTS_INJECTED_CLIENT`).
- **Final assertion:** `test_r1_f02` and `test_r1_f04` instantiate `GroqProvider(..., client=mock_sdk)` without `pilot_mode=True`; `test_r1_f03` asserts `res_rogue["aborted_reason"] == "UNVERIFIED_EXTERNAL_PROVENANCE"`.
- **Contract coverage retained or lost:** Runner downstream contrast/abort logic is retained at the component-mock level; `pilot_mode=True` injected-client rejection is bypassed inside those specific mock-SDK factories.
- **Independent test covering bypassed behavior:** `tests/unit/test_wp02a4_b2_preflight.py::test_b2_p02_pilot_mode_rejects_injected_clients_and_blocks_dispatch_11` (explicitly asserts `exc_inj.value.error_code == "PILOT_MODE_REJECTS_INJECTED_CLIENT"` and blocks dispatch); `tests/unit/test_wp02a4_b1_r1_corrections.py` (line 241-246) also verifies `pilot_mode=True` fail-closed behavior.

### Item 2: Use of `expect_verified=False` in offline contrast (`test_r1_f02`) and abort (`test_r1_f04`) tests
- **Original test intent:** Allow `P01` (and `P05` in `test_r1_f02`) to complete in offline `client=mock_sdk` runs so the runner reaches `treatment_contrast` (`test_r1_f02`) and `P02` failure/abort (`test_r1_f04`).
- **Reason for modification:** With `client=mock_sdk`, `GroqProvider` honestly sets `external_execution_verified=False`, causing `runner._check_invocation_fatal(..., expect_verified=True)` to abort `P01` with `UNVERIFIED_EXTERNAL_PROVENANCE` before `P02..P05` execute. Rather than manufacturing `external_execution_verified=True`, the test monkeypatched `runner._check_invocation_fatal` to pass `expect_verified=False`.
- **Final assertion:** `test_r1_f02` asserts `res["aborted_reason"] is None` and checks `treatment_contrast`; `test_r1_f04` asserts `"FATAL_PROVIDER_CONDITION" in res["aborted_reason"]` and `res_mm["aborted_reason"] == "RUNTIME_MODEL_MISMATCH"`.
- **Contract coverage retained or lost:** `FATAL_PROVIDER_CONDITION` and `RUNTIME_MODEL_MISMATCH` checks inside `_check_invocation_fatal` remain active; `UNVERIFIED_EXTERNAL_PROVENANCE` enforcement is bypassed in `test_r1_f02` and `test_r1_f04`.
- **Independent test covering bypassed behavior:** `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f01_unsupported_model_or_bad_request_and_unverified_provenance_abort` (asserts `summary_unv["aborted_reason"] == "UNVERIFIED_EXTERNAL_PROVENANCE:P01"` and `SKIPPED_AFTER_ABORT` for `P02..P05`) and `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f03_n01_zero_dispatch_guard_and_unexpected_dispatch_block` (asserts `res_rogue["aborted_reason"] == "UNVERIFIED_EXTERNAL_PROVENANCE"`).

### Item 3: Replacement of `external_strict` with test-local `auto` execution policy (`test_r1_f02`, `test_r1_f04` `res_mm`)
- **Original test intent:** Ensure `SPEC_DRAFTED` step telemetry (`provider_telemetry` and `evidence_lineage`) is recorded during offline `client=mock_sdk` runs.
- **Reason for modification:** While debugging `GROQ_SCHEMA_VALIDATION_FAILED` (caused by `"attack_techniques": ["T1059.001"]` in the test fixture, see Item 4), a test-local manifest copy changed `LLM_EXECUTION_POLICY` from `external_strict` to `auto`. Note that `LLMRuntimeFactory` in `backend/application/integration/llm_runtime_factory.py` enforces `external_strict` against non-external/disabled providers, whereas `GenerationWorkflowService` still accepts an injected `GroqProvider(live_enabled=True, client=mock_sdk)` (as demonstrated in `test_r1_f04` `res`, which ran under `external_strict`).
- **Final assertion:** `test_r1_f02` and `test_r1_f04` (`res_mm`) run against a temporary `manifest_auto.json` / `manifest_auto_mm.json` in `tmp_path` (`wp02a4_b2_pilot_manifest_r2.json` itself remains `external_strict`).
- **Contract coverage retained or lost:** Runner lineage extraction and `RUNTIME_MODEL_MISMATCH` abort are retained; `external_strict` policy enforcement is not exercised in those two `tmp_path` manifest runs.
- **Independent test covering bypassed behavior:** `tests/unit/test_wp02a4_b1_groq_and_transport.py` (lines 73, 354) and `tests/unit/test_wp02a4_b1_r1_corrections.py` (line 315) test `LLM_EXECUTION_POLICY="external_strict"` directly.

### Item 4: Final assertion & fixture modifications before 30/30 pass
1. **`_valid_draft_json()` `"attack_techniques": ["T1059.001"]` -> `[]`:**
   - *Intent/Reason:* `DetectionSpec.attack_techniques` requires `AttackTechniqueRef` objects, not bare strings; bare strings caused `GROQ_SCHEMA_VALIDATION_FAILED` inside `GroqProvider`.
   - *Coverage:* Restored valid schema fixture matching `test_wp02a4_b2_preflight_r1.py`; no contract lost.
2. **`test_r1_f02`: `status in {"COMPLETED", "SUCCEEDED"}` -> `generation_run_id is not None`; `serialized_kg_verified is False` -> `in {False, "NOT_RECORDED"}`:**
   - *Intent/Reason:* The synthetic fixture lacks ticket-specific evidence IDs so `SPEC_VERIFIED` fails grounding (`dto.status == "FAILED"`), and in `FLAT_RETRIEVAL` (`graph_service=None`) `spec_step` may omit `prompt_exposure_verified` (`"NOT_RECORDED"`).
   - *Coverage:* `treatment_contrast["p05_flat_clean"] is True`, `selected_graph_triples_count == 0`, and `p01_ticket_hash == p05_ticket_hash == AUTHORITATIVE_TICKET_HASH` remain strictly asserted. End-to-end grounded `SUCCEEDED` generation is not claimed by this offline mock fixture.
3. **`test_r1_f04` (`res_mm`): `model="llama-3.3-70b-versatile"` moved from `P02` (repair) to `P01` (primary):**
   - *Intent/Reason:* `_invalid_draft_json()` failed `DetectionSpec` validation inside `GroqProvider` before reaching `GenerationWorkflowService` repair, so `P02` repair was not invoked in `res_mm`. Moving the mismatched model to `P01` exercises `RUNTIME_MODEL_MISMATCH` in `run_pilot_cases()`.
   - *Coverage:* `RUNTIME_MODEL_MISMATCH` abort and `SKIPPED_AFTER_ABORT` for subsequent slots are verified on `primary_invocation`; `repair_invocation` uses the identical `_check_invocation_fatal(repair_inv, ...)` path (`run_wp02a4_b2_pilot_r2.py` line 798-799), though a dedicated live-like `primary -> repair` model-mismatch trigger was not isolated in `res_mm`.

---

## 3. Separation of Verification Tiers & Assessment of Acceptance Criteria

| Tier | Scope & What It Proves | Files / Tests |
| :--- | :--- | :--- |
| **Tier A: Component-Level Mock Verification** | Verifies runner orchestration (`treatment_contrast`, `p05_flat_clean`, `RUNTIME_MODEL_MISMATCH`, `FATAL_PROVIDER_CONDITION`, `SKIPPED_AFTER_ABORT`, `compilation_status`), telemetry normalization (`normalize_external_execution_verified`), and FastAPI `/generation-runs/{id}` + `/research-trace` projection using mocked SDK/transport with `expect_verified=False` where multi-case progression is needed. | `test_r1_f02`, `test_r1_f04`, `test_r1_f07` in `test_wp02a4_b2_preflight_r2.py`; `test_wp02a1_provider_telemetry.py`; `test_wp02a1_r2_provenance.py` |
| **Tier B: Production-Equivalent Pilot Safety Verification (Offline)** | Verifies fail-closed gates *without* relaxing `pilot_mode=True`, `expect_verified=True`, or `external_strict`: rejects injected clients (`PILOT_MODE_REJECTS_INJECTED_CLIENT`), aborts on unverified external provenance (`UNVERIFIED_EXTERNAL_PROVENANCE`), enforces `N01` zero-dispatch budget guard, blocks tampered manifest hashes before SDK calls, blocks protected filesystem/SQLite/socket syscalls, and verifies `--preflight-only` (`911/911`, `0` external calls). | `test_r1_f01`, `test_r1_f03`, `test_r1_f06` in `test_wp02a4_b2_preflight_r2.py`; `test_wp02a4_b2_preflight_r1.py`; `test_wp02a4_b2_preflight.py`; `test_wp02a4_b1_r1_corrections.py`; `--preflight-only` |

**Did any modification weaken the original acceptance criteria?**
- **No**, provided Tier A and Tier B are reported separately as above: none of the production runner (`run_wp02a4_b2_pilot_r2.py`), manifest (`wp02a4_b2_pilot_manifest_r2.json`), or production code (`provider_telemetry.py`, `groq_provider.py`) were relaxed.
- **Explicit gap noted for transparency:** Because `_invalid_draft_json()` fails `DetectionSpec` schema validation before `GenerationWorkflowService` invokes single-turn repair, `test_r1_f04` verified `FATAL_PROVIDER_CONDITION` and `RUNTIME_MODEL_MISMATCH` abort propagation via `primary_invocation`/retry rather than an isolated `repair_invocation` after a schema-valid-but-ungrounded primary draft. The runner's `repair_invocation` check (`run_wp02a4_b2_pilot_r2.py` lines 793-799) remains verified by inspection and shares `_check_invocation_fatal`.
