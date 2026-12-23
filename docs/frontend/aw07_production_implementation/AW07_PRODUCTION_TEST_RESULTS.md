# AW-07 Production Test Results Summary — Targeted Corrections Edition

System: SigmaGen — Grounded CTI Detection Engineering Demonstrator  
Official Thesis Title: “Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”  
Milestone: AW-07 Targeted Production Acceptance Corrections  
Timestamp: 2026-11-28T11:10:00Z  
Database Invariant: `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`  

---

## 1. Test Execution Overview

All automated test suites, typechecks, production bundle builds, and multi-viewport headless browser verifications passed with zero errors:

| Test Suite / Verification Tool | Command Executed | Tests Passed | Tests Failed | Execution Status |
| :--- | :--- | :---: | :---: | :---: |
| **Vitest Frontend Suites** | `npm --prefix frontend test -- src/__tests__/aw07ProductionWorkbench.spec.ts src/__tests__/evaluationGate.spec.ts --run` | 48 | 0 | **PASSED** (100%) |
| **Pytest AW-07 Production Contract** | `.venv\Scripts\pytest.exe tests/unit/test_aw07_production_contract.py -v` | 9 | 0 | **PASSED** (100%) |
| **Pytest Phase 4 Confidence Micro-Patch** | `.venv\Scripts\pytest.exe tests/unit/test_phase4_confidence_micro_patch.py -v` | 18 | 0 | **PASSED** (100%) |
| **Vue TypeScript Typecheck** | `npm --prefix frontend exec vue-tsc -- -p frontend/tsconfig.json --noEmit` | 0 errors | 0 | **PASSED** (Code 0) |
| **Vite Production Bundle Build** | `npm --prefix frontend exec vite build frontend` | 0 errors | 0 | **PASSED** (Code 0) |
| **CDP Multi-Viewport Browser Verification** | `node scripts/verify_aw07_production_browser.cjs` | 53 | 0 | **PASSED** (100%) |
| **Total Test Assertions** | Combined Across All Verification Layers | **128** | **0** | **PASSED** |

---

## 2. Vitest Suite Breakdown (48 Tests)

### 2.1 `src/__tests__/evaluationGate.spec.ts` (28 tests)
- Canonical Ground-Truth Gate criteria: Precision, Recall, F1, and FPR withholding when `ground_truth_status !== "AVAILABLE"`.
- Ineligibility reason messaging for status `NOT_RECORDED`, negative counts, missing benchmark types, or missing leakage status.
- Mathematical correctness of division-by-zero handling and zero-numerator handling: when `tp = 0` and denominators are positive, F1 cleanly evaluates to `0.0%`.
- Evaluated totals validation against confusion matrix sums (`total !== tp + fp + fn + tn`).

### 2.2 `src/__tests__/aw07ProductionWorkbench.spec.ts` (20 tests)
- `deriveReplayNonMatches`: Strict safe integer validation, permissible status check, non-contradiction (`matched <= evaluated`), returns `null` on error.
- `validateRawMatches`: Partitions into `RECORDED`, `RECORDED_EMPTY`, `NOT_RECORDED`, `MALFORMED`. Distinguishes missing vs empty `matched_predicates`, preserves numeric zero.
- `evaluateGroundTruthGate`: Enforces exact status, safe integer counts, non-empty provenance.
- Tab A Replay Execution: Renders evaluated events, non-matches, and raw matches table.
- Tab B Evaluation Scorecard: Enforces canonical gate, renders confusion matrix, and alerts on discrepancies.
- Tab C Behavioral Robustness: Renders baseline comparisons neutrally without ungrounded marketing claims.
- Tab D Scientific Methodology: Collapsible 4-tier provenance drawer and accurate Boolean NOT limitation with XFAIL reference.

---

## 3. Pytest Contract Suite Breakdown (27 Tests)

### 3.1 `tests/unit/test_aw07_production_contract.py` (9 tests)
- `test_database_invariant_hash`: Confirms SHA-256 equals `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`.
- `test_record_counts`: Confirms exactly 10 evaluation runs and 17 replay runs in SQLite read-only mode.
- `test_evaluation_endpoint_health_and_all_10_records_ownership`: HTTP GET on `/api/v1/rules/{rid}/evaluation-runs` confirms 100% record ownership.
- `test_case_01_evaluation_record_switching`: Validates exact 3 evaluation runs for Case 01 rule, including Run 2 without ground truth.
- `test_replay_endpoint_health_and_all_17_records_ownership`: HTTP GET on `/api/v1/rules/{rid}/replay-runs` confirms 100% record ownership.
- `test_case_02_exact_replay_event_identities_and_payloads`: Validates exact 17 event IDs, matched predicates, command lines, and UNKNOWN alert classification.
- `test_case_03_independent_tool_error_records`: Separates missing telemetry record from AST execution error record.
- `test_nonexistent_rule_returns_empty_or_404`: Clean handling of non-existent rule queries.
- `test_database_integrity_post_test_execution`: Guarantees zero DB writes occurred during test execution.

### 3.2 `tests/unit/test_phase4_confidence_micro_patch.py` (18 tests)
- Confirms non-regression of Phase 4 confidence provenance micro-patch.

---

## 4. Multi-Viewport Browser Verification (53 Assertions)

Harness: Headless Chrome CDP via `scripts/verify_aw07_production_browser.cjs` targeting Vite production preview (`http://127.0.0.1:4173/`).

- **Desktop Wide (1920x1080):** 13 assertions passed, 4 screenshots captured.
  - No horizontal overflow: `scrollWidth (1910) <= innerWidth (1920)`.
- **Desktop Standard (1440x900):** 13 assertions passed, 4 screenshots captured.
  - No horizontal overflow: `scrollWidth (1430) <= innerWidth (1440)`.
- **Tablet Portrait (768x1024):** 13 assertions passed, 4 screenshots captured.
  - No horizontal overflow: `scrollWidth (768) <= innerWidth (768)`.
- **Mobile Phone (390x844):** 13 assertions passed, 4 screenshots captured.
  - No horizontal overflow: `scrollWidth (390) <= innerWidth (390)`.
- **All Viewports:** Successfully navigated Tabs A, B, C, D; expanded 4-tier capability audit drawer; validated Boolean NOT strict XFAIL citation; tested Phase 4 to Phase 5 round-trip navigation.
