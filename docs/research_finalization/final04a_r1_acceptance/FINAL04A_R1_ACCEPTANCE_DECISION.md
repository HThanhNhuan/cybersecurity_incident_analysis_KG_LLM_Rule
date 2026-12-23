# FINAL-04A-R1 — Acceptance Decision

## Final Decision: `FINAL04A_R1_ACCEPTANCE_PARTIAL`

## 1. Scientific & Policy Posture

- **Authoritative Research Decision:** `RETAIN_E2_WITH_EXPLICIT_LIMITS`
- **Primary Methodology:** `task03j_e2_brgdg_v1`
- **Frozen Execution Manifest SHA-256:** `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`
- **Additional LLM Inference:** `0`

## 2. Gate-by-Gate Verification Summary (12 Mandatory Gates)

| # | Gate | Status | Evidence |
|---|---|---|---|
| 1 | R1.1 Source-of-Truth Mapping | `PASS` | `FINAL04A_R1_SOURCE_OF_TRUTH_MAPPING.csv` (19 mappings) |
| 2 | R1.2 Scientific Projection Fidelity (KG, Null Confidence, pySigma, SIED, Historical Replay, DNF, Atomic Reopen) | `PASS` | `frozen_e2_replay_loader.py`, `models.py`, `generation_dto.py`, `generation.py` |
| 3 | R1.3 Full 16-Case Positive Cohort Projection & Idempotency | `PASS` | `raw_pytest_r1_integration.txt`, `FINAL04A_R1_16_CASE_ACCEPTANCE.csv` (16/16 cases; 13 compiled, 3 abstained) |
| 4 | R1.3 20-Case Negative Acceptance Matrix & Fail-on-Invocation LLM Spy | `PASS` | `raw_pytest_r1_integration.txt`, `FINAL04A_R1_NEGATIVE_TEST_MATRIX.csv` (20/20 scenarios passed) |
| 5 | Research Trace Builder Integration | `PASS` | `raw_pytest_r1_integration.txt` (`test_research_trace_builder_success_run` passed) |
| 6 | Legacy Authoritative Seed (`case_01..03`) Preservation | `PASS` | `raw_pytest_legacy_seed.txt` (`10/10` passed in 1.59s) |
| 7 | Evaluation & Semantic Reconciliation | `PASS` | `FINAL04A_R1_EVALUATION_RECONCILIATION.json` (57 M3 ledger events, 36 determinate events reconciled) |
| 8 | Frozen Artifacts Bitwise Integrity (Before vs After) | `PASS` | `FINAL04A_R1_FROZEN_INTEGRITY_REPORT.json` (`all_tracked_artifacts_unchanged: true`) |
| 9 | R1.4 Frontend Cohort Tabs (`AuthoritativeCasesView.vue`) & Typecheck/Bundle | `PASS` | `npx vue-tsc --noEmit` (exit 0), `npx vite build` (exit 0) |
| 10 | Frontend Vitest Suite (`npm test`) | `PARTIAL` | `raw_frontend_vitest.txt` (`52/64` files passed, `1176/1343` tests passed; 12 failed including `visualStructure.spec.ts` default-tab expectation) |
| 11 | Official Build Gate (`npm run build` prebuild) | `FAIL (PRE-EXISTING_BLOCK)` | `FINAL04A_R1_BUILD_GATE_DIAGNOSTIC.md` (`app44d_mde_mapping.py` hash mismatch `fcbff100...` vs `b1994827...`) |
| 12 | R1.4 Live Browser Click-Through Verification | `BROWSER_ACCEPTANCE_BLOCKED` | `FINAL04A_R1_BROWSER_ACCEPTANCE.md` (`chrome_devtools` MCP tools unavailable in browser subagent toolset) |

## 3. Unresolved Blockers Preventing `FINAL04A_R1_ACCEPTANCE_VERIFIED`

1. **Official `npm run build` prebuild gate** fails due to pre-existing SHA-256 mismatch on `backend/rule_execution/app44d_mde_mapping.py` against `APP44D_FREEZE_MANIFEST.json` / `APP44D_FREEZE_MANIFEST_V2.json`.
2. **Live browser click-through acceptance** could not be executed because the `chrome_devtools` MCP server tools were unavailable in the browser subagent environment (`BROWSER_ACCEPTANCE_BLOCKED`).
3. **Frontend `vitest run`** has 12 failing test files (including `visualStructure.spec.ts` default-tab check for `.cases-layout`).
