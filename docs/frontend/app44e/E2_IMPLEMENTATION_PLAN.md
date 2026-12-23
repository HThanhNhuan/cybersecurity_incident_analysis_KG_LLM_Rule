# APP-4.4E / E2 — Implementation Plan for E3

- Date: 2026-11-18
- Status: PROPOSED. Nothing here has been implemented.
- Companion documents: `E2_INFORMATION_ARCHITECTURE.md`, `E2_CASE_STORY_CONTRACT.md`, `E2_ACCEPTANCE_MATRIX.md`
- Scope rule: frontend only. No change to backend stages, response schemas, the database, or any file in `APP44D_FREEZE_MANIFEST_V2.json`.

## 0. Preconditions for E3

| # | Precondition | Why |
|---|---|---|
| P1 | `node` and `npm` must be on the PATH of the shell that runs E3 | In E2 `npx` was not recognised, so no test run completed. E3 cannot verify anything without it |
| P2 | Record a baseline: run `npx vitest run` once before any edit and save the pass/fail counts and any `ECONNREFUSED` lines | E2 has no runtime baseline. Without one, regressions cannot be attributed |
| P3 | Resolve the existing uncommitted edits to `Phase4Verification.vue` and `app43Batch2Workspace.spec.ts` (user-owned, pre-existing) before Batch 2 | Batch 2 edits the same files. The user decides: commit them first, or have E3 build on top of them. E3 must not overwrite them |
| P4 | Stage commits with explicit paths (`git add <file> ...`). Never `git add .` | The tree has about 226 untracked or modified entries unrelated to E3 (research outputs, zips, scratch scripts, backend `detection_spec` edits) |
| P5 | Re-verify the freeze before and after each batch: re-hash all 72 manifest files and compare, read-only | Confirms E3 touched no frozen file. E2's own run on 2026-11-18 gave 72/72 |
| P6 | Do not call `POST /cases/authoritative/{id}/open` in any automated test against a real database | It writes to SQLite, and the freeze records the baseline database SHA-256 |

## 1. Batch order (small, prioritised)

| Batch | Priority | Theme | Findings closed | Backend change |
|---|---|---|---|---|
| B0 | P0 (enabler, test-only) | Deterministic test isolation | E2-F04 | None |
| B1 | P0 | Phase 5 ground-truth gate and evaluation copy | E2-F01, UI-06 | None |
| B2 | P0 | Phase 4 claims and three-level verification chips | E2-F02, UI-03 | None |
| B3 | P1 | Canonical stage names | E2-F03 | None |
| B4 | P1 | Provenance defaults, provider pill, route meta | UI-04, UI-05, UI-10 | None |
| B5 | P2 | Frozen research evidence panel (read-only) | E2-F05, UI-08, UI-09 | None (Option A) |
| B6 | P2 | KG-uplift and parity wording regression tests | UI-07 | None |

Each batch is one commit with a rollback tag (§5). No batch begins until the previous batch's tests are green on the P2 baseline.

---

## B0 — Test isolation (E2-F04)

### Root cause (static analysis; runtime `NOT_VERIFIED`)

1. `api/client.ts:58` sets `DEFAULT_BASE_URL = 'http://localhost:8000/api/v1'` and `client.ts:131` calls the real `fetch`. `VITE_API_BASE_URL` is read at `:61`, and no test environment sets it.
2. `AnalysisWorkspaceView.vue:295-304` has `watch(..., { immediate: true })` on `[route.query.runId, store.facts.runId]`. It calls `loadInvestigationData`, which calls `generationService.getResearchTrace(runId)` at `:208`, i.e. `GET /generation-runs/{id}/research-trace` (`generationService.ts:34-36`).
3. The failure is swallowed: `:211-213` is `catch (err) { console.warn(...) }`. A refused connection therefore never fails the test, which matches "tests pass but print ECONNREFUSED".
4. The shared helper `installBackend()` (`__tests__/helpers/lineageFixtures.ts:159-208`) spies `caseService.listAuthoritative/getAuthoritative`, `ticketService.get`, `generationService.get/listRuns` and `ruleService.get`. It does **not** spy `generationService.getResearchTrace`, `ruleService.getValidations`, `ruleService.getTranslations` or `evaluationService.listForRule`.
5. Per-spec spies exist in `app43Batch2Workspace.spec.ts` (at 1302, 1354, 1423, 1445, 1464, 1482, 1503) and others, but not in `app43Batch1Shell.spec.ts`, which uses `installBackend()` alone and mounts `AnalysisWorkspaceView` after `beginInvestigation` (lines 233-240). That is the strongest candidate source. Other specs that mount run/trace views without a `getResearchTrace` spy (`app3Batch1`, `app42Batch1`, `app42Batch1a`, `generationRuns`) are candidates only if those views reach the call. `GenerationRunDetailView.vue` has no `getResearchTrace` reference, so they are probably not sources.
6. `vi.restoreAllMocks()` runs in `beforeEach` (`app43Batch1Shell.spec.ts:40`, `app43Batch2Workspace.spec.ts:46`). A request still in flight from the previous test can then reach the real `fetch`.
7. `vite.config.ts` has no `setupFiles` and no `test.env`. No global network guard exists.

E3 step 1 pins the actual caller by running the suite and recording which spec prints the error.

### Files and changes

| File | Change |
|---|---|
| `frontend/vite.config.ts` (test block only) | Add `setupFiles: ['./src/__tests__/setup/networkGuard.ts']` and `env: { VITE_API_BASE_URL: 'http://api.test.invalid/api/v1' }`. The `.invalid` TLD cannot resolve, so a test can never reach `localhost:8000`, a developer's live backend, or Splunk |
| `frontend/src/__tests__/setup/networkGuard.ts` (new) | `beforeEach`: `vi.stubGlobal('fetch', guard)`, where `guard` records `{method, url}` and rejects with `new TypeError('Failed to fetch')`. `afterEach`: expose recorded calls; in **strict mode** (enabled in B0 step 3) fail the test with a message listing unmocked calls. No socket is ever opened |
| `frontend/src/__tests__/helpers/lineageFixtures.ts` | Extend `installBackend()` with default spies for `generationService.getResearchTrace` (rejects `notFound('research trace')`, modelling a missing trace honestly), `ruleService.getValidations`/`getTranslations` (`[]`), and `evaluationService.listForRule` (`[]`), each overridable through the existing `over` argument. These are test fixtures only, never product data |
| `frontend/src/__tests__/app43Batch1Shell.spec.ts` and any spec the guard flags | Mount through a tracked helper and add `afterEach(() => wrapper.unmount())` plus `await flushPromises()` so no request outlives its test |
| `frontend/src/__tests__/apiClient.spec.ts` | No change. It captures `global.fetch` at module load and restores it, and the guard is compatible with that |

### Steps inside B0

1. Run the suite with the guard in **record-only** mode and list every unmocked call (path, spec, test).
2. Fix each offender with an explicit mock (prefer `installBackend()` defaults).
3. Flip the guard to **strict** so any future unmocked call fails the test.

### Tests

| Test | Assertion |
|---|---|
| `networkGuard.spec.ts` (new) | An unmocked `fetch` is rejected without opening a socket; the recorded URL starts with `http://api.test.invalid` |
| Full suite, strict mode | Zero recorded unmocked calls; stdout contains no `ECONNREFUSED` and no `localhost:8000` |
| `installBackend.spec.ts` (new, small) | After `installBackend()`, mounting `AnalysisWorkspaceView` with a `runId` records zero `fetch` calls |

### Risks

- Strict mode may expose several specs that silently depended on swallowed failures. This is expected and is the purpose of the step.
- Rollback: revert the B0 commit. Product code is untouched.

---

## B1 — Phase 5 ground-truth gate (E2-F01, UI-06)

### Exact existing behavior (confirmed from source)

| # | Behavior | Evidence |
|---|---|---|
| 1 | The local `EvaluationRecord` interface omits `ground_truth_status`, `benchmark_type` and `leakage_status`. It declares fields the backend schema does not have: `dataset_name`, `status`, `created_at`, `events_analyzed` | `Phase5Evaluation.vue:25-42` vs `backend/api/schemas/evaluation.py` and `types/evaluation.ts` |
| 2 | Ground-truth availability is never read. The matrix gets `:ground-truth-available="true"` | `Phase5Evaluation.vue:451` |
| 3 | Precision, recall, F1 and FPR are derived from counts and rendered whenever a record exists. `countsComplete` only tests non-null. Nothing tests `ground_truth_status`, and nothing tests `benchmark_type` or `leakage_status` | `:97-106`, `:172-313`, `:456-475` |
| 4 | A recorded metric with no counts is still displayed | `:228-231`, `:266-268`, `:309-311` |
| 5 | Status vocabulary does not match the backend. Success is `COMPLETED`/`SUCCESS`, but the backend emits `EVALUATED`, `PARTIALLY_EVALUATED`, `GROUND_TRUTH_UNAVAILABLE` | `:79-95` vs `evaluation.py` field description. Result: backend `EVALUATED` falls to the generic "EVALUATION: EVALUATED" warn badge (`:151`), and `PARTIALLY_EVALUATED` shows the incomplete banner while the rates still render |
| 6 | A hard-coded "Authoritative Scientific Alignment" box claims "No synthetic extrapolation or cross-case data leakage" | `:517-518` |
| 7 | Copy claims "empirical detection efficacy", and claims "Sysmon EventID 1 process creation events" as the dataset for every case. Case 03 is a network connection | `:326`, `:337`, `:573-577` |
| 8 | The first matching record is used. No ordering is applied | `:55-59` |
| 9 | The `Total Telemetry Events` fact falls back to `events_analyzed`, which is not in the backend schema | `:108-123` |

By contrast, `EvaluationView.vue:835-865` gates correctly on `ground_truth_status` and the store's `isConfusionMatrixComplete` (`evaluationWorkbench.ts:82-87`), and shows leakage banners (`EvaluationView.vue:814-832`). Its metric cards do not check `evaluation_status` (partial evaluations), which is a smaller residual gap.

The backend nulls counts and rates when ground truth is unavailable (field descriptions in `evaluation.py`). The Phase 5 gate therefore holds only implicitly and by contract, and it is not enforced in the UI.

### Minimum corrective change

| File | Change |
|---|---|
| `frontend/src/components/workspace/Phase5Evaluation.vue` | (a) Replace the local interface with `EvaluationRunResponse` from `@/types/evaluation`. Remove the invented fields. (b) Add `metricsEligible` = `ground_truth_status === 'AVAILABLE' && evaluation_status === 'EVALUATED' && tp,fp,tn,fn all non-null`. (c) Show rates only when `metricsEligible`. Otherwise show `NOT_EVALUATED` with the reason (no ground truth, partial, counts missing). (d) Pass the real `groundTruthAvailable` to `ConfusionMatrix`. (e) Delete the recorded-metric-without-counts branches. (f) Select the newest record by `evaluated_at`. (g) Map the backend vocabulary (`EVALUATED`, `PARTIALLY_EVALUATED`, `GROUND_TRUTH_UNAVAILABLE`); unknown values render `UNKNOWN: <raw>`. (h) Replace the static alignment box with the scope strip. (i) Reword the copy: "Controlled Benchmark Evaluation", and name the benchmark scope rather than "empirical efficacy"; remove the blanket "Sysmon EventID 1" claim. (j) Keep the existing contradiction notice, inside the gate |
| `frontend/src/components/evaluation/EvaluationScopeStrip.vue` (new, small) | Presentational. Shows `ground_truth_status`, `benchmark_type`, `leakage_status`, `evaluation_status`, `evaluated_at` through `StatusBadge`, plus the UNRESOLVED and LEAKAGE_CONFIRMED banners. Extracted from `EvaluationView.vue:784-832` and reused by both views |
| `frontend/src/views/EvaluationView.vue` | Use `EvaluationScopeStrip`. Add the `PARTIALLY_EVALUATED` withholding rule to the metric-card block. Remove the heuristic `isDevelopmentCase` string matching on UUID rule IDs (`:184-201`) in favour of recorded `benchmark_type` and `leakage_status` only |
| `frontend/src/stores/evaluationWorkbench.ts` | Add a getter `areMetricsEligible` so both views share one definition. Existing getters stay |

Reused interfaces: `EvaluationRunResponse`, `evaluationService.listForRule`, `ConfusionMatrix.vue` (`groundTruthAvailable` prop), `StatusBadge`, `isConfusionMatrixComplete`.

### Tests (update `app43Batch2Workspace.spec.ts` Phase 5 block, `app43Batch2Workspace.spec.ts:789-1237`, and add a new file)

| Test | Assertion |
|---|---|
| Complete counts + `GROUND_TRUTH_UNAVAILABLE` | No precision, recall, F1 or FPR value; matrix shows ground-truth-unavailable; `NOT_EVALUATED` text present |
| Complete counts + `ground_truth_status: AVAILABLE` + `PARTIALLY_EVALUATED` | Rates withheld; partial notice shown |
| `AVAILABLE` + `EVALUATED` + counts complete | Four metrics and scope strip render; `benchmark_type` and `leakage_status` visible |
| Counts null | `—` for cells and `NOT_EVALUATED`; no `0%` |
| Counts present, no ground-truth fields in record | Not eligible; no rates |
| `leakage_status: UNRESOLVED` and `LEAKAGE_CONFIRMED` | Banner visible |
| Zero counts (`tp=0`) with eligibility | Renders `0`, not missing |
| Replay `match_count` present, evaluation absent | No rates anywhere (UI-06) |
| Two records | Newest `evaluated_at` is used |
| Copy | Text contains none of: "empirical detection efficacy", "Authoritative Scientific Alignment", "Sysmon EventID 1 process creation events" |

### Risks and rollback

- Existing tests that use `status: 'COMPLETED'` records without ground-truth fields will fail by design, because they assert the old, ungated behavior. Update their fixtures to the real backend shape.
- Rollback: revert the B1 commit. Files are `Phase5Evaluation.vue`, `EvaluationView.vue`, `evaluationWorkbench.ts`, the new strip and test files.

---

## B2 — Phase 4 scientific claims and verification levels (E2-F02, UI-03)

Prerequisite: P3.

### Remaining claims in `Phase4Verification.vue` (confirmed)

| # | Location | Current text or behavior | What APP-4.4D establishes | Required change |
|---|---|---|---|---|
| 1 | `:762` | "(4) pySigma compilation and AST validation into **production query targets** (Splunk SPL, Elastic DSL)" | Splunk conversion PASS for the three frozen cases. Elastic is not covered. Execution parity is finite and diagnostic | "generated SIEM query translations (targets as recorded for this rule)" |
| 2 | `:762` | "(2) Field whitelist validation against **Sysmon EventID 1 schema**" | The whitelist uses the recorded allowed schema. The C2 case is network telemetry. Raw and CIM field compatibility is FAIL in all three cases | "against the allowed log-source schema recorded for this run" |
| 3 | `:483` | "Selected fields belong to **verified Sysmon EventID 1 schema. Zero invented attributes.**" shown as static copy beside any status | Same as 2. The line also reads as true when the gate status is FAIL or NOT_RECORDED | Make the text depend on `fieldWhitelistGateStatus`; state the checked schema from `allowedSchema`; drop "Zero invented attributes" |
| 4 | `:450` | "Algorithmic gates **reject ungrounded LLM hallucinations**" | Gates check the draft against recorded constraints | "Deterministic gates check the draft against recorded schema, field and technique constraints before compilation" |
| 5 | `:429`, `:522-528`, header comment `:4` | "pySigma **AST**" and "target pipeline validation" | pySigma parse, schema and conformance PASS: structural and syntactic only | Label "pySigma parse and conformance". Add "structural and syntactic only" |
| 6 | `:738` | Hard-coded "Splunk Enterprise (sysmon pipeline)" and "Elasticsearch / OpenSearch (ecs pipeline)" | `TranslationRunResponse` carries `target_backend` and `pipeline` | Show recorded `target_backend` and `pipeline`; `NOT_RECORDED` if absent. Pattern: `RuleDetailView.vue:686-689` |
| 7 | `:785-787` | **Unconditional** emerald "pySigma syntax conforming; ready for benchmark replay" | A failed or unrecorded validation would still show it | Remove "ready for benchmark replay". Show a neutral status derived from the three chips |
| 8 | `:139`, `:157`, and the type `VerificationState` | "GATE PASSED / CONFORMING" and "CONFORMANCE_VERIFIED", both from one `verificationState`, neither naming the level | UI-03 | Replace with three labelled chips (below) |
| 9 | `PhaseExplanation` limitations at `:763-771` | Already revised in the working tree (uncommitted) | Matches D2 limitation 7 | Keep as is. Do not overwrite |
| 10 | Phase 4 | Recorded `field_compatibility` and `pipeline_field_compatibility` are not displayed (no occurrence in the file) | D2: raw FAIL, CIM FAIL/NOT_EVALUATED | Show at L2, same pattern as `RuleDetailView.vue:719-737` |

### Three-level chips

| Chip | Source | States | Label rule |
|---|---|---|---|
| Specification verification (Stage 9) | `stage9ValidationStatus`, gate pills | VERIFIED, FAILED, NOT_RECORDED | "SPEC VERIFICATION: …" |
| Sigma validation | `verificationState` (pySigma plus schema plus conformance) | PASS, FAIL, CONFLICTING, NOT_RECORDED | "SIGMA VALIDATION: …" |
| Deployment readiness | none persisted | fixed NOT_ASSESSED | "DEPLOYMENT READINESS: NOT ASSESSED" with tooltip |

No single chip is labelled VERIFIED without its level name.

### Files

| File | Change |
|---|---|
| `frontend/src/components/workspace/Phase4Verification.vue` | Items 1-8 and 10 above |
| `frontend/src/components/common/VerificationLevelChips.vue` (new) | Presentational. Props: three states. Tooltip text per level |
| `frontend/src/views/RuleDetailView.vue` | Use the chips in the rule header (UI-03 consistency). Its existing translation display is the reference and stays |
| `frontend/src/views/RulesCatalogView.vue` | Only if it renders a single pass/verified badge per row (`last_validation_status` exists on the rule summary). Relabel as "Sigma validation". Audit first and skip if absent |

### Tests

| Test | Assertion |
|---|---|
| Header with validation PASS | Contains "SIGMA VALIDATION", "SPEC VERIFICATION" and "DEPLOYMENT READINESS: NOT ASSESSED"; no lone "VERIFIED" chip |
| Validation FAIL or NOT_RECORDED | No emerald "conforming" or "ready" pill anywhere |
| Whitelist FAIL | No "belong to verified … schema" text |
| Translation with `pipeline: 'sysmon'`, `target_backend: 'splunk'` | Shows recorded values; with fields null shows `NOT_RECORDED` |
| Copy | Text contains none of: "production query", "ready-to-run", "ready for benchmark replay", "Zero invented attributes", "reject ungrounded" |
| Existing app43 Phase 4 tests | Updated to the new labels |

### Risks and rollback

Existing assertions on the old badge text (`GATE PASSED / CONFORMING`, `CONFORMANCE_VERIFIED`, tests around `app43Batch2Workspace.spec.ts:472-789` and `:1372-1415`) must be rewritten. Rollback: revert the B2 commit.

---

## B3 — Canonical stage names (E2-F03)

Decision: backend name `ENRICHMENT_COMPLETED` is canonical. See `E2_INFORMATION_ARCHITECTURE.md` §6. Do not rename any backend stage.

| File | Change |
|---|---|
| `frontend/src/utils/canonicalStages.ts` (new) | One `CANONICAL_STAGES` array (12 entries, orders and names as `generation_workflow_service.py:1799-1812`), `normalizeStageName()` that maps legacy `TICKET_ENRICHED` to `ENRICHMENT_COMPLETED` on input only, and the human labels already in use ("Ticket Enriched" stays as a label) |
| `frontend/src/types/generation.ts:6-18, 27` | `PipelineStageName` uses `ENRICHMENT_COMPLETED`. Keep a documented, separate `LegacyStageAlias` for `TICKET_ENRICHED`. The stage type no longer lies about runtime data |
| `frontend/src/components/pipeline/PipelineStepper.vue` (`:12`, `:74-77`, `:134-135`) | Canonical key is `ENRICHMENT_COMPLETED`. Remove the bidirectional alias swap in favour of `normalizeStageName` |
| `frontend/src/views/GenerationRunDetailView.vue` (`:103-104`, `:266`, `:285`, `:1828-1829`) | Same, by import |
| `frontend/src/views/GenerationRunsView.vue:33` | Same |
| `frontend/src/components/workspace/TechnicalAuditDrawer.vue:53-66` | Import the shared constant (no behavior change) |
| `frontend/src/components/workspace/Phase2Intelligence.vue:400` | Copy: `RETRIEVAL_COMPLETED → KG_COMPLETED → FUSION_COMPLETED → CONTEXT_BUILT` |

**Not touched:** `ResearchTraceDetailView.vue` and backend files. Historical docs (`APP4B2`, `APP4B3`, `APP4B7`, `APP4_UI_UX_DESIGN_SYSTEM.md`) are superseded by the acceptance matrix and are not edited.

Tests: fixtures that use `TICKET_ENRICHED` as an emitted step name (`app42Batch1.spec.ts:67`, `app42Batch1a.spec.ts:95`, `app42Batch2.spec.ts:408,476`, `generationRuns.spec.ts:56,439-440`, `pipelineStepper.spec.ts:24,43,58`) change to `ENRICHMENT_COMPLETED`. New tests:

| Test | Assertion |
|---|---|
| Stepper fed `ENRICHMENT_COMPLETED` | Stage 3 shows the recorded status |
| Stepper fed legacy `TICKET_ENRICHED` | Still resolves, through `normalizeStageName`, and never displayed as the canonical name |
| Constant parity | `CANONICAL_STAGES` matches the 12 names in `generation_workflow_service.py`, asserted from a fixture list, not a live backend |
| Drawer, detail view and runs list | Same 12 names in the same order |

Risk: low. The label for stage 3 in the run inspector changes from the `TICKET_ENRICHED` text to `ENRICHMENT_COMPLETED`. Rollback: revert the B3 commit.

---

## B4 — Provenance defaults, provider pill, route meta (UI-04, UI-05, UI-10)

| File | Change |
|---|---|
| `frontend/src/stores/system.ts:38,42` | `researchCheckpoint` (fallback literal `'f38dd00'`) and `appCheckpoint` (fallback is a dash placeholder) return `null`, rendered `NOT_RECORDED`, when no health response exists |
| `frontend/src/views/SystemStatusView.vue:103,107` | Remove the `'f38dd00'` and `'2ff3ad7'` fallbacks. Show `NOT_RECORDED` until a probe succeeds |
| `frontend/src/components/layout/AppSidebar.vue:210,218` | Same: hide the checkpoint badge, or show `NOT_RECORDED`, when no health is loaded |
| `frontend/src/components/workspace/WorkspaceHeader.vue:111-120` | `provider-live` only when `provider_mode === 'EXTERNAL_LIVE_PROVIDER'` is explicitly passed; otherwise `provider-unknown` with a neutral style and the text `UNKNOWN` |
| `frontend/src/router/index.ts` (meta only) | Align `title` and `breadcrumb` for `/dashboard`, `/cases` and `/research` with the nav labels. No path or name changes |

Tests: no health response → no hash-like literal in header, sidebar or system view. Failed probe after a success → DISCONNECTED and no stale "Connected". Header with a non-controlled, unrecorded provider → neutral, not live. Route table assertion (`app43Batch1Shell.spec.ts:155-163`) still passes unchanged.

Risks: tests that assert `#f38dd00` or `f38dd00` text will change. Rollback: revert the B4 commit.

---

## B5 — Frozen research evidence panel (E2-F05)

Default is Option A (no backend change). Option B (additive read-only endpoint) is not planned unless approved. See `E2_CASE_STORY_CONTRACT.md` §6.2.

| File | Change |
|---|---|
| `scripts/gen_app44d_frozen_snapshot.py` (new; not in the freeze manifest) | Reads, never writes, the frozen files. Verifies each file's SHA-256 against `APP44D_FREEZE_MANIFEST_V2.json` and aborts on mismatch. Emits the generated module. Uses only the fields listed in the §6.3 table; any field not found in its artifact is emitted as absent, so the UI shows `NOT_RECORDED`. If a per-case validation value is not in `outputs/rule_validation/summary.json` (its per-case structure was not inspected in E2), the source is the D2 report text with `source` set to that document |
| `frontend/src/data/app44dFrozenEvidence.generated.ts` (new, generated) | Typed data with `source`, `sha256`, manifest version and the manifest's own hash |
| `frontend/src/types/frozenResearch.ts` (new) | Types for the record contract |
| `frontend/src/components/cases/FrozenResearchEvidencePanel.vue` (new) | Read-only panel. Sections: specification, Sigma YAML, SPL, validation statuses, telemetry compatibility, replay observations, parity (29/30 observed and 29/29 constrained), counterexample, provenance and hashes, limitations. Uses `PanelCard`, `CodeViewer`, `StatusBadge`. A persistent `FROZEN` chip. No download, no external links |
| `frontend/src/views/AuthoritativeCasesView.vue` | Add an "Evidence" entry per case. The selection state is an enum-validated `?evidence=<slug>` query value, ignored if not one of the three slugs. **No new route.** Existing open and project behavior is unchanged. The panel never calls `caseService.openAuthoritative` |
| `frontend/src/__tests__/frozenResearch.spec.ts` (new) | See below |
| `package.json` | Optional script `gen:frozen` only if the maintainers want it. Not required |

Link-by-hash: the panel may offer "Open projected rule" only when `RuleSummaryResponse.artifact_sha256` equals the recorded `sigma_rule.yml` hash; otherwise `NOT_LINKED`.

### Tests

| Test | Assertion |
|---|---|
| Staleness | The module's embedded manifest SHA-256 equals the manifest file hash, so the module cannot silently drift |
| Three cases render | Slugs, display names, YAML, SPL, hashes |
| Parity | Shows `29/30`, `96.67%`, `29/29`, "tested domain" and `SGD212_012` together. The page never contains "equivalent" or "production-ready" |
| Replay | F1 appears only beside `DIAGNOSTIC_ONLY` and `SPECIFICATION_LEVEL_CONTROLLED_REPLAY`. The MDE section shows no precision, recall or F1 |
| C2 | CIM compatibility renders `NOT_EVALUATED`, not FAIL |
| No path exposure | Rendered DOM and all hrefs contain no `outputs/` or filesystem path, and the router receives only slug values; an unknown `?evidence=` value renders not-found |
| No write | `caseService.openAuthoritative` and any POST are not called when the panel mounts (spy asserts zero calls) |
| Frozen vs live | The panel states "Recorded research artifact. Not a live run." and shows no live ticket, run or rule ID unless the hash link rule holds |

Risks: generated data is a copy. Mitigation is the staleness test and the embedded hashes. Rollback: revert the B5 commit; no other batch depends on it.

---

## B6 — KG uplift and parity wording regression tests (UI-07)

Test-first. Change code only if a test fails.

| File | Change |
|---|---|
| `frontend/src/__tests__/kgUplift.spec.ts` (new) | `NoKgVsKgComparison` with `ONE_ARM_FAILED`, `BOTH_ARMS_FAILED`, verdict `NOT_EVALUATED` and `INSUFFICIENT_EVIDENCE` shows no Δ and no improvement wording. A paired record with a verdict and evidence shows the Δ values from backend fields |
| `frontend/src/components/research/NoKgVsKgComparison.vue` | Only if the test fails: gate the Δ blocks (`:247,253,628-636`) on a valid paired record |
| Global copy test (new, shared with B1, B2 and B5) | A rendered-text scan of key views for the prohibited strings in `E2_CASE_STORY_CONTRACT.md` §8 |

---

## 2. New API contract

**None is required for B0-B4, B6.** B5 uses a build-time snapshot with no API.

Optional, only with explicit approval (Option B): `GET /api/v1/research/app44d/cases` and `GET /api/v1/research/app44d/cases/{case_key}`. Read-only, `case_key` restricted to the three-slug enum, content loaded from manifest-verified files into memory, no path parameter, no directory listing, no file download, response limited to the §6.3 fields. It would add a backend router and schema, so by UI-11 it is out of scope for E3 unless approved.

## 3. Files E3 will not touch

Every path in `APP44D_FREEZE_MANIFEST_V2.json`; `docs/research/app44d/*`; the baseline database and archived ZIP; `backend/**`; `outputs/**`; `datasets/**`; historical frontend design docs.

## 4. Unresolved backend and API dependencies

| # | Item | Status | Handling |
|---|---|---|---|
| D1 | No persisted deployment-readiness field exists in any schema | Confirmed | Fixed `NOT_ASSESSED` constant. No backend change needed |
| D2 | `EvaluationRunResponse` has no run ID, no dataset name and no event count | Confirmed from schema | Scope comes from `benchmark_type`. The dataset identity may be in `evidence_card_json` (its shape was not inspected). The UI shows `NOT_RECORDED` otherwise |
| D3 | `provider_mode` is read from untyped `step_metadata` or the run. The backend schema defines no typed provider field | Not verified that it is persisted | If absent, the UI shows `UNKNOWN`. That is accurate, so it does not block |
| D4 | `GET /rules/{id}/provenance` returns an untyped `lineage` dict | Confirmed | Show as raw audit JSON only |
| D5 | Per-case validation structure in `outputs/rule_validation/summary.json` | Only the environment header was inspected | The B5 generator resolves it, or falls back to the D2 report text with an explicit `source` |
| D6 | Whether the seeded authoritative rule hash equals the manifest `sigma_rule.yml` hash | Not compared | Resolved at runtime by the link-by-hash rule |
| D7 | Whether the baseline database holds any `TICKET_ENRICHED` rows | Not queried (DB boundary) | Alias tolerance stays, so it does not block |
| D8 | Option B backend endpoint | Needs a user decision | Default is Option A |
| D9 | Node toolchain in the E3 shell | Missing in E2 | Precondition P1 |

## 5. Rollback plan

- One commit per batch, with explicit-path staging. Tag before each: `app44e-e3-pre-B<n>`.
- Rollback of a batch is `git revert <batch-commit>`. Batches are independent except that B1, B2 and B5 reuse B0's test infrastructure.
- Product behavior only changes where a claim is removed or a gate is added. No data model, route, store contract or service signature changes, so a revert restores the old view with no data migration.
- After every batch and every rollback, re-run the freeze hash check (P5) and the full suite.
- If B0 strict mode causes broad failures, fall back to record-only mode and fix the offenders per batch. Do not disable the guard.

## 6. Required test summary

| Area | Test file | Batch |
|---|---|---|
| Network isolation | `networkGuard.spec.ts`, `installBackend.spec.ts` | B0 |
| Phase 5 gate | extended `app43Batch2Workspace.spec.ts`, new `evaluationGate.spec.ts` | B1 |
| Phase 4 claims and chips | extended `app43Batch2Workspace.spec.ts`, new `verificationLevels.spec.ts` | B2 |
| Stage names | `pipelineStepper.spec.ts`, `generationRuns.spec.ts`, new `canonicalStages.spec.ts` | B3 |
| Provenance defaults and provider | new `provenanceDefaults.spec.ts` | B4 |
| Frozen panel | `frozenResearch.spec.ts` | B5 |
| KG uplift and prohibited copy | `kgUplift.spec.ts`, shared copy scan | B6 |
