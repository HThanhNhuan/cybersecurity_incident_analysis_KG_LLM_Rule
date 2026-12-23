# APP-4.4E / E2 — Case Story Contract

- Date: 2026-11-18
- Status: PROPOSED CONTRACT for E3 (documentation only)
- Companion documents: `E2_INFORMATION_ARCHITECTURE.md`, `E2_IMPLEMENTATION_PLAN.md`, `E2_ACCEPTANCE_MATRIX.md`
- Constraint: no backend stage, response schema or database change. All contracts below are satisfied by existing responses or by read-only frozen files.

## 1. Authoritative lineage: Ticket → Run → Rule → Evaluation

The chain is established only by backend records. URL parameters, `sessionStorage` and case-name matching are navigation hints, never evidence. This is already the rule in `activeInvestigation.ts:4-20`.

| Link | Join key (from existing types) | Source | Direction |
|---|---|---|---|
| Ticket ← Run | `GenerationRunResponse.ticket_id` (internal) and `ticket_business_id` | `types/generation.ts:86,101`; `AnalysisWorkspaceView.vue:182-198` | Run points to Ticket |
| Run ← Rule | `GenerationRunResponse.rule_id`; `RuleDetailResponse.generation_run_id` | `types/generation.ts:103`; `types/rules.ts` | Both must agree (`AnalysisWorkspaceView.vue:222-230`) |
| Rule ← Evaluation | `EvaluationRunResponse.rule_id` | `types/evaluation.ts` | Evaluation points to Rule |
| Rule ← Replay | `ReplayRunResponse.rule_id` | `types/replay.ts` | Replay points to Rule |
| Case → Run/Rule | `AuthoritativeCaseSummary.generation_run_id`, `rule_id` | `types/cases.ts` | Frozen projection only |
| Cross-check | `GET /rules/{id}/provenance` returns `lineage: Record<string, unknown>` | `types/provenance.ts` | Untyped, so display as raw audit JSON only. Do not parse into claims |

Contract rules:

1. **No direct Evaluation → Run link exists.** `EvaluationRunResponse` has no `generation_run_id`. An evaluation belongs to a run only transitively through its rule. The UI must say "evaluation recorded for this rule" and not "for this run".
2. **No Replay → Evaluation link exists.** Replay match counts and evaluation confusion matrices are separate artifacts and are not combined (UI-06).
3. **Resolution states** are the existing ones: `UNRESOLVED`, `VERIFYING`, `VERIFIED`, `PARTIAL` (e.g. no rule), `INVALID`, `ERROR` (`activeInvestigation.ts:29-35`). Only `VERIFIED` may carry a "verified lineage" chip. `PARTIAL` renders as "Partial lineage" with the missing link named.
4. **Identity is never synthesised.** Incident, run, rule and evaluation IDs are rendered exactly as returned. If a link is missing, the field shows `NOT_RECORDED`. Never derive an ID from a title, case name, ticket business ID or UUID prefix (UI-10).
5. **Fetch scoping** is unchanged. Rule-scoped lists are filtered to the active `rule_id` (`AnalysisWorkspaceView.vue:244,256,269`).
6. **Selecting among several evaluations.** `Phase5Evaluation.vue:55-59` takes the first match with `Array.find` and assumes backend order. E3 must select the newest by `evaluated_at` explicitly, and offer the history at L2.

## 2. Frozen versus live

| Dimension | Live | Frozen (APP-4.x authoritative projection) | Frozen (APP-4.4D research artifacts) |
|---|---|---|---|
| Origin | Created by `POST /tickets/{id}/generation-runs` | Projected into SQLite by `authoritative_seed_loader.py` | Files in `outputs/`, `datasets/`, `docs/research/app44d/`, hash-listed in `APP44D_FREEZE_MANIFEST_V2.json` |
| Run mode | e.g. `LIVE_GENERATION`, `CONTROLLED_*` | `FROZEN_DEMO` (`authoritative_seed_loader.py:236`) | No run, no ticket, no rule row |
| Stage evidence | `EXECUTED`, per-stage metadata | `IMPORTED_FROZEN` or `NOT_AVAILABLE` per stage (`:253-260`) | Not applicable |
| Identifiers | UUID run/rule/evaluation | Deterministic UUIDs derived from case id (`:398`) | Case slugs only, for example `case_01_powershell_encoded` |
| Mutability | Writes on user action | Idempotent write via `POST /cases/authoritative/{id}/open` | **Read-only** |

Rules (UI-08):

1. A frozen artifact is **not** a live ticket, run or rule. Every surface that shows frozen content carries a persistent `FROZEN` chip and the sentence "Recorded research artifact. Not a live run."
2. The three APP-4.4D case slugs equal the three authoritative case IDs by name (`authoritative_seed_loader.py:49,58,67` and the manifest paths). **Equal names are not equal artifacts.** The seed loader does read `sigma_rule.yml` from the rule-generation directory (`:172`) and stores `artifact_sha256=sigma_sha` (`:411`), but E2 did not compare that stored hash with the manifest hash.
3. **Link-by-hash rule.** The frozen-evidence panel may show a "Open projected rule" link only when `RuleSummaryResponse.artifact_sha256` returned by the backend equals the manifest `sha256` of that case's `sigma_rule.yml`. Otherwise it shows `NOT_LINKED` with reason "Artifact hash not confirmed equal". It never infers a link from the shared name.
4. `POST /cases/authoritative/{id}/open` writes to SQLite. The frozen-evidence panel must never call it. Existing `/cases` behavior is unchanged and requires an explicit user click.
5. Frozen-run stages marked `NOT_AVAILABLE` render as `NOT_AVAILABLE`, never as `SUCCESS`, in story and technical views.

## 3. Five-phase contract

Each phase table has nine fields. "Source API" means an existing service call or persisted artifact. Phases 2 and 3 are documented from their `PhaseExplanation` blocks, props and stage mapping; their field-level rendering was not audited line-by-line in E2 and is marked accordingly.

### Phase 1 — Incident Intake

| Field | Contract |
|---|---|
| Question | What is the incident, as ingested? |
| Input | Raw threat report or alert payload recorded on the ticket |
| Processing | Normalisation, hashing, quality gate, observable extraction (stages 1-3) |
| Output | Title, severity, canonical entities, observable ledger |
| Evidence & provenance | `raw_hash` on the ticket record; step statuses for `CREATED`, `TICKET_INGESTED`, `ENRICHMENT_COMPLETED` |
| Scientific limitations | Intake does not establish attribution or infrastructure. Observables are unexpanded (`Phase1Intake.vue:315`) |
| Primary action | Proceed to Phase 2 |
| Missing-data behavior | No ticket → `NOT_RECORDED` per field with reason. Frozen run stages 2-3 → `NOT_AVAILABLE` |
| Source component | `Phase1Intake.vue` |
| Source API | `ticketService.get`, `generationService.get` (steps), `generationService.getResearchTrace` (ST-2) |

### Phase 2 — Intelligence & Evidence

| Field | Contract |
|---|---|
| Question | What evidence was retrieved and selected? |
| Input | Observables and ATT&CK techniques from Phase 1 |
| Processing | Retrieval, KG expansion, fusion, context build (stages 4-7). **Copy must use canonical names** `RETRIEVAL_COMPLETED`, `KG_COMPLETED`, `FUSION_COMPLETED`, `CONTEXT_BUILT`; currently `Phase2Intelligence.vue:400` uses non-canonical names |
| Output | Ranked candidates, traversed edges, selected context slots |
| Evidence & provenance | Evidence snapshot and trace records. IDs shown exactly as persisted |
| Scientific limitations | A KG that was *traversed* is not a KG that *improved* the result. "KG contribution/uplift" appears only per UI-07 §5. The context budget prunes nodes (`Phase2Intelligence.vue:405`) |
| Primary action | Proceed to Phase 3 |
| Missing-data behavior | No trace → `NOT_RECORDED`. No evidence → empty state, not placeholder items |
| Source component | `Phase2Intelligence.vue` |
| Source API | `generationService.getResearchTrace`, `run.evidence_snapshot` |

### Phase 3 — Detection Proposal

| Field | Contract |
|---|---|
| Question | What did the model propose, and under which provider mode? |
| Input | Budgeted context, log-source constraints, schema rules |
| Processing | Draft generation (stage 8) |
| Output | Unverified draft specification |
| Evidence & provenance | Provider mode and provider identity as recorded; context manifest |
| Scientific limitations | The proposal is an unverified draft (`Phase3Proposal.vue:759`). A controlled provider is not live inference |
| Primary action | Proceed to Phase 4 |
| Missing-data behavior | Provider not recorded → `NOT_RECORDED`/`UNKNOWN`, neutral style (UI-05) |
| Source component | `Phase3Proposal.vue`, provider pill in `WorkspaceHeader.vue` |
| Source API | `run.steps[DRAFT_GENERATED].step_metadata`, `run.detection_specification`, trace |

Provider vocabulary:

| Presented as | Allowed only when |
|---|---|
| Controlled provider execution | `provider_mode === 'CONTROLLED_TEST_PROVIDER'`, or recorded mode/architecture contains CONTROLLED/FROZEN |
| Live external inference | `provider_mode === 'EXTERNAL_LIVE_PROVIDER'` explicitly recorded |
| `UNKNOWN` | Anything else, including a bare `LIVE_GENERATION` |

### Phase 4 — Verification & Sigma Rule

| Field | Contract |
|---|---|
| Question | What was checked, and what Sigma and SIEM artifacts resulted? |
| Input | Unverified draft spec |
| Processing | Stage 9 spec checks, compile (10), pySigma validation (11), rule ready (12), SIEM conversion |
| Output | Sigma YAML, validation records, translation records |
| Evidence & provenance | `ValidationRunResponse` (`pysigma_valid`, `schema_valid`, `conformance_status`), `TranslationRunResponse` (`target_backend`, `pipeline`, `conversion_status`, `field_compatibility`, `pipeline_field_compatibility`) |
| Scientific limitations | Passing Sigma validation and conversion shows structural conformance only. It does not show execution equivalence, telemetry compatibility, detection effectiveness or deployment readiness. APP-4.4D recorded raw and CIM field compatibility FAIL for all three frozen cases, and a Python/Splunk mismatch (`D2_SIGMA_CORRECTNESS_AUDIT.md` §7) |
| Primary action | Proceed to Phase 5 |
| Missing-data behavior | Validation absent → `NOT_RECORDED`. Translation failed → show `error_message` |
| Source component | `Phase4Verification.vue` |
| Source API | `ruleService.get`, `getValidations`, `getTranslations`, trace `validation` |

Phase 4 must show **three** labelled chips (specification verification, Sigma validation, deployment readiness), per `E2_INFORMATION_ARCHITECTURE.md` §8. Recorded `target_backend`, `pipeline` and `field_compatibility` must be shown (pattern at `RuleDetailView.vue:686-733`) instead of the hard-coded target labels at `Phase4Verification.vue:738`.

### Phase 5 — Detection Evaluation

| Field | Contract |
|---|---|
| Question | What does recorded ground-truth evaluation evidence say about this rule? |
| Input | Rule, plus an evaluation record for that rule |
| Processing | Backend evaluation against benchmark ground truth (downstream of stage 12) |
| Output | Confusion counts and rates, only when eligible (below) |
| Evidence & provenance | `ground_truth_status`, `benchmark_type`, `leakage_status`, `evaluation_status`, `evidence_card_json`, `evaluated_at` |
| Scientific limitations | The scope is the named benchmark only (`benchmark_type`). The leakage status must be visible. Controlled or synthetic benchmarks are not production effectiveness (APP-4.4D limitation 3) |
| Primary action | Open the full Evaluation view |
| Missing-data behavior | No record → `NOT_EVALUATED`. `GROUND_TRUTH_UNAVAILABLE` → no rates, state shown. `PARTIALLY_EVALUATED` → rates withheld |
| Source component | `Phase5Evaluation.vue`, `EvaluationView.vue` |
| Source API | `evaluationService.listForRule`; `replayService.listForRule` is available but must not feed rates |

**Metric eligibility contract.** Precision, recall, F1 and FPR are displayed only when all of these hold:

1. `ground_truth_status === 'AVAILABLE'`.
2. `evaluation_status === 'EVALUATED'` (backend vocabulary: EVALUATED, PARTIALLY_EVALUATED, GROUND_TRUTH_UNAVAILABLE).
3. `tp`, `fp`, `tn`, `fn` are all non-null.
4. `benchmark_type` and `leakage_status` are present and shown beside the numbers.

Complete counts alone do not satisfy the contract. Replay `match_count` is never an input. Recorded metrics are displayed. A client-side recomputation is allowed only inside the gate, labelled "derived from recorded counts" and used for the existing discrepancy notice.

## 4. Missing-data semantics

| Situation | Display | Never |
|---|---|---|
| Field absent in record | `NOT_RECORDED` + reason | A default value, `0`, `N/A` without reason, or an empty cell |
| Check not applicable or unsupported | `NOT_EVALUATED` + reason | `FAIL` |
| Frozen import lacks stage artifact | `NOT_AVAILABLE` (backend term) | `SUCCESS` |
| Health probe failed or not yet run | `NOT_RECORDED` / DISCONNECTED | A cached checkpoint hash |
| Unrecognised vocabulary value | `UNKNOWN` + the raw value | Treating it as success |
| Value is `0` | `0` | Treating `0` as missing (`ConfusionMatrix.vue:28-31` already distinguishes null from 0) |
| Ground truth unavailable | `GROUND_TRUTH_UNAVAILABLE` | Rates computed from other counts |
| Comparison not paired or evidence insufficient | `NOT_EVALUATED` / `INSUFFICIENT_EVIDENCE` | Any uplift number |

## 5. KG contribution (UI-07)

KG uplift is shown only when the record contains a valid paired comparison (a flat-retrieval arm and a KG-assisted arm over the same ticket) with its supporting evidence. Existing assets already carry the vocabulary (`NoKgVsKgComparison.vue:111-130`: `MEASURABLE_IMPROVEMENT`, `INSUFFICIENT_EVIDENCE`, `NOT_EVALUATED`). The `Δ` metrics at `NoKgVsKgComparison.vue:247,253,628-636` are rendered from backend fields through `formatNullableMetric`. E3 must add a test confirming no `Δ` or verdict renders when either arm failed (`ONE_ARM_FAILED`, `BOTH_ARMS_FAILED`) or the verdict is `NOT_EVALUATED`. Whether those components already suppress them is `NOT_VERIFIED` (source reviewed, not executed). Nothing outside `/research` and the workspace trace may display KG uplift.

## 6. APP-4.4D frozen research presentation (E2-F05)

### 6.1 Cases

| Slug (identifier, not a path) | Display name | Source directory label (provenance text only) |
|---|---|---|
| `case_01_powershell_encoded` | PowerShell Encoded Execution | `outputs/rule_generation/examples/case_01_powershell_encoded` |
| `case_02_scheduled_task` | Scheduled Task Creation | `outputs/rule_generation/examples/case_02_scheduled_task` |
| `case_03_c2_network_connection` | C2 Network Connection | `outputs/rule_generation/examples/case_03_c2_network_connection` |

All three appear in `APP44D_FREEZE_MANIFEST_V2.json` and verified 72/72 at the start of E2.

### 6.2 Access architecture

| Option | Description | Verdict |
|---|---|---|
| **A (recommended default)** | A one-off build script reads the frozen files read-only, checks each file's SHA-256 against `APP44D_FREEZE_MANIFEST_V2.json`, and emits a generated static module (for example `frontend/src/data/app44dFrozenEvidence.generated.ts`). The module records every source hash and the manifest version. The UI never reads the filesystem at runtime | Needs no backend change, exposes no path, no network or file API. Cost: a copy that can drift. Mitigation: the module embeds the manifest hash and a test fails if it is stale |
| B (needs approval) | Additive read-only `GET /api/v1/research/app44d/cases[/{case_key}]` that serves an allowlisted, manifest-verified in-memory snapshot, with `case_key` validated against the three-slug enum | Single source of truth, but it is a backend addition, so UI-11 requires explicit user approval. Not planned unless approved |

Common to both options:

1. No filesystem path appears in any URL, route param or query. Only the three slug identifiers, validated against an enum. An unknown slug renders not-found. There is no `path`, `file` or `name` parameter.
2. No unrestricted artifact access. Only the fields listed in §6.3 are exposed. No directory listing and no arbitrary download. The SPL and YAML are shown as text, with the file's recorded SHA-256.
3. The displayed hash is the recorded manifest value. It is never recomputed from displayed text, because that could differ by line endings and would imply a verification that did not happen.
4. Everything is read-only. No POST, and no call to `/cases/authoritative/{id}/open`.

### 6.3 Record contract

Every field carries `source` (repo-relative path label) and `sha256` (recorded). A field is omitted, not filled, when its artifact is not recorded, and the UI then shows `NOT_RECORDED`.

| Field | Source artifact | Notes |
|---|---|---|
| `caseKey`, `displayName` | slug enum | — |
| `originalSpecification` | `detection_specification.json` | Verbatim JSON |
| `sigmaYaml` | `sigma_rule.yml` | Verbatim |
| `compilationManifest` | `compilation_manifest.json` | Predicate mappings and recorded limitations |
| `spl` | `outputs/rule_backend/cases/<case>/query.spl` | Verbatim. Label "Generated, not proven equivalent" |
| `splunkTranslation` | `splunk_translation.json` | `conversion_status` as recorded |
| `validationStatuses` | `outputs/rule_validation/summary.json`, cross-referenced with `D2_SIGMA_CORRECTNESS_AUDIT.md` §2 | Sigma validation, Splunk conversion, raw compatibility, CIM compatibility, each as recorded (D2: PASS/PASS/FAIL/FAIL for cases 1-2; PASS/PASS/FAIL/`NOT_EVALUATED` for case 3) |
| `telemetryCompatibility` | Same, plus `telemetry_schema.json` | Never collapsed into one badge |
| `replayObservations` | `app44d_controlled/<exp>/<case>/metrics.json` and `per_event_trace.jsonl`; `app44d_mde_unlabeled/*/summary.json` | See limits below |
| `parityComparison` | `app44d_splunk_parity_verified/<exp>/summary.json`, `per_event_comparison.csv` | See §6.4 |
| `counterexamples` | `counterexamples.json` | Currently `SGD212_012` (case 01) |
| `provenance` | Manifest `version`, experiment IDs, Splunk `10.6.1.1`, dataset SHA-256 `ec82618a…`, `created_at_utc` | Shown at L3 |
| `hashes` | Manifest per-file `sha256` | Shown at L3 |
| `limitations` | `APP44D_FREEZE_ACCEPTANCE.md`, `D2_12`, `D3` | Shown at L0 and not collapsible |

**Replay limits.**

- Controlled replay (D3) is `DIAGNOSTIC_ONLY`, scope `SPECIFICATION_LEVEL_CONTROLLED_REPLAY`, 15 procedure-derived fixtures. Per-case recorded F1: PowerShell 1.0000, Scheduled Task 0.8000, C2 1.0000. Micro-total F1 0.9333. Caveats: it replays specification predicates, not YAML or SPL; leakage clearance is not established; 15 events is too few for effectiveness claims. The UI shows the numbers only with this scope and caveat text, using values read from `metrics.json`. They are never recomputed.
- MDE unlabeled replay shows counts only (5,000 inspected; PowerShell 0 MATCH; Scheduled Task 17 MATCH) and **no** precision, recall or F1 (no trustworthy labels). The C2 network source was unavailable.

### 6.4 Splunk parity display

Display exactly:

| Quantity | Value | Label |
|---|---|---|
| Events | 45 | Controlled synthetic events |
| PARITY / MISMATCH / INDETERMINATE | 29 / 1 / 15 | Per `summary.json` |
| Observed comparable parity | 29/30 = 96.67% | "Observed, finite sample" |
| Constrained comparable parity | 29/29 within the tested domain | "Within the tested domain (PowerShell EventID=1 restriction); not universal equivalence" |
| Counterexample | `SGD212_012`: case 01, EventID=3, Python `MATCH`, Splunk `NO_MATCH` | Always visible next to the constrained figure |

Rules (UI-09). "29/29" is never shown without "tested domain" and the counterexample. The words "equivalent", "equivalence proven", "production-ready" and "validated for deployment" never appear.

## 7. Provenance requirements (UI-12)

A scientific claim is rendered only with all four of:

| Element | Example |
|---|---|
| Provenance | Which artifact or API field it came from (path label or endpoint + record ID) |
| Scope | Dataset or benchmark name, evaluation scope, for example `SPECIFICATION_LEVEL_CONTROLLED_REPLAY` |
| Limitations | At least one limitation sentence, never collapsed |
| State | One term from the §0 vocabulary where information is absent |

A claim missing any element is rendered as `NOT_RECORDED`, with a reason.

## 8. Prohibited claims (copy contract)

Unless backed by a recorded artifact in the same view, the UI must not state: "production query", "ready-to-run", "validated against real SIEM", "detection effectiveness", "empirical detection efficacy" for synthetic or controlled benchmarks, "zero invented attributes", "ready for benchmark replay" (unconditional), "verified" without naming the level, "equivalent", "Operational". These strings are in the E3 regression test list in E2_IMPLEMENTATION_PLAN.md.
