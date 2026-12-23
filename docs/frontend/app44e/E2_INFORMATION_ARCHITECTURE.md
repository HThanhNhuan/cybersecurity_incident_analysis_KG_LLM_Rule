# APP-4.4E / E2 — Information Architecture

- Project: SigmaGen (Vue 3 frontend, existing)
- Phase: APP-4.4E, step E2 (documentation and contract authoring only)
- Date: 2026-11-18
- Status: PROPOSED CONTRACT for E3. Nothing in this document is implemented.
- Companion documents: `E2_CASE_STORY_CONTRACT.md`, `E2_IMPLEMENTATION_PLAN.md`, `E2_ACCEPTANCE_MATRIX.md`

## 0. Evidence basis and conventions

Every statement below is drawn from files read during E2. Source references use `path:line` against the working tree on 2026-11-18.

**Limit of this analysis.** It is static source reading. No frontend test run completed in E2, because `node`/`npx` was not on the PATH of the E2 shell (`npx : The term 'npx' is not recognized`). Nothing here claims a green or red test result. Runtime behavior is marked `NOT_VERIFIED` where only source was read.

**Working-tree caveat.** The tree already carried uncommitted changes before E2 started: `frontend/src/components/workspace/Phase4Verification.vue`, `frontend/src/__tests__/app43Batch2Workspace.spec.ts`, `backend/detection_spec/detection_spec_validator.py` and `backend/detection_spec/draft_revision.py`. E2 did not touch them. E3 must start from them, not overwrite them. The `Phase4Verification.vue` change already softens the `limitations`, `output` and `nextStep` copy of its `PhaseExplanation` block (lines ~763-771).

**Frozen boundary.** APP-4.4D is a scoped research freeze (`docs/research/app44d/APP44D_FREEZE_ACCEPTANCE.md`). At the start of E2 all 72 files of `APP44D_FREEZE_MANIFEST_V2.json` were re-hashed read-only: 72/72 match, 0 mismatches. E2 wrote only under `docs/frontend/app44e/`.

### State vocabulary used throughout

| State | Meaning (use only in this sense) |
|---|---|
| `PASS` / `FAIL` | A recorded check ran and returned this result |
| `NOT_RECORDED` | The field or artifact is absent from the persisted record. We do not know whether it ran |
| `NOT_EVALUATED` | The check does not apply or was not run (for example an unsupported rule type). This is an accurate statement, not a failure |
| `NOT_AVAILABLE` | The backend itself writes this value (frozen imports mark stages without standalone artifacts, `authoritative_seed_loader.py:253-260`) |
| `GROUND_TRUTH_UNAVAILABLE` | Backend evaluation vocabulary (`backend/api/schemas/evaluation.py`) |
| `INDETERMINATE` | APP-4.4D term: event not comparable, so excluded from the binary denominator |
| `UNKNOWN` | A value is present but not interpretable under the known vocabulary |
| `DIAGNOSTIC_ONLY` | APP-4.4D status for synthetic or controlled results. Not an effectiveness claim |

## 1. Navigation (target = current)

The target navigation is already implemented. `AppSidebar.vue:68-98` defines exactly three groups and eleven items in the target order, and `app43Batch1Shell.spec.ts:121-153` asserts the heading and label lists.

| Group | Item | Route | Decision |
|---|---|---|---|
| Detection Workspace | Overview | `/dashboard` | KEEP |
| | Security Incidents | `/tickets` | KEEP |
| | Analysis Workspace | `/workspace` | KEEP |
| | Generation Runs (child) | `/generation-runs` | KEEP, secondary/technical (`child: true`, `AppSidebar.vue:76`) |
| | Detection Rules | `/rules` | KEEP |
| | Evaluation | `/evaluation` | KEEP |
| Research | Benchmark Library | `/cases` | KEEP route, REFINE route meta |
| | Research Experiments | `/research` | KEEP route, REFINE route meta |
| System | Activity & Notifications | `/activity` (`/notifications` redirects) | KEEP |
| | Webhooks | `/webhooks` | KEEP |
| | Settings & System Status | `/system` | KEEP |

**No route is renamed, removed or added.** Detail routes are also preserved: `/generation-runs/:runId`, `/rules/:ruleId`, `/research/trace/:runId`.

Minor REFINE items (labels only, no contract mismatch, so no route change is justified):

| Item | Evidence | Refinement |
|---|---|---|
| Route meta title and breadcrumb for `/cases` read "Authoritative Cases" / "Benchmark Cases" while the nav label is "Benchmark Library" | `router/index.ts:62-64` | Align meta `title` and `breadcrumb` to the nav label |
| `/research` meta title is "Research Trace & Controlled Ablation" while the nav label is "Research Experiments" | `router/index.ts:141-142` | Align meta; keep the 12-stage detail title |
| `/dashboard` meta title is "Executive Dashboard" while the nav label is "Overview" | `router/index.ts:22-23` | Align meta |
| `Settings & System Status` is read-only. `SystemStatusView.vue:92` describes itself as "Read-only inspection" and no settings exist | `SystemStatusView.vue:92` | Keep the label required by the target navigation. Do **not** add placeholder settings controls |

## 2. One primary question per screen (UI-01)

Rule: each screen answers exactly one question. Everything else stays reachable through progressive disclosure (§4), never deleted.

| Screen | Route | Primary question | Decision | Secondary information, disclosed on demand |
|---|---|---|---|---|
| Overview | `/dashboard` | "What is the recorded state of the workspace and of the frozen research baseline?" | KEEP. Already scope-labels macro metrics (`DashboardView.vue:522-543`) | Per-case tables, lineage list |
| Security Incidents | `/tickets` | "Which incident should I investigate?" | KEEP | Ablation actions, raw payload |
| Analysis Workspace | `/workspace` | "What detection did SigmaGen propose for this incident and what supports it?" | REFINE (§3) | Phase detail, Technical Audit Drawer |
| Generation Runs | `/generation-runs`, `/:runId` | "What did this generation run do, stage by stage?" (technical view) | KEEP as secondary destination | 12-stage metadata |
| Detection Rules | `/rules`, `/rules/:ruleId` | "Which rules exist and what is recorded about each one's validation and translation?" | REFINE, UI-03 chips | YAML, translations, compatibility JSON (already at `RuleDetailView.vue:686-733`) |
| Evaluation | `/evaluation` | "What do the recorded replay and evaluation runs say about this rule, and are they scientifically valid?" | REFINE (§5) | Evidence card JSON, raw matches |
| Benchmark Library | `/cases` | "What do the frozen benchmark cases and their recorded artifacts establish?" | EXTEND with a read-only frozen-evidence panel (E2_CASE_STORY_CONTRACT.md §6) | Per-case artifacts, hashes |
| Research Experiments | `/research` | "What did the controlled paired experiments measure?" | KEEP and REFINE UI-07 gating | Per-pair evidence |
| 12-Stage Trace | `/research/trace/:runId` | "What did each canonical stage persist for this run?" (audit view) | KEEP, fix stage names (§6) | Raw payloads |
| Activity & Notifications | `/activity` | "What operational events occurred?" | KEEP | — |
| Webhooks | `/webhooks` | "How are outbound deliveries configured and what happened?" | KEEP | — |
| Settings & System Status | `/system` | "Is the backend reachable, and what is its recorded runtime state?" | REFINE (remove default checkpoint fallbacks, §7) | Capabilities JSON |

Per-phase questions inside the Analysis Workspace (each phase also answers one question):

| Phase | Question |
|---|---|
| 1 Incident Intake | "What is the incident, as ingested?" |
| 2 Intelligence & Evidence | "What evidence was retrieved and selected for it?" |
| 3 Detection Proposal | "What did the model propose, and under which provider mode?" |
| 4 Verification & Sigma Rule | "What was checked about the proposal, and what Sigma/SIEM artifacts resulted?" |
| 5 Detection Evaluation | "What does recorded ground-truth evaluation evidence say about this rule?" |

## 3. Analysis Workspace: KEEP / REFINE / EXTEND

The five-phase structure is **preserved**. `WorkspacePhaseNav.vue` defines five phases mapped to stages 1-3, 4-7, 8, 9-12 and "Downstream". The backend 12-stage workflow remains canonical and is exposed through `TechnicalAuditDrawer.vue`.

| Component | Decision | Why |
|---|---|---|
| `AnalysisWorkspaceView.vue` | KEEP | Strict lineage isolation, sequence tokens, rule-to-run contradiction check (`:160-287`). Reused as-is |
| `WorkspaceHeader.vue` | REFINE | Provider pill defaults to `provider-live` for anything not CONTROLLED/FROZEN (`:111-120`); see §8 |
| `WorkspacePhaseNav.vue` | KEEP | — |
| `Phase1Intake.vue` | KEEP | Stage-name copy already canonical (`:310`) |
| `Phase2Intelligence.vue` | REFINE | `stageMapping` copy uses non-canonical names `KG_EXPANSION`, `FUSION_RANKING`, `RETRIEVAL` (`:400`). Canonical: `RETRIEVAL_COMPLETED`, `KG_COMPLETED`, `FUSION_COMPLETED` |
| `Phase3Proposal.vue` | KEEP | Provider-mode classification already refuses to infer EXTERNAL_LIVE_PROVIDER from `LIVE_GENERATION` alone (`:104-105`) |
| `Phase4Verification.vue` | REFINE | Remaining claims, three-level verification chips (§8, E2-F02) |
| `Phase5Evaluation.vue` | REFINE | No ground-truth gate (E2-F01, §5) |
| `TechnicalAuditDrawer.vue` | KEEP | Already uses canonical `ENRICHMENT_COMPLETED` (`:56`) |
| `InvestigationSelector.vue` | KEEP | — |

Per-phase documentation (input, processing, output, evidence, limitations, action, missing-data, source component, source API) is in `E2_CASE_STORY_CONTRACT.md` §3.

## 4. Story, technical and audit views (UI-02)

**Principle.** The 12-stage pipeline is shown in full in exactly one layer, the audit layer. Story views show one phase at a time and link downward to persisted artifacts.

| View | Audience question | Where it lives today | What it may show | 12-stage listing allowed? |
|---|---|---|---|---|
| **Story** | "What happened to this incident?" | `AnalysisWorkspaceView` phases 1-5, `/dashboard`, `/tickets` | One phase's verdict, key evidence, limitations | No. Phase nav shows only the stage range |
| **Technical** | "How was it produced?" | `GenerationRunDetailView`, `RuleDetailView`, `TechnicalAuditDrawer` | Stage status, durations, translations, YAML, validations | Yes, in the drawer or inspector only |
| **Audit** | "Can I verify it, and what are the limits?" | `ResearchTraceDetailView`, `EvaluationView` evidence card, frozen-evidence panel (new) | Raw payloads, hashes, provenance, scope and limitation statements | Yes |

Existing duplication to remove in E3. The 12-stage list is defined independently in five places, three of which disagree with the backend name for stage 3:

| Location | Stage-3 name | Evidence |
|---|---|---|
| `TechnicalAuditDrawer.vue:56` | `ENRICHMENT_COMPLETED` (canonical) | file read |
| `PipelineStepper.vue:12` (alias map `:74-77`) | `TICKET_ENRICHED` | file read |
| `GenerationRunDetailView.vue:266` (alias `:103-104`, `:285`) | `TICKET_ENRICHED` | file read |
| `GenerationRunsView.vue:33` | `TICKET_ENRICHED` | file read |
| `types/generation.ts:9` | union contains `TICKET_ENRICHED` but not `ENRICHMENT_COMPLETED` | file read |

E3 consolidates these into one constant. See E2-F03 in the acceptance matrix and the Batch 2 plan.

## 5. Evaluation screens

Two evaluation presentations exist. They are inconsistent:

| Surface | Ground-truth gate | Evidence |
|---|---|---|
| `EvaluationView.vue` (`/evaluation`) | **Present.** Shows "GROUND TRUTH UNAVAILABLE" unless `ground_truth_status === 'AVAILABLE'`; matrix additionally requires all four counts non-null via the store getter `isConfusionMatrixComplete` | `EvaluationView.vue:835-865`, `evaluationWorkbench.ts:74-87` |
| `Phase5Evaluation.vue` (workspace phase 5) | **Absent.** Its local `EvaluationRecord` has no `ground_truth_status`, `benchmark_type` or `leakage_status`; it passes `:ground-truth-available="true"` unconditionally | `Phase5Evaluation.vue:25-42`, `:451` |

Decision: `EvaluationView` is the reference implementation. `Phase5Evaluation` must adopt the same gate and a shared scope strip. Detail and minimum change are in E2_IMPLEMENTATION_PLAN.md (Batch 1).

## 6. Canonical stage names (E2-F03 summary)

- The backend persists `ENRICHMENT_COMPLETED` for stage 3: `generation_workflow_service.py:494-518`, the failure-skip list at `:1802`, the frozen import at `authoritative_seed_loader.py:255`, and `research_trace/trace_builder.py:86` (`steps_by_stage.get("ENRICHMENT_COMPLETED")`).
- A search of `backend/**/*.py` for `TICKET_ENRICHED` returns no match. The backend does not write that name. Backend integration tests assert `ENRICHMENT_COMPLETED` (`tests/test_application_workflows.py:230`, `tests/integration/test_live_research_case_01.py:105`, `test_live_case_02_smoke.py:83`).
- `TICKET_ENRICHED` survives only in frontend constants, frontend test fixtures, and older design docs (`APP4B2`, `APP4B3`, `APP4B7`, `APP4_UI_UX_DESIGN_SYSTEM.md`).
- **Decision.** `ENRICHMENT_COMPLETED` is canonical. The frontend must not rename it. `TICKET_ENRICHED` is retained only as a read-tolerant legacy alias on input, never shown as the canonical label. Historical docs are not edited; the acceptance matrix records them as superseded.

Residual not verified: the SQLite baseline database was not queried (to honour the "no DB writes, preserve baseline" boundary), so whether any old persisted row carries `TICKET_ENRICHED` is `NOT_VERIFIED`. Because the backend source never writes it, the alias stays as tolerance.

## 7. System health and provenance defaults (UI-04, UI-10)

| Item | Finding | Evidence |
|---|---|---|
| "Operational" label | No `Operational` status string exists. The header shows `Connected (FastAPI)` only when `health.status === 'HEALTHY' && health.database === 'CONNECTED'`, computed from the last `GET /health` result | `stores/system.ts:21-30`, `AppHeader.vue:46-54` |
| Failure path | `healthError` is checked first, so a failed probe yields DISCONNECTED even if stale `health` remains | `stores/system.ts:24-26` |
| Hard-coded checkpoint fallbacks | `researchCheckpoint` falls back to the literal `'f38dd00'` when health is absent; `SystemStatusView.vue:103,107` show literals `'f38dd00'` and `'2ff3ad7'`; the sidebar shows `#f38dd00` | `stores/system.ts:38`, `SystemStatusView.vue:103,107`, `AppSidebar.vue:210,218` |

The fallback hashes are presentation defaults that read as provenance. They violate UI-10 and UI-12. Replace them with `NOT_RECORDED` when no health response exists.

## 8. Verification levels (UI-03) and provider identity (UI-05)

### Three separate levels, three separate chips

| Level | Meaning | Source today | Allowed values |
|---|---|---|---|
| Specification verification | Stage-9 deterministic checks on the draft (schema, field whitelist, ATT&CK tag) | `Phase4Verification.vue` `stage9ValidationStatus`, gate pills | `VERIFIED`, `FAILED`, `NOT_RECORDED` |
| Sigma validation | pySigma parse and schema conformance of the compiled YAML | `ValidationRunResponse` (`pysigma_valid`, `schema_valid`, `conformance_status`) | `PASS`, `FAIL`, `CONFLICTING`, `NOT_RECORDED` |
| Deployment readiness | Evidence that a rule is fit for a production SIEM | No persisted field in any backend schema | Fixed `NOT_ASSESSED`. Tooltip: "No deployment-readiness assessment is recorded in any persisted artifact." |

Existing behavior. The header shows two badges, "GATE PASSED / CONFORMING" and "CONFORMANCE_VERIFIED", both derived from the single `verificationState` computed from pySigma and conformance records (`Phase4Verification.vue:87-162`). Neither names the level they cover. Specification verification is shown separately in the Stage-9 panel. Deployment readiness is never mentioned as a level. A reader can take one green badge as covering all three. The footer pill is unconditional (see E2-F02). E3 replaces the two badges with three labelled chips.

### Provider identity

| Item | Finding | Evidence |
|---|---|---|
| Phase 3 classification | Distinguishes `CONTROLLED_TEST_PROVIDER` / `EXTERNAL_LIVE_PROVIDER` and refuses to call a bare `LIVE_GENERATION` run live without provider metadata | `Phase3Proposal.vue:87-105` |
| Header store | `providerModel` is `NOT_RECORDED` when the run records no provider | `activeInvestigation.ts:196-198` |
| Header pill | Any recorded provider that is not CONTROLLED/FROZEN is styled `provider-live`, which is an inference from absence | `WorkspaceHeader.vue:111-120` |

Contract: a provider is presented as "live external inference" only on explicit positive metadata (`provider_mode === 'EXTERNAL_LIVE_PROVIDER'`); otherwise `UNKNOWN` with a neutral style.

## 9. Progressive disclosure model

| Layer | Content | Rule |
|---|---|---|
| L0 Verdict | One line and the three verification chips; scope chip for any metric | Never shows a rate without scope and ground-truth state |
| L1 Phase card | The five contract fields (input, output, evidence, limitations, next step) via the existing `PhaseExplanation.vue` | Limitations always visible, never collapsed |
| L2 Detail | `<details>`/drawer: gate tables, YAML, SPL, recorded compatibility | Opt-in, no data removed |
| L3 Audit | Raw JSON, hashes, manifest references, Technical Audit Drawer | Read-only. Hashes shown as recorded, never recomputed client-side |

Missing data is never hidden. The component renders the state word from the vocabulary in §0 together with a one-line reason.

## 10. Reuse inventory (no rebuild)

| Existing asset | Reuse |
|---|---|
| `activeInvestigation` store | Lineage resolution unchanged |
| `evaluationWorkbench` store getters `isGroundTruthAvailable`, `isConfusionMatrixComplete` | Gate logic to share with Phase 5 |
| `ConfusionMatrix.vue` (`groundTruthAvailable` prop) | Reuse with the real value |
| `PhaseExplanation.vue` | Limitation display |
| `StatusBadge`, `PanelCard`, `CodeViewer`, `EmptyState` | Frozen-evidence panel |
| `RuleDetailView.vue:686-733` | Recorded `target_backend`, `pipeline`, `field_compatibility` display pattern for Phase 4 |
| Services `caseService`, `ruleService`, `evaluationService`, `generationService`, `provenanceService` | No new service for Batches 1-4 |
