# SIGMAGEN — DEFERRED LIVE READINESS TECHNICAL BACKLOG
**EXP-PREFLIGHT Deferred Reviewer Findings & Pre-Live Hardening Backlog**

- **Repository:** `C:\CT502H\thesis-cti`
- **Official Thesis Title:** “Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”
- **System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator
- **Status:** EXP-PREFLIGHT — OFFLINE PREPARATION PRESERVED / LIVE EXECUTION DEFERRED
- **Authorization Boundary:** No live LLM requests authorized. This backlog records mandatory technical corrections that must be resolved prior to future live experiment authorization, following completion of the full application (AW-06, AW-07, and Experiment Dashboard).

---

## 1. Reviewer Decision & Strategic Context

In accordance with the binding reviewer decision:
1. The prospective pilot execution harness (`experiments/prospective_pilot/`), schema definitions, offline verification tests, candidate registries, exposure ledgers, execution protocols, and review archive are preserved in their entirety.
2. Prospective live execution of `EXP-PROSP-01` (Live Pilot) and `EXP-PROSP-02` (Paired KG Ablation) is **DEFERRED** until the complete SigmaGen platform implementation and verification are finalized.
3. The eight reviewer findings (F1–F8) detailed below are formally recorded as open technical obligations for the pre-live milestone. They must not be addressed or worked on during the immediate production completion of AW-06.

---

## 2. Technical Findings Inventory (F1–F8)

### Finding F1 — Actual Transport-Level Request Budget Enforcement
- **Description:** Workflow-level iteration counters and static configuration checks (`max_retries = 0`) are insufficient to guarantee strict transport-level call boundaries against external APIs.
- **Pre-Live Requirement:** Implement an independent, low-level HTTP transport interceptor / connection wrapper (e.g. at the `requests.Session` or `httpx.Client` layer) that tracks and hard-limits actual outgoing HTTP requests to LLM provider endpoints, ensuring that any hidden or SDK-internal retry logic is physically bounded.
- **Status:** DEFERRED.

### Finding F2 — Explicit Runtime Provider Identity Verification
- **Description:** Setting `mode="LIVE_GENERATION"` does not independently prove that an external provider model executed, as internal fallbacks or test overrides could theoretically be active.
- **Pre-Live Requirement:** Require verifiable or tamper-evident provider metadata in the trial artifact when available, such as genuine HTTP response headers, provider transaction IDs, remote server timestamps, and confirmed non-mock provider class instantiation. If remote headers or timestamps are omitted or unsupplied by the provider SDK, preserve them as optional/null without fabricating synthetic telemetry.
- **Status:** DEFERRED.

### Finding F3 — Evidence-Grounded Extraction of Scientific Stage Outcomes
- **Description:** Validator decisions, recorded confidence scores, factor breakdowns, constraint violations, compilation statuses, and lifecycle transitions must be extracted directly from actual stage execution records (`GenerationStepRecord.step_metadata`), rather than inferred from the overall completion state of the workflow run.
- **Pre-Live Requirement:** Refactor `ProspectivePilotRunner.run_trial()` to parse Stage 8, Stage 9, Stage 10, Stage 11, and Stage 12 metadata objects independently, recording explicit failure reasons if any stage is absent or malformed.
- **Status:** DEFERRED.

### Finding F4 — Decoupling of Orthogonal Execution Outcomes
- **Description:** API transport outcome, structured response parsing, Gate 1 specification validation, and overall workflow lifecycle status are separate dimensions that must remain independent.
- **Pre-Live Requirement:** Ensure `TrialArtifactSchema` records distinct scalar verdicts for:
  - `api_transport_status` (`SUCCESS`, `TIMEOUT`, `HTTP_4xx`, `HTTP_5xx`, `NETWORK_ERROR`)
  - `response_parse_status` (`PARSED_VALID_JSON`, `SCHEMA_VIOLATION`, `UNPARSEABLE`)
  - `validator_decision` (`ACCEPTED`, `REJECTED`, `GATE_FAILED`, `SKIPPED`)
  - `workflow_run_status` (`COMPLETED`, `FAILED`, `CANCELLED`)
- **Status:** DEFERRED.

### Finding F5 — Missing-Data Semantics & Independent Fingerprint Computation
- **Description:** KG exposure diagnostics must strictly preserve missing-data semantics rather than defaulting to empty collections. Prompt and context fingerprints must be computed independently from their respective physical byte representations.
- **Pre-Live Requirement:** Distinctly compute:
  - `context_fingerprint`: SHA-256 of canonical `DetectionGenerationContext` JSON.
  - `prompt_fingerprint`: SHA-256 of the exact formatted prompt string passed to the LLM API.
  - Explicitly represent non-evaluated KG states as `null` instead of empty lists (`[]`).
- **Status:** DEFERRED.

### Finding F6 — Genuine Ground-Truth Gate Integration for Evaluation
- **Description:** Null defaults alone do not establish evaluation correctness. Phase 5 evaluation must eventually interface with the genuine Ground-Truth Gate and labelled event streams.
- **Pre-Live Requirement:** When evaluating diagnostic benchmark cases (Cases 01–03), wire the trial artifact directly to `RuleEvaluator` and `BenchmarkEvent` fixtures to record empirical confusion matrices (`tp`, `fp`, `tn`, `fn`). For operational cases, retain strict `null` semantics with explicit rationale.
- **Status:** DEFERRED.

### Finding F7 — Runtime Safety & Isolation Hardening
- **Description:** Additional automated verification is required for database isolation, transport-level budgets, bounded timeouts, authentication and quota hard-stops, artifact preservation, and failure serialization.
- **Pre-Live Requirement:** Develop an expanded integration test suite using mock HTTP servers to test socket timeout aborts, rate-limit 429 stops, and authentication 401 fail-closed behaviors under realistic network latency conditions.
- **Status:** DEFERRED.

### Finding F8 — Historical Reconciliation & Terminology Standardization
- **Description:** Discrepancies across historical ticket identities, generation-run counts, frozen case descriptions, timeout configurations, and statistical analysis terminology must be fully reconciled before final experiment authorization.
- **Pre-Live Requirement:** Standardize reporting nomenclature across all technical documentation:
  - Account for the authoritative corpus composition: exactly 40 incident tickets and 54 generation runs exist in `data/app.db`.
  - Clearly distinguish developmental exploratory runs from frozen benchmark cases.
  - Do not mandate GEE or mixed-effects models for small prospective sample cohorts (e.g. only 5 independent candidate cases in EXP-PROSP-02); provide standard cluster-aware summary statistics appropriate for the actual sample size.
- **Status:** DEFERRED.

---

## 3. Preserved Artifacts Inventory

The following EXP-PREFLIGHT deliverables remain authoritative and frozen on disk:
- `experiments/prospective_pilot/runner.py`
- `experiments/prospective_pilot/schema.py`
- `experiments/prospective_pilot/test_offline_harness.py`
- `docs/experiments/prospective_preflight/PREFLIGHT_READINESS_REPORT.md`
- `docs/experiments/prospective_preflight/PROVIDER_CONFIGURATION_AND_COMPATIBILITY.md`
- `docs/experiments/prospective_preflight/CASE_REGISTRY_AND_LEAKAGE_AUDIT.json`
- `docs/experiments/prospective_preflight/PAIRED_PROMPT_EXPOSURE_LEDGER.json`
- `docs/experiments/prospective_preflight/FROZEN_EXECUTION_PROTOCOL.md`
- `docs/experiments/prospective_preflight/OFFLINE_HARNESS_VERIFICATION.md`
- `docs/experiments/prospective_preflight/INVARIANT_VERIFICATION.md`
- `docs/experiments/prospective_preflight/prospective_preflight_review.zip`
- `outputs/experiments/prospective_pilot/EXP-PROSP-01/manifest.json`
- `outputs/experiments/prospective_pilot/EXP-PROSP-02/manifest.json`

---

## 4. Correct Resumption Sequence

In accordance with Section 7, all circular dependencies are removed. The binding execution sequence is:

1. **Full application completion** (AW-06 Phase 4 Verification, AW-07 Phase 5 Evaluation, and Experiment Dashboard).
2. **Full system verification** (End-to-end integration, browser verification, and invariant checks).
3. **Explicit offline hardening authorization** (Reviewer approval to begin resolving F1–F8 offline).
4. **Resolve F1–F8** (Implement transport-level budgeting, provider validation, and evaluation contracts in the offline harness).
5. **Readiness acceptance** (Formal reviewer review and sign-off on the hardened harness).
6. **Explicit live execution authorization** (Reviewer grants permission to run live external LLM calls).
