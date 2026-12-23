# SIGMAGEN — EXP-PREFLIGHT READINESS REPORT
**Authoritative Milestone Evaluation & Prospective Execution Readiness**

- **Official Thesis Title:** “Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”
- **System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator
- **Evaluation Repository:** `C:\CT502H\thesis-cti`
- **Milestone:** EXP-PREFLIGHT (WP1 – WP7 Closure)
- **Status:** COMPLETED & VERIFIED OFFLINE
- **Preserved Database SHA-256:** `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`

---

## 1. Executive Summary & Reviewer Decision Context

In accordance with the Reviewer Decision for **AW-06 Final Scientific Reconciliation**, the broad audit cycle has been terminated. This document presents the comprehensive, evidence-grounded findings of the **Offline Prospective Experiment Execution Preflight**.

The primary objective of EXP-PREFLIGHT is to transition SigmaGen from retrospective reconciliation to a genuinely executable, methodologically defensible, and strictly isolated prospective experiment harness.

### Key Preflight Guarantees:
1. **Zero External LLM Calls Incurred:** All preflight evaluations, context assembly tests, and harness verification tests were executed strictly offline with 0 live network requests to LLM APIs.
2. **Zero Production Database Mutations:** Authoritative `data/app.db` was accessed in read-only mode for snapshot creation. Its cryptographic hash remains identical (`a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`).
3. **Physical Isolation Harness:** A dedicated experiment runner (`experiments/prospective_pilot/runner.py`) was implemented outside production source trees. It enforces runtime fail-closed guards against authoritative database access, enforces hard call budgets, and prohibits automatic retries and repairs.
4. **Empirical KG Exposure Confirmed:** Offline context assembly verified that Knowledge Graph expansion alters prompt text and candidate ranking across candidate cases, with empirical top-10 context displacement confirmed on `TICKET-LIVE-E2E-002` (+2 KG items added, -2 flat items displaced).
5. **Phase 5 Ground-Truth Gate Maintained:** Operational tickets lacking labelled benchmark telemetry are strictly isolated from synthetic fixtures, with performance metrics remaining `null` rather than encoded as `0.0`.

---

## 2. Preservation of Historical Research Evidence

All previously accepted research evidence and baseline findings remain intact and authoritative within the project archives:

### 2.1 Recovered APP-4.4B Paired Ablation Baseline
- **Sample Size:** 10 paired cases across 20 generation runs.
- **Completion Rate:** 7 completed pairs; 3 pairs where both architectural arms failed specification validation.
- **Executable Logic Parity:** Identical normalized executable Sigma detection logic observed across all 7 completed pairs under the deterministic controlled provider.
- **KG Context Penetration:** In the historical APP-4.4B run, KG-derived evidence entered prompt context in only 1 reported pair (`TICKET-LIVE-E2E-002`).
- **Methodological Boundary:** This outcome is documented as a controlled provider sensitivity constraint, not empirical proof that Knowledge Graphs offer no benefit to general LLMs.

### 2.2 Historical Denominators & Stability Baselines
- Historical LLM pilot runs and stability experiments are preserved with their exact denominators (10 trials, 5 runs, etc.).
- Recorded Stage 9 confidence scores of `0.4000` for diagnostic tickets D4 (`TICKET-ST2-002`) and D5 (`TICKET-DS-003`) are preserved as authoritative recorded evidence.
- The reconciled YAML digest mapping (`docs/frontend/aw06_final_scientific_reconciliation/RULE_DIGEST_RECONCILIATION.csv`) is preserved.

---

## 3. Targeted Scientific Corrections (Section 3 Reconciliation)

1. **EXP-01 Precision Headlines Corrected:**
   - Terminology claiming continuous precision/recall on diagnostic fixtures has been replaced with discrete control verification counts:
     - **Positive Control Acceptance:** 1 / 1 (Clean diagnostic fixture accepted).
     - **Negative Control Rejection:** 12 / 12 (All 12 mutated/adversarial variants rejected).
2. **EXP-04 Evaluation Boundary Grounded in Source:**
   - In `tests/experiments/test_aw06_wp3_experiments.py`, EXP-04 evaluated fault propagation exclusively against `SplunkBackendAdapter` (Fault C: backend translation error isolated from Stage 12 rule lifecycle status).
   - Documentation claiming that "four backend adapters were tested against live SIEM clusters" has been corrected to reflect the actual unit-isolated adapter fault injection executed in code.
3. **Protocol Terminology Alignment:**
   - Replaced "peer-reviewed" claims with the scientifically accurate designation: **internally reviewed experimental protocol**.
4. **Hash Constancy Semantics:**
   - Preserved hash equality across experiments is documented as evidence of **unchanged measured file contents on disk**, rather than an overbroad claim of absolute absence of transient in-memory or scratch activity.
5. **Historical Regression Timeout Node Reconciliation:**
   - **Timeout #1:** `tests/integration/test_fresh_ticket_workflow.py::test_post_tickets_rejects_extra_fields` (confirmed stalled regression test).
   - **Timeout #2:** `tests/integration/test_grounding_contract_adapter.py::test_grounding_contract_adapter_unknown_input_fails_closed_in_workflow` (uncertainty preserved as raw rotated console stdout was incomplete).
   - Both tests remain recorded as `TIMEOUT`, were not retried, and were excluded from preflight runs.
6. **AST Equivalence vs Detection Accuracy:**
   - Equivalence of normalized Sigma Abstract Syntax Trees between arms is treated as **semantic logic equivalence**, not proof of empirical detection accuracy.

---

## 4. Prospective Pilot Execution Architectures

### 4.1 EXP-PROSP-01: Live Integration Pilot
- **Objective:** Verify live external LLM provider connectivity, end-to-end stage telemetry, token consumption tracking, and Stage 9 confidence scoring under fail-closed conditions.
- **Candidate Cases:** Frozen Cases 01–03 (`TICKET-LLM-001`, `TICKET-ST2-002`, `TICKET-DS-003`).
- **Initial Call Budget:** Strictly **3 actual LLM requests** (1 initial request per case).
- **Execution Policy:** Zero automatic retries; zero automatic repairs. Max provider timeout 120s; max workflow timeout 360s.

### 4.2 EXP-PROSP-02: Prospective Paired KG Ablation Pilot
- **Objective:** Statistically rigorous, counterbalanced paired ablation comparing Arm A0 (`KG_ASSISTED`) against Arm A1 (`FLAT_RETRIEVAL_NO_KG`).
- **Candidate Cases:** 5 incident cases (`TICKET-LLM-001`, `TICKET-ST2-002`, `TICKET-DS-003`, `TICKET-LIVE-E2E-002`, `TICKET-RC1-GEN-001`).
- **Repetitions & Arms:** 3 repetitions per case × 2 architectural arms = **30 total trials**.
- **Initial Call Budget:** Strictly **30 actual LLM requests**.
- **Schedule:** Counterbalanced execution order (A0/A1 alternating across repetitions and cases) to prevent ordering and API latency drift bias.
- **Statistical Treatment:** Repeated observations within cases are clustered; scalar estimands are defined independently; failed runs remain in denominators.

---

## 5. Candidate Model & Account Verification Notice

> [!WARNING]
> The candidate model identifier `gemini-2.5-flash` specified in previous drafts is a **candidate identifier**, NOT an approved, validated, or confirmed available model in the runtime environment.
>
> 1. No external API queries were executed to probe model endpoints.
> 2. The user must manually confirm model availability, account tier (free vs paid), quota, and API key permissions before initiating live execution.
> 3. Supported live fallback candidate models configured in the adapter include `gemini-1.5-flash` or `gemini-1.5-pro`.

---

## 6. Offline Harness Verification Summary

The isolated execution harness was fully implemented and verified via automated test suite `experiments/prospective_pilot/test_offline_harness.py`:

| Verification Test | Target Invariant | Result |
| :--- | :--- | :--- |
| `test_authoritative_database_isolation` | Fails closed if staging DB equals `data/app.db` | **PASSED** |
| `test_live_execution_authorization_guard` | Fails closed if live execution enabled without explicit confirmation | **PASSED** |
| `test_dry_run_execution_and_schema_validation` | Generates 3 valid trial artifacts + manifest offline (0 calls) | **PASSED** |
| `test_call_budget_enforcement` | Immediately halts upon reaching budget limit (status: `HARD_STOPPED`) | **PASSED** |
| `test_ground_truth_gate_preservation` | Unlabelled cases preserve null metrics and `NOT_EVALUATED` | **PASSED** |

Both `EXP-PROSP-01` (3 dry-run trials) and `EXP-PROSP-02` (30 dry-run trials) were executed via CLI with zero errors and zero live API calls.

---

## 7. Stopping Condition & Reviewer Authorization

EXP-PREFLIGHT tasks WP1 through WP7 are complete. The isolated experiment harness, schemas, registries, ledgers, and protocols are frozen and verified offline.

In accordance with Section 13, all execution is halted awaiting explicit reviewer authorization.

```
EXP-PREFLIGHT — READY FOR EXPLICIT LIVE PILOT AUTHORIZATION
```
