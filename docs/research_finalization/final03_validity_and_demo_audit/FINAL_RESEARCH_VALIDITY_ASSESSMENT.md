# Final Research Validity & End-to-End Demo Audit Assessment

- **Additional LLM Inference Executed:** `0`
- **Scope:** Read-only scientific validity, benchmark feasibility, information-loss, LLM/KG contribution, and end-to-end runtime parity audit prior to FINAL-04.

---

## 1. Independent Decision Gates

| Decision Gate | Status | Basis & Exact Blockers / Minimum Justified Action |
|---|---|---|
| **`SCIENTIFIC_EVIDENCE_SUFFICIENCY`** | **`SUFFICIENT_FOR_BOUNDED_THESIS_CLAIMS`** | Frozen E2 (`80` cells / `285` SIED rows), Task 04A–04B, FINAL-01, FINAL-02 (`57` rules), and Task 05B (`32` cells / `114` SIED rows) establish exact bounds on compilation (`13/15`), provisional core alignment (`6/15`), provisional full completeness (`3/15`), KG provenance (`12 BOTH`, `0 GRAPH_ONLY`), and replay (`64.71%` E2E recall). **Only pending step:** researcher acceptance of provisional `FINAL-02` / `Task 05B` semantic judgments. |
| **`BENCHMARK_SCOPE_VALIDITY`** | **`VALID_WITH_EXPLICIT_SCOPE_LIMITS`** | Retrospective feasibility audit ([ST_16_CASE_SCOPE_AND_TELEMETRY_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final03_validity_and_demo_audit/ST_16_CASE_SCOPE_AND_TELEMETRY_MATRIX.csv)): `8/16` `FULLY_OBSERVABLE_SINGLE_EVENT`, `5/16` `PARTIALLY_OBSERVABLE_SINGLE_EVENT`, `2/16` `REQUIRES_ADDITIONAL_TELEMETRY` (`pub_04`, `syn_06`), `1/16` `INSUFFICIENT_EVIDENCE` (`syn_08`). `16` development-exposed tickets & single-event Sigma scope preclude claiming held-out generalization. |
| **`METHODOLOGY_EFFECTIVENESS`** | **`MIXED_RETAIN_E2_M3_WITH_LIMITS`** | `E2 M3` achieves highest compilation (`13/15`, `0` rejections) and ties `D-A`/`D-G` on E2E attack recall (`11/17 = 64.71%`), but `D-A`/`D-G` achieve higher Cond. F1 (`84.62%` vs `78.57%`) at `0` LLM cost, benign FPR is `37.5%` (`3/8`), and `BP-EGDG v1.2` regressed to `8/15` (`TASK05B_MIXED_RESULTS`). |
| **`RESEARCH_TO_RUNTIME_PARITY`** | **`INCOMPLETE_PARITY_BLOCKED`** | **Blocker:** `GenerationWorkflowService.LIVE_GENERATION` runs `DetectionSpecificationService` + `DetectionSpecValidator` + `Gemini`/`OpenAI`/`ControlledDemo`, **not** `task03j_e2_brgdg_v1` (`GselV2`, `BehavioralRequirementBundle`, `verify_task03g_c0`, Boolean DNF verifier, or `Ollama gpt-oss:20b`). `AuthoritativeSeedLoader` seeds only `3` legacy `f38dd00` cases (`case_01..03`), not the `16` E2 cases. |
| **`INTEGRATED_DEMO_READINESS`** | **`PARTIAL_DEMO_READY_FOR_SEEDED_CASES_NOT_E2`** | The `5`-phase UI ([AnalysisWorkspaceView.vue](file:///c:/CT502H/thesis-cti/frontend/src/views/AnalysisWorkspaceView.vue)) works end-to-end on the `3` legacy seeded cases (`case_01..03`), but **cannot** yet walk a frozen E2 `M3` case (`syn_01`, `pub_03`, `pub_08`, `syn_08`) through all `5` phases with `task03j_e2_brgdg_v1` parity. **Minimum next action:** Execute `FINAL-04` per [FINAL04_MINIMUM_INTEGRATION_PLAN.md](file:///c:/CT502H/thesis-cti/docs/research_finalization/final03_validity_and_demo_audit/FINAL04_MINIMUM_INTEGRATION_PLAN.md) after researcher approval. |

---

## 2. Attribution of Observed Performance Limitations
- **Established Root Causes:**
  1. **Upstream Lossy Behavioral Extraction & Candidate Construction:** [ST_TO_SIGMA_INFORMATION_LOSS_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final03_validity_and_demo_audit/ST_TO_SIGMA_INFORMATION_LOSS_MATRIX.csv) shows `9/16` cases lost essential qualifiers (`\Local\`, `/vss`, `SAM`, `port 450`, remote URLs, `scrobj.dll`, `procdump64.exe`, `wscript.exe`) *before* the LLM ever saw the prompt.
  2. **Insufficient Single-Event Telemetry (`2/16`):** `pub_04` and `syn_06` cannot express HTTP-listener or DGA C2 intent under single-event `dns_query`.
  3. **KG Relevance Limitations:** `0` `GRAPH_ONLY` predicates compiled; `M3`'s `12` `BOTH` predicates already had flat retrieval support.
  4. **Small, Development-Exposed Benchmark Scope:** `16` tickets, `17` attack events, and `8` evaluated E2 benign events limit statistical power and generalization claims.
- **Methodology Decision:** **Retain `E2 M3` as primary research configuration with explicit scope limits**, retain `D-A`/`D-G` as deterministic baselines, and keep `BP-EGDG v1.2` as supplementary exploratory work. Do **not** redesign methodologies or cherry-pick hybrids.
