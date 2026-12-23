# Whole-System Methodology Feasibility & Decision Gate

- **Decision Gate:** **`RETAIN_E2_WITH_EXPLICIT_LIMITS`**
- **Additional LLM Inference Executed:** `0`
- **Thesis Deadline Context:** December 12, 2026 (`4` days from audit date `2026-12-08`); Ollama `gpt-oss:20b` averages `275.69 s` (`~4.6 min`) per unique live call (`10,200.62 s` = `2.83 h` for `37` calls).

---

## 1. Whole-System Information Preservation & Feasibility Synthesis
- **Shared Representation Feasibility:** A unified `TypedClaimBundle` (preserving all E2 `REQ_*` additively while typing Actor, Action, Target, Argument/Context, Source/Destination, Alternative Branches, and `UNRESOLVED` claims with `source_span`, `obs_ref`, and `telemetry_applicability`) is **architecturally feasible** without destructive replacement of E2.
- **Pre-Generation ST Scope & Telemetry Gate:** Feasible deterministically by checking required logsource/fields against `observed_facts` and outputting `FULL`, `REDUCED_SCOPE`, `ABSTAIN_TELEMETRY` (`pub_04`, `syn_06`), or `ABSTAIN_INSUFFICIENT_EVIDENCE` (`syn_08`).
- **LLM-Assisted Behavioral Analysis Feasibility (Stage 1.5):**
  - Existing E2 `BrgdgSelectionDecision` contracts cannot be reused directly for open-ended claim extraction without a separate schema.
  - Adding a second LLM inference stage before candidate construction would **double** Ollama `gpt-oss:20b` latency (`~5.6+` hours per 39-cell run) and introduce new hallucination/contract risks (`5/39` calls already failed contract alignment in E2), with **no experimental guarantee** of improvement before Dec 12, 2026.
- **KG Conditioned Expansion Feasibility:**
  - Conditioning 2-hop KG traversal on behavioral role + logsource and scoring analytic relevance can reduce off-topic `GRAPH_ONLY` noise without forcing `GRAPH_ONLY` predicates into rules, while preserving flat (`M2_A`), graph-augmented (`M3`), and reference-matched (`M2_B`) controls.

---

## 2. Classification of Proposed Changes (Practical Feasibility vs. Dec 12, 2026)

| Category | Items | Rationale |
|---|---|---|
| **Essential (For Thesis Closure & FINAL-04)** | 1. Retain frozen `E2 M3` (`task03j_e2_brgdg_v1`) + `D-A`/`D-G` + supplementary `BP-EGDG` findings with explicit scope limits.<br>2. Execute `FINAL-04` shared-core runtime integration of frozen `E2 M3` (for demo parity on `syn_01`, `pub_03`, `pub_08`, `syn_08`). | Zero regression risk to frozen `13/15` / `11/17` baselines; directly resolves `RESEARCH_TO_RUNTIME_PARITY` before thesis defense. |
| **Optional (Post-Thesis / Only If Extra Time)** | Additive non-destructive extension of `E2` extraction (`syn_03` `scrobj.dll`, `syn_04` `procdump64.exe` OR branch) + extending `IMAGE_ONLY_BRANCH` to `dns_query`. | Requires full 16-ticket + held-out regression re-evaluation; high risk of repeating Task 05B regressions under a 4-day deadline. |
| **Future Research (Documented Only)** | Two-stage LLM behavioral analysis + selection; multi-event Sigma correlation; independent held-out evaluation corpus. | Exceeds `16`-ticket single-event scope and `gpt-oss:20b` runtime budget before Dec 12, 2026. |
| **Unsupported Proposals** | Forcing `GRAPH_ONLY` predicates into rules; weakening `C0` grounding to boost compilation; cherry-picking per-case hybrids. | Violates scientific validity and evidence-grounding invariants. |

---

## 3. Decision Gate Justification
- **Selected Decision:** **`RETAIN_E2_WITH_EXPLICIT_LIMITS`**
- **Minimum Justified Next Action:** Upon researcher approval, proceed **only** to `FINAL-04` shared-core runtime projection/integration of the frozen `E2 M3` methodology (`RESEARCH_TO_RUNTIME_SHARED_CORE_PLAN.md`), without altering generation algorithms or executing a new Task 05C benchmark.
- **Exact Blockers for Unified Refinement Now:** `4`-day thesis deadline (`2026-12-12`), `~2.8–5.6 h` Ollama `gpt-oss:20b` inference cost per full run, and lack of an independent held-out benchmark to validate new methodology changes without overfitting the `16` dev-exposed tickets.
