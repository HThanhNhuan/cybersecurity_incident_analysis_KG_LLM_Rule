# Phase LLM-1.2B / LLM-1.2B.1: Live Grounding Contract Hardening, Attempt #3 Findings & Pre-Freeze Trust Boundary Report

**Date:** 2026-10-15  
**Workspace:** `C:\CT502H\thesis-cti`  
**Active Branch:** `research/llm-1.2-live-pilot`  
**Frozen Parent Checkpoint:** `62371b6 feat(llm): freeze grounded detection specification baseline`  
**Status:** IMPLEMENTED, DRY-RUN VERIFIED & TESTED (Mocked Offline Boundary; ZERO live API calls executed during implementation).

---

## 1. Executive Summary

Phase LLM-1.2B and patch LLM-1.2B.1 address empirical findings from live LLM generation attempts conducted with `gpt-6-luna` under Phase LLM-1.2A/B. 

In Attempt #2:
- The live model successfully produced a parseable structured draft conforming to `LLMDetectionSpecificationDraft` via OpenAI's Responses API (`openai==3.31.0`).
- The thesis runtime validator (`DetectionSpecValidator`) intercepted the output and flagged a grounding-contract inconsistency:
  `"Top-level evidence_ids inconsistency: does not match union of constituent citations (extra in top-level not cited in any component: ['ev_ip_002'])."`
- The specification was assigned `ValidationStatus.NEEDS_REVISION` with a degraded confidence score of `0.40`.

Following this, Phase LLM-1.2B:
1. **Prompt Contract Hardening**: Enriched both system and user prompts with an explicit `EVIDENCE CONSISTENCY INVARIANT` establishing that `set(top_level evidence_ids) == COMPONENT_EVIDENCE`.
2. **Deterministic Single-Repair Flow**: Implemented `RepairPromptBuilder` and integrated single-iteration repair into `DetectionSpecificationService` (`max_repair_attempts` bounded strictly to at most 1 attempt).
3. **Anti-Leakage Safeguard**: Enforced fail-closed inspection on validation messages to ensure evaluation stores, benchmark labels, and gold rules can never leak into repair prompts.

In Attempt #3 (controlled live execution of Option 1):
- `gpt-6-luna` generated a clean draft using the hardened prompt.
- **Validation Status:** `VERIFIED`
- **Validated Confidence:** `0.95`
- **Repair Attempted:** `False` (zero repair calls needed).

During Phase LLM-1.2B.1, pre-freeze trust boundary hardening was implemented:
- **Ticket ↔ Bundle Identity Fail-Closed Invariant**: Enforces `bundle.ticket_id == ticket.ticket_id` and `bundle.ticket_summary.ticket_id == ticket.ticket_id` at the start of `DetectionSpecificationService.generate_specification()`, failing closed with `ValueError` before any context assembly, prompt construction, or provider call.
- **`source_context` Malicious Selector Guard**: Enforces in `DetectionSpecValidator` that values existing only in `context.ticket.source_context` (reporting URLs and domains) cannot be used as detection selectors or exclusion filters, ensuring `NEEDS_REVISION`. Values independently grounded as `security_indicators` with matching evidence remain permitted.
- **Repair Path Verification**: Verified that the repair path enforces identical validator constraints and rejects `source_context` misuse.
- **Zero Live Calls**: Confirmed that **ZERO live API calls** were executed during LLM-1.2B.1 implementation.

---

## 2. Chronological Log of Live Generation Attempts

| Attempt | Target Model | Response ID | API Status / Latency | Tokens (In / Out / Total) | Repair Attempted | Validator Status | Validated Confidence | Result Summary |
|---|---|---|---|---|---|---|---|---|
| **Attempt #1** | `gpt-6-luna` | N/A | HTTP 400 (Client Error) | 0 / 0 / 0 | False | N/A | N/A | Provider compatibility defect: `gpt-6-luna` rejects the `temperature` parameter. Fixed in LLM-1.2A.2 by omitting `temperature` by default. |
| **Attempt #2** | `gpt-6-luna` | `resp_06df986b6ade2553006ad0b52ba9d487d19aa8769237381c26` | HTTP 200 (Success) / 9788.32 ms | 4031 / 598 / 4629 | False | `NEEDS_REVISION` | `0.40` | Live generation & schema parse succeeded. Intercepted by validator: extra top-level evidence `ev_ip_002` not cited in any component. |
| **Attempt #3** | `gpt-6-luna` | `resp_07ced3394cf96ddd006ad0c8b8bff087d1ae2cdbf31365d564` | HTTP 200 (Success) / 9296.07 ms | 4326 / 558 / 4884 | False | `VERIFIED` | `0.95` | Prompt-hardened initial generation. Model adhered to evidence set-union invariant. 0 validation messages. Spec hash: `107fda7120aa74b55ae497b489c0f5607e731c75369396c9eda636fdf03a5d70`. |

---

## 3. Scientific Analysis of Live Findings

### 3.1 Attempt #2 Breakdown
In Attempt #2:
- The ticket contained two observables: an encoded PowerShell command (`T1059.001`, grounded via `ev_ps_001`), and an external C2 IPv4 address (`198.51.100.25`, grounded via `ev_ip_002`).
- The LLM authored a detection rule focused on Windows process creation targeting PowerShell.
- Within the draft components:
  - `attack_techniques[0].evidence_ids = ["ev_ps_001"]`
  - `selection_conditions[0].evidence_ids = ["ev_ps_001"]`
  - `log_source.source_evidence_ids = ["ev_ps_001"]`
- However, at the top level, the model returned `evidence_ids = ["ev_ps_001", "ev_ip_002"]`.
- The validator caught this inconsistency deterministically, preventing ungrounded telemetry from propagating downstream.

### 3.2 Attempt #3 Interpretation
> **Scientific Interpretation:**
> The hardened prompt resolved the evidence consistency violation observed in Attempt #2 for the same controlled smoke case without requiring a repair call. This is a single-case integration observation and is not treated as evidence of general model-quality improvement.

---

## 4. Prompt Contract Hardening

To eliminate ambiguity for the model, `backend/detection_spec/prompt_builder.py` was updated in both `SYSTEM_PROMPT_TEMPLATE` and `USER_PROMPT_TEMPLATE`:

```markdown
STRICT GROUNDING & METHODOLOGICAL RULES:
1. Grounded Evidence Citations & Invariant:
   - Every selection condition, filter, log source, and ATT&CK technique MUST cite valid evidence IDs from the provided evidence items.
   - EVIDENCE CONSISTENCY INVARIANT:
     Let COMPONENT_EVIDENCE be the exact set-union of evidence IDs cited in:
     * attack_techniques[].evidence_ids
     * log_source.source_evidence_ids
     * selection_conditions[].evidence_ids
     * filters[].evidence_ids
     Then:
     set(top_level evidence_ids) == COMPONENT_EVIDENCE
   - Rules:
     * Do not list evidence merely because it exists in the Evidence Bundle.
     * Include evidence at top-level only if at least one generated component actually cites it.
     * Every evidence ID cited by a generated component must also appear in top-level evidence_ids.
     * Never invent evidence IDs.
```

---

## 5. Deterministic Repair Architecture & Governance

The thesis architecture strictly separates valid specifications, repairable drafts, and rejected outputs:

```
                    +-----------------------------+
                    |  Initial Generation Attempt |
                    +-----------------------------+
                                   |
                                   v
                      [DetectionSpecValidator]
                                   |
              +--------------------+--------------------+
              |                    |                    |
         [VERIFIED]         [NEEDS_REVISION]       [REJECTED]
              |                    |                    |
              v                    v                    v
         Return Spec         max_repairs >= 1?     Fail-Closed (NO repair)
                              |            |       Return REJECTED Spec
                             YES           NO
                              |            |
                              v            v
                        [RepairPrompt] Return Spec
                              |
                              v
                     [Single Repair Call]
                              |
                              v
                  [Re-Validate via Validator]
                              |
                              v
                   Final Specification Result
```

### 5.1 Strict Routing Rules
- **`VERIFIED`** → Returns immediately. No repair call is made.
- **`NEEDS_REVISION`** → Eligible for the optional bounded single-repair path if `max_repair_attempts >= 1`.
- **`REJECTED`** → Returns immediately (fail-closed). **NO repair attempt is made**. Violations causing `REJECTED` (e.g. unknown evidence IDs, forbidden system-owned fields, forbidden evaluation leakage, and severe unsupported trust-boundary violations) represent fundamental trust-boundary breaches that cannot be remediated via automated prompt repair. (Note: delimiter breakout attempts in untrusted ticket text are escaped/neutralized during prompt construction rather than parsed as validator violations.)

### 5.2 Bounded Invariant
`max_repair_attempts` is clamped strictly:
```python
effective_repairs = min(max(0, max_repair_attempts), 1)
```
Even if a caller passes `max_repair_attempts=10`, the service executes at most **1 repair attempt** (2 provider calls total).

### 5.3 Anti-Leakage Boundary in Repair
`RepairPromptBuilder` scans all validation messages against `FORBIDDEN_REPAIR_LEAKAGE_KEYS`:
- `FORBIDDEN_EVALUATION_KEYS` (`target_evidence_ids`, `expected_attack_ids`, `ground_truth_label`, `evaluation_label_store`, `benchmark_labels`, etc.)
- Evaluation tokens: `"benchmark_ground_truth"`, `"expected_sigma"`, `"gold_rule"`, `"evaluationlabelstore"`, `"answer_key"`

If any forbidden key is detected in the validation feedback, `RepairPromptBuilder` immediately raises `ValueError("Anti-leakage violation: ...")`, failing closed.

### 5.4 Metadata Tracking Limitation
`OpenAIResponsesProvider` currently stores only `last_metadata`.
For `max_repair_attempts=1`, `last_metadata` corresponds to the most recent provider call, which is the repair call when repair occurs.
Before conducting large-scale batch repair experiments, provider call-history metadata should be added so that initial generation and repair token consumption, latency, and costs can be measured and reported separately. For the single-case smoke and integration phase, documentation of this limitation is sufficient.

---

## 6. Pre-Freeze Trust Boundary Hardening & Semantic Contract Audit (LLM-1.2B.1 / LLM-1.2B.2)

### 6.1 Ticket ↔ Bundle Identity Fail-Closed Invariant
At the entry of `DetectionSpecificationService.generate_specification()`, before context assembly, prompt construction, or provider invocation:
```python
if bundle.ticket_id != ticket.ticket_id:
    raise ValueError(f"Identity mismatch: bundle.ticket_id '{bundle.ticket_id}' does not match ticket.ticket_id '{ticket.ticket_id}'.")
if (
    not hasattr(bundle, "ticket_summary")
    or bundle.ticket_summary is None
    or getattr(bundle.ticket_summary, "ticket_id", None) != ticket.ticket_id
):
    raise ValueError(
        f"Identity mismatch: bundle.ticket_summary is missing or its ticket_id "
        f"'{getattr(getattr(bundle, 'ticket_summary', None), 'ticket_id', None)}' "
        f"does not match ticket.ticket_id '{ticket.ticket_id}'."
    )
```
- **Schema Audit:** In `EvidenceBundle`, `ticket_summary: TicketSummary = Field(...)` is strictly schema-required. The service enforces that `ticket_summary` is non-null and that its `ticket_id` matches `ticket.ticket_id`, failing closed before provider invocation if either is violated.
- Guaranteed invariant: `FakeLLMProvider.call_count == 0` on identity mismatch.

### 6.2 `source_context` Selector & Filter Guard with Strict Indicator Support
In `DetectionSpecValidator`:
- Values that exist exclusively in `context.ticket.source_context` (e.g. reporting URLs or threat advisory article domains) cannot be used as detection selectors or exclusion filters.
- If a selection condition or filter uses such a value and that value is **not** independently represented in `context.ticket.security_indicators`, the validator records `"Source context misuse"` and assigns `ValidationStatus.NEEDS_REVISION`.
- **Strict Independent Indicator Support (LLM-1.2B.2):** When a value appears in both `source_context` and `security_indicators`, cited evidence must satisfy:
  1. It exists in `context.evidence_items`.
  2. Its normalized or raw value matches the selector/filter value.
  3. Its ontological type is an actionable indicator observation (`evidence_type == "indicator"`).
  Analytic or reference-knowledge evidence items cannot legitimize a `source_context` URL/domain as malicious.
- Reusable helper `_has_actionable_indicator_evidence` eliminates duplication across selectors and filters.
- The repair path invokes the exact same validator, ensuring repaired drafts attempting to use `source_context` values as selectors cannot become `VERIFIED`.

### 6.3 Operator / Value Semantic Invariants (LLM-1.2B.2)
`DetectionSpecValidator` enforces conservative semantic contracts on operators and values before downstream Sigma compilation:
- **`equals`**: Requires a scalar value; rejects wildcard matching syntax (`*` or `?`).
- **`contains` / `startswith` / `endswith`**: Requires scalar strings; rejects wildcard characters (`*` or `?`) because the operator itself defines the substring semantics.
- **`in`**: Requires a non-empty list of scalar values.
- **`regex`**: Requires a scalar string that compiles cleanly via Python's `re.compile()`.
- **`exists`**: Enforces a strict boolean presence semantic (`True`, `False`, `"true"`, `"false"`, `1`, `0`).
All semantic operator/value violations produce `ValidationStatus.NEEDS_REVISION` with descriptive diagnostic messages.

---

## 7. Offline Test Suite & Regression Verification

### 7.1 Test Suite Inventory
- `tests/test_detection_specification.py`: **89 passed** (100% passing).
  - 5 tests from LLM-1.2B (prompt invariant, repair prompt content, repair anti-leakage, repair bounding, fake LLM repair recovery).
  - 7 tests from LLM-1.2B.1 (ticket-bundle mismatch, ticket-summary mismatch, matching identity, URL selector guard, domain selector guard, independently grounded indicator allowed, repair path validator enforcement).
  - 11 tests from LLM-1.2B.2 (strict indicator evidence requirement, indicator evidence allowed, URL filter guard, domain filter guard, wildcard equals rejected, wildcard substring rejected, in operator requires list, in operator accepted with list, regex syntax validation, exists boolean semantics, ticket_summary absence fail-closed).
- `tests/test_openai_llm_provider.py`: **20 passed** (100% passing).
- Full regression suite across all stages:
  - `tests/test_security_ticket_ingestion.py`: passed
  - `tests/test_security_ticket_enrichment.py`: passed
  - `tests/test_evidence_fusion.py`: passed
  - `tests/test_kg_*.py` (11 test files): **126 passed**
- Total cumulative passing tests in repository: **398 passed**.
- `scratch/run_live_llm_smoke.py --dry-run`: **PASSED** with `NETWORK_CALLS=0`.

---

## 8. Zero Live Calls Invariant & Recommendation

### 8.1 Zero Live Calls Confirmation
During the entire implementation and testing of Phase LLM-1.2B.1 and LLM-1.2B.2:
- `OPENAI_LIVE_ENABLED` remained `false`.
- All automated unit tests utilized `FakeLLMProvider` or mocked OpenAI client responses.
- Total live API calls made during Phase LLM-1.2B.1 / LLM-1.2B.2: **0**.

### 8.2 Recommendation
**READY TO FREEZE LLM-1.2B**:
The live smoke verification (Attempt #3) confirmed that the prompt-hardened contract produces `VERIFIED` specifications without repair overhead on the smoke fixture. The identified LLM-1.2 trust-boundary requirements were hardened and covered by the current deterministic test suite, with 100% offline test coverage and zero regressions across all historical stages.
