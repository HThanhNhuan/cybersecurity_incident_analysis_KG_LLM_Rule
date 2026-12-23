# Live Model Pilot & Grounding Hardening (Phase LLM-1.2B)

This document records the empirical findings, chronological generation attempts, prompt hardening interventions, and pre-freeze trust-boundary safeguards established during the live model pilot with `gpt-6-luna`.

---

## 1. Chronological Log of Live Generation Attempts

All live generation attempts were executed using `OPENAI_MODEL=gpt-6-luna` against a controlled smoke fixture derived from ST-2.3.1 and EF-1.1:

| Attempt | Target Model | Response ID | API Status / Latency | Tokens (In / Out / Total) | Repair Attempted | Validator Status | Validated Confidence | Key Finding / Diagnostic Summary |
|---|---|---|---|---|:---:|:---:|:---:|---|
| **Attempt #1** | `gpt-6-luna` | N/A | HTTP 400 (Client Error) | 0 / 0 / 0 | False | N/A | N/A | Provider parameter incompatibility: `gpt-6-luna` rejected explicit `temperature` parameter. Generation was not completed. Fixed in LLM-1.2A.2 by omitting temperature. |
| **Attempt #2** | `gpt-6-luna` | `resp_06df986b6ade2553006ad0b52ba9d487d19aa8769237381c26` | HTTP 200 (Success) / 9788.32 ms | 4031 / 598 / 4629 | False | `NEEDS_REVISION` | `0.40` | **Provider integration successful; validator intercepted grounding violation.** The draft included `ev_ip_002` in top-level evidence IDs without citing it in any component. |
| **Attempt #3** | `gpt-6-luna` | `resp_07ced3394cf96ddd006ad0c8b8bff087d1ae2cdbf31365d564` | HTTP 200 (Success) / 9296.07 ms | 4326 / 558 / 4884 | False | **`VERIFIED`** | **`0.95`** | **Prompt-hardened generation succeeded cleanly.** The draft adhered to the evidence set-union invariant. 0 validation messages. Spec hash: `107fda71...`. |

---

## 2. Scientific Analysis of Live Findings

### 2.1 Attempt #2: Deterministic Interception of Grounding Inconsistency
In Attempt #2:
- The ticket presented two observables: an encoded PowerShell command (`T1059.001`, grounded via `ev_ps_001`), and an external C2 IPv4 address (`198.51.100.25`, grounded via `ev_ip_002`).
- The model generated detection logic targeting PowerShell process creation, citing `ev_ps_001` in the selection condition, log source, and technique.
- However, at the top level, the model returned `evidence_ids = ["ev_ps_001", "ev_ip_002"]`.
- The deterministic validator correctly intercepted this defect:
  `"Top-level evidence_ids inconsistency: does not match union of constituent citations (extra in top-level not cited in any component: ['ev_ip_002'])."`
- The specification was assigned `ValidationStatus.NEEDS_REVISION` with degraded confidence `0.40`.

> **Key Scientific Takeaway:**  
> This was not a provider or parsing failure. It demonstrated the **real-world necessity and efficacy of the deterministic validation gate**, which prevented ungrounded telemetry from silently propagating downstream.

### 2.2 Attempt #3: Controlled Smoke Observation
Following prompt hardening (explicitly stating that top-level evidence IDs must equal the exact set-union of component citations), Attempt #3 produced a clean specification adhering to all grounding rules without requiring a repair cycle.

> **Scientific Interpretation & Caveat:**  
> Attempt #3 is a **controlled, single-case smoke observation** verifying contract adherence on the smoke fixture. It **must NOT be claimed as empirical proof of general model-quality improvement or cross-domain generalization**.

---

## 3. Trust-Boundary & Validator Hardening Safeguards

Across Phase LLM-1.2B.1 and LLM-1.2B.2, the trust boundary was strengthened with four fail-closed invariants:

### 3.1 Evidence Consistency Invariant
Let $\text{COMPONENT\_EVIDENCE}$ be the exact set-union of evidence IDs cited in:
- `attack_techniques[].evidence_ids`
- `log_source.source_evidence_ids`
- `selection_conditions[].evidence_ids`
- `filters[].evidence_ids`

The validator enforces:
$$\text{set}(\text{top\_level } evidence\_ids) == \text{COMPONENT\_EVIDENCE}$$
Any extra or missing top-level IDs result in `NEEDS_REVISION`.

### 3.2 Single Bounded Repair Path
`DetectionSpecificationService` supports automated repair when validation fails on the initial attempt:
- Strictly bounded: `max_repair_attempts` is capped at **at most 1 attempt**.
- If the repair draft still fails validation, the specification is finalized as `NEEDS_REVISION` with degraded confidence. Unbounded repair loops are mathematically impossible.
- Anti-leakage guard: Validation error messages entering the repair prompt are strictly inspected to ensure zero benchmark evaluation labels can leak into the model context.

### 3.3 Ticket ↔ Bundle Identity Invariant
Before context assembly, prompt construction, or provider invocation, `generate_specification()` asserts:
```python
if bundle.ticket_id != ticket.ticket_id or bundle.ticket_summary.ticket_id != ticket.ticket_id:
    raise ValueError(
        f"Mismatched ticket identity: ticket.ticket_id={ticket.ticket_id} "
        f"does not match bundle ticket_id={bundle.ticket_id}"
    )
```
Mismatched pairs fail closed immediately.

### 3.4 `source_context` Malicious Selector Guard
Values appearing exclusively in `context.ticket.source_context` (e.g. reporting URLs or analyst references) **cannot** be used as detection selectors or exclusion filters unless independently grounded as `security_indicators` with matching evidence of type `INDICATOR`. Misuse causes immediate `NEEDS_REVISION`.

### 3.5 Operator/Value Semantic Validation Matrix
The validator enforces strict semantic compatibility across condition operators:
- `equals`, `contains`, `startswith`, `endswith`: Value must be a valid non-empty string or number.
- `in`: Value must be a list of non-empty items.
- `regex`: Value must compile as valid regular expression syntax.
- `exists`: Value must be boolean `true`/`false` or omitted.

---

## 4. Definition of "VERIFIED" Status

> **Important Boundary Clarification:**  
> Within the LLM-1.x and LLM-1.2 codebase, **`VERIFIED`** denotes exclusively that the generated Detection Specification satisfies the **deterministic grounding contract** (valid syntax, grounded evidence, valid log source, aligned ATT&CK techniques, valid operators).  
> It does **NOT** denote that the rule has been verified against telemetry, compiled to Sigma, or evaluated for True/False Positive rates.

---

## 5. Frozen Checkpoint

- **Head Commit:** [`336d54e`](file:///C:/CT502H/thesis-cti) (`feat(llm): freeze live grounded detection specification baseline`)
- **Branch:** `research/llm-1.2-live-pilot`
- **Regression Suite:** 398 passed across all repository modules.

---

## 6. Cross-References

- Live Provider Integration: [LLM12_LIVE_PROVIDER.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM12_LIVE_PROVIDER.md)
- Detection Spec Contract: [LLM1_DETECTION_SPEC.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_DETECTION_SPEC.md)
- Planned Sigma Rule Compilation: [README.md](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/README.md)

