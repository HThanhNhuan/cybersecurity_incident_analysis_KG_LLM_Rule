# Detection Context Budget & Fail-Closed Hardening (Phase LLM-1.1.1 & LLM-1.1.2)

This document details the authoritative context budget limits, deterministic 10-step pruning sequence, and fail-closed size invariants implemented in `backend/detection_spec/context_assembler.py` and `context_models.py`.

---

## 1. Authoritative Context Budget Dimensions (`DetectionContextBudget`)

To ensure predictable token consumption, prevent denial-of-service via adversarial input bloat, and guarantee reproducibility across model inference calls, `DetectionContextBudget` defines 12 explicit, authoritative dimensions:

| Dimension / Parameter | Default Limit | Purpose & Truncation Mechanism |
|---|:---:|---|
| **`max_ticket_title_chars`** | 500 chars | Bounds title length; truncated with ellipsis if exceeded |
| **`max_ticket_description_chars`** | 2,000 chars | Bounds narrative text length; truncated deterministically |
| **`max_security_indicators`** | 50 items | Maximum actionable threat indicators in context |
| **`max_source_context_items`** | 20 items | Maximum reporting context items (URLs, domains) in context |
| **`max_attack_references`** | 20 items | Maximum raw ATT&CK references in ticket summary |
| **`max_grounded_attacks`** | 20 items | Maximum grounded ATT&CK objects from STIX taxonomy |
| **`max_grounded_entities`** | 50 items | Maximum grounded canonical entities |
| **`max_evidence_items`** | 20 items | Maximum supporting evidence items retained |
| **`max_evidence_raw_chars`** | 500 chars | Maximum characters for raw evidence value snippet |
| **`max_evidence_context_chars`** | 500 chars | Maximum characters for evidence context snippet |
| **`max_total_observables`** | 60 items | Maximum total observables retained across all partitions |
| **`max_context_chars`** | 32,000 chars | **Strict global serialized JSON character ceiling** |

---

## 2. Exact 10-Step Deterministic Pruning Order

When the serialized context length exceeds `max_context_chars` (32,000 characters) after initial bounded assembly, `DetectionContextAssembler` executes pruning in a strict, non-random sequence:

1. **Prune Supporting Evidence Items:** Remove lowest-priority evidence items from tail (`context.evidence_items.pop()`).
2. **Prune Grounded Entities:** Remove grounded canonical entities from tail (`context.grounded_entities.pop()`).
3. **Prune Source Context Observables:** Remove reporting source context observables from tail (`context.ticket.source_context.pop()`).
4. **Prune Attack References:** Remove raw taxonomy attack references from tail (`context.ticket.attack_references.pop()`).
5. **Prune Security Indicators:** Remove actionable security indicators from tail (`context.ticket.security_indicators.pop()`).
6. **Prune Grounded ATT&CK Objects:** Remove grounded ATT&CK objects from tail (`context.grounded_attacks.pop()`).
7. **Prune Generation Constraints:** Remove generation constraint strings from tail (`context.generation_constraints.pop()`).
8. **Bisect Ticket Description:** Shrink ticket narrative description repeatedly by bisection (`description = description[: len(description) // 2]`).
9. **Finalize Diagnostics & Provenance:** Recompute all truncation diagnostics (`security_indicators_truncated_count`, `evidence_items_truncated_count`, `final_context_chars_truncated = True`) across a diagnostic convergence loop.
10. **Enforce Absolute Fail-Closed Invariant:** Verify `final_len <= active_budget.max_context_chars`.

---

## 3. Fail-Closed Invariant & ValueError Enforcement (LLM-1.1.2)

In Phase LLM-1.1.2, `DetectionContextAssembler` implemented a true fail-closed invariant enforced after all pruning and diagnostic convergence passes:

```python
final_serialized = context.model_dump_json()
final_len = len(final_serialized)
if final_len > active_budget.max_context_chars:
    raise ValueError(
        f"Unable to satisfy max_context_chars={active_budget.max_context_chars}; "
        f"minimum valid serialized DetectionGenerationContext requires {final_len} characters."
    )
```

### Invariant Rules:
1. **Zero Silent Overflow:** If the serialized context cannot fit within `max_context_chars` without violating the mandatory schema structure, context assembly raises `ValueError` immediately before any prompt construction or network call.
2. **Standard Exception Type:** Fails closed using Python's standard `ValueError` with an explicit diagnostic message specifying the target ceiling and required serialized bytes.
3. **Post-Diagnostic Accounting:** The length check executes after all diagnostic audit fields (`was_truncated`, `pruned_items_count`, `final_context_chars`) have been recomputed from actual retained objects.

---

## 4. Serialization Reproducibility & Auditability

Context serialization adheres to strict deterministic formatting:
- Non-volatile JSON serialization: keys stably sorted, floats rounded to fixed precision.
- Diagnostic fields record whether any field underwent truncation, preserving complete auditability for experimental provenance.
- Deterministic context hash (`context_hash`) computed over the canonical JSON string, ensuring identical inputs produce byte-for-byte identical prompts.

---

## 5. Cross-References

- Detection Spec Trust Boundary: [LLM1_DETECTION_SPEC.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_DETECTION_SPEC.md)
- Live Provider Integration: [LLM12_LIVE_PROVIDER.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM12_LIVE_PROVIDER.md)
- Evidence Fusion Container: [EVIDENCE_FUSION.md](file:///C:/CT502H/thesis-cti/docs/04_evidence_fusion/EVIDENCE_FUSION.md)
