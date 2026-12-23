# GSEL V2 Behavioral Grounding Design (Proposal Only)

**Status:** DESIGN PROPOSAL — Not implemented; awaiting researcher approval.  
**Hygiene Notice:** SIED V1 is now a **diagnostic development set**. Any future `GSEL V2` evaluation must be tested on **newly acquired, held-out evaluation cases** not used during rule-abstraction design.

---

## 1. Design Principles (Fair M2 vs M3 Treatment)

1. **Identical Abstraction, Materialization, and Verification Policies:** Both `M2` and `M3` MUST use the exact same behavioral predicate extractor, operator abstraction rules (`contains`, `endswith`), materializer, `C0 V2` verifier, `DetectionSpecValidator`, and `DeterministicSigmaCompiler`.
2. **Only Knowledge Acquisition & Evidence Availability Differ:**
   - `M2` receives observed telemetry (`E_gen`) + flat CTI/ATT&CK prior.
   - `M3` additionally receives native KG detection knowledge (`detection_strategy` -> `HAS_ANALYTIC` -> `analytic` -> `telemetry_source`) from `outputs/kg_v2_runtime/` (`1,758` `analytic` nodes, `697` `detection_strategy` nodes).

---

## 2. Source-Backed Behavioral Predicate Construction (No Handcrafted Fixes)

- **Epistemic Constraint:** A behavioral predicate `(field, operator in {contains, endswith}, token_or_suffix)` may enter `selectable_predicate_ids` **if and only if**:
  1. **Observed Entailment:** An admitted `E_gen` record's exact `field` value contains `token_or_suffix` (or ends with it).
  2. **Structural Specificity Guard:** Single-token behavioral predicates must be paired with `Image` (or `TargetObject` root) in `C0 V2`, and generic tokens (`"exe"`, `"windows"`, `"c:\\"`) are disallowed.
  3. **KG-Guided Salience (M3 Treatment):** `analytic` node descriptions and `log_sources` retrieved from `outputs/kg_v2_runtime/` highlight which CLI flags, parent/child patterns, or path segments are behaviorally diagnostic for the technique, without fabricating unverified field values.
