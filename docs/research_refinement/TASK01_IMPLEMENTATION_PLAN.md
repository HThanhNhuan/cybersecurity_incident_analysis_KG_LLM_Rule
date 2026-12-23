# SIGMAGEN — Task 01: Implementation Plan

**Status:** Proposal only (awaiting explicit researcher approval; zero source-code changes made).  
**Constraint:** Preserve Gate 5 frozen artifacts (`SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip`), `C0 R1`, `GSEL V1`, `APP-4.4D`, `APP-4.4C-SUP`, and all production defaults untouched.

---

## 1. Minimum Necessary Files to Modify (Upon Approval)

1. `backend/detection_spec/typed_predicate_grounding_c0_v2.py` — Add bidirectional `objective_claim_coverage` check (detecting CLI flags, extensions, or field names explicitly asserted in `detection_objective` that are absent from `selection_conditions`, failing closed as `OBJECTIVE_OVERCLAIM_UNREALIZED_PARAMETERS` / `PENDING_REVIEW`).
2. `backend/detection_spec/gsel_v2.py` — Add post-`C0 V2` deterministic canonicalizer `deduplicate_verified_dnf_spec(...)` that merges semantically equivalent predicates and DNF branches under case-insensitive Sigma semantics within the same `log_source`, preserving all `evidence_ids` and `observation_provenance`.
3. `scripts/run_gate4_live_experiment.py` (or a new shared validator helper imported by it) — Add `audit_narrative_factual_claims(...)` to flag ungrounded technical tokens/TLDs/flags in `incident_analysis_summary` and `detection_objective` as `UNVERIFIED_NARRATIVE_CLAIM` (never promoted into `DetectionSpecification`).
4. `tests/unit/test_task01_semantic_refinements.py` — New regression test suite covering AC1–AC8.

---

## 2. Deterministic Checks vs Unresolved Semantic Judgments

| Check | Classification | Rationale |
| :--- | :--- | :--- |
| Explicit CLI flag / path / extension / field in `detection_objective` missing from `selection_conditions` | **Deterministic Check** | Syntactic/token extraction from `detection_objective` compared against `selection_conditions`. |
| Canonical `(logsource, field.lower(), operator, value.lower())` predicate & DNF branch deduplication | **Deterministic Check** | Preserves exact Sigma boolean semantics and union of provenance after `C0 V2` branch verification. |
| Technical token/TLD/flag in LLM narrative absent from `observed_facts ∪ reference_guidance` | **Deterministic Check** | Flags ungrounded assertions (`UNVERIFIED_NARRATIVE_CLAIM`) without hardcoding `.invalid`. |
| Whether a grounded predicate set is sufficient against benign admin activity or captures full attacker intent | **Unresolved Semantic Judgment** | Requires human detection-engineering review or held-out benign/attack replay. |

---

## 3. Summary Audit & Implementation Matrix

| Issue | Root cause | Source location | Proposed change | Required test | Expected scientific contribution |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A. Objective–Predicate Consistency** | `C0 V2` checks existential `sel_tokens -> obj_text` only; misses `/TN`, `/TR` over-claims in `PUB05 M3`. | [typed_predicate_grounding_c0_v2.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/typed_predicate_grounding_c0_v2.py#L535-L543) | Add reverse `objective_claim_coverage` gate rejecting unrealized parameter claims (`OBJECTIVE_OVERCLAIM_UNREALIZED_PARAMETERS`). | `PUB05 M3` `/TN`/`/TR` over-claim fixture rejected by `C0 V2`; aligned objective passes (AC1, AC5, AC6). | Prevents specifications from claiming broader behavioral coverage than their compiled Sigma logic actually enforces. |
| **B. Predicate & DNF Deduplication** | `candidate_id` hashes `observed_source_ref`; `SYN01` emits 2 identical DNF branches (`4` records for `2` predicates). | [gsel_v2.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/gsel_v2.py#L286-L335) | Add post-`C0 V2` `deduplicate_verified_dnf_spec` merging equivalent branches while retaining union of `evidence_ids` + `observation_provenance`. | `SYN01` 2-branch duplicate collapses to 1 canonical branch with all 4 `evidence_ids` preserved; cross-obs conjunction still rejected (AC2, AC3). | Eliminates redundant Sigma YAML clauses without weakening per-observation `C0 V2` soundness or losing provenance. |
| **C. Unsupported Factual Claims** | `llm_decision` narrative claims (`.invalid` maliciousness, `.local`) are persisted without grounding audit. | [run_gate4_live_experiment.py](file:///c:/CT502H/thesis-cti/scripts/run_gate4_live_experiment.py#L290-L390) | Add generic `audit_narrative_factual_claims` tagging ungrounded tokens as `UNVERIFIED_NARRATIVE_CLAIM` and blocking promotion. | `SYN06` `.local`/`.invalid` fixture flagged `UNVERIFIED_NARRATIVE_CLAIM`; non-abstaining unverified claim blocked (AC4, AC5). | Separates verified detection logic from unverified LLM prose, preventing hallucinated threat claims from entering specifications. |
| **D. C0 V2 Verification Limits** | Lexical overlap (`any`), small static contradiction map, and no sufficiency/benign-FP check. | [typed_predicate_grounding_c0_v2.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/typed_predicate_grounding_c0_v2.py#L440-L555) | Document deterministic scope vs semantic limits explicitly in `c0_v2` output (`verification_scope_limits`). | Assert `verification_scope_limits` metadata present and historical Gate 5 hashes unchanged (AC7, AC8). | Establishes transparent epistemic boundaries between syntactic/provenance verification and full semantic validation. |
