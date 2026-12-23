# MECH-01S Researcher Approval Summary

**Readiness Status:** `MECH01S_OFFLINE_CONTRACT_READY_FOR_CONTROLLED_EXPERIMENT_REVIEW`  
**Isolated Workspace:** `C:\CT502H\sigmagen-e3-research` (branch `e3/mech01s`, EXT baseline commit `c9cf4d9085c28c4a74330f2ddba71190a76971b5`)  
**LLM Inference Calls Executed:** `0`

## 1. What Has Been Implemented

1. **EXT Prerequisites:** Preserved unresolved inherited obligations in `requirement_synthesizer.py`, respected `core_tier_hint` instead of promoting every token to `CORE_MANDATORY`, and distinguished prose behavioral clauses in `source_inventory.py`.
2. **Structured Proposal Contract (`semantic_contract.py`):** Provider-independent `SemanticProposal`, `SemanticExtractionResponse`, and `DefaultSemanticExtractorAdapter` separating untrusted LLM proposals (including `llm_confidence`) from verified requirements.
3. **Deterministic Verification Boundary (`semantic_verifier.py`):** Independently validates Checks A–G (source span attribution, non-negated/non-uncertain scope, structured observation provenance, observation field/value entailment, representation support, Boolean modality support, and optional-detail preservation).
4. **Hybrid Reconciliation (`hybrid_reconciler.py`):** `reconcile_hybrid_requirements()` retains `INHERITED_E2` and `SYNTHESIZED_E3`, preserves `unresolved_obligations`, rejects duplicate/conflicting proposals, and admits `SEMANTIC_VERIFIED` additions only after A–G verification.

## 2. Deterministic Verification vs. Indeterminate Scope

- **Deterministically Verifiable:** Exact source span presence (A), negation/uncertainty clause scope (B), observation ID & `STRUCTURED_TELEMETRY` provenance (C), exact field/value entailment in `normalized_fields` (D), representation/modality support (E–F), and optional vs mandatory preservation (G).
- **Remains Indeterminate Offline:** Natural-language semantic paraphrase entailment when `proposed_observation_ids` or concrete `proposed_value` is missing (`INDETERMINATE`), and subtle prose-to-telemetry equivalence claims not reflected in `normalized_fields`.

## 3. Actual Offline Test Results (`21 / 21` Passed, `0` LLM Calls)

- `tests/unit/test_mech01s_contract.py`: **4 / 4 passed**
- `tests/unit/test_e3_04b_ext_synthesis.py`: **3 / 3 passed**
- `tests/unit/test_e3_04_r2_mech01.py`: **6 / 6 passed**
- `tests/unit/test_e3_04_r1_mech01.py` (`-k "not test_r1_protected_e2_artifacts_unchanged"`): **8 / 8 passed**

## 4. Residual Risks & Proposed Experiment

- **Risks:** LLM hallucination of spans/IDs (mitigated deterministically by A/C/D), over-specificity on optional incident details (mitigated by G, dependent on accurate `ProposalStatus`), and `EXTRACTION_LIMITATION` / `EVIDENCE_SUPPORT_GAP` downstream.
- **Proposed Budget:** Maximum **16** live `gpt-oss:20b` calls (`f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `temperature=0.0`, `seed=42`, `max_retries=0`) across `SEM-LLM` / `SEM-HYBRID` (`MECH01S_EXPERIMENT_MATRIX.csv`).

**Stopped** before any live semantic extraction request, retrieval, KG traversal, MECH-02, MECH-03, or effectiveness evaluation.
