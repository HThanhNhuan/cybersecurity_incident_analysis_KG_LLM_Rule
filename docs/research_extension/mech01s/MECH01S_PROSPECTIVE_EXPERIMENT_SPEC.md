# MECH-01S Prospective Controlled Extraction Experiment Specification

**Status:** `PROPOSED_FOR_RESEARCHER_REVIEW` (**0** LLM calls executed)

## 1. Experimental Arms (Separating Extraction from Selector Contribution)

1. **`EXT-DET` (Baseline):** Current deterministic `extract_mech01_ext_requirements()` (`0` LLM calls).
2. **`SEM-LLM` (Semantic Only):** `DefaultSemanticExtractorAdapter` + `verify_semantic_proposal()` (A–G verification boundary), keeping grounding inputs (`observed_facts`, `reference_guidance`), `gsel_v2` candidate policy, fixed diagnostic binding selector (`evaluate_semantic_satisfaction`), and `verify_and_compile_mech01_offline()` **identical** to `EXT-DET`.
3. **`SEM-HYBRID` (Deterministic + Verified Semantic):** `reconcile_hybrid_requirements()` combining `EXT-DET` with A–G verified `SemanticProposal` additions (reusing the exact persisted `SEM-LLM` responses so `SEM-HYBRID` requires `0` additional LLM calls).

## 2. Pinned Runtime & Inference Budget

- **Model & Exact Pinned Digest:** `gpt-oss:20b` (`f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, MXFP4)
- **Inference Parameters:** `temperature = 0.0`, `seed = 42`, `num_ctx = 16384`, `num_predict = 4096`, `timeout = 1800s`, `max_retries = 0` (no automatic retries or fallback providers).
- **Proposed Maximum Inference Budget:** `16` LLM calls on the 16 development cases (`15` positives + `1` control) for `SEM-LLM`, with `SEM-HYBRID` consuming the persisted `SEM-LLM` outputs (`16` calls total). Any independent evaluation cohort remains separate and unpooled.
- **Lineage & Adjudication:** Every call persists `input_sha256`, `output_sha256`, proposal-level `VerificationVerdict` (A–G), and independent source-first adjudication separating extraction recovery from candidate support and end-to-end compilation.
