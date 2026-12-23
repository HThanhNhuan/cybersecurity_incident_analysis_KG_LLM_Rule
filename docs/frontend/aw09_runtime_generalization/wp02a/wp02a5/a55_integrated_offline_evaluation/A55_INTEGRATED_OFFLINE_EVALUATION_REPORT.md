# A5.5 Integrated Offline Evaluation Report (C1–C7)

**Work Package:** `AW09-WP02A.5-A5.5-C1–C7`  
**Stop Gate:** `AW09_WP02A5_A55_INTEGRATED_OFFLINE_EVALUATION_READY_FOR_REVIEW`  
**Authorization State:** `LIVE_AUTHORIZATION: NOT_GRANTED`, `DEFAULT_RUNTIME_PROJECTION: KG_V1`, `CONTINUATION_BUDGET: 1/5 USED, 4/5 REMAINING`, `P03-P06: DEFERRED_NOT_AUTHORIZED`, `NEXT_WORK_PACKAGE: WP03_NOT_AUTHORIZED`

## 1. Checkpoint Status Summary

| Checkpoint | Status | Key Evidence |
|---|---|---|
| **C1** — Integrated Orchestration & Residual Correctness Closure | **PASS** | `A55_C1_EXISTING_PIPELINE_AND_CORRECTNESS_CLOSURE.md`, `A55_C1_RESIDUAL_COUNTEREXAMPLE_TRACE.json` |
| **C2** — Actual Detection Context Assembly | **PASS** | `EvidenceBundle` + `DetectionContextAssembler.assemble()` -> `A55_C2_ACTUAL_CONTEXT_ASSEMBLY_TRACE.json` |
| **C3** — Actual Offline Prompt Serialization & KG Audit | **PASS** | `DetectionPromptBuilder.build_prompt()` (`dispatched_to_llm=False`, `0` leakage) -> `A55_C3_PROMPT_SERIALIZATION_TRACE.json`, `A55_C3_KG_CONTEXT_CONTRIBUTION_TRACE.json` |
| **C4** — Controlled Synthetic Proposal Verification | **PASS** | All 15 controlled categories verified -> `A55_C4_PROPOSAL_VERIFICATION_TRACE.json` |
| **C5** — Sigma Compilation, Validation & Replay | **PASS** | `compilation_status=COMPILED`, `schema_validation_status=PASS`, `pysigma_parse_status=PASS`, `replay_status=NOT_EVALUATED` -> `A55_C5_SIGMA_COMPILATION_AND_REPLAY_TRACE.json` |
| **C6** — Integrated 11-Case M2/M3 Comparison & Reconciliation | **PASS** | `M2=87`, `M3=88`, `37` discovered, `11` relational (`9` dual, `2` KG-only) -> `A55_C6_M2_M3_INTEGRATED_COMPARISON.json`, `A55_C6_NEGATIVE_CONTROL_RECONCILIATION.json` |
| **C7** — Prospective WP03 Paired Experiment Protocol | **PASS** | `A55_C7_WP03_PREREGISTERED_EVALUATION_PROTOCOL.md`, `A55_C7_WP03_READINESS_CHECKLIST.md` |

## 2. Scientific Findings & Residual Limitations

1. **Actual End-to-End Offline Context & Prompt Inclusion Achieved:** Both priority KG-only evidence records (`DEV-NL-01`: `facf1181-42cf-5013-b93a-dc9d0e0d7845` via `SUBTECHNIQUE_OF -> EVIDENCE_REFERS_TO`; `DEV-NONSTIX-01`: `55efacab-f33d-5aa9-8b41-f569e68f9b37` via `EVIDENCE_REFERS_TO`) and all `9` dual-origin relational contributions pass C1.3 lineage checks, reach `DetectionGenerationContext`, and appear in the serialized offline M3 prompts (`m3_prompt_included=88` vs `m2_prompt_included=87`).
2. **Exact Negative-Control Parity:** All 7 zero-discovery cases (`DEV-AMBIG-01`, `DEV-GENERIC-01`, `DEV-NEG-01`, `DEV-HYP-01`, `DEV-BENIGN-01`, `DEV-INVALID-01`, `P02`) produce identical `context_sha256` and `prompt_sha256` across M2 and M3.
3. **Scientific KG Improvement Status:** Downstream detection effectiveness remains **`NOT_ESTABLISHED`** (`LIVE_AUTHORIZATION: NOT_GRANTED`, `0` external LLM dispatches, `replay_status: NOT_EVALUATED`). Synthetic compilation proves deterministic pipeline integration only, not detection effectiveness.
