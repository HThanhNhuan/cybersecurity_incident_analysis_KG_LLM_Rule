# SIGMAGEN — TASK 03 FINAL EXPERIMENT PROTOCOL

## 1. Objective & Scope

Evaluate the combined refined methodology (Task 01 semantic/objective/DNF verification + Task 02 logsource-aware ST-2, analytic KG expansion, contextual candidate construction, and explicit attribution) under controlled Protocols A and B without introducing new research components or forcing KG selection.

- **Preserved Baselines:** Gate 5 (`SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip`), Task 01, and Task 02 frozen artifacts remain untouched. Historical V3 results are preserved as historical reference only and are **not** described as controlled single-component ablations against Refined runs.
- **No Forced KG Superiority:** Graph-discovered candidates are neither forced into `DetectionSpecification`s nor promoted without natural LLM selection and downstream verification.

---

## 2. Concise Experiment Matrix

| Experiment | Dataset | Configuration | Number of requests | Evaluation metrics | Research question |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **E0: Historical Baseline** | SIED V1 Dev (`PUB05`, `SYN01`, `SYN06`) | Preserved V3 M2 & M3 (historical reference) | 0 (frozen) | Coverage, TP/FP/TN/FN, P/R/F1, FPR, KG citations | Reference baseline from Gate 5 freeze. |
| **E1: Development Eval — Protocol A (Additive KG)** | SIED V1 Dev (`PUB05`, `SYN01`, `SYN06`) | Refined `M2_A` (12 flat) vs Refined `M3` (same 12 flat + `k<=4` compatible analytics) | 5 unique (`PUB05`:2, `SYN01`:2, `SYN06`:1 shared*) | Coverage, abstention, verification rejections, TP/FP/TN/FN, P/R/F1, FPR, exact/unseen recall, graph-supported selected/compiled preds, tokens & latency | Does additive compatible KG expansion change natural candidate selection, objective consistency, compilation, or detection accuracy? |
| **E2: Development Eval — Protocol B (Equal Ref Budget)** | SIED V1 Dev (`PUB05`, `SYN01`, `SYN06`) | Refined `M2_B` (`12+k` flat) vs Refined `M3` (`12` flat + `k` KG) | +2 unique (`PUB05`:1, `SYN01`:1; `SYN06` `k=0` reuses `M2_A`) | Same as E1 + prompt token comparison (`equal record count != equal token budget`) | Does equal-reference-budget KG retrieval outperform adding `k` more flat records? |
| **E3: Benign Robustness Eval** | Separately curated admin events (`task03_benign_robustness_events.jsonl`, 8 events) | Replay rules compiled in E1/E2 (`PUB05`, `SYN01`, `SYN06`) | 0 | FP, TN, FPR on legitimate `schtasks.exe`, `certutil.exe`, and `dns_query` admin/CDN activity | Do compiled rules over-trigger on hard benign administrative dual-use utility activity? |
| **E4: Broader Benchmark Eval (Deferred / Optional)** | Remaining 13 SIED V1 cases (not independent held-out; see Dataset Audit) | Refined `M2_A`, `M3`, `M2_B` | 0 in initial batch (requires separate authorization) | Generation coverage, conditional vs end-to-end detection metrics, KG attribution | How does the refined pipeline behave across the broader exposed SIED V1 benchmark? |

*\*Note on Deduplication:* Because `syn_06_dns_dga_beacon` yields `k = 0` compatible KG records, `M2_A`, `M3`, and `M2_B` produce provably identical serialized prompts and schemas (`input_dedup_sha256` match). Only **1** live request is executed for `SYN06` and its output is transparently reused across all 3 arms, yielding **7 unique live requests** across the 9-cell matrix (`3 + 3 + 1`).

---

## 3. Integrated 11-Stage Pipeline

Implemented in [run_task03_experiment.py](file:///c:/CT502H/thesis-cti/scripts/run_task03_experiment.py):

1. **ST-1 V2** (`ingest_st1_v2`): structured observations.
2. **Task 02 ST-2 & KG Retrieval** (`enrich_st2_task02`, `retrieve_with_kg_task02`, `fuse_v2_research`): observation-context-aware compatibility and equal-base/equal-budget fusion.
3. **Task 02 Candidates & Attribution** (`build_task02_candidates`, `attribute_task02_predicates`).
4. **Structured LLM Semantic Selection** (`Task03LLMDecision`): extends V3 10-field schema with `required_detection_claims` and `contextual_notes` to separate executable claims from background context.
5. **Deterministic Materialization** (`materialize_gsel_v2_candidates`).
6. **C0 V2 Grounding Verification** (`verify_gsel_v2_spec_with_c0_v2`).
7. **Task 01 Objective Screening & Narrative Audit** (`audit_objective_predicate_consistency`, `audit_narrative_claims`): unsupported `required_detection_claims` produce `PENDING_REVIEW` and block compilation.
8. **Task 01 DNF Canonicalization** (`canonicalize_verified_dnf_spec`): preserves provenance and verifies behavioral equivalence.
9. **`DetectionSpecValidator`** (`validate_detailed`).
10. **Sigma Compilation & `pySigma` Validation** (`DeterministicSigmaCompiler`, `PySigmaAdapter`): statuses initialize independently (`NOT_RUN`) and never inherit `SUCCEEDED`.
11. **Diagnostic Replay** (`replay_events`, `aggregate_replay_traces`) against separately maintained ground truth (`SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json` and `task03_benign_robustness_events.jsonl`).

---

## 4. Model, Budget & Authorization Gate

- **Model:** `gpt-oss:20b` (`ollama_local` at `http://127.0.0.1:11434/api/chat`), pinned digest `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, quantization `MXFP4`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144` (adjusted from `8192` after preflight showed `PUB05` `M3` buffered input = `8765` tokens, `8765 + 6144 = 14909 <= 16384`), `http_timeout_seconds=1800.0`, `retries=0`, `fallback=False`, `automatic_repair=False`.
- **Total Planned Unique Live Requests (E1 + E2):** **7** (covering 9 configuration cells).
- **Authorization Gate:** Live execution requires explicit approval and `--mode execute --authorize-live-task03 --expected-manifest-sha256 a4b8e032b3cd439dfcc44dafc3008aa5cc57f01c05b4c4ada5e44c880ed443af`.
