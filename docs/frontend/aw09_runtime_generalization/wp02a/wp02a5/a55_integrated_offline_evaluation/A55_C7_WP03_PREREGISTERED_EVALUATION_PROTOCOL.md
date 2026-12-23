# A5.5-C7 WP03 Pre-Registered Paired Evaluation Protocol (Not Executed)

**Status:** `WP03_NOT_AUTHORIZED` (Protocol prepared offline; zero external LLM calls executed; continuation budget `1/5 USED, 4/5 REMAINING` untouched).

## 1. Paired Experimental Arms

- **M2 (Control):** Flat-only retrieval/fusion (`enable_graph_contribution=False`, `runtime_graph=None`, `a52_r2_result=None`) + `DetectionContextAssembler` + `DetectionPromptBuilder` (`condition_aligned_v1`) + `DetectionSpecValidator` + `DeterministicSigmaCompiler`.
- **M3 (Treatment):** Identical pipeline with validated KG V2 discovery and graph-relational context (`enable_graph_contribution=True`, `runtime_graph=svc_v2.graph`, `a52_r2_result=a52_res`).
- **Held Constant Across Arms:** Incident inputs, canonical `evidence_catalog_cache.json`, `SharedIDFReference`, model/provider config, prompt template (`condition_aligned_v1`), `DetectionContextBudget`, completion budget, safety/abstention policy, `IntegrationPreflightServiceC0` (`a55_c0_v1`), and Sigma compilation/replay policy.

## 2. Dataset Partitioning & Leakage Prevention

- **Development / Pilot Cases:** 9 dev cases + P01/P02 (used only for pipeline verification, never for held-out scoring claims).
- **Held-Out Evaluation Cases:** Requires separate explicit WP03 authorization; ground truth (`expected_sigma`, `expected_attack_ids`, `EvaluationLabelStore`) is strictly isolated from runtime prompts, retrieval corpus, and graph evidence.

## 3. Pre-Registered Metric Definitions

| Metric | Unit | Numerator / Denominator | Eligibility | Missing-Data Policy |
|---|---|---|---|---|
| Technique mapping correctness | Ticket | Exact/hierarchical ATT&CK match / eligible positive tickets | Positive tickets with ground-truth ATT&CK IDs | `NOT_EVALUATED` if GT missing |
| Logsource correctness | Rule | Valid compiled logsource matching GT / compiled rules | Positive tickets | Fail closed on `INCOMPATIBLE_SCHEMA` |
| Field/operator/value correctness | Selection | Grounded & GT-matching predicates / total proposed predicates | Non-abstained rules | Count ungrounded as `0` |
| Evidence grounding rate | Selection | Selections passing `a55_c0_v1` / total proposed selections | All generated proposals | Fail closed if status missing |
| Unsupported predicate rate | Selection | `UNSUPPORTED` + `INCOMPLETE_SUPPORT` selections / total proposed | All generated proposals | — |
| Condition correctness | Rule | Semantically valid & GT-equivalent conditions / generated rules | Rules with `>=1` selection | Fail closed on syntax/ref error |
| Sigma compilation success | Rule | `DeterministicSigmaCompiler` `COMPILED` / total verified specs | Verified specs | Preserve real compiler error |
| Rule-ready rate | Ticket | Compiled + Schema-PASS + pySigma-PASS rules / eligible tickets | Positive tickets | `0` if abstained/rejected |
| Abstention correctness | Ticket | Correct abstentions on negative/benign/invalid / total negative controls | Negative/benign/invalid controls | — |
| Detection Precision / Recall / F1 / FPR | Event | Replay TP, FP, FN, TN against independent telemetry replay | Only tickets with valid replay fixtures | `NOT_EVALUATED` if no replay fixture |
| KG context utilization | Rule (M3) | KG-derived `evidence_id`s cited in verified output / KG-derived IDs in prompt | M3 positive tickets | — |
| Token consumption & Latency | Ticket | Prompt + completion tokens; end-to-end wall-clock ms | All executed tickets | Report median & IQR |
