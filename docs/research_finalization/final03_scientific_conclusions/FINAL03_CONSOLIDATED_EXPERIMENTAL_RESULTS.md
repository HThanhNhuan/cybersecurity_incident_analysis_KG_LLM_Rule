# FINAL-03: Consolidated Experimental Results

- **Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện* (Cybersecurity Incident Analysis Using Large Language Models and Knowledge Graphs to Support Detection Rule Generation)
- **System:** SigmaGen
- **Additional LLM Inference Executed:** `0`
- **Protocol Separation Policy:** Primary E2 (`80` cells, `285` SIED rows) and Supplementary Task 05B (`32` cells, `114` SIED rows) are reported in **separate tables** and are never merged into a single effectiveness score.

---

## 1. Primary Comparative Experiment (`task03j_e2_brgdg_v1` + Task 04A–04B)

- **Scope:** `5` configurations (`D-A`, `D-G`, `M2_A`, `M3`, `M2_B`) × `16` tickets (`15` positive + `1` negative control `syn_08`) = **`80` experimental cells** and **`285` SIED event-ledger rows**.
- **Frozen Sources:** [FINAL01_FIVE_CONFIGURATION_METRICS.json](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_FIVE_CONFIGURATION_METRICS.json), [FINAL01_COMPUTATIONAL_COST.json](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_COMPUTATIONAL_COST.json), [FINAL02_PROVISIONAL_SEMANTIC_METRICS.json](file:///c:/CT502H/thesis-cti/docs/research_finalization/final02_semantic_review/FINAL02_PROVISIONAL_SEMANTIC_METRICS.json).

| Metric | `D-A` (Det. Flat) | `D-G` (Det. Graph) | `M2_A` (LLM Flat) | `M3` (LLM + Graph) | `M2_B` (Matched Ref.) |
|---|---:|---:|---:|---:|---:|
| Positive generation coverage | `12/15` (80.0%) | `12/15` (80.0%) | `10/15` (66.7%) | **`13/15` (86.7%)** | `10/15` (66.7%) |
| Structural coverage (distinct from semantic) | `11/15` | `11/15` | `7/15` | `10/15` | `9/15` |
| Partial scope among compiled | `1` | `1` | `3` | `3` | `1` |
| Grounding (`C0`) rejections | `0` | `0` | `1` | `0` | `0` |
| Behavioral verification rejections | `1` | `1` | `2` | `0` | `3` |
| Valid abstention (positive / negative ctrl `syn_08`) | `2` / `VALID_ABSTENTION` | `2` / `VALID_ABSTENTION` | `2` / `VALID_ABSTENTION` | `2` / `VALID_ABSTENTION` | `2` / `VALID_ABSTENTION` |
| Provisional core behavioral alignment (`FINAL-02`, pending) | `6/15` | `6/15` | `5/15` | `6/15` | `4/15` |
| Provisional full semantic completeness (`FINAL-02`, pending) | `3/15` | `3/15` | `3/15` | `3/15` | `2/15` |
| SIED Determinate Evaluated | `32` | `32` | `31` | `36` | `27` |
| SIED `TP / FP / TN / FN` | `11 / 2 / 17 / 2` | `11 / 2 / 17 / 2` | `9 / 1 / 18 / 3` | `11 / 2 / 19 / 4` | `7 / 2 / 15 / 3` |
| Conditional Precision | `0.846154` | `0.846154` | **`0.900000`** | `0.846154` | `0.777778` |
| Conditional Recall | **`0.846154`** | **`0.846154`** | `0.750000` | `0.733333` | `0.700000` |
| Conditional F1 | **`0.846154`** | **`0.846154`** | `0.818182` | `0.785714` | `0.736842` |
| Conditional FPR | `0.105263` | `0.105263` | **`0.052632`** | `0.095238` | `0.117647` |
| End-to-End Attack Recall (`17` events) | **`0.647059` (`11/17`)** | **`0.647059` (`11/17`)** | `0.529412` (`9/17`) | **`0.647059` (`11/17`)** | `0.411765` (`7/17`) |
| Exact-Repeat Recall (E2E / Cond.) | `5/7` (71.4%) / `100.0%` | `5/7` (71.4%) / `100.0%` | `4/7` (57.1%) / `80.0%` | `5/7` (71.4%) / `100.0%` | `3/7` (42.9%) / `75.0%` |
| Unseen-Variant Recall (E2E / Cond.) | `6/10` (60.0%) / `75.0%` | `6/10` (60.0%) / `75.0%` | `5/10` (50.0%) / `71.4%` | `6/10` (60.0%) / `66.7%` | `4/10` (40.0%) / `66.7%` |
| Benign Robustness (`FP / Evaluated = FPR`) | `3 / 8 = 0.375` | `3 / 8 = 0.375` | `3 / 8 = 0.375` | `3 / 8 = 0.375` | `2 / 4 = 0.500` |
| Computational Cost (LLM Latency / Tokens) | Selection+compile only (0 LLM) | Selection+compile only (0 LLM) | `3884.39 s` / `78,879` tok (`13` resp) | `3580.45 s` / `81,183` tok (`13` resp + `1` reused) | `3408.69 s` / `80,261` tok (`13` resp + `1` reused) |

> [!NOTE]
> **Structural Coverage (E2)** measures whether all extracted behavioral requirements from `task03j_e2_brgdg_v1` are represented in the compiled spec. **Provisional Core Behavioral Alignment** and **Provisional Full Semantic Completeness** reflect independent source-grounded review against the original Security Ticket (`FINAL-02`), pending researcher acceptance.

---

## 2. Supplementary Exploratory Experiment (Task 05B BP-EGDG `task05_behavior_preserving_v1_2`)

- **Scope:** `2` deterministic configurations (`D-A_BP`, `D-G_BP`) × `16` tickets = **`32` experimental cells** and **`114` SIED event-ledger rows**.
- **Frozen Sources:** [TASK05B_COMPARATIVE_METRICS.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/TASK05B_COMPARATIVE_METRICS.json), [TASK05B_FINAL_EVALUATION_REPORT.md](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/TASK05B_FINAL_EVALUATION_REPORT.md).

| Metric | `D-A_BP` (BP Flat) | `D-G_BP` (BP Graph) |
|---|---:|---:|
| Positive generation coverage | `8/15` (53.3%) | `8/15` (53.3%) |
| Full represented-claim coverage (BP gate) | `8/15` | `8/15` |
| Partial represented-claim coverage (BP gate) | `0/15` | `0/15` |
| Grounding (`C0-V4.1`) rejections | `5` | `5` |
| Behavioral verification rejections | `2` | `2` |
| Negative-control outcome (`syn_08`) | `VALID_ABSTENTION` | `VALID_ABSTENTION` |
| Provisional core behavioral alignment (pending) | `6/15` | `6/15` |
| Provisional full semantic completeness (pending) | `1/15` | `1/15` |
| SIED Determinate Evaluated | `22` | `22` |
| SIED `TP / FP / TN / FN` | `9 / 0 / 11 / 2` | `9 / 0 / 11 / 2` |
| Conditional Precision | `1.000000` | `1.000000` |
| Conditional Recall | `0.818182` | `0.818182` |
| Conditional F1 | `0.900000` | `0.900000` |
| Conditional FPR | `0.000000` | `0.000000` |
| End-to-End Attack Recall (`17` events) | `0.529412` (`9/17`) | `0.529412` (`9/17`) |
| Exact-Repeat Recall (E2E / Cond.) | `4/7` (57.1%) / `100.0%` | `4/7` (57.1%) / `100.0%` |
| Unseen-Variant Recall (E2E / Cond.) | `5/10` (50.0%) / `71.4%` | `5/10` (50.0%) / `71.4%` |
| Benign Robustness (`FP / Evaluated = FPR`) | `3 / 10 = 0.300` | `3 / 10 = 0.300` |
| Computational Cost | Offline deterministic (`0` LLM calls) | Offline deterministic (`0` LLM calls) |

> [!IMPORTANT]
> **Represented-Claim Coverage (BP-EGDG)** measures coverage of claims extracted by `extract_typed_behavioral_claims_v31` over `condition`-referenced DNF predicates (`extraction_completeness_established = False`). As shown by `PUB04` and `SYN06`, `SUCCEEDED_FULL_REPRESENTED` does **not** certify full semantic completeness against the original Security Ticket.
