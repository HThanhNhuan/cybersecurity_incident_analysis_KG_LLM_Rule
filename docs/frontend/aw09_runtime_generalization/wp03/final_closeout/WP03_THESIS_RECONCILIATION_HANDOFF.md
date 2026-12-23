# WP03 — Thesis Reconciliation Handoff

**Manuscript-Text Reconciliation Status:** **`BLOCKED`** — No completed thesis manuscript (`.docx` / `.pdf`) is present in the repository (only a blank template [ThesisTemplate (2).docx](file:///c:/CT502H/thesis-cti/scratch/thesis_reference/ThesisTemplate%20%282%29.docx) exists). Do not invent manuscript chapter text.

The mapping below reconciles WP03 evidence against available authoritative repository sources ([01_RESEARCH_QUESTION_AND_ESTIMAND.md](file:///c:/CT502H/thesis-cti/docs/experiment_design/no_kg_ablation/01_RESEARCH_QUESTION_AND_ESTIMAND.md), [WP03_A_TWO_LEVEL_EVALUATION_RUBRIC.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/a_scientific_experiment_readiness/WP03_A_TWO_LEVEL_EVALUATION_RUBRIC.md), and `WP03` experimental artifacts).

---

## 1. Evidence-Backed Mapping

- **Research Title:** *“Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”*
- **Research Objective & Questions (from `01_RESEARCH_QUESTION_AND_ESTIMAND.md`):** Evaluate whether KG-enriched retrieval (`M3`) vs. flat baseline (`M2`) improves grounded detection engineering and downstream Sigma rule quality under strict provenance and verification gates.
- **Implemented Methodology (Production Default vs. Experimental Path):**
  - **Production Default (`condition_aligned_v1`):** Preserved unchanged (`DEFAULT_PROMPT_VERSION = "condition_aligned_v1"`).
  - **Experimental Recovery & Selection Paths (`recovery_v2.1`, `grounded_predicate_selection_v1`):** Separately versioned; exposes admitted atomic predicates via `GroundedPredicateRegistry` (`LLMPredicateSelectionDraft`) + `deterministic_v1` logsource resolution, feeding unmodified `C0`, `DetectionSpecValidator`, `DeterministicSigmaCompiler`, `PySigmaAdapter`, and `app44d_pipeline` replay.
- **Supported Experimental Findings:**
  1. Local `gpt-oss:20b` (`MXFP4`) executes `32/32` paired requests reliably (`0` token exhaustions), overcoming Groq free-tier TPM/length failures.
  2. Narrative CTI inputs without structured telemetry predicates cause `31/32` `VERIFICATION_REJECTED` and `1/32` `MODEL_ABSTENTION` under strict `C0` verification.
  3. Exposing admitted atomic predicates via `GroundedPredicateRegistry` + `deterministic_v1` logsource resolution yields `2/2` `VERIFIED_AND_COMPILED` Sigma rules passing `pySigma` (`PASS`) and `TP=2, FP=0, TN=3, FN=0` on controlled source-excluded replay (`5` determinate events).
- **Unsupported Claims (Must NOT Be Claimed):**
  - Do NOT claim KG improves Sigma compilation or detection effectiveness (unverified on baseline; `0` structured KG contribution on controlled feasibility pair).
  - Do NOT claim generalized real-world detection from `SGD212_002`/`SGD212_003` (both repeat `SGD212_001` values).
  - Do NOT report `RawScore` until human adjudication completes.
- **Candidate Thesis Tables & Figures:**
  - Table: Multi-stage experimental progression (`WP03_FINAL_RESULTS_TABLE.csv`).
  - Table: Baseline verification failure taxonomy (`WP03_LOCAL_VERIFICATION_FAILURE_ANALYSIS.csv`).
  - Table: 16-pair KG context vs. citation matrix (`WP03_LOCAL_PAIRED_KG_CONTRIBUTION.csv`).
  - Table: Controlled replay confusion matrix & coverage (`recovery_replay_results.json`).
- **Required Thesis Updates (Once Manuscript Is Supplied):**
  1. Document the grounding-verification contract mismatch (`serialized_to_llm: false`) and the Grounded Predicate Selection feasibility resolution as a distinct experimental section, separate from production defaults.
  2. Report Level 1 baseline results after completing human adjudication (`WP03_HUMAN_ADJUDICATION_READINESS.md`).
