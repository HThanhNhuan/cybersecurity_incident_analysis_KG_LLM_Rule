# Thesis Results Interpretation & Empirical Claims Guide

> **Official Approved Thesis Title:**  
> *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
> **System Name:** **SigmaGen** (LLM-Assisted CTI Analysis and Detection Engineering Framework)

This document translates the empirical findings of the SigmaGen evaluation suite into defensible, scientifically rigorous claims and arguments for the master's thesis. It provides explicit guidelines on what the experimental results demonstrate, what they do not demonstrate, and outlines quotable thesis statements alongside prohibited overclaims.

---

## 1. Summary of Empirical Findings

Across three complementary evaluation protocols, the empirical evidence establishes:

1. **Deterministic Verification Intercepts Grounding Violations:**  
   In controlled testing ($N=28$), `DetectionSpecValidator` achieved a **92.9% Verification Pass Rate**, isolating 2 non-compliant drafts (`ATTACK_GROUNDING` and `UNSUPPORTED_CLAIM`) before rule compilation.
2. **Schema Validity and Structural Stability Do Not Imply Trust:**  
   In live testing on `gemini-3.6-flash` ($N=9$), **100.0% of outputs were schema-valid**, with **100.0% Jaccard similarity on Required Fields and ATT&CK mappings**. However, **only 11.1% (1/9) achieved `VERIFIED` status** due to ungrounded log source assumptions.
3. **Sampling Invariance Deficit Despite Zero Temperature:**  
   Under greedy sampling (`temperature=0.0`) and invariant context fingerprints, Gemini exhibited output variance across repeated runs, achieving **45.0% Log Source Agreement** and **65.0% Condition Agreement**.
4. **Multi-Predicate Scoping Reduces False-Positive Keyword Collisions:**  
   Grounded dual-predicate scoping (`Image` + `CommandLine`) achieved **0.0% FPR** across 10 hard negatives, outperforming an unscoped literal baseline that suffered a **10.0% FPR** on administrative utilities (`certutil.exe -encode`).
5. **Literal Dependencies Introduce Bounded Evasion Sensitivity:**  
   While resilient to casing, formatting, and payload shifts (100% recall), the evaluated rule missed parameter abbreviations (`-e`, `-ec`), slash prefixes (`/enc`), and alternate interpreters (`pwsh.exe`), resulting in a **25.0% Observed Robustness Gap** (or 20.0% in hyphen-only sensitivity analysis).

---

## 2. What the Empirical Results Demonstrate

The empirical evaluations substantiate the following technical and methodological claims:

- **Necessity of an Intermediate Verification Boundary:**  
  The results demonstrate that within the evaluated architecture, inserting a deterministic grounding gate between LLM generation and Sigma rule compilation serves as an effective mechanism to intercept ungrounded telemetry sources that satisfy JSON schema validation.
- **Feasibility of Grounded Multi-Predicate Scoping:**  
  The pipeline demonstrates that extracting structured evidence from CTI tickets allows the generation of multi-predicate detection specifications that eliminate keyword collisions on tested benign controls compared with simple IOC keyword searches.
- **Traceability of Failure Modes:**  
  By decoupling the failure taxonomy into explicit dimensions (`OPTION_LITERAL_OVERFIT`, `PATH_OVERFIT`, `LOG_SOURCE_GROUNDING`), the framework demonstrates that detection specification limitations can be systematically diagnosed rather than treated as opaque model errors.
- **Independence of Semantic Grounding from Syntax Validation:**  
  The data demonstrates that JSON schema validators (e.g. Pydantic) verify structure but are fundamentally blind to context grounding. Grounding verification must evaluate domain-specific provenance rules.

---

## 3. What the Empirical Results Do Not Demonstrate

To maintain scientific integrity, the thesis must explicitly acknowledge what the experiments do *not* prove:

- **Does NOT prove hallucination elimination:**  
  The validator enforces boundary rules across 8 predefined categories. It does not mathematically eliminate all possible semantic inaccuracies or subtle analytical flaws.
- **Does NOT prove live LLM accuracy from controlled testing:**  
  The 92.9% pass rate in the Grounding Quality evaluation was obtained on a deterministic controlled test harness (`controlled-deterministic-v1`). It cannot be cited as the performance of live commercial LLMs.
- **Does NOT demonstrate universal detection robustness:**  
  The 75.0% variant recall was measured on a bounded fixture of 26 telemetry events. It does not prove resilience against advanced, unobserved evasion techniques (e.g. dynamic CLI obfuscation, environment variable expansion, memory injection).
- **Does NOT estimate real-world adversarial evasion probabilities:**  
  The 25.0% robustness gap measures sensitivity to specific syntax and path mutations tested in the fixture; it is not a statistical estimate of attacker bypass likelihood in production enterprise networks.
- **Does NOT prove LLM determinism:**  
  Gemini outputs varied across runs despite `temperature=0.0`. The results do not support claims that temperature 0 makes LLM inference deterministic.

---

## 4. Architectural Implications for SigmaGen

The empirical results directly justify SigmaGen's multi-stage modular architecture, contrasting the rule compilation pipeline with the offline predicate robustness replay pipeline:

```text
CTI Security Ticket Context
  │
  ▼
[Knowledge Graph & Evidence Fusion] ──► Grounded, traceable context bundle
  │
  ▼
[External LLM / Provider Layer]    ──► Candidate structured draft
  │
  ▼
[DetectionSpecValidator Gate]      ──► Enforces deterministic grounding contracts (Stage 8)
  │                                     └─► Intercepts non-compliant drafts (e.g. 8/9 Gemini runs)
  ├────────────────────────────────────────┐
  │ [Authoritative Detection Spec]         │ [Authoritative Detection Spec]
  ▼                                        ▼
[Deterministic Sigma Compiler]           [Deterministic Predicate & AST Evaluator]
  │                                        │
  ▼                                        ▼
[Canonical Sigma YAML Rules]             [Telemetry Robustness Replay (26 Variants)]
(Syntax & Conformance Validated)         (0.0% FPR vs 10.0% Baseline; 25.0% Gap)
```

1. **Decoupling Generation from Compilation:**  
   In the evaluated workflow, 8 out of 9 Gemini drafts failed the grounding verification gate (due to ungrounded log source services and operator mismatches) and were prevented from proceeding to compilation.
2. **Context Pre-structuring via Knowledge Graph:**  
   Providing structured evidence IDs and normalized field constraints enables the validator to verify claims deterministically via string and relation matching, avoiding reliance on a secondary LLM "judge".
3. **Mitigating False-Positive Keyword Collisions:**  
   The robustness baseline comparison demonstrates that combining `Image` with `CommandLine` prevents keyword collisions on the evaluated administrative utilities, illustrating an empirical strategy for mitigating alert fatigue.

---

## 5. Threats to Validity & Scientific Defensibility

When presenting these results in Chapter IV and Chapter V, discuss the following threats to validity:

### Internal Validity
- **Validator Defensibility:** The validator relies on explicit schema rules. Threats include potential edge-case false passes if an ungrounded claim happens to mimic valid evidence syntax. This was mitigated by strict evidence ID citation checks.
- **Execution Semantics:** Reconstructed AST predicates were evaluated using `evaluate_predicate` and `evaluate_condition_ast` rather than direct parsing of raw Sigma YAML or invocation of `ReplayEngine`. Wording must accurately reflect predicate-level evaluation.

### External Validity
- **Sample Scale:** Live stability was evaluated on 3 tickets across 15 attempts (9 successful) due to provider rate limiting. While sufficient to demonstrate variance and validate the gating mechanism, broader generalization requires enterprise API quotas.
- **Model Single-Source:** Live testing utilized `gemini-3.6-flash`. Results cannot be generalized across other foundation model architectures without dedicated empirical replication.

### Construct Validity
- **Provenance vs Truth:** A `VERIFIED` status establishes that an observable satisfies the defined grounding constraints relative to the input CTI ticket. If the input threat intelligence report contains errors, the grounded rule will faithfully reproduce those errors.
- **Robustness Fixture:** The 26 variants reflect documented expert knowledge of Windows CLI execution. Empirical threat reports document that adversaries frequently employ dynamic CLI obfuscation beyond single-parameter variations.

---

## 6. Recommended Thesis Claims

The following statements are scientifically substantiated by the empirical data and can be directly quoted or adapted in the dissertation:

> **Claim 1 (Multi-Layer Verification):**  
> *"SigmaGen demonstrates that trustworthy LLM-assisted detection engineering requires multiple verification layers rather than relying solely on structured model generation."*

> **Claim 2 (Dissociation of Schema and Grounding):**  
> *"The experiments show that schema-valid and structurally stable LLM outputs can still violate grounding constraints, underscoring that syntactic validity is insufficient for operational detection engineering."*

> **Claim 3 (Deterministic Safety Boundary):**  
> *"Deterministic validation provides an explicit verification boundary between stochastic LLM generation and deterministic rule compilation, intercepting ungrounded assumptions before rule deployment."*

> **Claim 4 (Operational Specificity vs Literal Brittleness):**  
> *"Multi-predicate scoped detections can reduce false-positive exposure on tested controls compared with simple literal matching (0.0% vs 10.0% FPR), although literal command-option dependencies may reduce resilience to behavior-preserving syntax variants."*

> **Claim 5 (Sampling Invariance Deficit):**  
> *"Greedy decoding with temperature=0.0 does not yield identical model outputs across independent calls under identical frozen contexts, necessitating architectural tolerance for model variance in automated pipelines."*

---

## 7. Claims to Avoid (Prohibited Overclaims)

The following claims are mathematically, empirically, or methodologically **unsubstantiated** and must be strictly avoided:

| Prohibited Claim | Why It Is Scientifically Unsound | Defensible Alternative Phrasing |
|---|---|---|
| ❌ *"SigmaGen completely eliminates LLM hallucination."* | The validator only checks 8 predefined structural contracts; it cannot prove absolute semantic truth. | ✔ *"SigmaGen enforces deterministic boundary gates that intercept defined grounding contract violations."* |
| ❌ *"Gemini is deterministic at temperature=0."* | Empirical agreement rates of 45% (log source) and 65% (condition) prove that output variation occurs. | ✔ *"Variability was observed across identical frozen contexts despite temperature=0.0."* |
| ❌ *"Grounding Quality proves an LLM error rate of 7.1%."* | Grounding Quality was evaluated on a controlled mock provider, not a live LLM. | ✔ *"The deterministic validator demonstrated a 7.1% failure interception rate on controlled regression test suites."* |
| ❌ *"The compiled Sigma rule is universally robust."* | The rule missed 4 out of 16 positive variants (25% gap) on basic flag abbreviations and alternate binaries. | ✔ *"The evaluated detection predicates maintained 75.0% recall across tested behavior-preserving variants while achieving 0.0% FPR."* |
| ❌ *"The robustness gap is a conservative lower bound on attacker evasion."* | The gap is a property of the specific 26-variant fixture, not a formal mathematical lower bound. | ✔ *"The observed robustness gap quantifies missed behavior-preserving variants within the bounded evaluation fixture."* |
| ❌ *"The experiment directly executed the compiled Sigma YAML."* | The evaluation executed reconstructed predicates via backend AST evaluation routines. | ✔ *"The evaluation reconstructs executable predicates from the authoritative Detection Specification and evaluates them via deterministic AST evaluation."* |
| ❌ *"The robustness baseline is the historical benchmark Baseline A artifact."* | The robustness baseline was evaluated locally on the new variant fixture. | ✔ *"The evaluation compared detection predicates against a local Minimal Literal-Match Robustness Baseline."* |

---

## Source Artifacts

The interpretations and defensible claims outlined in this document are grounded in:

- **Grounding Evaluation:** [`outputs/grounding_evaluation/grounding_quality_summary_controlled_test_provider.md`](../../outputs/grounding_evaluation/grounding_quality_summary_controlled_test_provider.md)
- **LLM Stability Pilot:** [`outputs/llm_stability_gemini_final/llm_stability_summary.json`](../../outputs/llm_stability_gemini_final/llm_stability_summary.json)
- **Behavioral Robustness:** [`outputs/behavioral_robustness/robustness_summary.json`](../../outputs/behavioral_robustness/robustness_summary.json)
