# Data Split Policy & Generalization Protocol

This document establishes the official data split policies, governance rules, and requirements for out-of-sample generalization claims in the `thesis-cti` research project.

---

## 1. Classification of the 10-Query Evaluation Set

To maintain scientific integrity across all publications, the project strictly distinguishes development benchmark sets from blind test sets:

> **Official Classification:**  
> The 10-query set (`pilot_retrieval_holdout_set.json` / `pilot_retrieval_holdout_annotated.json`) is designated as a **staged development/reference comparative set**.  
> It is **NOT an untouched independent blind test set**.

### Methodological Context:
- During pipeline engineering, error analyses performed on queries HOLDOUT-Q05 (privilege escalation), HOLDOUT-Q06 (APT28), and HOLDOUT-Q08 (AKS audit) directly informed upstream entity resolution rules, benchmark annotation corrections, and adaptive reranking thresholds.
- Evaluating algorithms against queries that informed their design is standard for iterative engineering and comparative regression testing, but **cannot support independent out-of-distribution generalization claims**.

---

## 2. Requirements for Final Generalization Claims

To support robust empirical claims of model or pipeline generalization in academic publication, the following evaluation protocol must be followed:

1. **Cryptographically Sealed Holdout Split:**  
   An untouched split of security scenarios ($N \ge 50$) drawn from held-out CTI-REALM benchmark samples or external CTF/enterprise logs must remain cryptographically sealed until final evaluation.
2. **Strict Zero-Inspection Rule:**  
   Researchers must not inspect query texts, error logs, or ground-truth annotations of the sealed test set during system development.
3. **Single-Pass Evaluation:**  
   The frozen pipeline (including retrieval weights, RRF parameters, expansion policies, prompt templates, and validator rules) must be executed against the test set in a single pass without hyperparameter tuning or iteration.
4. **Statistical Hypothesis Testing:**  
   Reported performance gains over flat retrieval baselines must be validated using non-parametric statistical hypothesis testing (e.g., Wilcoxon signed-rank test across paired queries, bootstrap confidence intervals).

---

## 3. Cross-References

- Methodological Scope: [RETRIEVAL_METHODOLOGY_NOTES.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_METHODOLOGY_NOTES.md)
- Complete Evaluation Design: [EXPERIMENT_DESIGN.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/EXPERIMENT_DESIGN.md)
- Baseline Ablations: [BASELINES_ABLATIONS.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/BASELINES_ABLATIONS.md)

