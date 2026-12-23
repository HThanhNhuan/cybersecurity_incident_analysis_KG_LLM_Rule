# Retrieval Evaluation Methodology Notes & Scientific Caveats

This document articulates the scientific methodology, classification, and generalization boundaries of the retrieval and knowledge graph evaluation experiments conducted within `thesis-cti`.

---

## 1. Characterization of the 10-Query Evaluation Set

In earlier project working drafts, the 10-query evaluation suite (`pilot_retrieval_holdout_set.json` / `pilot_retrieval_holdout_annotated.json`) was occasionally referenced using terms such as "independent validation benchmark" or "confirmatory test set".

To uphold rigorous scientific standards and avoid misleading claims, the methodology is formally clarified as follows:

> **Core Methodological Statement:**  
> The 10-query evaluation set is a **staged development/reference comparative set**, **NOT an untouched independent blind test set**.

### Reasons for this Classification:
1. **Design Influence During Development:** The 10 queries and their error analyses actively informed subsequent architectural and engineering decisions—including entity quality rules (v1.2.1), benchmark annotation repairs (APT28 and AKS certificate semantics), and adaptive graph expansion policies (Phase KG-4A).
2. **Small Sample Size ($N=10$):** While each query was exhaustively human-adjudicated with high depth across 35 target evidence records, an $N=10$ sample size is insufficient to prove statistical significance or claim universal out-of-distribution generalization across diverse enterprise environments.
3. **Absence of a Pre-Registered Blind Split:** An independent blind validation set must remain locked, uninspected, and untouched until final hypothesis testing.

---

## 2. Reframing Historical Terminology

Across all current documentation and future publications, historical terminology is systematically reframed:

| Superseded Misleading Term | Authoritative Reframed Term | Scientific Justification |
|---|---|---|
| *"Independent validation benchmark"* | **Staged comparative set / Reference development set** | Accurately describes that the queries were analyzed during pipeline iteration. |
| *"Confirmatory evaluation"* | **Comparative staged evaluation** | Reflects comparative ranking of algorithms on a controlled reference set. |
| *"Confirmed winner"* | **Strongest comparative configuration on reference set** | Prevents overclaiming superiority beyond the evaluated dataset. |
| *"Officially selected configuration"* | **Reference pipeline configuration** | Clarifies engineering baseline selection without claiming finality. |
| *"Final validation benchmark"* | **Staged reference benchmark** | Reserves "final validation" for the future untouched locked evaluation. |

---

## 3. Requirements for Future Generalization Claims

To support robust empirical claims of statistical superiority and generalization in academic publication, the following future evaluation protocol is established:

1. **Separate Untouched Test Split:** A holdout split of detection engineering tasks (drawn from held-out CTI-REALM scenarios or external CTF/enterprise logs) must remain cryptographically hashed and sealed until evaluation.
2. **Pre-Registered Hyperparameters:** Retrieval parameters (RRF $k=60$, dense threshold $\tau$, expansion depth $H=1$) must remain frozen and evaluated in a single pass.
3. **Statistical Significance Testing:** Performance deltas must be evaluated using appropriate non-parametric hypothesis tests (e.g., Wilcoxon signed-rank test, bootstrap confidence intervals) across an expanded sample size ($N \ge 50$).

---

## 4. Cross-References

- Retrieval Baseline Algorithms: [RETRIEVAL_BASELINE.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_BASELINE.md)
- Staged Comparative Metrics: [RETRIEVAL_EVALUATION.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_EVALUATION.md)
- General Evaluation Protocol: [EXPERIMENT_DESIGN.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/EXPERIMENT_DESIGN.md)
- Data Split Policy: [DATA_SPLIT_POLICY.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/DATA_SPLIT_POLICY.md)

