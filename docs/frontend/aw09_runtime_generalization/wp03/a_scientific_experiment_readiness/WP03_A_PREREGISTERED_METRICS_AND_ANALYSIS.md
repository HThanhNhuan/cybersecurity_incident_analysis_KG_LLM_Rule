# WP03-A6 Final Pre-Registered Metrics and Analysis Plan

## 1. Co-Primary Outcomes

1. **Independent Raw Proposal Correctness** (Level 1; higher is better): Unit = eligible positive incident (`N=12` planned); Denominator = all eligible positive incidents (avoiding survivor bias).
2. **Verified Rule-Ready Rate** (Level 2; higher is better): Numerator = positive incidents producing `gate_passed=True` + `COMPILED` + `Schema PASS` + `pySigma PASS`; Denominator = all eligible positive incidents (and secondary conditional denominator = generated non-abstained rules).

## 2. Secondary Outcomes

- **Technique mapping accuracy** (exact match and hierarchical parent match reported separately; higher is better).
- **Logsource correctness**, **Predicate correctness**, **Condition correctness**, **Evidence grounding rate** (higher is better).
- **Unsupported predicate rate** (`UNSUPPORTED` + `INCOMPLETE_SUPPORT` + `INCOMPATIBLE_SCHEMA` + `CONTRADICTED` / total proposed; lower is better).
- **Correct abstention rate** on negative/benign/insufficient controls (higher is better).
- **KG support utilization** (M3 KG-derived `evidence_id`s cited in verified output / KG-derived IDs in prompt).
- **Compilation success**, **Token consumption**, **Latency** (median & IQR).
- **Detection Precision, Recall, F1, FPR**: `NOT_EVALUATED` unless authentic replay ground-truth fixtures exist.

## 3. Pre-Registered Paired Analysis Plan

- Report per-incident M2 and M3 scores, paired differences (`M3 - M2`), win/tie/loss counts, mean/median paired differences, exact sample counts (`N=16`: `12` positive + `4` controls), and failure-case analysis.
- Label conclusions **exploratory** given `N=16`; do not claim statistical significance without an appropriate paired test, and do not claim detection effectiveness without replay ground truth.
