# APP-4.4D D2–D4 — Validation, Replay, Metrics Protocol

**Status:** protocol proposal, not execution results.

## Validation gates (persist every gate outcome)
| Gate | Test | Output | Scope caveat |
|---|---|---|---|
| G1 | Detection spec validator | PASS/FAIL/NOT_EVALUATED | Grounding checked against available recorded evidence |
| G2 | Sigma parser / AST | PASS/FAIL/NOT_EVALUATED | Parse success is not detection correctness |
| G3 | SIEM backend conversion | PASS/FAIL/NOT_EVALUATED | Conversion is not a live SIEM query |
| G4 | Logsource, field presence, mapping | COMPATIBLE/INCOMPATIBLE/UNKNOWN | One scalar category per rule; no cross-category silent equivalence |
| G5 | Detection Boolean/operator semantics | PASS/FAIL/NOT_EVALUATED | Include positives, negatives, alternate syntax and negations |
| G6 | Empirical replay | PASS/FAIL/NOT_EVALUATED | Requires labeled eligible events; scores must include denominators |

For each rule record: `rule_id`, `spec_sha256`, `sigma_sha256`, target backend/version, gate outcome/reason, evaluator version, run_id.

## Per-event deterministic outcomes
`MATCH`, `NO_MATCH`, `SKIPPED_LOGSOURCE`, `SKIPPED_MISSING_FIELDS`, `UNKNOWN_TRUTH`, `EVALUATION_ERROR`. `UNKNOWN_TRUTH` is an accounting classification when matching may still be known; preserve a separate `match` field (true/false/null) and `truth_label`.

## Metrics definitions
At **event level**, using only eligible ATTACK/BENIGN events:
- TP = ATTACK and match; FN = ATTACK and no match.
- FP = BENIGN and match; TN = BENIGN and no match.
- Precision = TP/(TP+FP) if denominator >0 else N/A.
- Recall = TP/(TP+FN) if denominator >0 else N/A.
- F1 = 2TP/(2TP+FP+FN) if denominator >0 else N/A.
- FPR = FP/(FP+TN) if denominator >0 else N/A.
- Coverage = evaluated eligible binary-label events / all candidate binary-label events (define per-rule denominator precisely).
- Unknown truth and incompatible/missing-field events must be reported as separate counts; no default class assignment.

If scenario-level analysis is desired, specify the independent policy for aggregating event matches into one scenario prediction **before running**, and report a different confusion matrix. Never sum scenario and event outcomes.

## Reproducibility
- Fixed run timestamp, seed if sampling, canonical sorted order, immutable input hashes, dataset version, git SHA, pySigma/backend versions, evaluator configuration and mappings.
- Do not overwrite historical RUN-5 / EXP-B reports; add D-specific results to a new experiment directory.
- Record all failed and skipped events with explicit reason and independent truth-reference.

## Acceptance criteria
- Parser conversion and replay failures are surfaced, not silently excluded from reported totals.
- Recompute metrics from `replay_per_event.csv` in a separate check and compare to `metrics.json`.
- At least one unit test each for TP, FP, FN, TN, UNKNOWN, missing fields and wrong logsource.
- Run no claims of empirical success until actual replay outputs exist.
