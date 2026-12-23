# APP-4.4D ? Research Freeze Acceptance

## Freeze decision

- Project: SigmaGen
- Phase: APP-4.4D
- Decision: ACCEPTED ? SCOPED RESEARCH FREEZE
- Acceptance time: 2026-11-18 05:54:35 UTC
- Manifest: APP44D_FREEZE_MANIFEST_V2.json
- Files verified: 72/72
- SHA-256 integrity: PASS
- Parent manifest integrity: PASS

## Test evidence

- Regression: 87 passed, 1 expected failure
- Known legacy issue: NOT applied to missing selection
- Baseline database SHA-256:
  10555AE76997E10866A22C0413D2FB7F4FA142BF5986A81E17C090A0AD9965EC
- Baseline database unchanged at final test: YES

## Controlled replay

- Events: 15 synthetic fixtures
- TP=7, FP=1, TN=7, FN=0
- F1=93.33%
- Status: DIAGNOSTIC_ONLY

## MDE telemetry experiment

- Inspected events: 5,000
- Complete normalization: 4,821 (96.42%)
- Partial normalization: 179 (3.58%)
- PowerShell MATCH: 0
- Scheduled Task MATCH: 17
- Ground truth: unavailable

## Splunk execution parity

- Splunk Enterprise: 10.6.1.1
- Dataset: 45 synthetic controlled events
- Comparable: 30
- PARITY: 29
- MISMATCH: 1
- INDETERMINATE: 15
- Observed parity: 96.67%
- EventID-constrained observed parity: 29/29
- Counterexample: SGD212_012
- Explanation: Python replay MATCH; Splunk NO_MATCH
  because PowerShell SPL adds EventID=1.

## Outstanding limitations

1. Research results do not establish production readiness.
2. Observed parity is not universal semantic equivalence.
3. Synthetic F1 is not empirical detection effectiveness.
4. C2 network telemetry source was unavailable for the
   MDE replay experiment.
5. Historical field compatibility results remain unchanged.
6. Legacy NOT/missing behavior remains an expected failure.
7. Manifest coverage is limited to the enumerated 72 files;
   indirect dependencies and the full repository are not frozen.
8. Splunk index state and runtime configuration are not
   included in the file archive.

## Next phase

APP-4.4E ? Case Diversity & Story-first UI.

The APP-4.4D research baseline should remain unchanged.
Further changes require a separate version and new evidence.
