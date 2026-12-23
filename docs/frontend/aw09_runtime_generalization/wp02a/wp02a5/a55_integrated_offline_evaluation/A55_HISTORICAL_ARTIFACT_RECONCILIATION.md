# A5.5 Historical Artifact Reconciliation

## 1. C6.2 — Correction of C0 Markdown Reporting Error (Append-Only)

The historical C0 Markdown report (`a55_c0_integration_preflight/A55_C0_FINAL_GATE_CLOSURE_REPORT.md`, preserved unmodified) stated that all seven zero-discovery cases selected ten records.

Actual verified counts from both C0 (`A55_C0_M2_M3_ISOLATION_TRACE.json`) and C6 (`A55_C6_NEGATIVE_CONTROL_RECONCILIATION.json`):
- `DEV-HYP-01`: `2 / 2` (M2=2, M3=2; identical `context_sha256` & `prompt_sha256`)
- `DEV-BENIGN-01`: `5 / 5` (M2=5, M3=5; identical `context_sha256` & `prompt_sha256`)
- `DEV-INVALID-01`: `1 / 1` (M2=1, M3=1; identical `context_sha256` & `prompt_sha256`)
- `DEV-AMBIG-01`: `10 / 10` (M2=10, M3=10; identical `context_sha256` & `prompt_sha256`)
- `DEV-GENERIC-01`: `10 / 10` (M2=10, M3=10; identical `context_sha256` & `prompt_sha256`)
- `DEV-NEG-01`: `10 / 10` (M2=10, M3=10; identical `context_sha256` & `prompt_sha256`)
- `P02`: `10 / 10` (M2=10, M3=10; identical `context_sha256` & `prompt_sha256`)

## 2. C6.1 — Totals Reconciliation (C0 vs. C6 Integrated Pipeline)

| Metric | C0 Diagnostic | C6 Integrated Pipeline |
|---|---:|---:|
| M2 selected / admitted / context / prompt | 87 / 87 / — / — | 87 / 87 / 87 / 87 |
| M3 selected / admitted / context / prompt | 88 / 88 / — / — | 88 / 88 / 88 / 88 |
| Graph discovery instances | 37 | 37 |
| Relational contribution instances | 11 (9 dual, 2 KG-only) | 11 (9 dual, 2 KG-only) |
