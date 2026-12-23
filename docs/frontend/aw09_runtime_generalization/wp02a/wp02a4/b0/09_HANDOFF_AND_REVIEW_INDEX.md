# AW09-WP02A.4-B0 — Handoff & Review Index

**Gate Status:** `AW09_WP02A4_B0_READY_FOR_REVIEW`
**Next Phase (Pending Reviewer Authorization):** `AW09-WP02A.4-B1` (Offline GroqCloud + Effective Transport Implementation & Verification)

## Deliverable Index (`docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b0/`)

1. [01_PREFLIGHT_RESIDUAL_CLOSURE_ADDENDUM.md](01_PREFLIGHT_RESIDUAL_CLOSURE_ADDENDUM.md) — `RES-01` through `RES-05` closure & `196/196` isolated regression summary.
2. [02_CURRENT_PROVIDER_IMPLEMENTATION_FINDINGS.md](02_CURRENT_PROVIDER_IMPLEMENTATION_FINDINGS.md) — Current `LLMRuntimeFactory`, `OpenAIResponsesProvider`, `GeminiProvider`, `provider_telemetry`, `/api/v1/capabilities`, and frontend readiness audit.
3. [03_GROQCLOUD_INTEGRATION_DESIGN.md](03_GROQCLOUD_INTEGRATION_DESIGN.md) — `GroqProvider` (`api.groq.com/openai/v1`, `chat.completions`), strict no-silent-fallback policy, and readiness integration design.
4. [04_PROVENANCE_AND_EFFECTIVE_TRANSPORT_PLAN.md](04_PROVENANCE_AND_EFFECTIVE_TRANSPORT_PLAN.md) — Requested vs. runtime model accounting, effective transport/proxy audit, `gsk_` secret redaction, and `ChatCompletion` corroboration.
5. [05_PILOT_MATRIX_AND_DISPATCH_PROTOCOL.md](05_PILOT_MATRIX_AND_DISPATCH_PROTOCOL.md) — Bounded `<= 10`-dispatch pilot matrix (`8` primary + `2` repair reserve) and abort rules.
6. [06_PROPOSED_ALLOWLIST.md](06_PROPOSED_ALLOWLIST.md) — Proposed `WP02A.4-B1` production & test file allowlist.
7. [07_OFFLINE_TEST_AND_ACCEPTANCE_PLAN.md](07_OFFLINE_TEST_AND_ACCEPTANCE_PLAN.md) — Offline B1 verification gates (`G-01`–`G-06`).
8. [08_PROTECTED_INTEGRITY_REPORT.md](08_PROTECTED_INTEGRITY_REPORT.md) — `812/812` protected manifest integrity & zero external call attestation.
9. [09_HANDOFF_AND_REVIEW_INDEX.md](09_HANDOFF_AND_REVIEW_INDEX.md) — Review index & gate status (`AW09_WP02A4_B0_READY_FOR_REVIEW`).

## Machine-Readable Artifacts

- `wp02a4_b0_acceptance_criteria.json`
- `wp02a4_b0_preflight_diagnostics.json`
- `wp02a4_b0_proposed_allowlist.json`
- `wp02a4_b0_protected_before.json` / `wp02a4_b0_protected_after.json`
- `wp02a4_b0_pre_git_status.txt` / `wp02a4_b0_post_git_status.txt`
- `preflight_tests.json` / `preflight_tests.log`
- `preflight_regression.json` / `preflight_regression.log`
- `run_b0_isolated.py`
