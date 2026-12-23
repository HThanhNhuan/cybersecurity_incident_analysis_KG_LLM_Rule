# AW09-WP02A.4-B2 — Pilot Execution & Budget Policy

## 1. Budget Caps

- Global external dispatches: **6** maximum (`max_primary=6`, `max_repair=0`, `max_retry=0`, `max_fallback=0`).
- Per-positive-case external dispatches: **1** maximum (`P01`–`P06`).
- Negative control (`N01`): **0** external dispatches (enforced via `SharedPilotBudgetGuard(max_dispatches=1, max_primary=0, max_repair=0, max_retry=0)` and `APPLICATION_INTEGRATION_BLOCKER` before provider invocation).
- Deterministic revision: **at most 1** per eligible draft (`R1_SINGLE_REVISION`, 0 LLM calls).

## 2. Fail-Closed Abort Conditions

The pilot runner aborts immediately before/during execution on any of:
1. Protected artifact integrity failure (`911/911` required).
2. Historical evidence integrity failure (`10/10` required).
3. Credential exposure or unauthorized endpoint (`https://api.groq.com/openai/v1` only).
4. Canonical request fingerprint mismatch against `REQUEST_FINGERPRINT_MANIFEST.json`.
5. Provider configuration rejection or `max_retries != 0`.
6. Missing/incomplete execution provenance or budget violation.

Semantic rejection (`NEEDS_REVISION`, `REJECTED`, or compiler block) is recorded as a legitimate case outcome without retrying or replacing the case.
