# AW09-WP03 — Offline Quota Planning Report (No Provider Contact)

> **Important Notice:** All token figures below are **offline planning estimates** computed from the 32 frozen request artifacts. They do **not** reflect actual Groq usage or current account quota availability. The researcher must manually inspect Groq account quota, TPM/TPD limits, and reset windows before granting live authorization.

## 1. Campaign-Wide Planning Estimates

- **Total Estimated Input Tokens (32 requests):** `116,649`
- **Max Completion-Token Allowance (`32 × 8,192`):** `262,144`
- **Estimated Combined Ceiling:** `378,793`

## 2. Per-Session Breakdown

| Session | Paired Cases | Max Dispatches | Cumulative Ceiling | Est. Input Tokens | Max Completion Allowance | Est. Combined Ceiling |
|---|---:|---:|---:|---:|---:|---:|
| Session 1 | 1 (`TKT-8841`) | 2 | 2 | 7,909 | 16,384 | 24,293 |
| Session 2 | 4 (`TKT-8840`..`TKT-8837`) | 8 | 10 | 29,841 | 65,536 | 95,377 |
| Session 3 | 5 (`TICKET-LIVE-NET-001`..`TICKET-ST2-002`) | 10 | 20 | 33,397 | 81,920 | 115,317 |
| Session 4 | 6 (`TICKET-LIVE-E2E-001`..`TICKET-RC1-GEN-001`) | 12 | 32 | 45,502 | 98,304 | 143,806 |
| **Total** | **16** | **32** | **32** | **116,649** | **262,144** | **378,793** |

## 3. Researcher Pre-Dispatch Quota Checklist

- [ ] Request-count cap (`32`) is **not** a token-rate limit; verify Groq RPM, TPM, and TPD ceilings manually before each session.
- [ ] Session grouping (`2`, `8`, `10`, `12` dispatches) alone does **not** guarantee TPM/TPD compliance; verify reset windows before starting.
- [ ] Confirm `max_retries=0`, no automatic fallback, and no automatic repair remain active.
- [ ] Between sessions, inspect only WAL integrity, actual external dispatch accounting, provider telemetry, token usage, operational failures, and remaining budget. Do not modify KG, retrieval, fusion, grounding, prompts, or scoring.
