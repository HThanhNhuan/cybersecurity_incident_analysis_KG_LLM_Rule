# AW09-WP02A.4-B2 — Incident Investigation Review Handoff

**Stop Gate:** `AW09_WP02A4_B2_INCIDENT_ROOT_CAUSE_UNCONFIRMED`

## 1. Deliverables Produced (Read-Only Investigation)
- `LIVE_PILOT_INCIDENT_REPORT.md`
- `REQUEST_PARAMETER_COMPATIBILITY_MATRIX.md`
- `ROOT_CAUSE_AND_MINIMAL_CORRECTION_PROPOSAL.md`
- `LIVE_EVIDENCE_INTEGRITY_MANIFEST.json`
- `REVIEW_HANDOFF.md`

## 2. Smallest Recommended Next Step (Requires Reviewer Approval)
1. Approve a narrowly scoped patch in `backend/detection_spec/groq_provider.py` to:
   - Read HTTP >= 400 error responses inside `_InstrumentedGroqTransport.handle_request` before returning to the OpenAI SDK.
   - Extract allowlisted `error.type`, `error.code`, `error.param`, sanitized `error.message`, and `x-request-id` on `BadRequestError` without exposing secrets or prompts.
2. Add an offline unit test in `tests/unit/test_wp02a4_b2_preflight_r2.py` verifying HTTP 400 allowlisted error extraction & redaction.
3. Only after reviewer approval of that diagnostic patch, authorize a single human-only diagnostic/live re-run in VS Code PowerShell.
