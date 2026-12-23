# AW09-WP03 — Researcher Sign-Off & Full Campaign Authorization Preparation Report

**Stop Gate:** `AW09_WP03_RESEARCHER_APPROVED_PENDING_EXPLICIT_LIVE_AUTHORIZATION`
**Researcher Adjudication Decision:** `APPROVED` (`WP03-RESEARCHER-SIGNOFF-001`)
**Live Authorization:** `NOT_GRANTED` (0 external LLM dispatches, 0 credential accesses, 0 provider connectivity tests)
**Default Runtime Projection:** `KG_V1`
**Continuation Budget:** `1/5 USED, 4/5 REMAINING`
**Deferred Scope:** `P03–P06: DEFERRED_NOT_AUTHORIZED`, `WP03-B1-P1: NOT_AUTHORIZED`

## 1. Recorded Researcher Decision (S01)

> Tôi phê duyệt 16 adjudication decisions gồm 7 APPROVE, 7 APPROVE_WITH_REVISIONS và 2 MARK_INSUFFICIENT, giữ nguyên scientific limitations. Tôi chọn Full campaign gồm 16 incidents và 32 requests, triển khai theo từng session. Chưa cấp phép live dispatch.

- **Approval Reference:** `WP03-RESEARCHER-SIGNOFF-001`
- **Source Adjudication Artifact:** `docs/frontend/aw09_runtime_generalization/wp03/b0_final_dispatch_preflight/WP03_B0_ADJUDICATION_RECOMMENDATIONS.json`
- **Verified File-Byte SHA-256:** `634765162ebba97e7424ab2a9b9bb317054cb5a0ae9a5eaea7c3ee4b6fd526b5`
- **Reconciled Counts:** `7` `APPROVE`, `7` `APPROVE_WITH_REVISIONS`, `2` `MARK_INSUFFICIENT` (`16` total cases).
- **Historical B0 Pending Artifact:** Preserved unmodified (`WP03_B0_HUMAN_APPROVAL_STATUS.json`).

## 2. Frozen Metric Eligibility & Scientific Limitations (S02)

- `16` approved incident decisions (`14` positive detection-generation candidates, `2` insufficient-evidence controls).
- Partition A: `5` `NO_PRIOR_EXPOSURE_FOUND_IN_AUDITED_SCOPE` cases (no strictly held-out claim).
- Partition B: `11` `RETROSPECTIVE_REEVALUATION_ELIGIBLE` cases.
- Provisional potential full-`RawScore` cases: `7` (remain provisional until required GT references are confirmed).
- Frozen formula: `RawScore = clip(0.20*T + 0.15*L + 0.30*P + 0.15*C + 0.20*G - 0.10*U, 0, 1)`.
- Replay effectiveness remains `NOT_EVALUATED`; quality metadata effect remains `QUALITY_METADATA_EFFECT_NOT_INDEPENDENTLY_ESTABLISHED`.

## 3. Verified Frozen Manifest & 32-Context Preflight (S03–S06)

- **Manifest:** `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json`
- **Canonical Manifest-Body SHA-256:** `57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2`
- **Raw File-Bytes SHA-256:** `3722a98cd9affd75939e402484ed38493ab4cc4cde46a5a091e106b08cc82a9c`
- **Offline Context Verification:** All `32` frozen requests (`16` `M2` + `16` `M3`) passed `FrozenRequestContextResolver.resolve_and_verify(...)` (ticket ID, evidence bundle ID, context SHA-256, prompt SHA-256).
- **Pending Authorization (`authorization_record.pending.json`):** Remains `live_authorization: "NOT_GRANTED"` with `authorization_timestamp: null` and blocks live execution (`PermissionError`).
- **Actual Final CLI Dry-Run:** Exited `0`, `32` planned requests written, `0` external dispatches.
