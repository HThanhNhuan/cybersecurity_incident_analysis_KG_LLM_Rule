# FINAL06B Research Data Integration Report

## Status

`FINAL06B_RESEARCH_DATA_READY_FOR_UI_REDESIGN`

## Summary

Implemented source-backed E2 research data integration in `backend/application/services/e2_research_service.py` and `backend/api/routes/research.py`, eliminating hardcoded summary constants and reconciling all primary E2 (`task03j_e2_brgdg_v1`), benign robustness, paired comparison, semantic review, and supplementary BP-EGDG v1.2 metrics directly from frozen primary artifacts.

## Reconciled Baseline

- Methodology: `task03j_e2_brgdg_v1`
- Governance Decision: `RETAIN_E2_WITH_EXPLICIT_LIMITS`
- Manifest SHA-256: `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127` (verified on every read; fails closed with HTTP 503 on mismatch or missing artifacts)
- Cohort: `16` security tickets (`15` positive + `1` control), `5` primary configurations (`D-A`, `D-G`, `M2_A`, `M2_B`, `M3`), `80` total experimental cells (`32` deterministic + `48` LLM), `57` compiled rule instances, `285` SIED ledger rows.
- LLM Closure Accounting: `48` LLM cells (`39` response-backed = `37` `NEW_LIVE_REQUEST` + `2` `REUSED_IDENTICAL_BATCH_RESPONSE`, `9` `DETERMINISTIC_PREFLIGHT_ABSTENTION`, `37` unique persisted responses).
- Manuscript Status: `PENDING_UPDATED_MANUSCRIPT` for E2 (`ThesisTemplate (2).docx` Rev 292 covers historical C01/AW-08 only).
