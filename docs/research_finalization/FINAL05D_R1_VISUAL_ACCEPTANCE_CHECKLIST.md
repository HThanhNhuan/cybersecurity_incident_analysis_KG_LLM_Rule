# FINAL-05D-R1 Visual Acceptance Checklist

> Status: **PENDING LIVE BROWSER VISUAL INSPECTION** (verified via TypeScript, Vite build, and mounted Vitest component tests; live browser visual review to be performed by researcher after FastAPI restart).

## Pre-Check
- [ ] Restart FastAPI so `backend/api/routes/rules.py` serves `ticket_severity`.
- [ ] Confirm Vite dev server is serving updated frontend at `http://127.0.0.1:5173`.

## 1. Detection Rules (`/rules`)
- [ ] Light-theme search and filter inputs render cleanly without dark backgrounds.
- [ ] Clicking each of the 4 rule rows (`LR-TKT-FINAL04C-SMOKE-003`, `LR-NET-C2-003`, `LR-WIN-SCHTASKS-002`, `LR-WIN-PS-001`) updates the inspector title, UUID, YAML, validations, and `Full Detail` link.
- [ ] Run 003 displays Sigma YAML Level `informational`, YAML Status `experimental`, and Ticket Severity `HIGH`.
- [ ] Validation tab displays evidence-bound statuses without claiming unrecorded semantic preservation.
- [ ] `View Evaluation` opens `/evaluation?ruleId=dba23720-bc8b-4679-bfb4-e5905f314087&tab=evaluation`.

## 2. Evaluation Workbench (`/evaluation`)
- [ ] Visiting `?rule_id=...` normalizes the URL to `?ruleId=...`.
- [ ] Selecting Run 003 loads both Replay (`bba5243c...`, `4838` events, `NO_MATCH`) and Ground Truth Evaluation (`b16c392e...`, `app_eval_smoke003_hidden_window_v1@1.0.0`, `TP=2, FP=2, TN=3, FN=0`, `Precision=0.5000`, `Recall=1.0000`, `F1=0.6667`, `FPR=0.4000`, `7 / 8` determinate, `EV-08` `UNKNOWN`/`EXCLUDED`).
- [ ] Switching rules clears the EV-08 event inspector and incompatible dataset selection without triggering any POST evaluation.

## 3. Generation Run Detail (`/generation-runs/:runId`)
- [ ] Run 003 (`4b388066-3ed8-4ed0-8f16-5f69cc3bb568`) renders Azure Lavender light theme, 4 summary cards, 4-group 12-stage pipeline, and all 4 tabs (`Overview`, `Stage Trace`, `Rule & Artifacts`, `Diagnostics`), showing `CONFORMANCE_VERIFIED` validation.
- [ ] Run 001 (`073637e9-2101-4f85-9e0c-ca8957be994c`) displays `ABSTAINED`, `0 dispatches (preflight abstention)`, and `No Sigma Rule Generated`.
- [ ] Run 002 (`79dea520-7115-4e02-bf46-dd8107e354ed`) displays `FAILED`, `INVALID_MODEL_OBSERVATION_ID:REQ_02`, and `No Sigma Rule Generated`.
