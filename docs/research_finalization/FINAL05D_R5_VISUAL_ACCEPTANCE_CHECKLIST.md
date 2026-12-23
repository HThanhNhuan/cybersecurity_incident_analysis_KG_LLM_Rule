# FINAL05D-R5 Visual Acceptance Checklist

> Status: **PENDING LIVE BROWSER VISUAL INSPECTION** at `1920px`, `1440px`, `1280px`, and `768px` after FastAPI restart.

## Pre-Check
- [ ] Restart FastAPI so `http://127.0.0.1:8000` serves updated `GET /api/v1/cases/e2-research/{case_id}/detail`.

## Visual & Scientific Fidelity Checks
- [ ] **No Horizontal Overflow:** Modal body has zero horizontal scrolling across all 5 tabs at `1920px`, `1440px`, `1280px`, and `768px`; Behavioral Requirement cards wrap long telemetry semantics cleanly.
- [ ] **Historical Model & Verification:** 3-column grid at desktop widths; `Verified Complete` label wraps cleanly with exact raw enum underneath.
- [ ] **Requirements & Mappings (`pub_01`):** `REQ_01` (`C03`, `SUPPORTED`) and `REQ_02` (`C02`, `SUPPORTED`) appear on requirement cards and in the structured Requirement-to-Candidate Mapping table.
- [ ] **Candidate Selection Reconciliation (`pub_01`):** `canon_8d044049d917` (`Alias: C03`) and `canon_36f4bcb06530` (`Alias: C02`) display both `Selected by Historical Model` and `Compiled Predicate`.
- [ ] **Artifact Integrity (`pub_01`):** Manifest/Bundle/Registry/AliasMap/Request show `VERIFIED_SHA256`; Response shows `RESPONSE_CONTENT_VERIFIED`; Checkpoint shows `IDENTITY_VERIFIED`; inspect buttons read `Inspect Extracted Summary`.
- [ ] **Context Isolation:** Opening, navigating, and closing the modal leaves the top-bar investigation state unchanged.
