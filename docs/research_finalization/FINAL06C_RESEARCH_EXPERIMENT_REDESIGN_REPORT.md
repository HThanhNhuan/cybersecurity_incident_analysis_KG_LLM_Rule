# FINAL06C Research Experiment Redesign Report

## Status

`FINAL06C_RESEARCH_EXPERIMENT_READY_FOR_VISUAL_REVIEW`

## Summary

Completed the E2-first (`task03j_e2_brgdg_v1`) redesign of the `/research` Research Experiment module alongside all mandatory FINAL06B data-integrity repairs. The retained E2 methodology now serves as the primary six-tab research narrative, while historical C01/AW-08 experiments, KG Explorer, `ScientificEvidenceInspector`, and validated charts are preserved inside expandable supporting archives.

## Key Changes

- **Backend (`backend/application/services/e2_research_service.py`):** Implemented explicit artifact integrity semantics (`VERIFIED_SHA256` vs `DIGEST_COMPUTED_ONLY` vs `MISSING` vs `MISMATCH`), full 16-case / 5-config / 80-cell / 285-row identity and join validation, derived `positive_attack_events_total` (`17`) from the verified ledger, unrounded intermediate F1 calculation (`M2_B` = `73.68%`), removal of BP-EGDG zero fallbacks, and an expanded `metric_provenance` registry.
- **Frontend Store & Contracts (`frontend/src/types/cases.ts`, `frontend/src/stores/research.ts`):** Added `E2ArtifactRegistryEntry`, explicit `e2SummaryStatus` (`idle | loading | ready | unavailable | integrity_failed | stale`), payload validation, stale-data clearing on failed refresh, and overlapping-request race protection.
- **E2-First Six-Tab UI (`frontend/src/components/research/e2/` & `frontend/src/views/ResearchExperiment.vue`):** Built focused components `E2OverviewTab.vue`, `E2KnowledgeGraphTab.vue`, `E2LlmGroundingTab.vue`, `E2BaselinesAblationTab.vue`, `E2RuleEvaluationTab.vue`, and `E2ReproducibilityTab.vue` using the Azure Lavender light theme.

## Service Restart Requirement

If FastAPI (`uvicorn`) is running externally without `--reload`, restart it so `GET /api/v1/research/e2-summary` serves the updated `e2_research_service.py` payload (`artifact_registry`, unrounded `M2_B` F1, and expanded `metric_provenance`).
