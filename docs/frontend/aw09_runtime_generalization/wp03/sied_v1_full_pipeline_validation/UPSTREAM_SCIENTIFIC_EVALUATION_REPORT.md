# Upstream Scientific Evaluation Report (Checkpoint A)

**Executed Modules:** `TicketIngestionService` (ST-1), `TicketEnrichmentService` (ST-2), `RetrievalRuntimeLoader` / `HybridRetrievalService` (BM25, Dense, Hybrid RRF), `EvidenceFusionService`  
**Per-Case Artifacts:** `docs/frontend/aw09_runtime_generalization/wp03/sied_v1_full_pipeline_validation/upstream_artifacts/*_upstream.json`  
**Supporting Data:** `FULL_PIPELINE_STAGE_EXECUTION_MATRIX.csv`, `ST1_ST2_ACTUAL_EXECUTION_RESULTS.json`, `PAIRED_ACTUAL_RETRIEVAL_RESULTS.csv`, `ACTIONABLE_DETECTION_EVIDENCE_AUDIT.csv`, `ACTUAL_EVIDENCE_FUSION_LINEAGE.json`

---

## 1. ST-1 & ST-2 Actual Execution Findings

- **ST-1 (`TicketIngestionService`):** Executed across all `16` SIED V1 raw incident inputs (`15/16` `PASS`; `syn_08` `0` observables).
  - Extracted `file_path`, `executable_name`, `command_line`, and `url` observables, but showed a real regex truncation issue on escaped quotes in `pub_02` (`netsh  advfirewall firewall add rule name=\`).
  - Independent ST-1 extraction metrics remain **`NOT_EVALUATED`** because no independent ST-1 gold annotations exist for SIED V1.
- **ST-2 (`TicketEnrichmentService`):** Returned `0` grounded evidence/attack matches on **`15/16`** cases (`st2_nonzero = 1`) under blind ST-1 observables, because Sysmon `file_path`/`command_line` observables without explicit ATT&CK IDs or cataloged IOCs rarely resolve to `outputs/canonical_entities.json`.

---

## 2. Retrieval & Evidence Fusion Findings

- **Blind No-KG (`HybridRetrievalService` `hybrid_rrf`):** Returned `10` candidates per case (`160` total across `16` cases) from the `11,321`-record runtime catalog (`outputs/retrieval_v1/evidence_catalog_cache.json`). Retrieval Precision/Recall/MRR remain **`NOT_EVALUATED`** (no independent relevance judgments for SIED V1).
- **Evidence Fusion (`EvidenceFusionService`):** Retained `10` supporting items per case (`160` total).
- **Critical Gap (`ACTIONABLE_DETECTION_EVIDENCE_AUDIT.csv`):** Although `outputs/kg_v2_runtime/` contains `DETECTS` + `HAS_ANALYTIC` strategies and analytics for SIED V1 techniques, **`0` KG `analytic` or `detection_strategy` nodes survived into the Evidence Fusion bundle** because (a) the `11,321`-record flat catalog excludes KG `analytic`/`detection_strategy` nodes, and (b) `EvidenceFusionService` does not hydrate `analytic` nodes during fusion.
