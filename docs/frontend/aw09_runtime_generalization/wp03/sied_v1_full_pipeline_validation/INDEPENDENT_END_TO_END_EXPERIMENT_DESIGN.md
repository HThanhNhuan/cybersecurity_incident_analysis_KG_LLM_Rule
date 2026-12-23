# Independent End-to-End Experiment Design (Checkpoint C — Future Held-Out Study)

**Status:** DESIGN ONLY — Do NOT request live authorization until Checkpoints A and B are reviewed by the researcher.  
**Hygiene Rule:** `SIED V1` is a diagnostic development set; this experiment MUST use **newly acquired held-out cases** not used during `C0 V2` or `GSEL V2` design.

---

## End-to-End Architecture (Zero Stage Bypass)

1. **Original Incident Input -> ST-1 (`TicketIngestionService`) -> ST-2 (`TicketEnrichmentService`)**
2. **Equal-Corpus Retrieval:** Make the underlying detection knowledge (CTI descriptions + ATT&CK `analytic`/`detection_strategy` text) available to **both** flat retrieval (`M2`) and KG-expanded retrieval (`M3`) so `M3` tests graph-structured discovery rather than exclusive corpus access.
3. **Actual Evidence Fusion (`EvidenceFusionService`):** Retain both observed facts and actionable detection guidance into the fused context.
4. **Shared `GSEL V2` + `C0 V2` Policy:** Identical abstraction, materialization, `C0 V2`, `DetectionSpecValidator`, Sigma compilation, and `pySigma` gates across `M2` and `M3`.
5. **Evaluation:** Score semantic Detection Specification quality (`DETECTION_SPEC_SEMANTIC_EVALUATION_RUBRIC.md`), Sigma compilation yield, and held-out behavioral telemetry replay (separately for public vs synthetic cohorts).
