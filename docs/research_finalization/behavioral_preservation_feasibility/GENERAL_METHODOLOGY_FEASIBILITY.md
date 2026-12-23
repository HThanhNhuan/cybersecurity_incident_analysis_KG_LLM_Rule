# General Methodology Feasibility Assessment

**Conclusion:** **`GENERAL_BEHAVIORAL_PRESERVATION_IMPROVEMENT_FEASIBLE`**

## 1. Why General Mechanisms Can Address Verified Bottlenecks
Without introducing any ticket-specific rules, case IDs, or evaluation-label tuning, general domain-agnostic improvements directly address Bottlenecks **C** and **D** ([PIPELINE_INFORMATION_PRESERVATION_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/behavioral_preservation_feasibility/PIPELINE_INFORMATION_PRESERVATION_MATRIX.csv)):
1. **Typed Actor / Action / Target / Context Extraction:** Extend `extract_behavioral_requirements_v2` with general syntactic extractors for URL schemes (`http://`/`https://`), directory path segments (`\Temp\`), command-line action verbs (`add`, `delete`, `create`), and multi-observation actor variants (`obs-1 OR obs-2`), each bound to explicit source spans.
2. **Authoritative-Telemetry Candidate Admission:** Relax `build_gsel_v2_behavioral_bundle`'s requirement that every observed behavioral token/executable must be echoed verbatim in retrieved CTI text; allow authoritative `observed_facts` fields (`Image`, `CommandLine`, `TargetObject`, `TargetFilename`) to emit `OBSERVED_ONLY` / `CONTEXT_QUALIFIER` candidates when explicitly bound to a ticket requirement, while preserving C0 grounding!
3. **Structured Alternative Branches & Claim-to-Predicate Coverage:** Populate `ALTERNATIVE_GROUP` across multiple authorized observations (e.g., `obs-1 Image OR obs-2 Image`) and require essential extracted claims to map to verified predicates before compilation.

## 2. Expected Scope Boundaries ([SIXTEEN_TICKET_BEHAVIORAL_FEASIBILITY.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/behavioral_preservation_feasibility/SIXTEEN_TICKET_BEHAVIORAL_FEASIBILITY.csv))
- **`13 / 15` positive tickets** (`pub_01..03`, `pub_05..08`, `syn_01..05`, `syn_07`) have faithful single-event rules feasible from existing authorized inputs.
- **`pub_04`, `syn_06`, and negative control `syn_08`** remain appropriately infeasible/abstained under single-event telemetry without forcing invalid rules.
- No improved generation or semantic accuracy is claimed prior to executing a controlled experiment.
