# SIGMAGEN — Task 01: Detection Logic & Semantic Verification Audit

**Scope:** Read-only root-cause audit of the frozen Gate 3 V3 / Gate 4 artifacts (`SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip`). Zero source-code modifications, zero new LLM inference, and zero changes to Gate 5 results.

---

## Issue A — Objective–Predicate Consistency (`PUB05 M3`)

- **Source Files & Functions:** `scripts/run_gate3_pub05_live_pair_v3.py` (`Gate3V3LLMDecision`, `process_arm_downstream_v3`), `backend/detection_spec/gsel_v2.py` (`materialize_gsel_v2_candidates`), `backend/detection_spec/typed_predicate_grounding_c0_v2.py` (`verify_gsel_v2_spec_with_c0_v2`, lines 529–543).
- **Actual Input & Output ([GATE3_V3_LIVE_RESULTS.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live_v3/live_run/GATE3_V3_LIVE_RESULTS.json)):**
  - `M3.llm_decision.detection_objective`: `"Monitor process creation of schtasks.exe with the /Create flag, along with the /TN (task name) and /TR (task action) parameters, to detect persistence via scheduled task creation on Windows systems."`
  - `M3.materialization.spec_dict.selection_conditions`: `[("beh_16835b0474dc", "CommandLine", "contains", "/Create"), ("beh_e95b9789e8d8", "Image", "endswith", "\\schtasks.exe")]`.
  - `M3.c0_v2`: `objective_compatibility_status = "GROUNDED_LEXICAL_OVERLAP"`, `c0_accepted = True`, `DetectionSpecValidator = VERIFIED`.
- **Root Cause:** `verify_gsel_v2_spec_with_c0_v2` (line 539) checks `any(tok in obj_text for tok in sel_tokens)` — **existential** overlap from selected predicates into the objective — without checking the reverse direction: whether explicit parameter/indicator claims asserted in `detection_objective` (here `/TN`, `/TR`) are actually realized in `selection_conditions`. Narratives (`incident_analysis_summary`, contextual rationale) and executable detection claims (`detection_objective`) are not checked for bidirectional parameter coverage.
- **Proposed Minimal Improvement:** Add a deterministic `objective_claim_coverage` check in `C0 V2` (extracting explicit CLI flags/paths/extensions/fields from `detection_objective` and flagging any asserted indicator absent from `selection_conditions` as `OBJECTIVE_OVERCLAIM_UNREALIZED_PARAMETERS` -> `PENDING_REVIEW` / rejected, without auto-adding predicates). Separate `contextual_notes` from `required_detection_claims`.

---

## Issue B — Semantic Predicate & DNF Deduplication (`SYN01 M2/M3`)

- **Source Files & Functions:** `backend/detection_spec/gsel_v2.py` (`build_gsel_v2_behavioral_bundle`, `materialize_gsel_v2_candidates`), `scripts/run_gate4_live_experiment.py` (`validate_and_resolve_gate4_decision`, `process_arm_downstream_gate4`), `backend/rule_generation/sigma_compiler.py` (`DeterministicSigmaCompiler`).
- **Actual Input & Output ([syn_01_certutil_decode__M2_result.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate4_three_case_live/live_run/syn_01_certutil_decode__M2_result.json)):**
  - `resolved_groups`: `[['beh_2c33360de8ac', 'beh_5046bd4240ed'], ['beh_771426688a02', 'beh_e436a82479f7']]`
  - `serialized_condition`: `"(beh_2c33360de8ac and beh_5046bd4240ed) or (beh_771426688a02 and beh_e436a82479f7)"`
  - `selection_conditions`: `beh_2c33360de8ac` and `beh_771426688a02` are both `(CommandLine, contains, "-decode")`; `beh_5046bd4240ed` and `beh_e436a82479f7` are both `(Image, endswith, "\certutil.exe")`, differing only in `observed_source_ref` (`obs-syn01_gen_01` vs `obs-syn01_gen_02`).
- **Root Cause:** `BehavioralHypothesisCandidate.candidate_id` hashes `(field, operator, value, observed_source_ref, reference_knowledge_id)`. `C0 V2` must verify each DNF branch against a single `observed_source_ref` *before* deduplication; however, no post-`C0 V2` canonicalizer merges semantically identical branches. Under Sigma/Windows case-insensitive string matching (`equals`, `contains`, `endswith`, `startswith`), two DNF branches with identical canonical `(logsource_category, field.lower(), operator, value.lower())` sets are logically equivalent.
- **Proposed Minimal Improvement:** Add a post-`C0 V2` deterministic canonicalization step (applied *after* `C0 V2` branch-observation verification passes) that merges identical canonical predicates and equivalent DNF branches within the same `log_source`, preserving the sorted union of all original `evidence_ids` and `observation_provenance` in a separate `merged_provenance_map`.

---

## Issue C — Unsupported Factual Claims (`SYN06 M2/M3` on `.invalid`)

- **Source Files & Functions:** `scripts/run_gate4_live_experiment.py` (`Gate4LLMDecision`, `process_arm_downstream_gate4`), `datasets/sigmagen_sied_v1/cases/syn_06_dns_dga_beacon/generation_events.jsonl`.
- **Actual Input & Output ([syn_06_dns_dga_beacon__M2_result.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate4_three_case_live/live_run/syn_06_dns_dga_beacon__M2_result.json), [syn_06_dns_dga_beacon__M3_result.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate4_three_case_live/live_run/syn_06_dns_dga_beacon__M3_result.json)):**
  - `SYN06_GEN_01` / `SYN06_GEN_02`: `QueryName = "c2-beacon-test.example.invalid"` (only `Image` and `QueryName` observed; zero reference records corroborate `.invalid` or `.local`).
  - `SYN06 M3.llm_decision.incident_analysis_summary`: *"The domain name ends with the .invalid TLD, a common placeholder for testing or malicious activity."* (Unsupported/false claim: RFC 2606 `.invalid` is reserved for invalid/testing domains, not malicious C2).
  - `SYN06 M3.llm_decision.detection_objective`: *"...unusual top-level domains (e.g., .invalid, .local)..."* (`.local` appears nowhere in telemetry or references).
  - `SYN06 M2.llm_decision.incident_analysis_summary`: *"The domain is not recognized as benign..."* (unobserved negative claim).
- **Current Propagation:** Because `abstain=True`, no `DetectionSpecification` was materialized, but `llm_decision` was persisted verbatim in `*_result.json` with no `unverified_narrative_claims` annotation.
- **Proposed Minimal Improvement:** Add a generic narrative-claim audit in post-LLM validation checking extracted technical tokens (TLDs/extensions/CLI flags/fields) in `incident_analysis_summary` and `detection_objective` against `observed_facts ∪ reference_guidance`, tagging ungrounded assertions in `narrative_audit.unverified_claims` (`UNVERIFIED_NARRATIVE_CLAIM`) and blocking promotion into verified specifications.

---

## Issue D — C0 V2 Semantic Verification Limitations

- **Source File & Function:** `backend/detection_spec/typed_predicate_grounding_c0_v2.py` (`verify_gsel_v2_spec_with_c0_v2`, lines 447–555).
- **Existing Verified Capabilities:**
  1. Missing objective rejection (`MISSING_DETECTION_OBJECTIVE`, line 455).
  2. Logsource equality (`LOGSOURCE_INCOMPATIBILITY`, line 459) and unverified filter rejection (`UNVERIFIED_FILTER_CONDITION_IN_C0_V2`, line 462).
  3. Atomic candidate integrity, provenance binding, operator-specific entailment (`equals`, `contains`, `endswith`, `startswith`), and `PENDING_REVIEW` candidate blocking (lines 474–492).
  4. Bounded DNF (`MAX_AST_NODES=256`, `MAX_DNF_CLAUSES=64`), per-observation branch isolation (`CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED`, line 510), and executable pairing (`EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED`, line 523).
  5. Contradictory logsource-objective rejection (`OBJECTIVE_LOGSOURCE_INCOMPATIBILITY`, line 533) and `PENDING_REVIEW` objective blocking (line 543).
- **Unverifiable / Missing Capabilities:**
  1. **Reverse objective-to-predicate parameter coverage** (Issue A: `/TN`, `/TR` over-claims pass).
  2. **Narrative factual entailment** (Issue C: unsupported `.local` / `.invalid` claims in LLM summaries).
  3. **Semantic sufficiency / benign false-positive risk** (cannot prove `/Create` alone separates malicious from benign admin `schtasks.exe /Create`).
  4. **Static contradiction dictionary** (`_CONTRADICTORY_LOGSOURCE_OBJECTIVE_MARKERS` only covers 3 categories with fixed phrases).
