# GSEL V2 Behavioral Grounding Contract (Checkpoint B2)

**Module:** `backend/detection_spec/gsel_v2.py` (`GSEL_V2_VERSION = "gsel_v2"`)  
**Principle:** Identical abstraction, materialization, and verification policies for both `M2` and `M3`; only knowledge acquisition (`reference_records`) differs.

---

## Four-Tier Epistemic Stratification

1. **Directly Observed Incident Facts (`observed_facts`):** Admitted `E_gen` normalized telemetry fields.
2. **Authoritative Telemetry Schema Constraints (`schema_constraints`):** Allowed fields per `logsource_category` and allowed behavioral operators (`endswith`, `contains`).
3. **Reference Detection Guidance (`reference_guidance`):** Flat CTI (`M2`) or KG `analytic`/`detection_strategy` (`M3`) records.
4. **Source-Backed Behavioral Hypotheses (`behavioral_hypotheses`):** Admitted **only** when:
   - The candidate token/suffix is **entailed** by an admitted `E_gen` observation;
   - The token/suffix is **corroborated** by at least one `reference_guidance` record;
   - Generic/over-broad tokens (`GENERIC_FORBIDDEN_TOKENS`) and redundant `.exe` `CommandLine` tokens are excluded;
   - `detection_objective` is non-empty;
   - Every candidate records `candidate_id`, `field`, `operator`, `value`, `observed_source_ref`, `observed_source_span`, `reference_knowledge_id`, `semantic_justification`, `verification_requirements`, and `scope_and_limitations`.
