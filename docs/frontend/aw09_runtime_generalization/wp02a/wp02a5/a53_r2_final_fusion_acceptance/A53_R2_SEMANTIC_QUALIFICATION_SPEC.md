# AW09-WP02A.5-A5.3-R2 — Semantic Qualification Specification (`R2-F01` & `R2-F02`)

1. **Qualification States (`QualificationStatus`):**
   - `DETECTION_RELEVANT_KNOWLEDGE`: Non-negated field guidance in a security/detection clause (`{schema_ctx}:{field}`), valid logsource category (`process_creation`, `file_event`, `registry_event`, `dns_query`, `network_connection`, `process_access`, `sysmon`, `scriptblock logging`, `powershell logsource`, `windows security`), or `analytic`/`detection`/`detection_strategy` containing security/detection cues (`SECURITY_DETECTION_CUE_RE`) with valid role and source provenance. **Only** this state sets `knowledge_utility_eligible = True`.
   - `SOURCE_GROUNDED_REFERENCE`: Valid ATT&CK technique reference (`T\d{4}(?:\.\d{3})?`) in a non-negated clause, or `RELEVANT_RELATIONSHIP` (`is_relational_unit = True`, separated from detection-knowledge novelty).
   - `MENTION_ONLY`: Field token in a clause without detection/telemetry cues.
   - `INCOMPLETE_OR_UNVERIFIED`: Missing `evidence_role` (`grounding_status = "UNKNOWN_ROLE"`) or missing source provenance (`source` / `source_record_id` / `provenance`).
   - `CONTRADICTED_OR_UNSUPPORTED`: Negated/unavailable clauses (`no`, `not`, `unavailable`, `does not recommend`) or `analytic` records lacking security/detection cues (e.g. `"Unrelated printer hardware maintenance manual"`).
2. **Canonical Identity & Merging:**
   - Units are keyed by `sha256(f"{utype}|{canon_key.lower()}")[:16]`. Equivalent units discovered across multiple evidence items merge `supporting_evidence_ids` and `source_provenance_list` without double-counting novelty.
