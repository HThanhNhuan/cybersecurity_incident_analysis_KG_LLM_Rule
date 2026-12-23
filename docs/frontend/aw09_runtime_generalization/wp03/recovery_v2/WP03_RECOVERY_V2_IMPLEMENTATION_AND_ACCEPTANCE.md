# SigmaGen — WP03 Recovery V2 Implementation & Offline Acceptance

**Campaign / Version:** `WP03_LOCAL_RECOVERY_PILOT_V2` (`recovery_v2.0` / `grounded_telemetry_v1`)  
**Live Inference Executed:** `0` Ollama calls, `0` Groq calls (`Groq remaining budget: 29`)  
**Frozen V1 Baseline Preserved:** `WP03_LOCAL_GPTOSS20B_PAIRED_M2_VS_M3_V1` (`32/32` raw outputs, ledger, manifest, and `APP-4.4C-SUP` / `APP-4.4D` untouched).

---

## 1. Acceptance Checkpoint Summary

- **IMPLEMENTATION_STATUS:** `COMPLETE`
- **OFFLINE_ACCEPTANCE_STATUS:** `PASSED` (`16/16` pytest tests passed, `0` failed, `0` skipped)
- **REAL_VERIFIER_COMPILER_TEST_STATUS:** `PASSED` (real `TypedPredicateGroundingServiceR1`, `IntegrationPreflightServiceC0`, `DetectionSpecValidator`, `RevisionOrchestrator`, `DeterministicSigmaCompiler`, `PySigmaAdapter` verified end-to-end)
- **BASELINE_INTEGRITY_STATUS:** `PRESERVED` (frozen WP03 V1 artifacts, prompts, defaults, and `APP-4.4C-SUP` / `APP-4.4D` unmodified)
- **PILOT_READINESS_STATUS:** `PREPARED_HOLD_PENDING_TELEMETRY_OR_ABSTENTION_DECISION` (manifest & pending auth created; all 4 pilot requests audited as `INSUFFICIENT_TELEMETRY` / `EXPECTED_SAFE_ABSTENTION` under frozen narrative evidence)

---

## 2. Implemented Changes (Exact File Scope)

1. **[backend/detection_spec/recovery_v2.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/recovery_v2.py)** *(new versioned module)*:
   - `enrich_context_for_recovery_v2`: promotes `TELEMETRY_SOURCE` (`sysmon`, `powershell`, `security`, `auditd`) and `LOGSOURCE` into `required_log_sources` / `compatible_services`; populates `category_allowed_fields` from `SIGMA_SCHEMA_FIELDS` with explicit `telemetry_schema_provenance` (`schema_compatibility_only: True`) without copying schema fields into `required_fields`; hydrates `grounded_attacks` only where admitted evidence supports the mapping (`TECHNIQUE_IDENTITY_ONLY_NOT_INCIDENT_RELEVANCE`); computes `grounding_completeness` with `missing_data_reasons`; enforces M2/M3 base telemetry parity and zero KG leakage into M2.
   - `canonicalize_recovery_v2_aliases` & `run_recovery_v2_reprocess`: integrates `ControlledDeterministicRepairEngine` + `RevisionOrchestrator(policy="R1_SINGLE_REVISION")` with deterministic PascalCase Sigma field/category alias canonicalization (only when semantically equivalent and in `category_allowed_fields`), blocks silent removal of essential selection predicates (`BLOCK_ESSENTIAL_PREDICATE_REMOVAL`), re-runs real `IntegrationPreflightServiceC0` + `DetectionSpecValidator` gates without weakening them, and invokes `DeterministicSigmaCompiler` + `PySigmaAdapter.analyze_yaml` only when both pass.
2. **[backend/detection_spec/prompt_builder.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py)**:
   - Added `PROMPT_VERSION_GROUNDED_TELEMETRY_V1 = "grounded_telemetry_v1"` while preserving `DEFAULT_PROMPT_VERSION = "condition_aligned_v1"`.
3. **[scripts/score_wp03_blind_eval.py](file:///c:/CT502H/thesis-cti/scripts/score_wp03_blind_eval.py)**:
   - Hardened `_sanitize_arm_output` and `create_blinded_scoring_packet` to strip string-based arm IDs (`LOC-..-M2/M3`, `REQ-R..-M2/M3`), sanitize `evidence_content`, and default to `secrets.randbelow(2)` independent randomization while preserving missing-lineage / incomplete-generation / `NOT_EVALUATED` semantics and the frozen `RawScore` formula.
4. **[tests/unit/test_wp03_recovery_v2.py](file:///c:/CT502H/thesis-cti/tests/unit/test_wp03_recovery_v2.py)** & **[tests/unit/test_wp03_local_campaign.py](file:///c:/CT502H/thesis-cti/tests/unit/test_wp03_local_campaign.py)**:
   - Added E1 grounding/isolation tests and 7 real end-to-end E3 fixtures (positive grounded -> `VERIFIED_AND_COMPILED` + `pySigma` pass, insufficient telemetry, unsupported predicate, invalid field/category, unknown citation, contradictory condition, blocked essential-predicate removal).

---

## 3. Offline Test Results (Zero Live Inference)

- **Command:** `$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe -m pytest tests/unit/test_wp03_recovery_v2.py tests/unit/test_wp03_local_campaign.py -v`
- **Result:** **16 passed in 61.13s** (`0` failed, `0` skipped) — recorded in [WP03_RECOVERY_V2_OFFLINE_TEST_RESULTS.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/recovery_v2/WP03_RECOVERY_V2_OFFLINE_TEST_RESULTS.json).

---

## 4. E2 Deterministic Reprocess of 32 Frozen WP03 Outputs

Reprocessed into `docs/frontend/aw09_runtime_generalization/wp03/recovery_v2/offline_reprocess/` (original `live_run/` untouched), recorded in [WP03_RECOVERY_V2_OFFLINE_REPROCESS_RESULTS.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/recovery_v2/WP03_RECOVERY_V2_OFFLINE_REPROCESS_RESULTS.csv) and [WP03_RECOVERY_V2_TELEMETRY_PROVENANCE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/recovery_v2/WP03_RECOVERY_V2_TELEMETRY_PROVENANCE.json):

- **Pre-revision C0 violations:** `48` (`INCOMPATIBLE_SCHEMA`: `45`, `NO_ATOMIC_PREDICATE_SUPPORT`: `2`, `CITED_EVIDENCE_NOT_ADMITTED`: `1`)
- **Post-revision C0 violations:** `33` (`INCOMPATIBLE_SCHEMA`: `8`, `NO_ATOMIC_PREDICATE_SUPPORT`: `24`, `CITED_EVIDENCE_NOT_ADMITTED`: `1`)
- **Pre-revision -> Post-revision `spec_validator` messages:** `108` -> `82`
- **Deterministic repairs applied:** `CANONICALIZE_FIELD_ALIAS` (`29`), `PRUNE_REQUIRED_FIELDS` (`28`), `RECOMPUTE_TOP_LEVEL_EVIDENCE_UNION` (`22`), `CANONICALIZE_REQUIRED_FIELDS` (`19`), `DROP_UNKNOWN_FIELD_COMPONENT` (`15`), `CANONICALIZE_LOGSOURCE_ALIAS` (`8`), `DROP_UNGROUNDED_ATTACK_TECHNIQUE` (`6`), `DROP_UNKNOWN_CITATION` (`3`), `REASSIGN_CITATION_LEXICAL` (`2`).
- **Final post-revision outcomes:** `31` `VERIFICATION_REJECTED`, `1` `MODEL_ABSTENTION`, `0` `compiler_invoked` — confirming fail-closed integrity because frozen MITRE narrative chunks lack incident-level atomic `Field op Value` predicates (`NO_ATOMIC_PREDICATE_SUPPORT`).

---

## 5. Pilot V2 Readiness Audit (`WP03_LOCAL_RECOVERY_PILOT_V2`)

Artifacts:
- [WP03_LOCAL_RECOVERY_PILOT_V2_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/recovery_v2/WP03_LOCAL_RECOVERY_PILOT_V2_MANIFEST.json) (`campaign_manifest_sha256`: `bcbb1d9a78422986f41434817bc7d864ce77873a971c628e9124c99bf3ab134b`)
- [WP03_LOCAL_RECOVERY_PILOT_V2_AUTHORIZATION_PENDING.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/recovery_v2/WP03_LOCAL_RECOVERY_PILOT_V2_AUTHORIZATION_PENDING.json) (`live_authorization: "NOT_GRANTED"`)

Audit of all 4 prepared requests (`TKT-8840` M2/M3, `TICKET-LIVE-E2E-003` M2/M3):
- **M2/M3 base telemetry parity:** Identical `m2_m3_base_telemetry_key` (`62e9106e8870...`) across all 4 requests.
- **Context budget safety:** `10,145`–`14,700` chars (within `16,384` token window).
- **Grounding readiness & eligibility:** All 4 requests currently resolve to `grounding_completeness.status = "INSUFFICIENT_TELEMETRY"` (`required_log_sources_count: 0`, `required_fields_count: 0`, `missing_data_reasons: ["NO_INCIDENT_TELEMETRY_LOG_SOURCE_GROUNDED", "NO_AUTHORITATIVE_ATOMIC_PREDICATES_IN_EVIDENCE"]`) and are flagged **`EXPECTED_SAFE_ABSTENTION`**. **Recommendation:** Do not dispatch these 4 requests merely to consume budget unless testing safe abstention under `grounded_telemetry_v1` or after attaching incident-level structured telemetry observations.

### Exact Manual PowerShell Command (Only After Explicit Researcher Authorization)
```powershell
$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/run_wp03_local_campaign.py --manifest docs/frontend/aw09_runtime_generalization/wp03/recovery_v2/WP03_LOCAL_RECOVERY_PILOT_V2_MANIFEST.json --out-dir docs/frontend/aw09_runtime_generalization/wp03/recovery_v2/pilot_v2/live_run --mode live --authorize-local --authorization-manifest-sha256 bcbb1d9a78422986f41434817bc7d864ce77873a971c628e9124c99bf3ab134b --authorization-file docs/frontend/aw09_runtime_generalization/wp03/recovery_v2/WP03_LOCAL_RECOVERY_PILOT_V2_AUTHORIZATION_PENDING.json --session-max-dispatches 4
```
*(Replace `--authorization-file` with an explicitly granted record before live execution.)*
