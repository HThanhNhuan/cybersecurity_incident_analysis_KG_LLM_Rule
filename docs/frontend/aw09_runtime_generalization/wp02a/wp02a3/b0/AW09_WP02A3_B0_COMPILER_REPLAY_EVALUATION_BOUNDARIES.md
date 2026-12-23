# AW09-WP02A.3-B0 — Compiler, External Validation, Replay & Evaluation Boundaries (`B0-T06`)

**Modules Inspected:** `backend/rule_generation/sigma_compiler.py` · `backend/rule_generation/sigma_validator.py` · `backend/rule_validation/external_sigma_validator.py` · `backend/rule_validation/pysigma_adapter.py` · `backend/rule_backend/splunk_backend_adapter.py` · `backend/rule_execution/app44d_mde_mapping.py` · `backend/rule_execution/field_normalization.py` · `backend/application/services/replay_workflow_service.py` · `backend/application/services/evaluation_workflow_service.py`

---

## 1. Compiler & External Sigma Boundaries

### 1.1 `DeterministicSigmaCompiler` vs. `DetectionSpecValidator` (`C9`)
- `DetectionSpecValidator` permits `SelectionOperator.EXISTS` (`detection_spec_validator.py`), passing a `commandline` `EXISTS=True` spec as `VERIFIED` (`wp02a3_b0_diagnostics.json`).
- However, `DeterministicSigmaCompiler` (`sigma_compiler.py:39-46`) maps only `{EQUALS, CONTAINS, STARTSWITH, ENDSWITH, REGEX, IN}`, returning **`UNSUPPORTED` (`UNSUPPORTED_OPERATOR`)** for `EXISTS`.
- **Policy Invariant (`B1`):** Any `DetectionSpecification` verified under `C1–C10` should be cleanly compilable OR rejected up front by `C9` rather than succeeding validation only to crash compilation.

### 1.2 External `pySigma 1.5.1` & `SplunkBackendAdapter 2.1.0` Reality
- **`ExternalSigmaValidator` (official SigmaHQ JSON Schema + 31 pySigma validators):**
  - Generic category logsources (`process_creation`, `file_event`, `registry_event`, `network_connection`, `dns_query`, `process_access`) and `windows/powershell` **all PASS cleanly**.
  - `windows/security` emits `WARNING` (`SpecificInsteadOfGenericLogsourceIssue`).
- **`SplunkBackendAdapter` pipelines:**
  - `None`, `sysmon`, and `splunk_windows` **PASS** on all 6 categories (`sysmon` expands to Sysmon EventIDs `1, 3, 10, 11, 12/13/14, 22`).
  - `splunk_cim` **FAILS (`UNSUPPORTED`)** on `network_connection`, `dns_query`, `process_access`, `security`, and `powershell` (`"Rule type not yet supported by the Splunk data model CIM pipeline!"`) and passes only on `process_creation` (`Processes.*`), `file_event` (`Filesystem.*`), and `registry_event` (`Registry.*`).
  - **Consequence:** Backend readiness UI/metadata MUST NOT claim universal `splunk_cim` support across all categories.

---

## 2. Telemetry Replay Boundaries & Silent Fallbacks (`ReplayWorkflowService`)

Direct read-only code inspection reveals **three silent safety/correctness hazards** in `backend/application/services/replay_workflow_service.py` and `backend/rule_execution/`:

1. **Silent `deviceprocessevents.jsonl` Fallback (`replay_workflow_service.py:84-85`):**
   - For any rule whose `logsource.category` is neither `process_creation` nor contains `"network"`, the filename resolver falls through `else: filename = "deviceprocessevents.jsonl"`.
   - Even though `datasets/inspect_evals/src/inspect_evals/cti_realm/.hf_cache/cti_realm/kusto_data/devicefileevents.jsonl` (**`83,318` events**, `FileCreated`/`FileModified`/`FileRenamed`/`FileDeleted`) exists on disk, a `file_event` rule is silently replayed against **`deviceprocessevents.jsonl`**, producing bogus `0`-match metrics without raising an error!
   - **Required `B1` Boundary:** Replace silent fallback with an explicit category-to-dataset lookup table; fail closed with an explicit `UNSUPPORTED_TELEMETRY_DATASET` status when a category (e.g. `registry_event`, `dns_query`, `network_connection` outside controlled fixtures) has no matching local dataset on disk.
2. **Missing MDE Non-Process Field Normalizers (`app44d_mde_mapping.py`, `field_normalization.py`):**
   - `app44d_mde_mapping.py` defines **only `get_mde_process_normalization_config()` (`mde_process_thesis_v1`)** mapping `FolderPath`/`FileName -> Image` and `ProcessCommandLine -> CommandLine`.
   - While `FieldNormalizer.normalize_record()` preserves already-normalized keys (`L88-91`, explaining how `case_04_prospective_eval` `benchmark_v2` works with `SourceImage`/`TargetImage`/`GrantedAccess`), raw MDE `DeviceFileEvents` uses `FolderPath` + `FileName` + `InitiatingProcessFolderPath` + `InitiatingProcessFileName` + `InitiatingProcessCommandLine` — which requires an explicit **`mde_file_events_v1`** normalizer mapping `(FolderPath, FileName) -> TargetFilename` and `(InitiatingProcessFolderPath, InitiatingProcessFileName) -> Image` before real `devicefileevents.jsonl` replay can match Sigma `file_event` rules truthfully.
3. **Silent Invalid-Operator Coercion (`replay_workflow_service.py:182-183`) & Case Heuristic (`L169`):**
   - Line 182–183 catches `ValueError` on `PredicateOperator(...)` and silently falls back to `PredicateOperator.EQUALS`, altering regex/in/exists semantics silently. Must fail closed instead!
   - Line 169 checks `if case_id in rule_rec.logical_rule_id.lower()` as a fallback matching heuristic; frozen parity bindings should stay strictly anchored to `authoritative_case_id`.

---

## 3. Evaluation Boundaries (`EvaluationWorkflowService`)

- Verified `backend/application/services/evaluation_workflow_service.py:161-182`:
  - `EXACT_LOGICAL_RULE_TO_CASE` enforces exact frozen identity (`LR-WIN-PS-001`, `LR-WIN-SCHTASKS-002`, `LR-NET-C2-003`) + non-null `authoritative_case_id` match.
  - Custom / newly generalized runtime rules (`authoritative_case_id = None`) intentionally return **`GROUND_TRUTH_UNAVAILABLE`** with `None` precision/recall/F1 metrics.
  - **Design Rule Preserved:** Do **not** loosen `EvaluationWorkflowService` or invent synthetic precision/recall for generalized runtime rules; evaluate generalized rules via deterministic compilation, external pySigma conformance, Splunk SPL translation coverage, replay hit inspection (where real telemetry datasets exist on disk, e.g., `deviceprocessevents.jsonl` & `devicefileevents.jsonl` plus controlled negative controls), and future human/adjudicated benchmark harnesses separately.
