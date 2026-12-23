# Task 03J-E: Root-Cause Corrective Implementation & Incremental Benchmark Readiness

**Status:** `TASK03J_E_OFFLINE_CORRECTIVE_VALIDATION_PASS`  
**Additional LLM inference executed:** `0`

## 1. Resolved Defects (P32–P37) in `backend/services/task03j_e_brgdg.py`
- **P32 (`selection_id` collision):** `_build_alias_to_selection_map` resolves `selection_id` using exact `candidate_id`/`selection_id` and `(field, operator, value, observed_source_ref)` provenance with explicit `AMBIGUOUS_SELECTION_MAPPING` detection instead of overwriting a `(field, operator, value)` dict.
- **P33 (`reference_id` contract):** `build_task03j_e_selection_payload` recovers `evidence_id` from `fus["reference_guidance"]` and binds an explicit request-local `reference_alias_to_id` map (`R01 -> canonical evidence_id`). Strict live mode rejects bare ranks; offline historical compatibility supports `allow_unambiguous_rank_refs=True` only when rank mapping is unambiguous.
- **P34 (`candidate_aliases: []` on unsupported reqs):** `verify_task03j_e_behavioral_completeness` allows empty `candidate_aliases` ONLY when `requirement_id` is explicitly in `unsupported_or_unresolved_requirements`, rejects conflicting claims, and never lets empty claims satisfy `GLOBAL_REQUIRED` requirements.
- **P35 (`pub_06` registry granularity):** `_is_registry_parent_of` keeps exact leaf registry targets (e.g. `HKLM\...\Run\Updater`) separate from parent-key candidates (`\Run`) in `parent_path_only_candidates`, accepting parent-path coverage ONLY when `reduced_scope_explicit=True` (`PARTIAL_REDUCED_SCOPE`).
- **P36 (`file_event` telemetry role mapping):** `_TELEMETRY_ROLE_FIELDS` and `extract_behavioral_requirements_v2` provide telemetry-aware role-to-field compatibility across `process_creation`, `file_event`, `registry_event`, `network_connection`, and `dns_query`.
- **P37 (objective tokenization):** `extract_indicator_tokens_v2` and `audit_objective_predicate_consistency_v2` use context-aware regex boundaries so hyphenated English words (`"command-line"`, `"real-time"`) are not tokenized as CLI flags (`"-line"`).

## 2. Zero-Inference Offline Reprocessing of Historical Task 03J-C (`e1a179a32999`)
| Configuration | Historical 03J-C Succeeded | Implementation-Only Reconciliation | Full 03J-E (Extraction + Verifier) |
|---|---:|---:|---:|
| M2_A | 5/15 | 8/15 (F1=87.5%) | 9/15 (F1=77.78%) |
| M3 | 6/15 | 8/15 (F1=83.33%) | 9/15 (F1=71.43%) |
| M2_B | 8/15 | 11/15 (F1=84.62%) | 12/15 (F1=78.57%) |

## 3. Staged Batch 1 Plan (`<= 10` New Unique Live Requests)
Frozen Manifest SHA-256: `45b6fe2cbe74d9e92b794e166d25e89c7717f2b91a3f74d4c0afe0722988a702`  
Batch 1 (`10` new live requests, `2` reused):
- `pub_01_otrf_bitsadmin_download__M3` (NEW_LIVE_REQUEST): response_contract_and_process_target
- `pub_02_otrf_netsh_firewall__M2_B` (NEW_LIVE_REQUEST): cli_switch_and_process_target
- `pub_03_otrf_esentutl_sam_copy__M3` (NEW_LIVE_REQUEST): additional_core_case_coverage
- `pub_05_splunk_schtasks__M3` (NEW_LIVE_REQUEST): unsupported_req_and_reduced_scope_p34
- `pub_06_otrf_registry_run_key__M3` (NEW_LIVE_REQUEST): registry_event_parent_path_granularity_p35
- `pub_06_otrf_registry_run_key__M2_B` (NEW_LIVE_REQUEST): registry_event_cross_config_m2b
- `syn_01_certutil_decode__M3` (NEW_LIVE_REQUEST): multi_obs_dnf_selection_id_p32_and_alt_claims
- `syn_02_mshta_remote_hta__M3` (NEW_LIVE_REQUEST): objective_tokenization_p37_and_multi_obs
- `syn_03_regsvr32_squiblydoo__M2_A` (NEW_LIVE_REQUEST): multi_obs_dnf_m2a_coverage
- `syn_03_regsvr32_squiblydoo__M3` (REUSED_IDENTICAL_BATCH_RESPONSE): 
- `syn_03_regsvr32_squiblydoo__M2_B` (REUSED_IDENTICAL_BATCH_RESPONSE): 
- `syn_07_startup_folder_drop__M3` (NEW_LIVE_REQUEST): file_event_telemetry_role_p36

### Exact Batch 1 Execution Command (Do NOT run without explicit researcher authorization)
```powershell
.\.venv\Scripts\python.exe scripts/run_task03j_e_incremental_benchmark.py --mode execute --batch-id batch_01 --max-new-live-requests 10 --expected-manifest-sha256 45b6fe2cbe74d9e92b794e166d25e89c7717f2b91a3f74d4c0afe0722988a702
```
