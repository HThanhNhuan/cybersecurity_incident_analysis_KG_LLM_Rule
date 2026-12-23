# Task 03J-E1 Batch 01 Plan & Acceptance Criteria

**Manifest SHA-256:** `35e357a10498987c76c7b72d06663d09777abaf5628bae6ee43b541c30bdc571`  
**Batch 1 Unique Live Requests:** `10` (`<= 10`)  
**Batch 1 Reused Requests:** `2`  

## Dispatched Cells in Batch 01
- `pub_01_otrf_bitsadmin_download__M3` (process_creation, NEW_LIVE_REQUEST): response_contract_and_process_target
- `pub_02_otrf_netsh_firewall__M2_B` (process_creation, NEW_LIVE_REQUEST): cli_switch_and_process_target
- `pub_03_otrf_esentutl_sam_copy__M3` (process_creation, NEW_LIVE_REQUEST): reference_alias_and_core_case_coverage
- `pub_05_splunk_schtasks__M3` (process_creation, NEW_LIVE_REQUEST): unsupported_req_and_reduced_scope_p34
- `pub_06_otrf_registry_run_key__M3` (registry_event, NEW_LIVE_REQUEST): registry_event_parent_path_granularity_p35
- `pub_06_otrf_registry_run_key__M2_B` (registry_event, NEW_LIVE_REQUEST): registry_event_cross_config_m2b
- `syn_01_certutil_decode__M3` (process_creation, NEW_LIVE_REQUEST): multi_obs_dnf_selection_id_p32_and_alt_claims
- `syn_02_mshta_remote_hta__M3` (process_creation, NEW_LIVE_REQUEST): objective_tokenization_p37_and_multi_obs
- `syn_03_regsvr32_squiblydoo__M2_A` (process_creation, NEW_LIVE_REQUEST): multi_obs_dnf_m2a_coverage
- `syn_03_regsvr32_squiblydoo__M3` (process_creation, REUSED_IDENTICAL_BATCH_RESPONSE): 
- `syn_03_regsvr32_squiblydoo__M2_B` (process_creation, REUSED_IDENTICAL_BATCH_RESPONSE): 
- `syn_07_startup_folder_drop__M3` (file_event, NEW_LIVE_REQUEST): file_event_telemetry_role_p36

## Acceptance Criteria Before Authorizing Batch 02
1. Zero `IMPLEMENTATION_FAILURE` or `TRANSPORT_FAILURE` or `RESPONSE_CONTRACT_FAILURE`.
2. Exact unique request consumption `<= 10` and clean `.run.lock` release.
3. All Batch 01 checkpoints and responses pass `_validate_checkpoint` and `_validate_response_record`.
4. Researcher signs off `batch_01_ACCEPTED.json` via `record_batch_acceptance`.

## Proposed Batch 1 Execution Command (Do NOT run without authorization)
```powershell
.\.venv\Scripts\python.exe scripts/run_task03j_e1_benchmark.py --mode execute --batch-id batch_01 --authorize-live-batch --max-new-live-requests 10 --expected-manifest-sha256 35e357a10498987c76c7b72d06663d09777abaf5628bae6ee43b541c30bdc571
```
