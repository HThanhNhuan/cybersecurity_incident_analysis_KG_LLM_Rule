# SIGMAGEN — TASK 03C PREFLIGHT REPORT

- **Manifest SHA-256:** `18e29d3d3f886c827d3bad2b22353496a0ea4c682e14d9c5d81a826b5ee01357`
- **Scope:** 16 SIED V1 cases (15 positive + 1 control `syn_08_insufficient_evidence_ctrl`) × 3 configs (`M2_A`, `M3`, `M2_B`) = **48 cells** (Broader Benchmark Evaluation).
- **Planned New Live Requests:** **33** (<= 48)
- **Planned Reused Historical Responses (Task 03):** **7**
- **Planned Reused Identical Batch Responses:** **8**
- **Context Budget Blockers:** 0 (None — all 48 cells fit `num_ctx=16384`, `num_predict=6144`)

## Per-Case Preflight Summary

| Case ID | Role | Config | Planned Origin | Refs (F/K/T) | Cands (Uniq) | `GRAPH_ONLY` | Abstain Schema | Buffered In Tok |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | ---: |
| `pub_01_otrf_bitsadmin_download` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 0 (0) | 0 | `True` | 2,573 |
| `pub_01_otrf_bitsadmin_download` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/3/15 | 1 (1) | 1 | `False` | 3,398 |
| `pub_01_otrf_bitsadmin_download` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 15/0/15 | 0 (0) | 0 | `True` | 2,915 |
| `pub_02_otrf_netsh_firewall` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 2 (2) | 0 | `False` | 2,861 |
| `pub_02_otrf_netsh_firewall` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/4/16 | 2 (2) | 0 | `False` | 3,819 |
| `pub_02_otrf_netsh_firewall` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 16/0/16 | 3 (2) | 0 | `False` | 3,349 |
| `pub_03_otrf_esentutl_sam_copy` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 0 (0) | 0 | `True` | 2,601 |
| `pub_03_otrf_esentutl_sam_copy` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/4/16 | 0 (0) | 0 | `True` | 3,605 |
| `pub_03_otrf_esentutl_sam_copy` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 16/0/16 | 1 (1) | 0 | `False` | 3,163 |
| `pub_04_otrf_psh_httplistener` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 0 (0) | 0 | `True` | 2,555 |
| `pub_04_otrf_psh_httplistener` | POSITIVE_CASE | `M3` | REUSED_IDENTICAL_BATCH_RESPONSE:pub_04_otrf_psh_httplistener__M2_A | 12/0/12 | 0 (0) | 0 | `True` | 2,555 |
| `pub_04_otrf_psh_httplistener` | POSITIVE_CASE | `M2_B` | REUSED_IDENTICAL_BATCH_RESPONSE:pub_04_otrf_psh_httplistener__M2_A | 12/0/12 | 0 (0) | 0 | `True` | 2,555 |
| `pub_05_splunk_schtasks` | POSITIVE_CASE | `M2_A` | REUSED_HISTORICAL_RESPONSE | 12/0/12 | 47 (6) | 0 | `False` | 8,104 |
| `pub_05_splunk_schtasks` | POSITIVE_CASE | `M3` | REUSED_HISTORICAL_RESPONSE | 12/2/14 | 48 (7) | 1 | `False` | 8,754 |
| `pub_05_splunk_schtasks` | POSITIVE_CASE | `M2_B` | REUSED_HISTORICAL_RESPONSE | 14/0/14 | 48 (6) | 0 | `False` | 8,412 |
| `pub_06_otrf_registry_run_key` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 3 (1) | 0 | `False` | 2,946 |
| `pub_06_otrf_registry_run_key` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/4/16 | 3 (1) | 0 | `False` | 3,987 |
| `pub_06_otrf_registry_run_key` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 16/0/16 | 4 (1) | 0 | `False` | 3,483 |
| `pub_07_splunk_encoded_powershell` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 4 (3) | 0 | `False` | 3,049 |
| `pub_07_splunk_encoded_powershell` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/4/16 | 5 (4) | 1 | `False` | 4,188 |
| `pub_07_splunk_encoded_powershell` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 16/0/16 | 4 (3) | 0 | `False` | 3,454 |
| `pub_08_splunk_rundll32_temp_dll` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 12 (1) | 0 | `False` | 4,060 |
| `pub_08_splunk_rundll32_temp_dll` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/3/15 | 13 (1) | 0 | `False` | 4,946 |
| `pub_08_splunk_rundll32_temp_dll` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 15/0/15 | 15 (1) | 0 | `False` | 4,735 |
| `syn_01_certutil_decode` | POSITIVE_CASE | `M2_A` | REUSED_HISTORICAL_RESPONSE | 12/0/12 | 8 (2) | 0 | `False` | 3,567 |
| `syn_01_certutil_decode` | POSITIVE_CASE | `M3` | REUSED_HISTORICAL_RESPONSE | 12/2/14 | 8 (2) | 0 | `False` | 4,046 |
| `syn_01_certutil_decode` | POSITIVE_CASE | `M2_B` | REUSED_HISTORICAL_RESPONSE | 14/0/14 | 8 (2) | 0 | `False` | 3,828 |
| `syn_02_mshta_remote_hta` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 24 (1) | 0 | `False` | 5,248 |
| `syn_02_mshta_remote_hta` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/2/14 | 26 (1) | 0 | `False` | 5,928 |
| `syn_02_mshta_remote_hta` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 14/0/14 | 26 (1) | 0 | `False` | 5,641 |
| `syn_03_regsvr32_squiblydoo` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 24 (1) | 0 | `False` | 5,378 |
| `syn_03_regsvr32_squiblydoo` | POSITIVE_CASE | `M3` | REUSED_IDENTICAL_BATCH_RESPONSE:syn_03_regsvr32_squiblydoo__M2_A | 12/0/12 | 24 (1) | 0 | `False` | 5,378 |
| `syn_03_regsvr32_squiblydoo` | POSITIVE_CASE | `M2_B` | REUSED_IDENTICAL_BATCH_RESPONSE:syn_03_regsvr32_squiblydoo__M2_A | 12/0/12 | 24 (1) | 0 | `False` | 5,378 |
| `syn_04_lsass_procdump` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 10 (1) | 0 | `False` | 3,837 |
| `syn_04_lsass_procdump` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/2/14 | 12 (1) | 0 | `False` | 4,542 |
| `syn_04_lsass_procdump` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 14/0/14 | 12 (1) | 0 | `False` | 4,278 |
| `syn_05_wmic_shadowcopy_delete` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 12 (2) | 0 | `False` | 3,951 |
| `syn_05_wmic_shadowcopy_delete` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/3/15 | 12 (2) | 0 | `False` | 4,659 |
| `syn_05_wmic_shadowcopy_delete` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 15/0/15 | 12 (2) | 0 | `False` | 4,274 |
| `syn_06_dns_dga_beacon` | POSITIVE_CASE | `M2_A` | REUSED_HISTORICAL_RESPONSE | 12/0/12 | 0 (0) | 0 | `True` | 2,527 |
| `syn_06_dns_dga_beacon` | POSITIVE_CASE | `M3` | REUSED_IDENTICAL_BATCH_RESPONSE:syn_06_dns_dga_beacon__M2_A | 12/0/12 | 0 (0) | 0 | `True` | 2,527 |
| `syn_06_dns_dga_beacon` | POSITIVE_CASE | `M2_B` | REUSED_IDENTICAL_BATCH_RESPONSE:syn_06_dns_dga_beacon__M2_A | 12/0/12 | 0 (0) | 0 | `True` | 2,527 |
| `syn_07_startup_folder_drop` | POSITIVE_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 2 (1) | 0 | `False` | 2,863 |
| `syn_07_startup_folder_drop` | POSITIVE_CASE | `M3` | NEW_LIVE_REQUEST | 12/4/16 | 3 (2) | 1 | `False` | 3,920 |
| `syn_07_startup_folder_drop` | POSITIVE_CASE | `M2_B` | NEW_LIVE_REQUEST | 16/0/16 | 2 (1) | 0 | `False` | 3,294 |
| `syn_08_insufficient_evidence_ctrl` | CONTROL_CASE | `M2_A` | NEW_LIVE_REQUEST | 12/0/12 | 0 (0) | 0 | `True` | 1,969 |
| `syn_08_insufficient_evidence_ctrl` | CONTROL_CASE | `M3` | REUSED_IDENTICAL_BATCH_RESPONSE:syn_08_insufficient_evidence_ctrl__M2_A | 12/0/12 | 0 (0) | 0 | `True` | 1,969 |
| `syn_08_insufficient_evidence_ctrl` | CONTROL_CASE | `M2_B` | REUSED_IDENTICAL_BATCH_RESPONSE:syn_08_insufficient_evidence_ctrl__M2_A | 12/0/12 | 0 (0) | 0 | `True` | 1,969 |
