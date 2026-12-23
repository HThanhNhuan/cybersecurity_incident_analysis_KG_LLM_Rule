# E3-04-R2 MECH-02 Readiness Decision

**MECH-02 Readiness Decision:** `MECH02_NOT_SUPPORTED_AS_NEXT_INTERVENTION`  
**Behavioral Recovery Decision:** `RECOVERY_NOT_ESTABLISHED` (`0 / 10` historical missing qualifiers recovered)

## 1. Corrected Ten-Qualifier Feasibility Breakdown (`E3_04_R2_TEN_QUALIFIER_FEASIBILITY.csv`)

Evaluated using actual MECH-01 R2 `extract_mech01_requirements()`, `synthesize_mech01_composite_candidates()`, `classify_reference_support()`, and `verify_and_compile_mech01_offline()` (`0` LLM calls, `0` new retrieval/KG executions):

| Earliest Demonstrable Blocker | Count | Cases | Can MECH-02 Alone Resolve? |
|---|---|---|---|
| `EXTRACTION_GAP` | **8** | `pub_01_otrf_bitsadmin_download`, `pub_02_otrf_netsh_firewall`, `pub_03_otrf_esentutl_sam_copy`, `pub_05_splunk_schtasks`, `syn_02_mshta_remote_hta`, `syn_03_regsvr32_squiblydoo`, `syn_04_lsass_procdump`, `syn_07_startup_folder_drop` | **No.** `extract_behavioral_requirements_v2` (wrapped read-only by MECH-01) fails to extract these secondary qualifiers/variants from ticket/observations (`mech01_r2_extracts_req = False`). Also, 7 of these 8 lack substantive flat support and 8 of 8 lack KG support in the persisted M3 context. |
| `EVIDENCE_SUPPORT_GAP` | **1** | `pub_06_otrf_registry_run_key` | **Conditionally** (`PLAUSIBLE_IF_CORPUS_HAS_EVIDENCE`): extracted by R2 (`True`), but persisted flat and KG references both lack substantive support (`False`/`False`). |
| `OBSERVATION_UNAVAILABLE` | **1** | `pub_08_splunk_rundll32_temp_dll` | **No.** `AppData\Local\Temp` directory qualifier is absent from authorized observation fields (`authorized_telemetry_exists = False`). |

## 2. Impact on Research Objectives & Recommended Next Step

- **OBJ-01 (Behavioral Preservation):** Primary bottleneck is `EXTRACTION_GAP` (**8/10**) plus `OBSERVATION_UNAVAILABLE` (**1/10**). An **E3-local requirement-extraction upgrade** (synthesizing MECH-01 requirement nodes directly from `SourceClauseInventory.obligation_tokens` + authorized observations rather than relying solely on frozen `extract_behavioral_requirements_v2`) must be completed before MECH-02 can have extractable targets to ground.
- **OBJ-02 (KG / Evidence Grounding):** Persisted M3 `GRAPH_DISCOVERED` references provide **0 / 10** substantive support for the 10 missing qualifiers; MECH-02 behavior-aware grounding is therefore premature as the immediate next intervention until OBJ-01 extraction gaps are closed.
- **OBJ-03 (Selector / Downstream Verification):** Unblocked on correctness (`MINIMAL_CORRECTNESS_GATE_SATISFIED`), waiting on OBJ-01 extraction and OBJ-02 grounding.
