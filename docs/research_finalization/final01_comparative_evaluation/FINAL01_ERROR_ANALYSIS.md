# FINAL-01 Error Analysis & Outstanding Limitations (Checkpoint F7)

## 1. Complete Taxonomy of Unsuccessful E2 Cells (`15 / 48` Non-Compiled Cells)
Verified directly from frozen checkpoints in `docs/research_refinement/task03j_e2_closure_runs/e944ef14ed95/checkpoints/`:
1. **Technical Execution Failures:** `0 / 48` (`0` timeouts, `0` schema-parse crashes, `0` uncaught exceptions).
2. **Deterministic Preflight Abstentions (`9 / 48`):**
   - `pub_04_otrf_psh_httplistener` (`M2_A`, `M3`, `M2_B`): `NO_SUPPORTED_CANDIDATE_MAPPING` (insufficient DNS/HTTP listener telemetry candidates).
   - `syn_06_dns_dga_beacon` (`M2_A`, `M3`, `M2_B`): `NO_SUPPORTED_CANDIDATE_MAPPING` (no valid DGA DNS query candidates).
   - `syn_08_insufficient_evidence_ctrl` (`M2_A`, `M3`, `M2_B`): `INSUFFICIENT_EVIDENCE` (negative control abstained as designed).
3. **C0 Grounding Rejections (`1 / 48`):**
   - `M2_A__pub_03_otrf_esentutl_sam_copy`: `EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED` (`MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE` violated on `Image`-only branch).
4. **Behavioral Verification Rejections (`5 / 48`):**
   - `M2_A__pub_08_splunk_rundll32_temp_dll`: `MISSING_MODEL_GLOBAL_REQUIREMENT:REQ_02` (model omitted mandatory requirement).
   - `M2_A__syn_02_mshta_remote_hta`: `UNGROUNDED_ALTERNATIVE_GROUP_ALIAS:REQ_01` (model emitted requirement ID instead of candidate alias in `alternative_claim_groups`).
   - `M2_B__pub_03_otrf_esentutl_sam_copy`: `OBJECTIVE_OVERCLAIM:['/y']` (model claimed `/y` in objective without selecting `/y`).
   - `M2_B__syn_01_certutil_decode`: `MODEL_REQUIREMENT_ID_COLLISION:REQ_02` (model reused deterministic requirement ID).
   - `M2_B__syn_04_lsass_procdump`: `INVALID_REQUIREMENT_COVERAGE_ALIASES:REQ_02:['C04', 'C08']` (model cited invalid/unmapped candidate aliases).
   - *Correction to historical narrative notes:* `M2_B` had `3` behavioral rejections (`pub_03`, `syn_01`, `syn_04`), **not** `pub_06` (which compiled cleanly under `M2_B`).

## 2. Preserved Deterministic Baseline Limitations
- **P53 (`TASK04B_SELECTOR_POLICY_CONSISTENCY.md`):** `branch_local_reqs` unused, `branch_local_required_claims` & `alternative_claim_groups` empty, `unresolved_reqs` non-abstaining, no cross-observation branch deduplication, coarse `time.monotonic()`.
- **P54 (`TASK04B_SYN07_ROOT_CAUSE.md`):** `D-A`/`D-G` `syn_07` rejected by greedy Windows path tokenization (`\Start Menu\Programs\Startup\ and powershell.exe`).
