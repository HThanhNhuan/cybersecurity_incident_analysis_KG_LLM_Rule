# E3-04-R2 Researcher Summary

## Section 8 Decisions

- **MECH-01 correctness:** `MINIMAL_CORRECTNESS_GATE_SATISFIED`
- **Behavioral recovery:** `RECOVERY_NOT_ESTABLISHED`
- **MECH-02 readiness:** `MECH02_NOT_SUPPORTED_AS_NEXT_INTERVENTION`

## Key Evidence

1. **Isolation (ISO-01):** Executed inside `C:\CT502H\sigmagen-e3-research` (branch `e3/mech01-r1`, snapshot base `e5757e38ca4f1976fe1d9023b2e625859223ab89`). Original repo `C:\CT502H\thesis-cti` remains untouched (`original_repo_protected_match: true`, 12/12 protected targets).
2. **Offline Tests (`14 / 14` Passed, `0` LLM Calls):** `test_e3_04_r2_mech01.py` (**6/6** covering 3A–3E + positive E2E) and `test_e3_04_r1_mech01.py` functional suite (**8/8**).
3. **Offline M3 Evaluation (`16` Cases, `0` LLM Calls):** Under documented `FROZEN_E2_M3_OBSERVED_FACTS_CONTRACT` adapter replay, **3 / 15** positive cases compiled (`pub_03_otrf_esentutl_sam_copy`, `pub_05_splunk_schtasks`, `syn_02_mshta_remote_hta`) and **1 / 1** `CONTROL_CASE` (`syn_08_insufficient_evidence_ctrl`) failed closed (`ABSTAINED_OR_REJECTED`). Under strict raw M3 prompt provenance, **15 / 15** positive prompts lack `source_kind`/`origin` metadata.
4. **Ten-Qualifier Feasibility:** **8 / 10** `EXTRACTION_GAP`, **1 / 10** `EVIDENCE_SUPPORT_GAP`, **1 / 10** `OBSERVATION_UNAVAILABLE`, **0 / 10** `RECOVERED_AND_VERIFIED`. Because 8/10 earliest blockers are extraction omissions rather than grounding ranking, MECH-02 is not supported as the next intervention until E3-local extraction covers `SourceClauseInventory` obligations.

Stopped at the final E3-04-R2 researcher review gate.
