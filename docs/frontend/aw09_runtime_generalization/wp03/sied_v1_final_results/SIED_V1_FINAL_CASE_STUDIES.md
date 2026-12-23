# SIED V1 Final Representative Scientific Case Studies

**Campaign:** `WP03_SIED_V1_BALANCED_PAIRED_KG_EVAL_V1`  
**Note:** Every case study below is traced directly from live execution artifacts (`live_run/*/final_outcome.json`) and approved replay traces (`SIED_V1_FINAL_PER_EVENT_REPLAY_RESULTS.csv`). **Zero positive KG improvement cases** were observed in this campaign (M3 never outperformed M2 on verification yield or replay effectiveness).

---

## Case Study 1 — Identical M2/M3 Compiled Outcomes & Unseen-Variant FN (`pub_05_splunk_schtasks`)
- **Category:** Identical M2/M3 outcomes + Unseen-variant detection limitation (`FN` on `PUB05_EVAL_01`, `TN=2`, `FP=0`).
- **Input & Prior:** `splunk/attack_data` `T1053.005/schtasks` (`PUB05_GEN_01`: `schtasks.exe /Create /F /TN "Disk Diag" ...`); both M2 and M3 received `T1053.005` prior + `3` selectable predicates (`Image`, `CommandLine`, `ParentImage`).
- **M2 vs M3:** Both selected all `3` predicates with `AND`, passed `C0`, `DetectionSpecValidator`, Sigma compilation, and `pySigma` (`VERIFIED_AND_COMPILED`).
- **Replay:** Both rules achieved `TN = 2, FP = 0` on benign `SplunkUniversalForwarder` helpers (`PUB05_EVAL_02`, `PUB05_EVAL_03`), but **missed (`FN`)** `PUB05_EVAL_01` (`schtasks.exe /Create /F /TN "SoundIentifier" ...`) because observation-level `CommandLine equals` overfit to `"Disk Diag"`.

## Case Study 2 — Negative KG Contribution / Compilation Regression (`pub_03_otrf_esentutl_sam_copy`)
- **Category:** Negative KG contribution (M2 `VERIFIED_AND_COMPILED` vs M3 `VERIFICATION_REJECTED`).
- **Input & Prior:** `OTRF` `cmd_sam_copy_esentutl.zip` (`esentutl.exe /y /vss C:\windows/system32/config/SAM /d C:\ProgramData\SAM`), `T1003.002` prior.
- **M2 vs M3:** M2 composed a valid conjunction and compiled cleanly (`VERIFIED_AND_COMPILED`). M3, exposed to `kg-v2-t1003.002` + `4` graph relations, produced a condition rejected by `C0` with `CONDITION_SEMANTIC_MISMATCH`.

## Case Study 3 — Negative KG Contribution / Unnecessary Abstention (`pub_08_splunk_rundll32_temp_dll`)
- **Category:** Negative KG contribution + Unseen-variant limitation (`M2` `VERIFIED_AND_COMPILED` with `FN=1` vs `M3` `MODEL_ABSTENTION`).
- **Input & Prior:** `splunk/attack_data` `T1218.011/rundll32_dll_in_temp` (`rundll32.exe ...tmp12345.dll,MessageBoxThread`), `T1218.011` prior.
- **M2 vs M3:** M2 compiled (`VERIFIED_AND_COMPILED`) and missed `PUB08_EVAL_01` (`tmp12345.dll` without `,MessageBoxThread`) due to exact `CommandLine equals`. M3 abstained (`MODEL_ABSTENTION`), reducing compilation coverage.

## Case Study 4 — Divergent Failure Modes (`pub_01_otrf_bitsadmin_download`)
- **Category:** Verification vs generation failure (`M2` `MODEL_ABSTENTION` vs `M3` `VERIFICATION_REJECTED` `CONDITION_SEMANTIC_MISMATCH`).
- **Finding:** Neither arm produced a compilable rule; M2 abstained while M3 attempted selection and failed `C0`.

## Case Study 5 — Multi-Observation C0 Gate Rejection (`syn_01_certutil_decode`)
- **Category:** Systematic verification failure across synthetic multi-observation cases (`syn_01`, `syn_02`, `syn_03`, `syn_05`, `syn_07`).
- **Input:** Two distinct `certutil.exe -decode` generation observations (`SYN01_GEN_01`, `SYN01_GEN_02`), yielding `4` selectable predicates (`2` per observation).
- **Outcome:** Both M2 and M3 materialized specs that passed `DetectionSpecValidator` (`spec_validator_status = VERIFIED`) but were rejected by `C0` with `UNVERIFIED_MULTI_SOURCE_OR_FILTERED_CONDITION`, exposing a structural incompatibility between `C0`'s single-source conjunction assumption and multi-observation `E_gen`.

## Case Study 6 — Insufficient-Evidence Abstention Control (`syn_08_insufficient_evidence_ctrl`)
- **Category:** Successful abstention control.
- **Input:** Generic slow-workstation ticket with `0` generation observations and `0` selectable predicates (`M2` and `M3` identical prompts).
- **Outcome:** Both M2 and M3 returned `MODEL_ABSTENTION` (`compiler_invoked = False`), confirming zero hallucinated rules on insufficient evidence.
