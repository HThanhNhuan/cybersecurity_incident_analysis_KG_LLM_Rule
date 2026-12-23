# End-to-End Actual Lineage Report (Representative Cases)

**Note on Pipeline Continuity:** In SIED V1, Security Ticket construction, ST-1, ST-2, BM25/hybrid retrieval, and Evidence Fusion were **bypassed** (preconstructed `security_ticket.json` + `generation_events.jsonl` + `outputs/kg_v2_runtime/` hydration were used). Below we trace actual offline artifacts and `C0 V2` + replay outputs for `4` representative cases, explicitly disclosing where upstream stages were preconstructed.

---

## 1. `pub_02_otrf_netsh_firewall` (Public Lab — Identical Compiled M2/M3)
- **Incident Input:** `OTRF` `cmd_netsh_fw_mod_open_ports.zip` (`PUB02_GEN_01`: `netsh.exe`, `netsh advfirewall firewall add rule name="atomic testing" ...`).
- **ST-1 / ST-2 / Retrieval / Fusion:** Preconstructed (`BYPASSED_PRECONSTRUCTED`); `M3` queried `outputs/kg_v2_runtime/` (`T1562.004`: `1` evidence node, `0` `DETECTS` strategies, `0` `analytic` nodes).
- **Grounded Context -> Captured LLM -> Spec:** `3` selectable predicates (`Image`, `CommandLine`, `ParentImage`). Both M2 and M3 selected all `3` (`AND`).
- **C0 R1 / C0 V2 / Sigma / Replay:** `ACCEPTED` in both `C0 R1` and `C0 V2`, `pySigma` `PASS`, `TP=0, FP=0, TN=1, FN=0` (`PUB02_EVAL_01` is `UNKNOWN`, `PUB02_EVAL_02` `svchost` is `TN`).

## 2. `pub_05_splunk_schtasks` (Public Lab — Unseen-Variant `FN`)
- **Incident Input:** `splunk/attack_data` `T1053.005/schtasks` (`PUB05_GEN_01`: `schtasks.exe /Create /F /TN "Disk Diag" ...`).
- **KG (`outputs/kg_v2_runtime/`):** `T1053.005` has `detection_strategies` + `analytics` in KG V2, but they were **not** retrieved in SIED V1 (`canonical_entity` + `USES` edges only).
- **Captured LLM -> C0 V2 -> Sigma -> Replay:** Both M2 and M3 compiled (`pySigma` `PASS`), `TN=2, FP=0` on benign forwarders, `FN=1` on `PUB05_EVAL_01` (`"SoundIentifier"`) due to exact `CommandLine equals`.

## 3. `syn_01_certutil_decode` (Synthetic Multi-Observation — Unlocked by `C0 V2`)
- **Incident Input:** `SYN01_GEN_01` (`-decode ...payload.b64`) + `SYN01_GEN_02` (`-decode ...stage.txt`).
- **Captured LLM -> Spec:** Both M2 and M3 produced `(p1 and p2) or (p3 and p4)` (`DetectionSpecValidator` `VERIFIED`).
- **`C0 R1` vs `C0 V2` -> Sigma -> Retrospective Replay:** `C0 R1` rejected (`UNVERIFIED_MULTI_SOURCE_OR_FILTERED_CONDITION`); **`C0 V2` accepted** (`2` sound branches), compiled + passed `pySigma`, and achieved `TP=1, FP=0, TN=2, FN=2` in retrospective diagnostic replay (missed `-f -decode` and `-decodehex` unseen variants).

## 4. `syn_08_insufficient_evidence_ctrl` (Abstention Control)
- **Incident Input:** Vague slow-workstation ticket, `0` generation observations, `0` selectable predicates.
- **Captured LLM -> Outcome:** Both M2 and M3 returned `MODEL_ABSTENTION` (`abstain=True`, `compiler_invoked=False`).
