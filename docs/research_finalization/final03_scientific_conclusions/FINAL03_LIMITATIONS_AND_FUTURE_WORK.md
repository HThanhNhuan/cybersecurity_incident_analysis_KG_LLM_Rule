# FINAL-03: Limitations and Future Research Directions

- **Status:** Documentation only (`0` new implementations, `0` Task 05C execution, `0` LLM inference).

---

## 1. Current Scientific & Technical Limitations

1. **Upstream Extraction Bottleneck:** Both E2 (`35/50` missing-qualifier pairs lost upstream) and Task 05B (`10/14` rejections from `Image`-only claim extraction) show that deterministic requirement/claim extraction loses essential action, argument, and target qualifiers before candidate selection or verification even begins.
2. **No Proven Graph-Exclusive (`GRAPH_ONLY`) Causal Gain:** While KG augmentation provided corroborating provenance (`BOTH`) and coincided with `13/15` compilation in `M3`, `0` `GRAPH_ONLY` predicates compiled in E2 and `0` DNF differences appeared between `D-G` and `D-A` or between `D-G_BP` and `D-A_BP`.
3. **High Benign Robustness False-Positive Rate:** `30.0%–37.5%` FPR on benign robustness events (notably `schtasks /create` and `certutil -decode`) indicates missing contextual/payload/parent-process discriminators.
4. **Verification Gaps in Prototype v1.2:** Naive substring matching (`pub_06`) and restricting `IMAGE_ONLY_BRANCH` checks to `process_creation` while exempting `dns_query` (`pub_04`, `syn_06`) remain unresolved in the exploratory prototype.
5. **Evaluation Scope:** `16` development-exposed tickets (`15` positive + `1` negative control), single-event Sigma scope, and exclusion of `UNKNOWN`/`SKIPPED`/`INDETERMINATE` events from conditional metrics preclude claiming held-out generalization or production readiness.

---

## 2. Evidence-Supported Future Work (Not Implemented)

1. **Non-Destructive Extension of Existing Behavioral Requirements:** Extend `task03j_e2_brgdg_v1` requirement extraction additively rather than replacing it with an incomplete extractor, preserving the `13/15` baseline while recovering omitted qualifiers.
2. **Typed Argument and Target Representation:** Model command-line flags, argument values (e.g., `-exec` + `bypass`), target paths, and network/DNS query targets as typed claims rather than flat substrings.
3. **Observation-Consistent Alternative Behavioral Branches:** Generalize multi-observation OR-branch synthesis (demonstrated on `syn_04` `procdump.exe` vs `procdump64.exe`) without cross-observation predicate mixing.
4. **Provenance-Aware Candidate Admission:** Extend `C0-V4.1` non-actor behavioral predicate requirements uniformly across `dns_query`, `network_connection`, `registry_event`, and `file_event`—not only `process_creation`.
5. **Independent Claim-Level Semantic Verification:** Replace substring containment checks (`pub_06` `HKLM\...\Updater` vs `\CurrentVersion\Run\`) with typed semantic entailment/abstraction verification.
6. **Additional Telemetry and Multi-Event Detection Scope:** Support correlation/multi-event Sigma rules and richer telemetry fields (`QueryName`, `ParentImage`, `GrantedAccess`, `TargetFilename`).
7. **Independent Held-Out Evaluation Datasets:** Evaluate on unseen, non-development-exposed CTI tickets and larger enterprise benign telemetry corpora.
