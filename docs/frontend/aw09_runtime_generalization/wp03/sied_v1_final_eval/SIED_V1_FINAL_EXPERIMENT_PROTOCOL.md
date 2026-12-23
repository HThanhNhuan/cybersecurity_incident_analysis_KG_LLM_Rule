# SIED V1 Final Paired KG/No-KG Experiment Protocol

**Campaign ID:** `WP03_SIED_V1_FINAL_PAIRED_KG_EVAL_V1`  
**Manifest SHA-256:** `9c00f0f90f473238fc6acd330409fe2579ea14231f30266870205b048841949d`  
**Dataset:** `SIGMAGEN_SIED_V1` (`16` cases: `8` laboratory public telemetry + `8` inert synthetic controlled)  
**Authorization Status:** `NOT_GRANTED` (Pending researcher ground-truth approval)

---

## 1. What the Experimental Treatment Measures

- **Shared Input Invariant (`M2 == M3`):** Both arms receive the exact same `security_ticket.json`, identical `FLAT_ONLY` observed telemetry records (`E_gen`), identical `TypedPredicateGroundingServiceR1` predicate grounding, and identical `GroundedPredicateRegistry` (`shared_input_sha256` and `registry_sha256` match across every M2/M3 pair).
- **Treatment (`M3` vs `M2`):** `M3` enriches `DetectionGenerationContext` with **native Knowledge Graph retrieval** from `outputs/kg_v2_runtime/` (`runtime_nodes.jsonl`, `runtime_edges.jsonl`), adding KG-exclusive evidence items (`origin="GRAPH_DISCOVERED"`) and `graph_context` relations (`OBSERVED_SUPPORTS_TECHNIQUE` + native STIX/ATT&CK edges).
- **Precise Scientific Scope:** Because `M2` and `M3` share the same selectable predicate registry and identical `C0` + `DetectionSpecValidator` + `deterministic_v1` + `pySigma` gates, this experiment measures **whether native KG context influences the LLM's grounded predicate subset selection, boolean condition composition, ATT&CK technique attribution, and abstention/confidence calibration**—and **not** predicate invention outside the observed registry.

---

## 2. Evaluation Scopes & Cohort Separation

1. **Positive Generation & Replay Scope (`30` requests):** `15` generation-eligible cases (`8` public + `7` synthetic) × `2` arms (`M2`, `M3`).
2. **Abstention Control Scope (`2` requests):** `syn_08_insufficient_evidence_ctrl` × `2` arms (`M2`, `M3`), gated behind `allow_abstention_controls: false` unless explicitly opted in.
3. **Public vs Synthetic Reporting:** All generation, verification, compilation, and detection metrics MUST be reported **separately** for `PUBLIC_TELEMETRY` (laboratory attack replay captures) and `SYNTHETIC_CONTROLLED` (inert synthetic scenarios).
4. **Leakage Prevention:** `E_gen ∩ E_eval = ∅` verified for all `16` cases; `ground_truth.json` and `evaluation_events.jsonl` are excluded from `planned_requests/*.json`.

---

## 3. Predefined Metrics & Eligibility Rules

- **Generation & Verification Metrics:** `HTTP 200`, `done=true`, `done_reason="stop"`, `MATERIALIZATION_ACCEPTED`, `C0` pass rate, `DetectionSpecValidator` pass rate, Sigma compiler + `pySigma` pass rate.
- **Detection Metrics (Computed ONLY where eligible per `SIED_V1_METRIC_ELIGIBILITY_MATRIX.csv`):**
  - **Recall:** Eligible when `same_logsource_positive_count > 0` (`3` public, `7` synthetic).
  - **Precision & F1:** Eligible when `same_logsource_positive_count > 0` AND `same_logsource_benign_count > 0` (`2` public, `7` synthetic).
  - **FPR:** Eligible when `same_logsource_benign_count > 0` (`5` public, `7` synthetic).
  - **Unseen-Variant Generalization Recall:** Eligible ONLY when `unseen_positive_variant_count > 0` (`3` public, `7` synthetic). `N/A` is preserved wherever the denominator is absent; `UNKNOWN` events never become True Negatives.
