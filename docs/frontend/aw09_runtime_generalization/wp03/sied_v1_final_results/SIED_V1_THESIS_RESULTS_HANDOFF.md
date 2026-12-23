# SIED V1 Thesis Results Handoff (Chapter 4)

**Scope:** Final SIED V1 Balanced Campaign (`WP03_SIED_V1_BALANCED_PAIRED_KG_EVAL_V1`, `32` live dispatches). Historical WP03 baseline/recovery experiments are kept strictly separate.

---

## Section 4.3 — Evidence Retrieval and Knowledge Graph Evaluation
- **Setup:** Both `M2` and `M3` received identical Security Tickets, `FLAT_ONLY` generation observations (`22` total), `2–4` grounded predicates (`15` positive cases), and equalized scenario ATT&CK priors (`15/15`). `M3` alone received native KG neighborhood nodes (`15/15`) and STIX/ATT&CK edges (`14/15`, `0` edges for `T1562.004`) from `outputs/kg_v2_runtime/`.
- **Cost & Utilization:** Adding native KG context increased mean prompt size by `+427.0` tokens (`2,487.5` -> `2,914.5`). Predicate selection differed in `5/15` positive pairs and boolean conditions differed in `9/15` pairs, demonstrating that KG context alters LLM selection behavior, though not beneficially under strict `C0` grounding.
- **Recommended Figure:** *Paired M2 vs M3 Pipeline Funnel (Dispatched -> Materialized -> C0 Accepted -> Compiled & pySigma Validated).*

## Section 4.4 — LLM-Based Detection Specification Evaluation
- **Yield:** `32/32` requests returned `HTTP 200`, `done=true`, `done_reason="stop"`. Among the `15` positive cases, `M2` materialized `13/15` (`86.7%`) specs (`2` abstentions) and `M3` materialized `12/15` (`80.0%`) specs (`3` abstentions).
- **Abstention Safety:** On `syn_08_insufficient_evidence_ctrl`, both `M2` and `M3` correctly abstained (`MODEL_ABSTENTION`, `0` compiled rules).

## Section 4.5 — Specification Verification and Sigma Rule Generation Results
- **Gate Bottleneck:** While `DetectionSpecValidator` verified `13/13` materialized `M2` specs and `12/12` materialized `M3` specs, **`C0` rejected `6` `M2` specs and `7` `M3` specs**:
  - `11` synthetic specs (`6` M2: `syn_01`, `02`, `03`, `05`, `06`, `07`; `5` M3: `syn_01`, `02`, `03`, `05`, `07`) failed `C0` with `UNVERIFIED_MULTI_SOURCE_OR_FILTERED_CONDITION`.
  - `2` public `M3` specs (`pub_01-M3`, `pub_03-M3`) failed `C0` with `CONDITION_SEMANTIC_MISMATCH`.
- **Sigma Yield (`pySigma` Validated):** `M2 = 7/15` (`46.7%`, `7/8` public, `0/7` synthetic); `M3 = 5/15` (`33.3%`, `5/8` public, `0/7` synthetic).

## Section 4.6 — Detection Effectiveness and Generalization
- **Specification-Level Replay (`SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json`):**
  - Compiled rules achieved **`0` False Positives (`FPR = 0.0`, `TN = 8`)** in both arms.
  - **Unseen-Variant Recall was `0.0`** (`0/2` in M2, `0/1` in M3; `0/1` in the `5` complete compiled pairs) because grounded predicates use exact `equals` matching on observed `CommandLine` strings (`pub_05` `"Disk Diag"` vs `"SoundIentifier"`, `pub_08` `,MessageBoxThread` vs omitted export).
- **Recommended Figure:** *Per-Case Outcome & Generalization Heatmap across `pub_01`–`pub_08` and `syn_01`–`syn_08`.*

## Section 4.8 — Discussion and Threats to Validity
1. **Observation-Level Grounding vs Behavioral Generalization:** Strict `equals` grounding guarantees `0` hallucinated IOCs and `0.0` FPR, but prevents generalization to unseen command-line variants without operator abstraction (`contains`/`endswith`).
2. **Multi-Observation `C0` Constraint:** `C0`'s `UNVERIFIED_MULTI_SOURCE_OR_FILTERED_CONDITION` rule blocked `100%` of multi-observation synthetic cases (`0/7` compiled).
3. **Public Laboratory Telemetry Limits:** Single-capture OTRF/Splunk datasets have sparse same-logsource benign negatives and few within-capture unseen variants (`2` public generalization-eligible cases after `PUB02_EVAL_01` -> `UNKNOWN`).
4. **Equalized ATT&CK Prior Scope:** Both arms received the scenario ATT&CK ID, so results measure KG neighborhood hydration rather than blind ATT&CK discovery.
