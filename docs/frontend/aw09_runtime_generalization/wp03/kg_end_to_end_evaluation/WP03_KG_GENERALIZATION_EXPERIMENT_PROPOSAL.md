# WP03 — Bounded Generalization Experiment Proposal & Evidence Gap

## 1. Repository Telemetry Audit (Why Generalization Cannot Be Measured Yet)

Every candidate dataset in the repository was audited for: prior exposure, observed telemetry, KG influence potential, independent positive variants, diverse benign negatives, generation/evaluation separation, ground-truth confirmation, and compatibility with `grounded_predicate_selection_v1`:

| Candidate Cohort | Count | Observed Telemetry | Unseen Positive Variants | Prior Exposure | Generalization Eligibility |
| --- | --- | --- | --- | --- | --- |
| **16 Frozen Baseline Tickets** | `16` | **None** (`required_fields=[]`) | **None** | WP03 Baseline | **INELIGIBLE** (narrative CTI only) |
| **`datasets/app44d_splunk_parity/controlled_events.jsonl`** (`case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection`) | `3` (`45` events) | **Yes** (`SYNTHETIC_CONTROLLED`) | **None** (all `POSITIVE` events repeat exact source field values) | `APP44D_D212_V1` (development parity dataset) | **EXACT-MATCH FIDELITY ONLY** (cannot test unseen variants) |

**Exact Blocker:** The repository currently contains **0** independent, unexposed telemetry cases with diverse unseen positive attack variants and confirmed human ground truth. Therefore, **generalized detection effectiveness cannot be measured without new held-out telemetry data**.

---

## 2. Bounded Experiment Proposal (Once Held-Out Telemetry Is Supplied)

If the researcher supplies a held-out telemetry dataset (separate generation observation `E_gen` vs. evaluation stream `E_eval` containing unseen command-line/network variants and benign events):
- **Design:** Paired `M2` vs. `M3` (`gpt-oss:20b`, `MXFP4`, `grounded_predicate_selection_v1`, `deterministic_v1`, unmodified `C0` + `DetectionSpecValidator` + `SigmaCompiler` + `pySigma` + `app44d_pipeline` replay).
- **Cohort Balance (No Cherry-Picking):** Include both KG-exposed cases (where KG supplies additional `OBSERVED_INCIDENT` or behavioral-context predicates) and no-added-evidence cases.
- **Sample Size & Budget:** Target `N = 8`–`16` paired cases (`16`–`32` local dispatches max), pre-registered before observing any outputs.
- **Predeclared Metrics & Stopping Rules:** Report generation yield, compilation yield, exact-match fidelity, unseen-variant Recall/F1, and benign FPR separately; stop immediately on provider hash mismatch, token-budget breach, or `>2` consecutive infrastructure failures.
- **Live Authorization:** **NOT_GRANTED** (`0` new inference calls).
