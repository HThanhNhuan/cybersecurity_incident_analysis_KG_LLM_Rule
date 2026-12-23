# WP03 — Final Scientific Closeout

**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** *“Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”*  
**Pinned Local Model:** `gpt-oss:20b` (`MXFP4`, digest `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`)  
**Closeout State:** `0` new Ollama calls, `0` Groq calls (`29` remaining Groq budget).

---

## 1. Historical Experiment Reconciliation (All 7 Stages Preserved Separately)

| Stage | Execution Mode | Requests | Outcomes | Verified & Compiled | Key Observed Finding |
| --- | --- | --- | --- | --- | --- |
| **1. Original Groq Campaign** | Live Remote (`openai/gpt-oss-20b`) | `3` (`29` remaining) | `1` `TRANSPORT_ERROR`, `1` `HTTP 400`, `1` `finish_reason=length` | `0` | Free-tier TPM (`8000`) & output-budget exhaustion prevented complete generation. |
| **2. Frozen Local Baseline V1** | Live Local (`gpt-oss:20b`) | `32` (`16` pairs, `96` ledger events) | `31` `VERIFICATION_REJECTED`, `1` `MODEL_ABSTENTION` | `0` | `32/32` HTTP `200`, `done_reason: "stop"`, `12,637.76` s (~3.51 h), `119,467` prompt / `96,712` generated tokens. Level 1 human adjudication pending. |
| **3. Recovery V2.1 Pilot & M2 Replacement** | Live Local (`gpt-oss:20b`) | `2` orig + `1` replacement | Orig M2: `HTTP 500` (`CPU_REPACK`); Orig M3: `POSTPROCESSING_ERROR` -> recovered offline `VERIFICATION_REJECTED`; `M2-REP01`: `VERIFICATION_REJECTED` | `0` | Both M2-REP01 and M3 passed `DetectionSpecValidator` (`VERIFIED`), but failed `C0` (`2x NO_ATOMIC_PREDICATE_SUPPORT`) because `serialized_to_llm: false` forced predicate reconstruction. |
| **4. Recovery V2.1 Offline Reprocess** | Offline Reprocess (`32` frozen outputs) | `32` | `31` `VERIFICATION_REJECTED`, `1` `MODEL_ABSTENTION` | `0` | `62` unsafe partial-deletion/lexical repairs rolled back; fail-closed gate preserved. |
| **5. Grounded Selection V1 Live** | Live Local (`LLMPredicateSelectionDraft`) | `2` (`GSEL-POS-01-M2`, `GSEL-POS-01-M3`) | `2` `MATERIALIZATION_REJECTED` (`MISSING_LOG_SOURCE_CATEGORY`) | `0` | Both selected exact valid predicate IDs (`pred_ba1f5799153c`, `pred_a3645bb7430c`) and equivalent AND conditions, omitting optional `log_source_category`. |
| **6. Deterministic Logsource Offline Recovery** | Offline Deterministic Recovery (`deterministic_v1`) | `2` | `2` `VERIFIED_AND_COMPILED` | `2` | Resolved `category="process_creation"` & `product="windows"` deterministically -> real `C0` + `DetectionSpecValidator` + `SigmaCompiler` + `pySigma` (`PASS`). |
| **7. Source-Excluded Controlled Replay** | Backend Replay (`app44d_pipeline`) | `2` rules × `14` events (`SGD212_001` excluded) | `TP=2, FP=0, TN=3, FN=0` (`5` determinate); `5` `INDETERMINATE`, `2` `BOUNDARY NO_MATCH`, `2` `SKIPPED` | `2` | `Precision=1.0`, `Recall=1.0`, `F1=1.0`, `FPR=0.0`, `coverage=5/14=0.3571` on synthetic controlled events (`SGD212_002/003` repeat exact source values). |

---

## 2. Observed Facts vs. Scientific Interpretations

- **Observed Facts:**
  - All `32` frozen baseline requests lacked authoritative `required_fields` and `required_log_sources` in the serialized context (`WP03_LOCAL_32_REQUEST_GROUNDING_AUDIT.json`).
  - When authoritative atomic predicates were present in `grounding_result` (`SGD212_001`) but hidden from the LLM (`serialized_to_llm: false`), both `M2-REP01` and `M3` passed `DetectionSpecValidator` yet failed `C0` (`NO_ATOMIC_PREDICATE_SUPPORT`).
  - When those predicates were exposed via `GroundedPredicateRegistry` (`grounded_predicate_selection_v1`) and combined with `deterministic_v1` logsource resolution, both genuine live LLM selections materialized into `VERIFIED_AND_COMPILED` Sigma rules passing `pySigma` and achieving `TP=2, FP=0, TN=3, FN=0` on the 5 determinate replay events.
- **Interpretations (Bounded):**
  - The primary bottleneck blocking end-to-end compilation in WP03 was a **grounding-and-contract mismatch** (absent telemetry observations in the frozen catalog + hidden atomic predicates in `pre_generation_grounding_bundle`), rather than an inability of `gpt-oss:20b` to compose valid boolean detection logic.
  - Because `SGD212_002` and `SGD212_003` repeat the exact `Image` and `CommandLine` values of `SGD212_001`, the replay confirms **specification-level fidelity and zero false positives on the 3 determinate negative events**, NOT generalized detection over unseen attack variants.

Supporting machine-readable artifacts: [WP03_FINAL_EXPERIMENT_SUMMARY.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/final_closeout/WP03_FINAL_EXPERIMENT_SUMMARY.json), [WP03_FINAL_RESULTS_TABLE.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/final_closeout/WP03_FINAL_RESULTS_TABLE.csv), and [WP03_FINAL_EVIDENCE_INDEX.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/final_closeout/WP03_FINAL_EVIDENCE_INDEX.json) (`22` verified SHA-256 artifacts).
