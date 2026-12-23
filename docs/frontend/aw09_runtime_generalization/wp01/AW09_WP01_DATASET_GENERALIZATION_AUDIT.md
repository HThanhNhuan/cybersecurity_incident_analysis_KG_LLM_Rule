# AW09-WP01 — Dataset Coverage, Overlap & Generalization Audit (WP01-B)

**Workstream:** `WP01-B — Generalization & Dataset Coverage Audit`  
**Execution Mode:** STRICT READ-ONLY AUDIT  
**Date (UTC):** `2026-12-02`

---

## 1. Comprehensive Inventory of Existing Corpora, Tickets & Benchmarks

### 1.1 Runtime Database Security Tickets (`data/app.db`: `40` rows)

Inspected via read-only SQLite query (`scratch/wp01_extra_audit_out.txt`):
- **Core Seeded Authoritative Tickets (`3`):** `TICKET-LLM-001` (encoded PowerShell), `TICKET-ST2-002` (Schtasks `/create`), `TICKET-DS-003` (C2 IPv4 network connection).
- **Live/Recovery/Smoke Engineering Test Tickets (`32`):** Heavily repetitive test probes across the same narrow families:
  - Duplicate titles include `Adversary executes certutil with urlcache` (`5x`), `Powershell Ingestion Test` (`5x` `TICKET-ST1-PERSIST-*`), `Suspicious rundll32 proxy execution` (`3x`), `Suspicious PowerShell encoded command execution` (`3x`), `Initial Disposable Ticket` (`3x`), `Suspicious Encoded PowerShell Execution` (`2x`).
  - Recovery/negative probes: `TICKET-RECOVERY-LLM-OFF-001` (`5` runs, all failed `LLM_GENERATION_DISABLED`), `TICKET-RECOVERY-RUNTIME-OFF-001` (`2` runs, all failed `RETRIEVAL_COMPLETED`), `TICKET-LIVE-NEG-001` (`Generic Alert Without Executable`), `TICKET-LIVE-NEG-002`, `TICKET-LIVE-NET-001`.
- **Unconnected UI Mock/Seed Tickets (`5`):** `TKT-8837`..`TKT-8841` (`status` values `COMPLETED=2`, `GENERATING=1`, `QUEUED=1`, `ENRICHED=1`), **all having `0` linked rows in `generation_runs`**.

### 1.2 Research Corpora, KG, Telemetry & Evaluation Datasets

| Asset Category | Exact Path & Scale | Provenance & Limitations |
|---|---|---|
| **Retrieval Evidence Catalog** | `outputs/retrieval_v1/evidence_catalog_cache.json` (**`11,539` items**) | Synthesized from `MITRE ATT&CK` STIX (`datasets/attack-stix-data`), `CTI-REALM` (`datasets/inspect_evals/...`), and `DigitalSide`. |
| **Canonical Entities Index** | `outputs/v1_2_comparison/canonical_entities_v1_2.json` (**`3,713` entities**) | Used by `CanonicalGrounder` in ST-2 enrichment (`DETERMINISTIC` default; `allow_strong_grounding=False`). |
| **Runtime Knowledge Graph** | `outputs/kg_v1_runtime/{runtime_nodes.jsonl,runtime_edges.jsonl,runtime_manifest.json}` (**`15,418` nodes, `6,640` edges**: `2,841` operational, `3,799` reference, `0` evaluation-only) | `RuntimeGraphLoader` enforces `evaluation_only_edges=0`. Zero runtime runs successfully exposed KG-discovered items to prompts (`0 / 46`). |
| **CTI Exhaustive Extraction Benchmark** | `outputs/cti_annotation_subset.json` (`2` files? `9` reports in `outputs/cti_extraction_recall_metrics.json`: `358` GT occurrences, micro F1 `0.7864`; IOC precision `0.0738`) | Used to validate CTI extraction only, not Sigma rule generalization. |
| **Retrieval Evaluation Benchmark** | `outputs/retrieval_v1/pilot_retrieval_eval_set.json` & `outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json` (**`10` queries**) | Flat hybrid MRR `0.8533`, Recall@10 `0.80`; `KG-EVAL-1.1` (`seed_k=3`) showed `-0.02` P@10, `-0.0167` R@10, `0` improved / `1` degraded query vs flat; `KG-4B` (`outputs/kg_strong_eval/kg4b_metrics.json`) showed `0 / 10` improved queries (`net_target_gain=0`, `queries_using_strong_paths=0`). |
| **Frozen Representative Cases (`RULE-5`)** | `outputs/rule_generation/examples/{case_01_powershell_encoded, case_02_scheduled_task, case_03_c2_network_connection}` (**`3` cases**) | Labeled `RULE5_CONTROLLED_LABELED_BENCHMARK_V1` (`benchmark_manifest.json`): **`15` unique events total (`7` attack, `8` benign)** — `case_01` (`3/3`), `case_02` (`2/3`), `case_03` (`2/2`). Classification: `CONTROLLED_PROCEDURE_DERIVED_FIXTURE`, `HISTORICAL_LEAKAGE_STATUS_UNRESOLVED`. |
| **Prospective Case 04 Eval** | `outputs/experiments/case_04_prospective_eval/PROSPECTIVE_CASE04_REPORT.md` (**`T1003.001`**) | Evaluated `8` Tier-1 events (`TP=1, FP=0, TN=4, FN=3`, Recall `25%`, Precision `100%`) + `4` skipped Tier-2 `process_access` events using **`ControlledDemoLLMProvider` (NOT an external LLM)**. |
| **Empirical MDE Telemetry Cache** | `datasets/inspect_evals/.../docker/kusto_init/data/` (`deviceprocessevents.jsonl`: `268.4 MB`; `devicefileevents.jsonl`: `225.4 MB`; cloud/Entra/Azure JSONLs; **zero `devicenetworkevents.jsonl`**) | Only `5,000` `deviceprocessevents.jsonl` records are replayed (`4,838` executable, `162` skipped in `summary.json`). **All `15,000` inspected MDE records are unlabeled (`attack_samples=0, benign_samples=0, unknown_samples=15000`).** |
| **Historical Live LLM Pilots** | `outputs/live_llm_pilot/llm12b_live_pilot_report.md` (`gpt-6-luna`: Attempts #1–#3 on 1 smoke case); `outputs/llm_stability_gemini_final/llm_stability_summary.json` (`gemini-3.6-flash`: `3` tickets x `5` reps = `15` attempts) | Gemini pilot hit `6/15` API failures (timeout/`RESOURCE_EXHAUSTED` quota 20 req/day) and `8/9` `NEEDS_REVISION` (`1/9 = 11.1%` verified) due to `service='sysmon'/'powershell'` failing `DetectionSpecValidator`. |
| **EXP-PREFLIGHT / EXP-PROSP-01 / 02** | `docs/experiments/prospective_preflight/CASE_REGISTRY_AND_LEAKAGE_AUDIT.json`, `outputs/experiments/prospective_pilot/EXP-PROSP-01/`, `EXP-PROSP-02/` | **`DRY_RUN` only (`total_calls_consumed = 0`)**. Explicitly self-classified `EXPLORATORY_AND_NON_HELD_OUT`. |

---

## 2. Actual Supported Scope vs. Narrative Claims

| Dimension | Supported at Runtime (Implemented) | Empirically Validated (Demonstrated) | Unaddressed Gaps |
|---|---|---|---|
| **OS / Platform** | Windows (`product="windows"`) | Windows only (`powershell`, `schtasks`, `certutil`, `rundll32`, `cmd`, `procdump`, C2 IP) | Zero Linux, macOS, cloud control-plane, Kubernetes, or network-appliance runtime grounding. |
| **Log Sources** | `process_creation`, `network_connection` | `process_creation` (`Image`/`CommandLine`) + frozen Case 03 network fixture | `file_event` (`devicefileevents.jsonl` unused), `registry_event`, `dns_query`, `process_access`, cloud audit logs rejected by `GroundingContractAdapter`. |
| **Multi-Behavior Incidents** | Single log-source category per draft (`if/elif`) | Single-behavior tickets only | Multi-stage tickets (e.g., macro -> powershell -> C2 IP) lose network or host half or fail grounding. |
| **Benign / Ambiguous / Unrelated Inputs** | `TicketQualityGate` rejects empty/`<15` char noise; `GroundingContractAdapter` fails closed if no fields | `TICKET-LIVE-NEG-001/002` fail cleanly at Context/Draft | UI treats negative/unsupported rejections identically to system crashes (`FAILED` in `54`-run denominator). |

---

## 3. Overlap, Leakage & Independence Review (`EXP-PREFLIGHT`, `EXP-PROSP-01`, `EXP-PROSP-02`)

1. **Non-Held-Out Case Reuse (`CASE_REGISTRY_AND_LEAKAGE_AUDIT.json:6-7`):** `EXP-PROSP-01` uses the exact 3 developmental tickets (`TICKET-LLM-001`, `TICKET-ST2-002`, `TICKET-DS-003`), while `EXP-PROSP-02` uses those 3 plus `TICKET-LIVE-E2E-002` (also `schtasks /create`!) and `TICKET-RC1-GEN-001` (`rundll32.exe`). Thus 2 of 5 `EXP-PROSP-02` cases test the **exact same `schtasks.exe /create` procedure**.
2. **Corpus & Evidence Overlap:** MITRE ATT&CK / CTI-REALM techniques in the `11,539`-item retrieval cache correspond closely to the canonical procedures tested (`T1059.001`, `T1053.005`, `T1071.001`), and `ControlledDemoLLMProvider` directly mirrors keyword patterns from the ticket text itself.
3. **Evaluation Boundary Separation:** While `EvaluationLabelStore` and gold YAML keys are properly blocked from entering `TicketEnrichmentService` and `DetectionContextAssembler` (`FORBIDDEN_EVALUATION_KEYS`), **independent held-out evaluation sets with ground truth do not exist** outside the 3 developmental cases (`15` events) and 1 `procdump` case (`8` events). Prospective cases in `EXP-PROSP-01/02` are **insufficiently independent and diverse** to establish generalizable external LLM performance.
