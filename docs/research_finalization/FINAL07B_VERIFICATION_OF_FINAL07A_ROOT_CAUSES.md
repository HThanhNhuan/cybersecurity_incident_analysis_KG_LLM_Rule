# FINAL07B — Verification of FINAL07A Root Causes (Checkpoint B0)

## 1. Objective
Independently reopen and verify the source code and runtime artifacts supporting `RC-01` through `RC-07` before modifying any source file.

## 2. Verified Findings

| ID | Verified Target | Direct Evidence Observed | Status |
|---|---|---|---|
| **RC-01** | `backend/tickets/observable_extractor.py` (L404–405) & `backend/application/e2_methodology/e2_adapter.py` (`_FIELD_ALIASES`) | `ObservableExtractor` classifies `.exe` suffixes as `claimed_type = "executable_name"` (`role="INDICATOR"`, `tags=["strict_file_extension"]`). `e2_adapter.py` `_FIELD_ALIASES` omitted `"executable_name"`, causing `adapt_application_to_e2_inputs()` to drop narrative `executable_name` observables silently without promotion or diagnostic trace. | **CONFIRMED** |
| **RC-02** | `backend/application/e2_methodology/e2_adapter.py` | `INDICATOR` role alone does not authorize `Image` promotion when text is reference-only (`e.g.`, `such as`), hypothetical/recommendation (`should`, `monitor for`), negated (`negated_observation`), or lacks execution context. Explicit observed execution (`"Observed schtasks.exe /Create..."`) authorizes verbatim `Image: "schtasks.exe"` without fabricating full paths or `CommandLine`. | **CONFIRMED** |
| **RC-03** | `data/run_artifacts/79907452-a8be-428e-96c4-888bf68c2159/` (`E2-M3-PUB_05_SPLUNK_SCHTASKS`) | Pre-fix `observed_records = 0`, `canonical_candidates = 0`, `platform/logsource = (unknown, unknown)`, `REQ_01 (TARGET) = INSUFFICIENT_EVIDENCE`, `REQ_02 (ACTION) = INSUFFICIENT_EVIDENCE`, `feasibility = INSUFFICIENT_EVIDENCE`. | **CONFIRMED** |
| **RC-04** | Schtasks `KG_ONLY` item `054a9891-5ee4-5598-8701-1a2e6cea224e` & Stage 6 triples | `054a9891-5ee4-5598-8701-1a2e6cea224e` is MITRE ATT&CK text about macOS `cron` utility (`T1053.003`), not Windows `schtasks.exe /Create`. Stage 6 selected 25 `METHOD_D_TRAVERSAL` triples (`T1053`, `T1053.002`, `T1053.003`, `T1053.006`, `T1037.004`, `S1072`). | **CONFIRMED** |
| **RC-05** | `backend/application/e2_methodology/e2_pipeline.py` (L284) & `backend/services/task03j_e_brgdg.py` (L503–513) | `map_requirements_to_candidates_v2(..., attrs=[])` indexes `attr_by_canon = {a["canonical_predicate_identity"]: a for a in attrs}`. Preserved unchanged (`P2` out of scope). | **CONFIRMED** |
| **RC-06** | `Smoke-001` (`073637e9-2101-4f85-9e0c-ca8957be994c`) | All 10 selected `FLAT_ONLY` references had `has_enc: False` (`-EncodedCommand` / `-enc` absent); Stage 4 persisted 20 items and Stage 6 had 42 `excluded_candidates` with zero `encodedcommand`/`-enc` matches; `outputs/kg_v2_runtime/runtime_nodes.jsonl` has 0 nodes matching `encodedcommand` or ` -enc `. | **CONFIRMED** |
| **RC-07** | Stage 7 observability | `e2_adapter.py` and `e2_pipeline.py` previously lacked structured `adapter_diagnostics` and `stage7_diagnostics` explaining retained vs non-authorized/dropped observables, field conflicts, and requirement-support causes. | **CONFIRMED** |
