# FINAL07B — Read-Only Evidence Availability Investigation (B5)

## 1. Smoke-001 (`073637e9-2101-4f85-9e0c-ca8957be994c`) — `-EncodedCommand` Gap
- **Stage 4 (`RETRIEVAL_COMPLETED`)**: `retrieved_count = 50`, persisted `items` count = `20`. Zero items in persisted `items` matched `encodedcommand`, `-enc `, `sqbfafga`, or `frombase64string`.
- **Stage 6 (`FUSION_COMPLETED`)**: `selected_evidence_ids_by_origin` selected 10 `FLAT_ONLY` items (`KG_ONLY = []`, `DUAL_ORIGIN = []`); `excluded_candidates` had 42 entries with zero `encodedcommand`/`-enc` matches.
- **Runtime Corpus (`outputs/kg_v2_runtime/runtime_nodes.jsonl`)**: Full scan found **0** nodes containing `"encodedcommand"` or `" -enc "`.
- **Conclusion**: The missing `-EncodedCommand` action support in `Smoke-001` originates from **CTI corpus knowledge coverage**, not fusion exclusion or E2 adapter truncation.

## 2. Schtasks (`79907452-a8be-428e-96c4-888bf68c2159`) — Stage 5–6 & `KG_ONLY` Item `054a9891-5ee4-5598-8701-1a2e6cea224e`
- **Stage 5–6**: `kg_candidate_count = 20`, `kg_path_count = 36`, `selected_graph_triples_count = 25` (`METHOD_D_TRAVERSAL`).
- **Selected Evidence Origins**: 9 `FLAT_ONLY`, 1 `KG_ONLY` (`054a9891-5ee4-5598-8701-1a2e6cea224e`), 0 `DUAL_ORIGIN`.
- **Inspection of `054a9891-5ee4-5598-8701-1a2e6cea224e`**: MITRE ATT&CK text describing the macOS `cron` utility (`T1053.003`), providing zero Windows `schtasks.exe /Create` predicate support.
- **Runtime Corpus `schtasks` Nodes**: `outputs/kg_v2_runtime/runtime_nodes.jsonl` contains 3 `schtasks` evidence nodes:
  - `evidence:451a3fa4-13c6-5d40-838c-126f4f98d9e3` (already in `FLAT_ONLY`): *"Detects creation or modification of scheduled tasks using schtasks.exe, at.exe, or COM objects..."*
  - `evidence:c965d170-8a8d-52a0-b693-c577b625a4c1` (already in `FLAT_ONLY`): MITRE ATT&CK `S0111` (`schtasks`) entity summary.
  - `evidence:16340c20-fda4-58a6-973a-927659ad3440`: *"Detects adversary activity that removes persistence artifacts... `schtasks /delete`..."* (deletion, not `/Create`).
- **Conclusion**: Even with `Image: schtasks.exe` recovered by P0, the runtime corpus + Stage 6 selection do not supply Windows `schtasks.exe /Create` command-line evidence and the ticket itself lacks structured `CommandLine`. Fail-closed abstention is therefore scientifically required.
