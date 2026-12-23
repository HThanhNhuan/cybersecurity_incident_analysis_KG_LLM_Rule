# FINAL07B — Offline Counterfactual Comparison (B2)

## 1. Execution Method
Isolated in-memory Python evaluation against read-only `data/app_ollama_smoke.db` (`?mode=ro`) and persisted `data/run_artifacts/{run_id}/` (`retrieved_evidence.json`), reconstructing ST-1 observables via `ObservableExtractor` and running `adapt_application_to_e2_inputs()` + E2 preflight (`build_gsel_v2_behavioral_bundle` -> `build_canonical_candidate_registry` -> `extract_behavioral_requirements_v2` -> `map_requirements_to_candidates_v2` -> `assess_task03j_e_feasibility`) without writing to DB or `data/run_artifacts` and with **ZERO** LLM calls.

## 2. Summary of Counterfactual Outcomes

| Run ID | Ticket ID | Before Obs | After Obs | Before -> After Platform/Logsource | Before -> After Candidates | Before -> After Feasibility |
|---|---|---|---|---|---|---|
| `79907452-a8be-428e-96c4-888bf68c2159` | `E2-M3-PUB_05_SPLUNK_SCHTASKS` | 0 | **1** (`Image: schtasks.exe`) | `(unknown, unknown)` -> `(windows, process_creation)` | 0 -> **1** | `INSUFFICIENT_EVIDENCE` -> `INSUFFICIENT_EVIDENCE` (`deterministic_feasible=False`, `REQ_01 ACTOR: PARTIALLY_SUPPORTED`, `REQ_02 ACTION: INSUFFICIENT_EVIDENCE`) |
| `2ba17182-411b-4fa6-864b-bc0123930691` | `E2-M3-SYN_07_STARTUP_FOLDER_DROP` | 0 | 0 | `(unknown, unknown)` -> `(unknown, unknown)` | 0 -> 0 | `INSUFFICIENT_EVIDENCE` -> `INSUFFICIENT_EVIDENCE` (`deterministic_feasible=False`) |
| `073637e9-2101-4f85-9e0c-ca8957be994c` | `TKT-FINAL04C-SMOKE-001` | 1 | 1 (`Image`, `CommandLine`) | `(windows, process_creation)` -> `(windows, process_creation)` | 1 -> 1 | `NO_SUPPORTED_CANDIDATE_MAPPING` (`deterministic_feasible=False`) |
| `79dea520-7115-4e02-bf46-dd8107e354ed` | `TKT-FINAL04C-SMOKE-002` | 1 | 1 (`Image`, `CommandLine`) | `(windows, process_creation)` -> `(windows, process_creation)` | 2 -> 2 | `FEASIBLE` (`deterministic_feasible=True`) |
| `4b388066-3ed8-4ed0-8f16-5f69cc3bb568` | `TKT-FINAL04C-SMOKE-003` | 1 | 1 (`Image`, `CommandLine`) | `(windows, process_creation)` -> `(windows, process_creation)` | 2 -> 2 | `FEASIBLE` (`deterministic_feasible=True`) |

## 3. Scientific Interpretation
- **Schtasks (`79907452...`)**: P0 recovers the explicitly observed `schtasks.exe` process image (`Image: schtasks.exe`) and upgrades `REQ_01 (ACTOR)` from `INSUFFICIENT_EVIDENCE` to `PARTIALLY_SUPPORTED` with 1 canonical candidate, while **preserving fail-closed abstention** because `REQ_02 (ACTION)` lacks observed `CommandLine` and Windows `schtasks.exe /Create` reference support.
- **Startup Folder (`2ba17182...`)**: Unchanged (0 ST-1 observables extracted; no fabrication).
- **Smoke-001 / 002 / 003**: Zero regression; identical observed records, candidates, requirement mappings, and feasibility outcomes.
