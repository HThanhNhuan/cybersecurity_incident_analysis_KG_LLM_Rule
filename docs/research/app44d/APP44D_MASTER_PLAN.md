# APP-4.4D — Sigma Correctness & Telemetry Replay

**Status:** DESIGN / NOT EXECUTED. **Dependency:** APP-4.4C-SUP V3 experimental artifacts must be preserved; local freeze installation/commit must be verified separately.

## Purpose
Establish whether generated Sigma rules are structurally valid, translatable, compatible with the declared telemetry, semantically aligned with intended behavior, and effective on labeled replay data. These are distinct claims; no single gate substitutes for another.

## Existing evidence to reconcile, not overwrite
- Historical RULE-5 benchmark: 15 events for Cases 01–03; historical macro P=0.8889, R=1.0000, F1=0.9333, FPR=0.1111. These are **historical reported results**, NOT newly reproduced results nor a holdout independent benchmark.
- Historical behavioral robustness: 26 variants, including 16 positive variants and 10 hard negatives; historical variant recall 12/16, hard-negative FPR 0/10.
- EXP-B design: one rule/one logsource. For Case 04, process_creation 8 events is a primary homogeneous tier and process_access 4 events is a distinct diagnostic challenge expected to be SKIPPED by the process_creation rule. These fixtures were described as controlled procedure-derived synthetic events, not live incident captures.
- Raw MDE telemetry historically has no trusted attack/benign labels and must not be scored as labeled ground truth.

## Workstream & acceptance gates
| ID | Deliverable | Gate to close |
|---|---|---|
| D0 | Inventory existing Sigma compiler, validators, evaluator and tests in local repository | Actual API signatures, field mappings, version numbers and run commands recorded, no assumptions |
| D1 | Labeled telemetry dataset contract + provenance | All event IDs unique, ground truth provenance explicit, labels ATTACK/BENIGN/UNKNOWN, category and split recorded, contamination risks documented |
| D2 | Six-gate validation pipeline | G1 spec & grounding; G2 Sigma parse; G3 target backend conversion; G4 schema/logsource compatibility; G5 condition semantics; G6 empirical evaluation, with PASS/FAIL/NOT_EVALUATED |
| D3 | Replay adapter for existing evaluator (no alternate production logic) | Event outcomes MATCH/NO_MATCH/SKIPPED/ERROR, deterministic ordering, reasons for skip/error and per-rule provenance |
| D4 | Metric audit and report | TP/FP/FN/TN only on eligible labeled events, UNKNOWN tracked separately, denominators/undefined cases recorded, event-level vs scenario-level never mixed |

## Execution order
1. Run local read-only implementation/API inventory; check freeze files and commit state.
2. Validate the existing RULE-5 and EXP-B fixture provenance and label independence; avoid generating new ground truth from the Sigma condition itself.
3. Implement dataset loader and compatibility gate, then unit-test on controlled fixtures.
4. Reuse the repository's existing rule evaluator for replay; map SKIPPED and ERROR to explicit categories.
5. Evaluate and export per-event traces + per-rule and aggregate metrics; verify independently using a second metric calculator.
6. Record source hashes, environment versions, schema mapping, execution manifest and limitations, then freeze D artifacts.

## Non-goals & safeguards
- Do not imply pySigma conversion proves an actual SIEM search was run.
- Do not classify incompatible or missing-field events as TN or FN; count SKIPPED separately.
- Do not classify UNKNOWN truth events as benign.
- Do not reuse development/tuning events as an independent held-out evaluation without disclosure.
- Do not alter APP-4.4C-SUP V1/V2/V3 artifact files, baseline DB, or previously published metrics.
- A 10–15 scenario/100–300 event expansion is an **optional target**, not a scientific minimum and not part of D1 gate without legitimate labels.

## Required output artifacts (future, not yet generated)
- `dataset_manifest.json`, `telemetry_events.jsonl`, `scenario_labels.csv`, `field_mapping.json`
- `gate_results.jsonl`, `replay_per_event.csv`, `metrics.json`, `run_manifest.json`
- `REPLAY_LIMITATIONS.md`, `THESIS_RESULTS_APP44D.md`

## Thesis claim boundaries
Demonstrate correctness in layers; report invalid, unconverted, incompatible, unassessable and reviewed rules separately. All precision/recall/false-positive claims must state dataset provenance, unit of analysis, sample sizes and handling of SKIPPED/UNKNOWN.
