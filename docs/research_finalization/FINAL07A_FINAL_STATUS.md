# FINAL07A — Final Audit Status

**Status Token:** `FINAL07A_ROOT_CAUSE_AUDIT_READY_FOR_REVIEW`

## Confirmed Findings
1. **Schtasks Live Abstention (`79907452...`):** Caused by two compounding factors: (a) `e2_adapter.py` `_FIELD_ALIASES` omits `"executable_name"`, dropping ST-1's `schtasks.exe` observable and producing `observed_records=[]`, `platform="unknown"`, `logsource="unknown"` (`IMPLEMENTATION_PARITY_DEFECT`); and (b) the operational ticket is 1-sentence prose lacking structured `Image`/`CommandLine` fields (`EVIDENCE_AVAILABILITY_LIMITATION`). Zero canonical candidates was the Stage 7 preflight stopping mechanism, not the upstream root cause.
2. **Startup Folder Live Abstention (`2ba17182...`):** Prose-only synthetic scenario with `0` ST-1 observables → `EXPECTED_METHOD_BOUNDARY`.
3. **Smoke-001 (`073637e9...`):** Top-10 retrieved references lacked `-EncodedCommand` support → `EVIDENCE_AVAILABILITY_LIMITATION` (`NO_SUPPORTED_CANDIDATE_MAPPING`).
4. **Smoke-002 (`79dea520...`):** Long 28-char observation ID typo (`OBS-TKT-TGT-...`) rejected by P43–P46 (already resolved in `e2_adapter.py` via `OBS-01` aliases).
5. **Smoke-003 (`4b388066...`):** Valid rule compiled (`RULE_READY`), but `CommandLine|contains: -WindowStyle` omitted `Hidden`, producing 2 near-neighbor FPs (`TP=2, FP=2, TN=3, FN=0`).
6. **KG Contribution Boundary:** Stage 5–6 KG traversal and `GRAPH_DISCOVERED` selection work in live runs (`1/10` in Schtasks live), but Stage 7 abstention (`0` requests) or `10 FLAT_ONLY` fusion selection (`Run 003`) prevented KG items from reaching model prompts or compiled predicates.

## Justification for Bounded `FINAL07B`
Yes — a strictly bounded **P0/P3 `FINAL07B`** is justified to fix the `e2_adapter.py` `executable_name` handoff gap and improve Stage 7 handoff observability, while keeping `P2` (multi-token CLI predicate granularity) separate as a methodology research question.
