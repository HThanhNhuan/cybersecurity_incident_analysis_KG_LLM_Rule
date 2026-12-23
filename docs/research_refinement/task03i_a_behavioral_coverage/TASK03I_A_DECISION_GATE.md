# SIGMAGEN — TASK 03I-A DECISION GATE FOR NEXT EMPIRICAL EXPERIMENT

## 1. Decision Options Evaluated

- **Option A — Explicit compatibility and behavioral requirement representation alone can address the observed limitations:** **PRIMARY SHORT-TERM LEVER (`11/15` -> `13/15` C0-feasible).** Explicitly exposing observation-local requirement closure (`task03i_constraint_closure.py`) and Windows case-insensitive `contains` semantics directly resolves the two false abstentions (`syn_07__M3`, `pub_07__M2_A`) without altering retrieval or candidate extraction.
- **Option B — Generalizable candidate extraction improvements are necessary:** **SECONDARY LEVER (for `syn_04` `lsass.exe` target-process extraction).** P18 trace shows `syn_04`'s `lsass.exe` is in observed telemetry and `T1003.001` is retrieved, but candidate extraction produced `lsass.dmp` rather than `lsass.exe`.
- **Option C — Available generation evidence or supported telemetry semantics fundamentally limit coverage:** **CONFIRMED FOR `pub_04` AND `syn_06` ONLY.** `pub_04` (`process_creation` lacks `CommandLine`/target predicate) and `syn_06` (`dns_query` DGA semantics unsupported) represent genuine evidence/telemetry ceilings (`2/15`), capping theoretical coverage at **13/15 (86.67%)**.

## 2. Recommendation & Proposed Configuration-Independent Protocol

1. **Do NOT alter or replace Task 03H-C results** (`12/15` across `M2_A`, `M3`, `M2_B`).
2. **Await Researcher Sign-Off** on [TASK03I_A_SEMANTIC_RESEARCHER_WORKSHEET.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_a_behavioral_coverage/TASK03I_A_SEMANTIC_RESEARCHER_WORKSHEET.csv) and [TASK03I_A_M3_RESEARCHER_REVIEW.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_a_behavioral_coverage/TASK03I_A_M3_RESEARCHER_REVIEW.csv).
3. **If a new live experiment (Task 03I-B) is authorized:** Run a **configuration-independent** 48-cell (or bounded 5-cell revision with constraint-closure + case-insensitivity guidance applied equally across `M2_A`, `M3`, `M2_B`) frozen protocol. Never rerun `M3` selectively.
4. **Do NOT proceed to Task 04** until explicit researcher approval is granted.
