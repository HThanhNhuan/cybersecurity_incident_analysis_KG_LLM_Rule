# LLM & Knowledge Graph Actual Contribution Audit

- **Additional LLM Inference Executed:** `0`
- **Sources:** `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json`, `e944ef14ed95/{checkpoints,responses}`, `FINAL01_PREDICATE_LINEAGE_AUDIT.csv`, `FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv`, `M3_16_TICKET_END_TO_END_LINEAGE.csv`, `M3_PREDICATE_SOURCE_TRACEABILITY.csv`.

---

## 1. LLM Research Contribution Audit
- **Which Stages Actually Use LLM Inference vs. Deterministic Code:**
  - **Deterministic (0 LLM):** Ticket/observation loading, hybrid retrieval, KG expansion, `GselV2` canonical registry construction, `extract_behavioral_requirements_v2`, preflight feasibility gating (`DETERMINISTIC_PREFLIGHT_ABSTENTION` on `pub_04`, `syn_06`, `syn_08`), alias mapping (`C01..Ck`), `C0` grounding (`verify_task03g_c0`), `task03j_e2_brgdg_v1` Boolean verification, Sigma compilation (`DeterministicSigmaCompiler`), `pySigma` validation, and SIED/benign replay.
  - **LLM Inference (`gpt-oss:20b`, `37` unique calls across `39` response-backed cells):** **Only** structured `BrgdgSelectionDecision` selection over pre-extracted `alias_maps` (`C01..Ck`). Historical upstream CTI analysis (`LLM12_LIVE_PILOT.md` `gpt-6-luna` smoke test) is separate from E2.
- **Does the LLM Receive Sufficient Original Incident Information?**
  - **No, in `9/16` cases.** Upstream deterministic requirement extraction and `GselV2` candidate construction already dropped key qualifiers (`\Local\`, `SAM`, `/vss`, `port 450`, remote URLs, `scrobj.dll`) *before* the prompt was serialized. Even when multi-observation alternatives existed (`syn_04` `procdump64.exe`, `syn_07` `wscript.exe`), `REQ_01` was single-actor (`procdump.exe`, `startup`), constraining the LLM's effective decision space.
- **Paired LLM vs. Deterministic Selection:**
  - `M3` vs `D-G`: `12` mutually compiled (`10` identical DNF; `2` changed: `pub_02` 3-branch OR, `pub_03` 2-branch OR), `1` `M3`-only (`syn_07`, `0 TP / 2 FN`). E2E recall tied at `11/17` (`64.71%`); `D-G` had higher Cond. F1 (`84.62%` vs `78.57%`).
  - `M2_A` vs `D-A`: `9` mutually compiled (`8` identical DNF; `1` changed: `pub_02`); `M2_A` lost `3` (`pub_03` `C0_REJECTED`, `pub_08` & `syn_02` behavioral rejected) and gained `1` (`syn_07`), yielding lower E2E recall (`9/17` vs `11/17`) at `3884.39 s` LLM cost vs `0` LLM cost.
- **Conclusion:** The constrained alias-selection architecture limits measurable LLM contribution; universal LLM superiority is **not** established.

---

## 2. Knowledge Graph Research Contribution Audit
- **Actual Graph Expansion Mechanism:** `RuntimeGraphLoader` / `GraphExpansionService` traverses 2-hop paths from flat STIX seeds (`strategy:DET* -[DETECTS]-> attack_technique`, `-[HAS_ANALYTIC]-> analytic:AN*`).
- **Context vs. Utilization Funnel (`16` `M3` tickets):**
  1. **Available Context:** `36` graph references surfaced across `12/16` tickets (`0` on `pub_04`, `syn_03`, `syn_06`, `syn_08`).
  2. **Candidate Support:** `11` `BOTH` + `3` `GRAPH_ONLY` canonical candidates materialized.
  3. **LLM Citations:** In `12/13` response-backed `M3` calls, the LLM explicitly reported `graph_evidence_used: false` (`aliases: []`); only `syn_04_lsass_procdump` reported `graph_evidence_used: true` (`['G01', 'G02']`).
  4. **Final Compiled Predicate Provenance (`35` occurrences):** **`23 FLAT_ONLY`**, **`12 BOTH`**, **`0 GRAPH_ONLY`** (`0` discrepancies with `FINAL01_PREDICATE_LINEAGE_AUDIT.csv`).
  5. **Detection-Logic Changes:** `D-G` vs `D-A` produced `12/12` identical DNF rules; `D-G_BP` vs `D-A_BP` produced `8/8` identical DNF rules; `M3` vs `M2_B` (reference-count matched) compiled `3` more rules (`pub_03`, `syn_01`, `syn_04`) due to `M2_B` behavioral verification failures, not `GRAPH_ONLY` predicates.
- **Conclusion:** KG augmentation provided **corroborating provenance (`BOTH`)** and coincided with higher LLM compilation in `M3` (`13/15` vs `10/15`), **not** independently established graph-exclusive (`GRAPH_ONLY`) detection gains.
