# Knowledge Graph Paired Contribution Case Studies (`M3` vs `M2_A` & `M2_B`)

- **Additional LLM Inference Executed:** `0`
- **Aggregate E2 Lineage Fact ([FINAL01_PREDICATE_LINEAGE_AUDIT.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_PREDICATE_LINEAGE_AUDIT.csv)):** Across `16` `M3` tickets, KG retrieval surfaced `36` graph references and `11` `BOTH` + `3` `GRAPH_ONLY` candidates, compiling `12` `BOTH` and **`0` `GRAPH_ONLY`** predicates (`13/15` compiled in `M3` vs `10/15` in `M2_A` and `10/15` in `M2_B`).

---

## 1. How KG Records Enter the Pipeline & LLM Context
1. Seeded from flat CTI procedure/technique hits (`FLAT_PROCEDURE:relationship--*`), `RuntimeGraphLoader` / `GraphExpansionService` traverses 2-hop ATT&CK detection paths in `runtime_nodes.jsonl`:
   - `strategy:DETxxxx -[DETECTS]-> entity:attack_technique:Txxxx`
   - `strategy:DETxxxx -[HAS_ANALYTIC]-> analytic:ANxxxx`
2. `attribute_task02_predicates` tags candidates corroborated by both flat and graph references as `BOTH` (e.g., `relationship--*` + `analytic:AN*`) and graph-only candidates as `GRAPH_ONLY`.
3. Only `BOTH` / `FLAT` candidates inside `canonical_registry` (`registries/{case_id}__M3.json`) enter the LLM prompt via `alias_maps`; `0` `GRAPH_ONLY` candidates were selected into any compiled `M3` rule.

---

## 2. Paired Case A (Meaningful Decision Difference): `pub_03_otrf_esentutl_sam_copy`
- **Reference Counts:** `M2_A` = `12` flat refs; `M3` = `16` refs (`12` flat + `4` graph paths); `M2_B` (matched-reference control) = `16` refs.
- **Actual KG Traversal Paths in `M3`:**
  - `strategy:DET0586 -[DETECTS]-> entity:attack_technique:T1003.003` (seed: `FLAT_PROCEDURE:relationship--4faa4943-e54e-420d-a391-350ef629e766`) and `strategy:DET0586 -[HAS_ANALYTIC]-> analytic:AN1611`
  - `strategy:DET0365 -[DETECTS]-> entity:attack_technique:T1547.001` (seed: `FLAT_PROCEDURE:relationship--64f1da46-93a7-4e70-8702-801dbaf26206`) and `strategy:DET0365 -[HAS_ANALYTIC]-> analytic:AN1032`
- **Paired Decisions & Outcomes:**
  - **`M3` (`SUCCEEDED`):** Selected `(can_2a7e6f425f and can_55a1c466b8) or (can_55a1c466b8 and can_bb2acf2a42)` (`\esentutl.exe` with `/d` or `/y`).
  - **`M2_A` (`C0_REJECTED`):** Failed `C0` grounding (`c0_accepted = False`).
  - **`M2_B` (`BEHAVIORAL_VERIFICATION_REJECTED`):** Passed `C0`, but failed `task03j_e2_brgdg_v1` behavioral verification on `(beh_b073e5caed1a and beh_789468f33f25)`.
- **Causal Interpretation:** Even in `M3`, the compiled predicates (`can_55a1c466b8`, `can_2a7e6f425f`, `can_bb2acf2a42`) trace to `obs-pub03_gen_01` and flat STIX relationships (`relationship--4faa4943...`, `relationship--7e26e90e...`), **not** `GRAPH_ONLY` predicates. Thus `M3`'s advantage over `M2_A`/`M2_B` reflects fewer LLM contract/selection failures under the augmented context rather than graph-exclusive predicate discovery.

---

## 3. Paired Case B (KG Augmentation Did NOT Change Detection Logic): `pub_01_otrf_bitsadmin_download`
- **Reference Counts:** `M2_A` = `12` refs; `M3` = `15` refs (`3` graph paths); `M2_B` = `15` refs.
- **Actual KG Traversal Paths in `M3`:**
  - `strategy:DET0060 -[DETECTS]-> entity:attack_technique:T1105` (seed: `FLAT_PROCEDURE:relationship--957b3755-fc4c-4178-aee2-7b228a5e227d`) and `strategy:DET0060 -[HAS_ANALYTIC]-> analytic:AN0165`
  - `strategy:DET0455 -[DETECTS]-> entity:attack_technique:T1059.001` (seed: `FLAT_PROCEDURE:relationship--98e2f79a-e394-4d26-a82e-a15c235d28dd`) and `strategy:DET0455 -[HAS_ANALYTIC]-> analytic:AN1252`
- **Paired Decisions & Outcomes:** `M3`, `M2_A`, and `M2_B` all compiled the **exact same** rule (`can_b78fde6c5f and can_be75247d75`: `CommandLine|contains: transfer` AND `Image|endswith: \bitsadmin.exe`), with identical SIED replay (`0/0/1/0`). KG augmentation added provenance corroboration without altering Boolean detection logic.
