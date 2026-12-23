# FINAL-03: Research Question Reconciliation (RQ1–RQ4)

- **Additional LLM Inference Executed:** `0`
- **Evidence Basis:** Frozen E2 (`80` cells, `285` SIED rows), FINAL-01, FINAL-02 (`57` compiled instances), and Task 05B (`32` cells, `114` SIED rows).

---

## RQ1 — Cybersecurity Incident Analysis
**Question:** How effectively does SigmaGen analyze cybersecurity incident descriptions into structured CTI and behavioral requirements?

- **Established Findings:**
  - Across `48` LLM cells (`M2_A`, `M3`, `M2_B` using `gpt-oss:20b`), `0` transport or JSON parse failures occurred (`37` unique responses, `2` reused).
  - However, **`5/39` live E2 LLM calls** failed requirement/contract alignment (`MISSING_MODEL_GLOBAL_REQUIREMENT`, `MODEL_REQUIREMENT_ID_COLLISION`, `UNGROUNDED_ALTERNATIVE_GROUP_ALIAS`, `INVALID_REQUIREMENT_COVERAGE_ALIASES`, `OBJECTIVE_OVERCLAIM`).
  - Independent `FINAL-02` information-loss attribution across `50` missing-qualifier × configuration pairs showed that **`35/50` omissions (`23/50` extraction + candidate construction, `12/50` deterministic extraction)** occurred *upstream* in deterministic requirement extraction and candidate construction rather than solely in LLM selection.
  - Task 05B confirmed that typed behavioral claim extraction (`extract_typed_behavioral_claims_v31`) remains the primary bottleneck: `10/14` rejections (`PUB02`, `PUB03`, `SYN02`, `SYN05`, `SYN07`) failed because only process `Image` claims were extracted, omitting action/command-line/target claims.
- **Boundary:** Extraction or parsing success must **not** be confused with detection rule generation coverage or semantic preservation. Results do not establish superiority of LLM extraction over deterministic extraction (`D-A`/`D-G`) on these `16` tickets.

---

## RQ2 — Knowledge Graph Contribution
**Question:** What is the measurable contribution of Knowledge Graph (KG) retrieval and graph-augmented candidates to detection rule generation?

- **Retrieval Quality & Provenance:** In E2 `M3`, KG retrieval surfaced `36` graph references and `11` `BOTH` + `3` `GRAPH_ONLY` candidates, compiling `12` `BOTH` + **`0` `GRAPH_ONLY`** predicates ([FINAL01_PREDICATE_LINEAGE_AUDIT.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_PREDICATE_LINEAGE_AUDIT.csv)).
- **Paired Flat vs. Graph-Augmented & Matched-Reference Controls:**
  - **E2 Deterministic (`D-G` vs `D-A`):** `12/12` compiled rules had **identical normalized DNF** and identical SIED/benign outcomes (`Cond. F1 = 84.62%`, `E2E Recall = 64.71%`).
  - **E2 LLM (`M3` vs `M2_A` and `M2_B`):** `M3` compiled `13/15` vs `10/15` for `M2_A` and `10/15` for `M2_B`. However, `M3` vs `M2_A` compilation differences (`pub_03`, `pub_08`, `syn_02`) stemmed from fewer LLM contract/verification errors rather than `GRAPH_ONLY` predicates (`0` `GRAPH_ONLY` compiled). Against matched-reference `M2_B`, `M3` compiled `3` more rules (`pub_03`, `syn_01`, `syn_04`) due to `M2_B` behavioral verification rejections, not graph-exclusive predicates.
  - **Task 05B (`D-G_BP` vs `D-A_BP`):** **100% identical normalized DNF** across all `8` compiled tickets (`0` KG benefit; only `pub_01` differed in provenance label `obs_5e3db12caf` vs `beh_a209892bf2c2` for `\bitsadmin.exe`).
- **Causal Conclusion:** Graph augmentation provided **evidence provenance corroboration** (`BOTH` / `JOINTLY_SUPPORTED`) and coincided with higher LLM compilation (`13/15` in `M3`), but **did not establish an independent, graph-exclusive (`GRAPH_ONLY`) causal detection improvement**.

---

## RQ3 — Detection Rule Generation
**Question:** Does SigmaGen generate valid, grounded, and semantically faithful Sigma detection rules with appropriate abstention?

- **Distinguishing Success Dimensions (E2 `M3` vs `D-A`/`D-G` vs `D-A_BP`/`D-G_BP`):**
  - **Valid Sigma (`pySigma`) & Grounding (`C0`):** `M3` achieved `13/15` (`86.67%`) valid compiled rules with `0` `C0`/behavioral rejections and `1/1` `VALID_ABSTENTION` on negative control `syn_08`. `57/57` compiled E2 rules passed `c0_accepted = True` and `generated_objective_consistency = CONSISTENT`.
  - **Structural Coverage (E2):** `10/15` in `M3` (`11/15` in `D-A`/`D-G`).
  - **Provisional Core Behavioral Alignment (`FINAL-02`):** `6/15` in `M3`, `6/15` in `D-A`/`D-G`, and `6/15` in `D-A_BP`/`D-G_BP` (pending researcher acceptance).
  - **Provisional Full Semantic Completeness (`FINAL-02`):** `3/15` in `M3` and `D-A`/`D-G`; `1/15` in `D-A_BP`/`D-G_BP` (pending researcher acceptance).
- **Why `13/15` Valid Generation ≠ `13/15` Semantically Correct Rules:** Syntactic validity (`pySigma`) and evidence grounding (`C0`) certify that selected predicates come from authorized evidence and compile cleanly. They do **not** verify that all essential ticket qualifiers were extracted upstream (e.g., `pub_08` `.dll` without `\Local\`, `syn_02` `.hta` without remote URL, `pub_04`/`syn_06` in BP-EGDG with actor-only `dns_query` predicates).

---

## RQ4 — Detection Effectiveness
**Question:** How effective are the generated rules in controlled replay across exact repeats, unseen variants, and benign robustness events?

- **Conditional vs. End-to-End Performance (Separate Reporting):**
  - **Primary E2 (`M3`):** Evaluated `36` determinate SIED events (`TP=11, FP=2, TN=19, FN=4`): Conditional Precision `84.62%`, Conditional Recall `73.33%`, Conditional F1 `78.57%`, Conditional FPR `9.52%`, **End-to-End Attack Recall `64.71%` (`11/17`)** (`5/7` exact repeat, `6/10` unseen variant), Benign Robustness FPR `37.50%` (`3/8`).
  - **Primary E2 (`D-A` / `D-G`):** Evaluated `32` determinate SIED events (`TP=11, FP=2, TN=17, FN=2`): Conditional F1 `84.62%`, **End-to-End Attack Recall `64.71%` (`11/17`)**, Benign Robustness FPR `37.50%` (`3/8`).
  - **Supplementary BP-EGDG (`D-A_BP` / `D-G_BP`):** Evaluated `22` determinate SIED events (`TP=9, FP=0, TN=11, FN=2`): Conditional Precision **`100.00%`**, Conditional Recall `81.82%`, Conditional F1 **`90.00%`**, Conditional FPR **`0.00%`**, but **End-to-End Attack Recall dropped to `52.94%` (`9/17`)** (`4/7` exact repeat, `5/10` unseen variant) due to `7/15` rejected positive tickets; Benign Robustness FPR `30.00%` (`3/10`).
- **Remaining Limitations:** High benign robustness FPR (`30.0%–37.5%` on evaluated benign events, notably `schtasks /create` and `certutil -decode`), exclusion of `UNKNOWN`/`SKIPPED`/`INDETERMINATE` events from conditional metrics, and development-exposed `16`-ticket scope preclude claiming held-out generalization or zero false-positive risk.
