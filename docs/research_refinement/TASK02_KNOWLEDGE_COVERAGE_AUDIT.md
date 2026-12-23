# SIGMAGEN — Task 02: Knowledge Coverage & KG Contribution Audit

**Scope:** Read-only root-cause investigation of `PUB05`, `SYN01`, and `SYN06` across `GATE2_FULL_LINEAGE.json` and frozen Gate 3 V3 / Gate 4 artifacts. Zero new LLM inference, zero source modifications.

---

## B1. `SYN06` (`syn_06_dns_dga_beacon`) Candidate Coverage Bottleneck

Tracing `ST-1 → ST-2 → Hybrid Retrieval → KG Expansion → Fusion → GSEL V2`:
1. **ST-1 V2 (Valid):** Extracted 2 `dns_query` observations (`Image = ...\powershell.exe` and `...\cmd.exe`, both with `QueryName = "c2-beacon-test.example.invalid"`).
2. **ST-2 V2 (Noisy Lexical Seeding):** Resolved `cmd.exe → tool:S0106`, and matched `powershell.exe` lexically in `runtime_nodes.jsonl` to **5 unrelated techniques** (`T1482`, `T1217`, `T1137.003`, `T1036.001`, `T1114.002`) — none of which are DNS/DGA C2 (`T1071.004` / `T1568.002`).
3. **Hybrid Retrieval:** Flat BM25+Dense+RRF retrieved `analytic:AN1124` (*"Detects clients issuing DNS queries with high volume, long subdomain..."*) at Rank 7 alongside 7 `attack_procedure` records (`LazyScripter`, `Pisloader`, `QUADAGENT`, `APT18`, `NanHaiShu`, `Operation Spalax`).
4. **KG Expansion (Irrelevant):** Seeded by `powershell.exe`'s unrelated ST-2 V2 techniques, M3 expanded 4 off-topic strategies (`DET0031 Invalid Code Signature`, `DET0007 Domain Trust Discovery`, `DET0124 Standard Encoding`, `DET0013 Browser Artifact Access`).
5. **GSEL V2 (`0` Admissible Candidates):**
   - `Image`: Rejected (`NO_REFERENCE_SUPPORT_FOR_IMAGE_SUFFIX`) because neither `powershell.exe` nor `cmd.exe` appeared in the retrieved DNS C2 reference texts.
   - `QueryName`: `_extract_reference_tokens` only extracts CLI flags (`/...`, `-...`), script/DLL suffixes, and registry Run keys — causing hyphenated English words (`-based` in `AN1124`, `-chain` in `DET0124`) to be extracted and rejected (`NOT_ENTAILED_BY_OBSERVED_EVENT`). More fundamentally, literal `QueryName|contains` cannot generalize high-entropy DGA domains without structural/behavioral DNS operators (subdomain length/entropy/volume) that `GSEL V2` does not support.

---

## B2. Graph Relevance & Attribution (`PUB05`, `SYN01`, `SYN06`)

| Case | M3 KG-Discovered Records (`GRAPH_DISCOVERED`) | Retrieval Trigger | New Actionable Predicate Knowledge? | LLM Citation | Predicate Contribution |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **PUB05** | `strategy:DET0441` (`DETECTS → T1053.005`) | `attack_procedure.target_technique_id` | **No** — strategy node text is title-only (`"Detection of Suspicious Scheduled Task..."`); no CLI flags or analytic body. | `G01` (contextual) | `0` |
| **SYN01** | `DET0382`, `DET0298`, `DET0240`, `DET0275` | `ST-2 V2` (`T1649`) + `attack_procedure` (`T1055.012`, `T1560.001`) | **No** — `2/4` (`DET0382` Process Hollowing, `DET0298` Archiving) are noisy neighbors; `DET0275` is title-only while flat `attack_procedure` already had `certutil.exe -decode`. | `G04` (`DET0275`, contextual) | `0` |
| **SYN06** | `DET0031`, `DET0007`, `DET0124`, `DET0013` | `ST-2 V2` lexical `powershell.exe` matches | **No** — `4/4` off-topic for `dns_query` DGA. | `None` (`abstain=True`) | `0` |

---

## B3. Retrieval-Budget Confounding (`M2` vs `M3`)

- **Observed Confounding:** `M2` allocated `top_k = 12` flat records, whereas `M3` allocated `top_k = 8` flat + `max_kg_expand = 4` KG records (`PUB05` M2 had `46` candidates vs M3 `33`; `SYN01` M2 had `6` vs M3 `4`). Truncating M3's flat retrieval from `12` to `8` confounds KG expansion with loss of flat ranks `9`–`12`.
- **Fair Paired Protocol:** Keep flat retrieval **identical** (`top_k = 10` flat for both M2 and M3) and let M3 append up to `4` deduplicated KG-discovered records (tracking equal-flat-base M2=`10` vs M3=`10+k_kg`, plus an equal-total-cap sensitivity check).
