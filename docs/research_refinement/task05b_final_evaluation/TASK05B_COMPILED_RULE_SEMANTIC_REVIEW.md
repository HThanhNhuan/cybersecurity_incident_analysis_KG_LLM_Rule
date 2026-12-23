# SIGMAGEN — TASK 05B COMPILED RULE SEMANTIC REVIEW

- **Experiment:** `task05_behavior_preserving_v1_2` (Task 05B Actual Generation Evaluation)
- **Frozen Manifest SHA-256:** `d5ce17b47a76a2ca13aec4d776876b14cc25c7505f9cd57506e88b54c3de65c5`
- **Run Directory:** [run_d5ce17b47a76](file:///c:/CT502H/thesis-cti/docs/research_refinement/task05b_final_evaluation/run_d5ce17b47a76)
- **Rubric Applied:** [TASK03H_SEMANTIC_REVIEW_RUBRIC.md](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_b_revision_preflight/TASK03H_SEMANTIC_REVIEW_RUBRIC.md) & FINAL-02 Source-Grounded Protocol
- **Researcher Acceptance Status:** `PENDING_RESEARCHER_REVIEW` (all semantic judgments provisional)
- **Additional LLM Inference Executed:** `0`

---

## 1. Summary of Compiled Rule Groups

Task 05B compiled **16 rule instances** (`8` positive tickets × `2` paired configurations `D-A_BP` and `D-G_BP`).
Across all **8** compiled tickets, `D-A_BP` and `D-G_BP` produced **100% identical normalized DNF Boolean detection logic** (`normalized_dnf`). The sole provenance difference occurred in `pub_01_otrf_bitsadmin_download`, where `D-A_BP` used `OBSERVED_SUPPORTED` (`obs_5e3db12caf`) and `D-G_BP` used `JOINTLY_SUPPORTED` (`beh_a209892bf2c2`) for the identical predicate `Image|endswith: \bitsadmin.exe`.

| Ticket | Normalized DNF (`D-A_BP` & `D-G_BP` Identical) | Provenance Diff (`D-A_BP` vs `D-G_BP`) | Provisional Alignment | Provisional Scope | Core Behavior Aligned? | SIED Replay (`TP/FP/TN/FN`) |
|---|---|---|---|---|---|---|
| `pub_01_otrf_bitsadmin_download` | `process_creation\|commandline\|contains\|transfer & process_creation\|image\|endswith\|\bitsadmin.exe` | `obs_5e3db12caf` vs `beh_a209892bf2c2` (same predicate) | `PARTIAL` | `OVERLY_BROAD` | Yes (core actor+action) | `0/0/1/0` |
| `pub_04_otrf_psh_httplistener` *(NEW)* | `dns_query\|image\|endswith\|\powershell.exe` | Identical (`obs_87998175f6`) | `PARTIAL` | `OVERLY_BROAD` | **No** (actor-only DNS) | `0/0/0/0` |
| `pub_05_splunk_schtasks` | `process_creation\|commandline\|contains\|/create & process_creation\|image\|endswith\|\schtasks.exe` | Identical (`beh_e95b9789e8d8 & beh_80247adceb52`) | `PARTIAL` | `OVERLY_BROAD` | Yes (core actor+action) | `1/0/2/0` (`B_FP=2/4`) |
| `pub_08_splunk_rundll32_temp_dll` | `process_creation\|commandline\|contains\|\local\ & process_creation\|commandline\|contains\|tmp12345.dll & process_creation\|image\|endswith\|\rundll32.exe` | Identical (`beh_1d383044926d & obs_f9391ef5e5 & obs_ebfb5b3661`) | `PARTIAL` | `OVERLY_NARROW` | Yes (with incidental DLL name) | `1/0/0/0` |
| `syn_01_certutil_decode` | `process_creation\|commandline\|contains\|-decode & process_creation\|image\|endswith\|\certutil.exe` | Identical (`beh_5046bd4240ed & beh_2c33360de8ac` x2) | `FULL` | `APPROPRIATE` | Yes (Full) | `3/0/2/0` (`B_FP=1/4`) |
| `syn_03_regsvr32_squiblydoo` | `process_creation\|commandline\|contains\|scrobj.dll & process_creation\|image\|endswith\|\regsvr32.exe` | Identical (`beh_07cb0151b55d & obs_f715a89528` x2) | `PARTIAL` | `OVERLY_BROAD` | Yes (**improved**: `scrobj.dll`) | `2/0/2/0` |
| `syn_04_lsass_procdump` | `(process_creation\|commandline\|contains\|lsass.exe & process_creation\|image\|endswith\|\procdump.exe) OR (process_creation\|commandline\|contains\|lsass.exe & process_creation\|image\|endswith\|\procdump64.exe)` | Identical (`beh_90960b57caf2 & obs_8cb1c5968a` OR `beh_90960b57caf2 & obs_cc08caed55`) | `PARTIAL` | `APPROPRIATE` | Yes (**improved**: OR branch) | `1/0/2/1` |
| `syn_06_dns_dga_beacon` *(NEW)* | `dns_query\|image\|endswith\|\cmd.exe OR dns_query\|image\|endswith\|\powershell.exe` | Identical (`obs_d3a0224f46 or obs_124182cf88`) | `PARTIAL` | `OVERLY_BROAD` | **No** (actor-only DNS) | `1/0/2/1` (`B_FP=0/2`) |

---

## 2. Detailed Group-by-Group Semantic & Boolean Integrity Review

### Group G01: `pub_01_otrf_bitsadmin_download` (`D-A_BP`, `D-G_BP`)
- **Core Behavioral Intent & Essential Observable Conditions:** Detect `bitsadmin.exe` executing `/transfer` to download a remote file/script into a local/Temp path.
- **Extracted Claims & Selected Predicates:** `CLM_01` (`bitsadmin.exe` -> `Image|endswith: \bitsadmin.exe`), `CLM_02` (`transfer` -> `CommandLine|contains: transfer`).
- **Final Spec & Sigma YAML:** `logsource: process_creation / windows`, `condition: obs_5e3db12caf and obs_aaa5d0d25c` (`D-A_BP`) / `beh_a209892bf2c2 and obs_aaa5d0d25c` (`D-G_BP`).
- **Missing Behavioral Qualifiers:** Lacks remote URL/HTTP or destination Temp path qualifiers.
- **Observation & Boolean Integrity:** Single branch (`obs-pub01_gen_01`) supports both predicates; YAML matches spec DNF identically.
- **Provisional Classification:** `PARTIAL` / `OVERLY_BROAD` (Core behavioral alignment: **Yes**; identical to E2).

### Group G02 (NEW): `pub_04_otrf_psh_httplistener` (`D-A_BP`, `D-G_BP`)
- **Core Behavioral Intent & Essential Observable Conditions:** Detect PowerShell starting an HTTP listener / network binding (`System.Net.HttpListener`) or C2-related DNS/network activity.
- **Extracted Claims & Selected Predicates:** Only `CLM_01` (`powershell.exe` -> `obs_87998175f6`: `Image|endswith: \powershell.exe` under `dns_query`).
- **Final Spec & Sigma YAML:** `logsource: dns_query / windows`, `condition: obs_87998175f6`.
- **Missing Behavioral Qualifiers:** Completely omits `QueryName`, domain/port, or HTTP listener behavior.
- **Observation & Boolean Integrity:** Supported by `obs-pub04_gen_01`, YAML matches spec, **but `C0-V4.1` only blocks `IMAGE_ONLY_BRANCH` on `process_creation`, allowing an actor-only `dns_query` rule**.
- **Provisional Classification:** `PARTIAL` / `OVERLY_BROAD` (Core behavioral alignment: **No**).

### Group G03: `pub_05_splunk_schtasks` (`D-A_BP`, `D-G_BP`)
- **Core Behavioral Intent & Essential Observable Conditions:** Detect `schtasks.exe` creating a scheduled task (`/create`) for persistence.
- **Extracted Claims & Selected Predicates:** `schtasks.exe` (`Image|endswith: \schtasks.exe`) and `/create` (`CommandLine|contains: /create`).
- **Final Spec & Sigma YAML:** `logsource: process_creation / windows`, `condition: beh_e95b9789e8d8 and beh_80247adceb52`.
- **Missing Behavioral Qualifiers:** Lacks suspicious payload/target path/user context qualifiers (causing `2/4` benign robustness FPs on legitimate `schtasks /create` events).
- **Observation & Boolean Integrity:** Single observation branch supports both predicates; YAML matches spec DNF.
- **Provisional Classification:** `PARTIAL` / `OVERLY_BROAD` (Core behavioral alignment: **Yes**; identical to E2).

### Group G04: `pub_08_splunk_rundll32_temp_dll` (`D-A_BP`, `D-G_BP`)
- **Core Behavioral Intent & Essential Observable Conditions:** Detect `rundll32.exe` executing a DLL from a user Temp/AppData Local directory.
- **Extracted Claims & Selected Predicates:** `rundll32.exe` (`Image|endswith: \rundll32.exe`), `\Local\` (`CommandLine|contains: \Local\`), and `tmp12345.dll` (`CommandLine|contains: tmp12345.dll`).
- **Final Spec & Sigma YAML:** `logsource: process_creation / windows`, `condition: beh_1d383044926d and obs_f9391ef5e5 and obs_ebfb5b3661`.
- **Unsupported or Overly Restrictive Conditions:** Includes case-specific incidental filename `tmp12345.dll` (unlike E2's `.dll`). While it recovers `\Local\` (absent in E2), `tmp12345.dll` makes the rule brittle against unseen DLL names.
- **Observation & Boolean Integrity:** Single observation branch supports all 3 predicates; YAML matches spec DNF.
- **Provisional Classification:** `PARTIAL` / `OVERLY_NARROW` (Core behavioral alignment: **Yes**, with incidental filename constraint).

### Group G05: `syn_01_certutil_decode` (`D-A_BP`, `D-G_BP`)
- **Core Behavioral Intent & Essential Observable Conditions:** Detect `certutil.exe` decoding Base64 payloads (`-decode`).
- **Extracted Claims & Selected Predicates:** `certutil.exe` (`Image|endswith: \certutil.exe`) and `-decode` (`CommandLine|contains: -decode`).
- **Final Spec & Sigma YAML:** `logsource: process_creation / windows`, `condition: (beh_5046bd4240ed and beh_2c33360de8ac) or (beh_5046bd4240ed and beh_2c33360de8ac)` (2 identical witness branches from 2 observations; normalized DNF is single conjunction).
- **Observation & Boolean Integrity:** Both observations support both predicates; YAML matches spec DNF; `TP=3, FP=0, TN=2, FN=0`.
- **Provisional Classification:** `FULL` / `APPROPRIATE` (Core behavioral alignment: **Yes**; Full semantic completeness: **Yes**; identical to E2).

### Group G06: `syn_03_regsvr32_squiblydoo` (`D-A_BP`, `D-G_BP`)
- **Core Behavioral Intent & Essential Observable Conditions:** Detect `regsvr32.exe` proxy execution via `scrobj.dll` (Squiblydoo).
- **Extracted Claims & Selected Predicates:** `regsvr32.exe` (`Image|endswith: \regsvr32.exe`) and `scrobj.dll` (`CommandLine|contains: scrobj.dll`).
- **Final Spec & Sigma YAML:** `logsource: process_creation / windows`, `condition: (beh_07cb0151b55d and obs_f715a89528) or (beh_07cb0151b55d and obs_f715a89528)`.
- **Comparison to E2:** **Genuine behavioral improvement** over E2 (`CommandLine|contains: .dll` -> `CommandLine|contains: scrobj.dll`), eliminating generic `.dll` over-breadth while preserving `TP=2, FP=0, TN=2, FN=0`. Still omits optional `/i:` / `/u` / `/s` / URL qualifiers.
- **Provisional Classification:** `PARTIAL` / `OVERLY_BROAD` (Core behavioral alignment: **Yes**).

### Group G07: `syn_04_lsass_procdump` (`D-A_BP`, `D-G_BP`)
- **Core Behavioral Intent & Essential Observable Conditions:** Detect `procdump.exe` or `procdump64.exe` dumping `lsass.exe` memory.
- **Extracted Claims & Selected Predicates:** `lsass.exe` (`CommandLine|contains: lsass.exe`) paired with `procdump.exe` (`obs_8cb1c5968a`) OR `procdump64.exe` (`obs_cc08caed55`).
- **Final Spec & Sigma YAML:** `condition: (beh_90960b57caf2 and obs_8cb1c5968a) or (beh_90960b57caf2 and obs_cc08caed55)`.
- **Comparison to E2:** **Genuine behavioral improvement** over E2 (`procdump.exe` only -> multi-observation OR branch covering both `procdump.exe` and `procdump64.exe`), without cross-observation mixing. Omits `-ma` dump flag (`FN=1` in SIED replay on unseen variant).
- **Provisional Classification:** `PARTIAL` / `APPROPRIATE` (Core behavioral alignment: **Yes**).

### Group G08 (NEW): `syn_06_dns_dga_beacon` (`D-A_BP`, `D-G_BP`)
- **Core Behavioral Intent & Essential Observable Conditions:** Detect suspicious external C2 / DGA DNS queries from scripting/shell processes.
- **Extracted Claims & Selected Predicates:** Only `cmd.exe` (`obs_124182cf88`: `Image|endswith: \cmd.exe`) OR `powershell.exe` (`obs_d3a0224f46`: `Image|endswith: \powershell.exe`) under `dns_query`.
- **Final Spec & Sigma YAML:** `logsource: dns_query / windows`, `condition: obs_d3a0224f46 or obs_124182cf88`.
- **Missing Behavioral Qualifiers:** Completely omits `QueryName` / DGA / external domain indicators.
- **Observation & Boolean Integrity:** Multi-observation branches are observation-compatible, **but `C0-V4.1` does not prohibit `IMAGE_ONLY_BRANCH` on `dns_query`**.
- **Provisional Classification:** `PARTIAL` / `OVERLY_BROAD` (Core behavioral alignment: **No**).

---

## 3. Mandatory Investigation of Newly Compiled Tickets (`PUB04` and `SYN06`)

Both `pub_04_otrf_psh_httplistener` and `syn_06_dns_dga_beacon` abstained in frozen E2 (`D-A`, `D-G`, `M2_A`, `M3`). In Task 05B, both compiled **only** because:
1. `OBSERVED_SUPPORTED` candidate admission admitted `Image|endswith: \powershell.exe` (and `\cmd.exe`) under `dns_query` without requiring reference corroboration, AND
2. `C0-V4.1`'s `IMAGE_ONLY_BRANCH` check only enforces non-Image action predicates on `process_creation`, not on `dns_query`.

**Assessment:**
- **`PUB04` (`dns_query` + `\powershell.exe`):** Represents a **narrow observation-specific actor-only match**, NOT genuine recovery of HTTP-listener/C2 behavior. Any benign `powershell.exe` DNS lookup triggers it. In SIED replay, `PUB04` had `0` determinate events evaluated (`0 TP / 0 FP / 0 TN / 0 FN`).
- **`SYN06` (`dns_query` + `\cmd.exe OR \powershell.exe`):** Represents a **narrow observation-specific actor-only match** (with `1 TP` on exact repeat `SYN06_EVAL_01`, `1 FN` on unseen variant `SYN06_EVAL_02`, `2 TN`), NOT genuine recovery of DGA/external C2 DNS behavior. Any benign `cmd.exe` or `powershell.exe` DNS lookup triggers it.
- **Original Single-Event Feasibility Assessment:** **Remains valid.** Neither ticket has an observable `QueryName` / domain / port predicate in the single-event `dns_query` observation sufficient to distinguish malicious C2/DGA DNS queries from normal PowerShell/CMD DNS resolution. Compiling actor-only `dns_query` rules creates false-positive risk rather than faithful behavioral recovery.
