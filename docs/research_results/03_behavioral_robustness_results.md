# Executable Detection Predicate Robustness Evaluation Results

> [!NOTE]
> **Methodological Provenance & Execution Notice:**  
> This evaluation is designated formally as an **Executable Detection Predicate Robustness Evaluation** (not "Compiled Sigma Rule Robustness"). The evaluation reconstructs executable predicates from the authoritative Detection Specification and evaluates them through a deterministic predicate and condition AST evaluator.  
> - **Compiled Sigma directly executed:** **NO** (evaluates reconstructed predicates, not raw compiled Sigma YAML).  
> - **ReplayEngine directly called:** **NO** (evaluator calls `evaluate_predicate` and `evaluate_condition_ast` directly).

---

## 1. Specification Provenance & Audited Scope

The evaluation targets the authoritative detection specification corresponding to **`TICKET-LLM-001`** (`case_01_powershell_encoded`):

| Property | Value | Provenance & Source |
|---|---:|---|
| **Specification ID** | `7483f79b-58bf-55aa-9326-b278000d43d9` | Authoritative ID in repository database |
| **Logical Rule ID** | `LR-WIN-PS-001` | Version 1 |
| **Rule Title** | `Suspicious Encoded PowerShell Execution` | Canonical procedure: Encoded PowerShell |
| **Log Source** | `category: process_creation`, `product: windows`, `service: sysmon` | Sysmon Event ID 1 |
| **Evaluated Predicates** | `sel_image`: `Image\|endswith: powershell.exe`<br>`sel_cmd`: `CommandLine\|contains: -enc` | Condition AST: `sel_image and sel_cmd` |
| **Execution Engine** | `Deterministic predicate and condition AST evaluator` | Invariant offline AST replay |
| **Live External LLM Calls** | **0 (Zero)** | Frozen deterministic evaluation |

---

## 2. Telemetry Variant Benchmark & Validation Status

A benchmark of **26 isolated telemetry test instances** was evaluated, spanning 16 positive behavior-preserving attack variants and 10 hard negative controls.

### Variant Taxonomy & Validation Status

| Group Identifier | Variant Count | Category Intent | Validity Status & Verification Method |
|---|---:|---|---|
| `syntax_variation` | 4 | Parameter shortening & delimiter variation (`-e`, `-ec`, `-EncodedCommand`, `/enc`) | `VAR-PS-SYN-01..03`: `DOCUMENTED_POWERSHELL_SPEC`<br>`VAR-PS-SYN-04` (`/enc`): `RUNTIME_VERIFIED` |
| `casing_formatting` | 4 | Case alteration & whitespace padding (`POWERSHELL.EXE -ENC`, multi-spacing) | `DOCUMENTED_POWERSHELL_SPEC` |
| `executable_path_variation` | 4 | Directory paths & alternate binaries (System32, SysWOW64, relative, `pwsh.exe`) | `DOCUMENTED_POWERSHELL_SPEC` |
| `ioc_payload_variation` | 4 | Base64 payload functional diversity (recon, download cradle, creds, persistence) | `DOCUMENTED_POWERSHELL_SPEC` |
| `hard_negative` | 10 | Administrative cmdlets, unencoded commands, keyword collisions (`certutil -encode`) | `BENIGN_CONTROL_FIXTURE` |

### Offline Runtime Verification of Forward-Slash Parameter (`/enc`)
Because Windows CLI utilities optionally support forward-slash delimiters, `VAR-PS-SYN-04` (`powershell.exe /enc <b64>`) was verified offline on the host Windows PowerShell 5.1 runtime:
- **Executed Command:** `powershell.exe -NoProfile /enc <Base64-UTF16LE-Write-Host>`
- **Observed Exit Code:** `0`
- **Captured Output:** `TEST_ENC_OK`
- **Result:** Confirmed that Windows PowerShell natively parses `/enc` as a valid parameter prefix for `-EncodedCommand`.

---

## 3. Core Robustness Results

| Metric | Primary Bounded Result (16 Positives) | Scientific Interpretation |
|---|---:|---|
| **Original Case Detected** | **YES** | Matches canonical procedure baseline event |
| **Total Evaluated Variants** | **26** | 16 attack variants + 10 hard negative controls |
| **Matched Positive Variants** | **12** | Correctly triggered multi-predicate detection |
| **Missed Positive Variants** | **4** | False Negatives resulting from literal/path overfitting |
| **Primary Variant Recall** | **75.0%** (12/16) | Resilience against tested behavior-preserving variations |
| **Hard Negative FPR** | **0.0%** (0/10) | Zero false alarms across benign and colliding controls |
| **Observed Robustness Gap** | **25.0%** | Generalization deficit under behavioral variation |

### Per-Group Variant Recall Breakdown

| Variant Group | Tested | Matched | Group Recall | Failure Modes Observed |
|---|---:|---:|---:|---|
| **`syntax_variation`** | 4 | 1 | **25.0%** | Bypassed by `-e`, `-ec`, and `/enc` (`OPTION_LITERAL_OVERFIT`) |
| **`casing_formatting`** | 4 | 4 | **100.0%** | Invariant to casing and whitespace padding |
| **`executable_path_variation`** | 4 | 3 | **75.0%** | Handled System32, SysWOW64, and relative paths; bypassed by `pwsh.exe` (`PATH_OVERFIT`) |
| **`ioc_payload_variation`** | 4 | 4 | **100.0%** | All 4 payload variants detected (predicate independent of payload) |

---

## 4. Sensitivity Analysis: Hyphen-Only Syntax Subset

To evaluate robustness if the benchmark is strictly restricted to documented hyphenated flags (excluding `/enc`):

| Metric | Primary Validated Fixture (16 Positives) | Hyphen-Only Syntax Subset (15 Positives) | Sensitivity Difference |
|---|---:|---:|---:|
| **Positive Denominator** | 16 | 15 | -1 variant (`VAR-PS-SYN-04`) |
| **Matched Positives** | 12 | 12 | 0 (`/enc` missed in both) |
| **Variant Recall** | **75.0%** (12/16) | **80.0%** (12/15) | +5.0% |
| **Syntax Variant Recall** | **25.0%** (1/4) | **33.3%** (1/3) | +8.3% |
| **Hard Negative FPR** | **0.0%** (0/10) | **0.0%** (0/10) | 0.0% |
| **Robustness Gap** | **25.0%** | **20.0%** | -5.0% |

---

## 5. Failure Taxonomy & Root Cause Analysis

### False Negatives (4 Total Misses)
- **`OPTION_LITERAL_OVERFIT` (3 occurrences):**
  - `VAR-PS-SYN-01` (`powershell.exe -e <b64>`): Failed because `CommandLine` check strictly expects `"-enc"`.
  - `VAR-PS-SYN-02` (`powershell.exe -ec <b64>`): Failed because `"-ec"` does not contain `"-enc"`.
  - `VAR-PS-SYN-04` (`powershell.exe /enc <b64>`): Failed because forward-slash delimiter avoids `-` match.
- **`PATH_OVERFIT` (1 occurrence):**
  - `VAR-PS-PTH-04` (`pwsh.exe -enc <b64>`): Failed because `Image\|endswith: powershell.exe` does not match PowerShell Core 7 binary `pwsh.exe`.

### False Positives (0 Total, 0.0% FPR)
- All 10 hard negatives produced `NO_MATCH` (True Negatives).
- Specifically, `certutil.exe -encode payload.bin payload.b64` was correctly rejected because the rule enforces dual-predicate scoping (`Image` must end with `powershell.exe`).

---

## 6. Comparative Baseline Analysis

The grounded detection specification was compared against a local minimal keyword matching baseline:

| Metric | SigmaGen Grounded Predicates (`LR-WIN-PS-001`) | Minimal Literal-Match Robustness Baseline |
|---|---:|---:|
| **Baseline ID** | `LR-WIN-PS-001` | `BASELINE_MINIMAL_LITERAL_MATCH` |
| **Baseline Name** | Multi-Predicate Grounded Detection | Minimal Literal-Match Robustness Baseline |
| **Provenance Note** | Reconstructed from authoritative Detection Specification | *A local bounded baseline used only for robustness comparison; not the historical benchmark Baseline A artifact.* |
| **Selection Logic** | `Image\|endswith: powershell.exe` AND `CommandLine\|contains: -enc` | Unscoped `"-enc" in CommandLine.lower()` |
| **Variant Recall** | 75.0% (12/16) | **81.2%** (13/16) |
| **Hard Negative FPR** | **0.0%** (0/10) | **10.0%** (1/10) |
| **Collision Susceptibility** | Rejects non-PowerShell tools | **False alarm on `certutil.exe -encode`** |

### Empirical Trade-off Finding
- The minimal literal baseline achieved nominally higher recall (81.2% vs 75.0%) solely because its unscoped matching accidentally caught `pwsh.exe -enc`.
- However, the minimal baseline suffered a **10.0% FPR**, falsely triggering on administrative `certutil.exe -encode`.
- **Key Finding:** *Multi-predicate process scoping reduces false positives on tested negative controls, but literal command-option and executable-name dependencies create evasion sensitivity.*

---

## 7. Methodological Findings & Precision Phrasing

1. **Gap Interpretation:**  
   > *The observed robustness gap quantifies missed behavior-preserving variants within the bounded evaluation fixture and does not estimate evasion probability in unconstrained adversarial environments.*  
   (Prohibits claims of a "conservative lower bound" on adversarial evasion).
2. **Payload Robustness Scope:**  
   > *All four tested payload variants were detected because the evaluated predicate does not depend on payload content beyond the encoded-command indicator.*  
   (Clarifies that invariance is a property of the bounded fixture, not universal payload robustness).
3. **Core Thesis Finding Preserved:**  
   > *Multi-predicate process scoping reduces false positives on tested negative controls, but literal command-option and executable-name dependencies create evasion sensitivity.*

---

## Source Artifacts

The robustness evaluation results and audits were verified directly from:

- [`outputs/behavioral_robustness/robustness_variants.json`](../../outputs/behavioral_robustness/robustness_variants.json)
- [`outputs/behavioral_robustness/robustness_results.csv`](../../outputs/behavioral_robustness/robustness_results.csv)
- [`outputs/behavioral_robustness/robustness_summary.json`](../../outputs/behavioral_robustness/robustness_summary.json)
- [`outputs/behavioral_robustness/robustness_summary.md`](../../outputs/behavioral_robustness/robustness_summary.md)
