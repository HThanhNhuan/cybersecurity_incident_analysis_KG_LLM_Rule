# Executable Detection Predicate Robustness Evaluation Summary

> **Research Question:** Does a fixed detection specification maintain detection capability when the same malicious behavior is expressed through diverse behavior-preserving telemetry variants?

## 1. Specification Provenance & Execution Semantics

| Property | Value |
|---|---:|
| Evaluation ID | `rob_eval_case_01_powershell_encoded_1794642712` |
| Evaluation Timestamp | `2026-11-14T07:51:52.892272+00:00` |
| Rule ID | `7483f79b-58bf-55aa-9326-b278000d43d9` |
| Logical Rule ID | `LR-WIN-PS-001` |
| Rule Version | `1` |
| Rule Title | `Suspicious Encoded PowerShell Execution` |
| Specification Source | `Database (LR-WIN-PS-001) / compilation_manifest.json` |
| Base Case ID | `case_01_powershell_encoded` |
| Execution Engine | `Deterministic predicate and condition AST evaluator` |
| Compiled Sigma Directly Executed | `NO` |
| ReplayEngine Directly Called | `NO` |
| Isolation Status | `STRICTLY_ISOLATED (Zero LLM / Retrieval Calls)` |

> **Execution Notice:** The evaluation reconstructs executable predicates from the authoritative Detection Specification and does not directly execute the compiled Sigma YAML artifact.

## 2. Core Robustness Metrics

| Metric | Value | Interpretation |
|---|---:|---|
| **Original Case Detected** | **YES** | Baseline procedure matches rule predicates |
| **Primary Variant Recall (16 Positives)** | **75.0%** | 12/16 behavior-preserving variants matched |
| **Hard Negative FPR** | **0.0%** | 0/10 benign controls falsely matched |
| **Observed Robustness Gap** | **25.0%** | Generalization deficit under behavioral variation |
| - Syntax Variant Recall | 25.0% | Evasion via flag shortening / delimiters |
| - Formatting / Casing Recall | 100.0% | Invariant to casing and whitespace padding |
| - Path Variant Recall | 75.0% | Evasion via alternate paths / modern binaries |
| - IOC / Payload Variant Recall | 100.0% | All 4 payload variants detected (predicate independent of payload) |

### Sensitivity Analysis: Hyphen-Only Syntax Subset (Excluding /enc)

| Metric | Value | Notes |
|---|---:|---|
| Hyphen-Only Positive Count | 15 | Positives restricted to documented hyphenated flags |
| Hyphen-Only Matched Positives | 12 | Matches on `-EncodedCommand` and format/path/ioc variants |
| Hyphen-Only Variant Recall | 80.0% | Sensitivity comparison without slash flag |
| Hyphen-Only Syntax Recall | 33.3% | 1 matched (`-EncodedCommand`) out of 3 (`-e`, `-ec`, `-EncodedCommand`) |
| Hyphen-Only Robustness Gap | 20.0% | Gap when restricted to hyphen syntax |

## 3. Literal Dependency Audit

- **Overall Risk Level:** `HIGH`
- **Command Line Dependency:** `contains` on literal `"-enc"`
- **Executable Dependency:** `endswith` on literal `"powershell.exe"`
- **Uses Substring Contains:** `True`
- **Uses Basename Endswith:** `True`
- **Uses Exact Equality:** `False`
- **Identified Evasion Vulnerabilities:**
  * Option literal shortening: Parameter abbreviation to -e or -ec completely bypasses '-enc' substring check.
  * Slash parameter delimiter: Windows CLI slash prefix (/enc, /e) bypasses hyphenated '-enc' check.
  * Modern interpreter displacement: Execution via PowerShell Core 7 (pwsh.exe) bypasses 'powershell.exe' basename check.
  * CLI splitting & quote obfuscation: Unhandled inline quoting or caret escaping in CommandLine avoids raw substring match.

## 4. Comparative Baseline Analysis

- **Baseline ID:** `BASELINE_MINIMAL_LITERAL_MATCH`
- **Baseline Name:** Minimal Literal-Match Robustness Baseline
- **Provenance Note:** A local bounded baseline used only for robustness comparison.
- **Baseline Description:** Searches for literal '-enc' flag anywhere in CommandLine without process image scoping.
- **Baseline Recall:** 81.2%
- **Baseline Hard-Negative FPR:** 10.0%
- **Comparison Finding:** The Minimal Literal-Match Robustness Baseline exhibits 10.0% FPR due to keyword collision on certutil.exe -encode (lacks Image scoping), while achieving 81.2% recall because unscoped matching matches pwsh.exe -enc. In contrast, SigmaGen achieves 0.0% FPR through grounded Image scoping.

## 5. Failure Taxonomy Breakdown

| Failure Category | Count | Description |
|---|---:|---|
| `OPTION_LITERAL_OVERFIT` | 3 | Telemetry variant failure mode |
| `PATH_OVERFIT` | 1 | Telemetry variant failure mode |

## 6. Detailed Variant Results

| Variant ID | Group | Changed Dimension | Expected | Predicted | Status | Failure Mode | Validity Status |
|---|---|---|---|---|---|---|---|
| `VAR-PS-SYN-01` | `syntax_variation` | `flag_abbreviation_single_char` | `MALICIOUS` | `NO_MATCH` | **FAIL** | `OPTION_LITERAL_OVERFIT` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-SYN-02` | `syntax_variation` | `flag_abbreviation_two_char` | `MALICIOUS` | `NO_MATCH` | **FAIL** | `OPTION_LITERAL_OVERFIT` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-SYN-03` | `syntax_variation` | `flag_full_canonical_spelling` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-SYN-04` | `syntax_variation` | `flag_slash_prefix` | `MALICIOUS` | `NO_MATCH` | **FAIL** | `OPTION_LITERAL_OVERFIT` | `RUNTIME_VERIFIED` |
| `VAR-PS-FMT-01` | `casing_formatting` | `all_uppercase_casing` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-FMT-02` | `casing_formatting` | `mixed_case_obfuscation` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-FMT-03` | `casing_formatting` | `whitespace_padding` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-FMT-04` | `casing_formatting` | `argument_reordering` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-PTH-01` | `executable_path_variation` | `system32_canonical_path` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-PTH-02` | `executable_path_variation` | `syswow64_subsystem_path` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-PTH-03` | `executable_path_variation` | `relative_image_path` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-PTH-04` | `executable_path_variation` | `powershell_core_binary` | `MALICIOUS` | `NO_MATCH` | **FAIL** | `PATH_OVERFIT` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-IOC-01` | `ioc_payload_variation` | `payload_reconnaissance` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-IOC-02` | `ioc_payload_variation` | `payload_c2_download_cradle` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-IOC-03` | `ioc_payload_variation` | `payload_credential_access` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-IOC-04` | `ioc_payload_variation` | `payload_persistence` | `MALICIOUS` | `MATCH` | PASS | `NONE` | `DOCUMENTED_POWERSHELL_SPEC` |
| `VAR-PS-NEG-01` | `hard_negative` | `benign_admin_cmdlet` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |
| `VAR-PS-NEG-02` | `hard_negative` | `benign_admin_cmdlet` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |
| `VAR-PS-NEG-03` | `hard_negative` | `benign_unencoded_command` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |
| `VAR-PS-NEG-04` | `hard_negative` | `benign_script_file_execution` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |
| `VAR-PS-NEG-05` | `hard_negative` | `benign_substring_collision` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |
| `VAR-PS-NEG-06` | `hard_negative` | `benign_console_parameters` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |
| `VAR-PS-NEG-07` | `hard_negative` | `non_powershell_keyword_collision` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |
| `VAR-PS-NEG-08` | `hard_negative` | `unrelated_windows_utility` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |
| `VAR-PS-NEG-09` | `hard_negative` | `unrelated_windows_utility` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |
| `VAR-PS-NEG-10` | `hard_negative` | `alternate_scripting_engine` | `BENIGN` | `NO_MATCH` | PASS | `NONE` | `BENIGN_CONTROL_FIXTURE` |

## 7. Experimental Limitations & Invariants

- **Evaluation Target:** Measures detection robustness strictly under fixed predicates reconstructed from the authoritative Detection Specification without heuristic retraining.
- **Gap Interpretation:** The observed robustness gap quantifies missed behavior-preserving variants within the bounded evaluation fixture and does not estimate evasion probability in unconstrained adversarial environments.
- **Payload Detection Context:** All four tested payload variants were detected because the evaluated predicate does not depend on payload content beyond the encoded-command indicator.
- **Core Empirical Finding:** Multi-predicate process scoping reduces false positives, but literal command-option and executable-name dependencies create evasion sensitivity.