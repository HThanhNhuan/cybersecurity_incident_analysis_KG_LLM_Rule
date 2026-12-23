# FINAL07C — Residual Authorization Limitations

## 1. Classifier-Level Synthetic Boundary Findings (Verified in C1)
Independent direct execution of `adapt_application_to_e2_inputs()` and `ObservableExtractor -> adapt_application_to_e2_inputs()` confirmed:
- `NEG-01` (`"No schtasks.exe execution was observed."`): **0** authorized (`TARGET_NEGATED_IN_CLAUSE`).
- `NEG-02` (`"The analyst observed a filename in documentation: schtasks.exe."`): **0** authorized (`REFERENCE_OR_DOCUMENTATION_CONTEXT`).
- `BND-06` (`"schtasks.exe execution is not confirmed."`): **0** authorized (`MISSING_EVIDENCE_CONTEXT`).

However, the following **5** synthetic inputs were **incorrectly authorized** (`obs_count = 1`, `EXPLICIT_TARGET_EXECUTION_CONTEXT`) at both adapter-level and extractor-to-adapter:
1. `"The analyst detected schtasks.exe on disk."` (disk-presence mention containing `"detected"`)
2. `"Observed a file named schtasks.exe."` (file-naming mention containing `"Observed"`)
3. `"cmd.exe executed a scan for schtasks.exe."` (target `schtasks.exe` is the object of `"scan for"`, not the executing process)
4. `"Example: schtasks.exe was executed."` (`"Example:"` prefix not matched by `"for example"` / `"e.g."`)
5. `"The report denies that schtasks.exe was executed."` (negation via `"denies that"`)

None of these fixtures were submitted to live generation.

## 2. Pre-Populated `normalized_fields` & Alias-Branch Inspection (`e2_adapter.py`)
- Lines 362–375: `if not nf and ob_val:` skips `_classify_executable_name_observation()` whenever an incoming ST-1 observable already carries pre-populated `normalized_fields`.
- Lines 460–468: Other `_FIELD_ALIASES` branches (`command_line`, `parent_image`, `registry_key`, `target_object`, `destination_port`, etc.) map directly into `_AUTHORIZED_OBSERVED_FIELDS` without running `_classify_executable_name_observation()`.
- Note also: during full-pipeline `GenerationWorkflowService` execution on `PRE-01`, `stage7_diagnostics.adapter_diagnostics.st1_extracted_count` was `0` (so `PRE-01` abstained with `0` observations rather than `1` narrative observation).
