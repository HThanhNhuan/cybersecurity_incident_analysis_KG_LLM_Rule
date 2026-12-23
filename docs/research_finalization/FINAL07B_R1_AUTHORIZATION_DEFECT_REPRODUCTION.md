# FINAL07B-R1 — Authorization Defect Reproduction

## 1. Pre-Fix Reproduction (Adapter-Level Synthetic Fixtures)
Executed `adapt_application_to_e2_inputs()` against the pre-R1 adapter with `type="executable_name"`, `raw_value="schtasks.exe"`, `role="INDICATOR"`, `tags=["strict_file_extension"]`:

| Fixture | Input Text | Pre-Fix Obs Count | Pre-Fix Result | Post-R1 Result | Post-R1 Reason |
|---|---|---|---|---|---|
| `DEFECT_1` | `"No schtasks.exe execution was observed."` | 1 (`Image: schtasks.exe`) | `windows / process_creation` | **0** (`unknown / unknown`) | `TARGET_NEGATED_IN_CLAUSE` |
| `DEFECT_2` | `"The analyst detected a reference to schtasks.exe in a report."` | 1 (`Image: schtasks.exe`) | `windows / process_creation` | **0** (`unknown / unknown`) | `REFERENCE_OR_DOCUMENTATION_CONTEXT` |
| `DEFECT_3` | `"cmd.exe was executed, but schtasks.exe was not."` | 1 (`Image: schtasks.exe`) | `windows / process_creation` | **0** (`unknown / unknown`) | `TARGET_NEGATED_IN_CLAUSE` |
| `DEFECT_4` | `"No evidence that schtasks.exe was executed."` | 1 (`Image: schtasks.exe`) | `windows / process_creation` | **0** (`unknown / unknown`) | `MISSING_EVIDENCE_CONTEXT` |
| `DEFECT_5` | `"The analyst observed a filename in documentation: schtasks.exe."` | 1 (`Image: schtasks.exe`) | `windows / process_creation` | **0** (`unknown / unknown`) | `REFERENCE_OR_DOCUMENTATION_CONTEXT` |
| `CTRL_1` | `"Observed cmd.exe. schtasks.exe is a reference."` | 0 | `unknown / unknown` | **0** (`unknown / unknown`) | `REFERENCE_OR_DOCUMENTATION_CONTEXT` |
| `CTRL_2` | `"Observed schtasks.exe /Create configuring scheduled task persistence."` | 1 (`Image: schtasks.exe`) | `windows / process_creation` | **1** (`AUTHORIZED`) | `EXPLICIT_TARGET_EXECUTION_CONTEXT` |

## 2. ST-1 `ObservableExtractor` Inspection
Running `ObservableExtractor().extract_from_text()` on the seven inputs showed:
- `DEFECT_1`, `DEFECT_3` (`schtasks.exe`), and `DEFECT_4` received `negated_observation` from `_has_local_negation()`.
- `DEFECT_2`, `DEFECT_5`, `CTRL_1`, and `CTRL_2` did **not** receive `negated_observation`.
- Therefore, relying exclusively on `negated_observation` leaves adapter-level callers and reference/documentation inputs (`DEFECT_2`, `DEFECT_5`) exposed.
