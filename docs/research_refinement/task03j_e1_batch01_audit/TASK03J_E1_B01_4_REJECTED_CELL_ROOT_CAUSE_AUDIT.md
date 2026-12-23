# Task 03J-E1 Batch 01: 4 Rejected Cells Root-Cause Audit (P43–P46)

## Summary
All 4 rejected cells in Batch 01 passed C0 grounding (`verify_task03g_c0`) and were rejected solely by `verify_task03j_e1_behavioral_completeness` in `backend/services/task03j_e1_brgdg.py` due to 4 reproducible verifier/tokenizer defects (P43–P46).

## 1. P43 — `pub_03_otrf_esentutl_sam_copy__M3`
- **Observed Violation:** `OBJECTIVE_OVERCLAIM:['/d', '/y']`
- **Ticket:** Observed `esentutl.exe` copying SAM hive from VSS shadow copy (`process_creation`).
- **Selected Predicates & DNF:** `C03` (`Image endswith \esentutl.exe`), `C01` (`CommandLine contains /d`), `C02` (`CommandLine contains /y`); DNF = `(C03 AND C01) OR (C03 AND C02)`.
- **Generated Objective:** `"Detect execution of esentutl.exe with /d or /y command-line arguments."` (`reduced_scope_explicit=True`).
- **Root Cause (`task03j_e1_brgdg.py:130-150` & `486-499`):** `audit_objective_predicate_consistency_v3` treats the entire `detection_objective` as a single global conjunction when `structured_claims=None`. Because `/d` appears only in branch 0 (`1/2`) and `/y` appears only in branch 1 (`1/2`), it classifies both as `PARTIAL_BRANCH_COVERAGE_ONLY` even though the objective explicitly states `"/d or /y"`. **False rejection caused by missing disjunctive objective parsing.**

## 2. P44 — `pub_06_otrf_registry_run_key__M3`
- **Observed Violation:** `MISSING_MODEL_GLOBAL_REQUIREMENT:REQ_02`
- **Ticket:** `powershell.exe` setting `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater` (`registry_event`).
- **Selected Predicates & DNF:** `C01` (`Image endswith \powershell.exe`), `C02` (`TargetObject contains \CurrentVersion\Run`).
- **Model Declaration:** `REQ_02` (`TARGET`, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater`, `GLOBAL_REQUIRED`), `reduced_scope_explicit=True`, `abstention_or_partial_scope_reason="Rule covers parent Run key but not specific leaf Updater value, thus scope reduced."`
- **Root Cause (`task03j_e1_brgdg.py:421-438` & `552-558`):** Deterministic `REQ_02` passed via `parent_sels` + `reduced_scope_explicit=True` (`PARTIAL_REDUCED_SCOPE`). However, the model-requirement mapping check (`tok_ok = _token_boundary_in_text(...)`) does NOT recognize `_is_registry_parent_of`, leaving `model_mapped_allowed["REQ_02"]` empty and triggering `MISSING_MODEL_GLOBAL_REQUIREMENT:REQ_02`.

## 3. P45 — `pub_06_otrf_registry_run_key__M2_B`
- **Observed Violations:** `MODEL_REQUIREMENT_ID_COLLISION:REQ_02`, `UNRESOLVED_GENERATED_OBJECTIVE_NO_EXTRACTABLE_TOKENS`
- **Deterministic `REQ_02` span:** `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater`
- **Model `REQ_02` span:** `HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater` (double-escaped backslashes).
- **Root Cause (`task03j_e1_brgdg.py:377-382`):** Model `identified_requirements` shares the `REQ_01`/`REQ_02` namespace with `deterministic_requirement_hints` and compares `det_r.source_text_span.lower() != span.lower()` without normalizing escaped backslashes (`\\` -> `\`) or separating model namespace (`MREQ_*`).

## 4. P46 — `pub_06_otrf_registry_run_key__M2_B` & `syn_07_startup_folder_drop__M3`
- **Observed Violation:** `UNRESOLVED_GENERATED_OBJECTIVE_NO_EXTRACTABLE_TOKENS`
- **Generated Objectives:**
  - `pub_06__M2_B`: `"Detect PowerShell execution that writes to HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run (any value)."`
  - `syn_07__M3`: `"Detect file drop into Windows Startup folder by a process."`
- **Root Cause (`task03j_e1_brgdg.py:55-58` & `486-499`):** `_INDICATOR_TOKENS_V3_RE` only extracts CLI switches, `.exe`/script filenames, and `.tld` suffixes. It extracts zero tokens from registry paths (`HKLM\...\Run`), file-event target folders (`Startup folder` -> `TargetFilename contains \Start Menu\Programs\Startup\`), or generic process names (`PowerShell`), causing valid `registry_event` and `file_event` objectives to fail with `UNRESOLVED_GENERATED_OBJECTIVE_NO_EXTRACTABLE_TOKENS`.
