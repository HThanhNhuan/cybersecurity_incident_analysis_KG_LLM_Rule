# FINAL-02 Semantic Ambiguity Reconciliation (G05, G07, G08, G10, G11, G13, G15)

All proposed classifications remain **`PENDING_RESEARCHER_REVIEW`**.

## 1. Group-by-Group Ambiguity Resolution

- **`G05` (`pub_03_otrf_esentutl_sam_copy`, `M3`):**
  - *Distinction:* In `obs-pub03_gen_01` (`esentutl.exe /y /vss C:\windows/system32/config/SAM /d C:\ProgramData\SAM`), `/y` and `/d` **co-occur in a single command** rather than representing two independent behavioral incidents. `M3`'s `(/d OR /y)` disjunction is a valid flag-level alternative expansion grounded in `obs-pub03_gen_01`, yet still omits `/vss` and `SAM` target.
  - *Proposed Classification:* `PARTIAL` / `OVERLY_BROAD`.

- **`G07` (`pub_06_otrf_registry_run_key`, all 5 configs) & `G15` (`syn_07_startup_folder_drop`, `M2_A`/`M3`/`M2_B`):**
  - *Distinction:* Telemetry categories (`registry_event`, `file_event`) imply the persistence medium (registry write / file drop), **not** explicit verification of the full intended action/target.
  - In `G07`, `\currentversion\run` omits `HKLM` and `\Updater` (`PARTIAL` / `OVERLY_BROAD`).
  - In `G15`, `\Start Menu\Programs\Startup\` verifies the target folder, but omits `wscript.exe` from `obs-syn07_gen_01` (`PARTIAL` / `OVERLY_NARROW`).

- **`G08` (`pub_07_splunk_encoded_powershell`, all 5 configs):**
  - *Distinction:* Ticket explicitly specifies `"powershell.exe invoked with -Exec bypass -enc base64 command"`. The compiled rule (`\powershell.exe AND -enc AND -exec AND exec bypass`) aligns faithfully with the **observed ticket behavior** (`FULL` / `APPROPRIATE`), while acknowledging it does not generalize to `-EncodedCommand` flag variants.

- **`G10` (`syn_01_certutil_decode`, `D-A`/`D-G`/`M2_A`/`M3`):**
  - *Distinction:* The rule (`\certutil.exe AND -decode`) faithfully captures the **observable CLI decoding behavior** (`FULL` / `APPROPRIATE`). Malicious payload intent is not observable in process creation telemetry alone.

- **`G11` (`syn_02_mshta_remote_hta`, `D-A`/`D-G`/`M3`/`M2_B`) & `G13` (`syn_04_lsass_procdump`, `D-A`/`D-G`/`M2_A`/`M3`):**
  - *`G11` (`MIXED_SCOPE` warranted):* Omitting `http://`/`https://` broadens the rule to local `.hta` executions, while requiring `.hta` in `CommandLine` narrows out remote URLs without `.hta` suffixes -> **`PARTIAL` / `MIXED_SCOPE`**.
  - *`G13` (`OVERLY_NARROW`):* Requiring `\procdump.exe` + `lsass.exe` omits `procdump64.exe` from `obs-syn04_gen_02` without broadening beyond the ticket -> **`PARTIAL` / `OVERLY_NARROW`**.

## 2. Non-Compiled Outcome Semantics (Section 3 Correction)
In [FINAL02_RESEARCHER_DECISION_SHEET.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final02_semantic_review/FINAL02_RESEARCHER_DECISION_SHEET.csv), the `23` non-compiled cells are **not** classified as semantically `UNSUPPORTED` merely for lacking a compiled rule; they carry explicit status `NOT_EVALUATED_NO_RULE` (rejected / positive abstained) or `NOT_APPLICABLE_NEGATIVE_CONTROL` (`syn_08`), preserving all original terminal outcomes.
