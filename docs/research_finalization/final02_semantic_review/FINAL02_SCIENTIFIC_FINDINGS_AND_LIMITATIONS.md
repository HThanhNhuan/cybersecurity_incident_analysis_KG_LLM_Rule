# FINAL-02 Scientific Findings and Limitations

## 1. Key Semantic Findings Across 57 Compiled Rules (15 Groups)
1. **Structural Coverage != Full Semantic Correctness:** Across all 5 configurations, only **2–3 of 15 positive cases** (`G08` `pub_07`, `G10` `syn_01`, `G14` `syn_05`) achieve provisional `FULL` behavioral alignment and `APPROPRIATE` scope. The remaining compiled rules (`7–10` per configuration) are `PARTIAL`—most commonly `OVERLY_BROAD` due to omitted behavioral qualifiers:
   - `PUB01` (`G01`): omits remote URL and `Temp`/`.ps1` destination.
   - `PUB02` (`G02`, `G03`): omits `add`/`allow` and port `450`.
   - `PUB03` (`G04`, `G05`): omits `/vss` and `SAM` target.
   - `PUB05` (`G06`): `schtasks.exe /Create` cannot distinguish malicious persistence from benign scheduled task creation.
   - `PUB06` (`G07`): explicit parent-path `\currentversion\run` omits `HKLM` and `\Updater`.
   - `PUB08` (`G09`): omits `AppData\Local\Temp` directory context (`\rundll32.exe AND '.dll'`).
   - `SYN02` (`G11`): omits remote `http://`/`https://` URL (`\mshta.exe AND '.hta'`).
   - `SYN03` (`G12`): collapses `scrobj.dll` + `/i:http` squiblydoo proxy execution to generic `.dll`.
2. **Overly Narrow Variant & Observation Drops:**
   - `SYN04` (`G13`): omits `procdump64.exe` from `obs-syn04_gen_02`.
   - `SYN07` (`G15`, compiled in `M2_A`, `M3`, `M2_B`): omits `wscript.exe` (`obs-syn07_gen_01`), matching only `powershell.exe` drops into Startup.
3. **Correction to FINAL-01 `ADDITIONAL_SUPPORTED_COVERAGE` Claims ([FINAL02_PAIRED_LOGIC_RECONCILIATION.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final02_semantic_review/FINAL02_PAIRED_LOGIC_RECONCILIATION.csv)):**
   - `D-A vs M2_A` and `D-G vs M3` on `PUB02`: **Reclassified to `REDUNDANCY_AND_BROADENING`** — `G03`'s 3-branch disjunction collapses logically to `(netsh.exe AND 'firewall')`.
   - `D-G vs M3` on `PUB03`: **Reclassified to `ALTERNATIVE_BRANCH_EXPANSION`** (`/d OR /y`), grounded in `obs-pub03_gen_01`, though `SAM`/`/vss` target remains absent.
4. **Replay Cross-Check Agreement:** Broad rules (`SYN02`, `SYN03`, `PUB05`, `PUB06`) correlate with SIED/benign FPs (`PUB05`: `2/4` benign FP; `SYN02`: `1` FP; `SYN03`: `1` FP), while narrow rules (`SYN04`, `SYN07`) correlate with SIED FNs (`SYN04`: `1` FN; `SYN07`: `2` FNs).

## 2. Governance & Limitations
- All 57 compiled rule assessments and 80 cell outcomes remain **`PENDING_RESEARCHER_REVIEW`**.
- Deterministic extraction itself omitted multi-token context qualifiers (e.g., `\Temp\`, `http://`, `scrobj.dll`, `procdump64.exe`) that were present in authorized observations.
