# P59 — Core Behavioral Alignment Rubric Reconciliation

Resolves rubric distinctions without relaxing essential behavioral requirements or targeting a higher score (`M3` remains `6 / 15` `CORE_BEHAVIOR_ALIGNED`, `7 / 15` `PARTIALLY_CORE_ALIGNED`, `2 / 15` `NO_RULE_AVAILABLE`):

1. **`PUB01` (`bitsadmin.exe` + `transfer`):** Represents generalized observable LOLBin transfer (`T1197`) while omitting essential incident-specific remote URL (`https://`) and `Temp` destination context -> **`CORE_BEHAVIOR_ALIGNED`**, `PARTIAL` semantic completeness, `OVERLY_BROAD` scope.
2. **`PUB05` (`schtasks.exe` + `/create`):** Observable task creation action is faithfully captured (`CORE_BEHAVIOR_ALIGNED`); "malicious persistence intent" is unobservable in single-event process CLI alone (`PARTIAL` / `OVERLY_BROAD` against benign admin `/Create`).
3. **`PUB06` (`registry_event`: `\powershell.exe` + `\currentversion\run`):** Run-key persistence action is captured (`CORE_BEHAVIOR_ALIGNED`); `\Updater` is an incidental instance value name whose omission yields `OVERLY_BROAD` scope (`PARTIAL` completeness).
4. **`SYN04` (`\procdump.exe` + `lsass.exe`):** `procdump64.exe` (`obs-syn04_gen_02`) is a **required alternative actor branch** in the authorized observations, not an incidental detail. Omitting it yields **`PARTIALLY_CORE_ALIGNED`** (`OVERLY_NARROW`).
5. **`SYN07` (`file_event`: `\powershell.exe` + `\start menu\programs\startup\`):** `wscript.exe` (`obs-syn07_gen_01`) is a **required alternative actor branch**; omitting it yields **`PARTIALLY_CORE_ALIGNED`** (`OVERLY_NARROW`).
