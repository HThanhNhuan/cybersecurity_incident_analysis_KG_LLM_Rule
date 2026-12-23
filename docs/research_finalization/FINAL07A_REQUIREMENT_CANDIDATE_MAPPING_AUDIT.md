# FINAL07A — Requirement & Candidate Mapping Audit

- **Schtasks Live (`79907452...`) vs Frozen E2 M3 (`pub_05_splunk_schtasks`):**
  - Frozen M3 (`requirements/pub_05_splunk_schtasks__M3.json`): `logsource_category="process_creation"`, `REQ_01` (`ACTOR`, `GLOBAL_REQUIRED`, `Image:endswith:\schtasks.exe`, `obs-pub05_gen_01`), `REQ_02` (`ACTION`, `GLOBAL_REQUIRED`, `CommandLine:contains:/create`, `obs-pub05_gen_01`), `8` canonical candidates (`Image` + `/create`, `/sc`, `/mo`, `/tn`, `/tr`, `/F`).
  - Live (`79907452...` `requirements.json`): `logsource_category="unknown"`, `REQ_01` (`TARGET`, `UNRESOLVED`, `observed_evidence_refs=[]`), `REQ_02` (`ACTION`, `UNRESOLVED`, `observed_evidence_refs=[]`), `0` canonical candidates (`canonical_candidates=[]`).
  - **Causal Link:** Because `observed_records` was `[]` (`e2_adapter.py` dropped `executable_name` and prose `/Create` had no `CommandLine` field), `build_gsel_v2_behavioral_bundle` could not ground any candidate predicates, producing `0` canonical candidates and causing `assess_task03j_e_feasibility` to abstain before LLM dispatch.
- **Smoke-001 (`073637e9...`):** `REQ_01` (`ACTOR`) had `PARTIALLY_SUPPORTED` lexical overlap (`C01` `Image`), `REQ_02` (`ACTION`) had `0` matching candidates (`NO_SUPPORTED_CANDIDATE_MAPPING`).
- **Run 003 (`4b388066...`):** Both requirements grounded; however, the candidate predicate generated for `-WindowStyle Hidden` was `CommandLine|contains: -WindowStyle` (without `Hidden`), causing 2 false positives on `-WindowStyle Normal` and `-WindowStyle Minimized` in downstream evaluation.
