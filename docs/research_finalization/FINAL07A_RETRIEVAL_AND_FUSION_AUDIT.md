# FINAL07A — Retrieval and Fusion Audit

- **Schtasks Live Run (`79907452-a8be-428e-96c4-888bf68c2159`):**
  - Stage 4 (`RETRIEVAL_COMPLETED`): `50` flat candidates retrieved (`source_dataset` across `CTI_REALM` / `MITRE_ATTACK`, top RRF `0.0318` for `T1053` / `T1053.003`).
  - Stage 5 (`KG_COMPLETED`): `20` candidate nodes, `68` traversed edges, `36` path explanations.
  - Stage 6 (`FUSION_COMPLETED`): `70` pooled candidates (`50` flat + `20` KG), `10` selected supporting evidence (`9 FLAT_ONLY`, `1 KG_ONLY`: `054a9891-5ee4-5598-8701-1a2e6cea224e`), `25` selected graph triples.
  - Adapted `retrieved_evidence.json`: preserved `9 FLAT` + `1 GRAPH_DISCOVERED` references.
- **Encoded PowerShell Smoke-001 (`073637e9-2101-4f85-9e0c-ca8957be994c`):**
  - Retrieved `10` references; `build_canonical_candidate_registry` produced only `1` canonical candidate (`Image endswith \powershell.exe`).
  - No retrieved reference in the top-10 selection contained literal/semantic support for `-EncodedCommand`, leaving `REQ_02` (ACTION) unsupported (`NO_SUPPORTED_CANDIDATE_MAPPING`).
- **Hidden PowerShell Run 003 (`4b388066-3ed8-4ed0-8f16-5f69cc3bb568`):**
  - Stage 6 selected `10 FLAT_ONLY` references (`0 KG_ONLY`), yielding `2` canonical candidates (`Image|endswith: \powershell.exe`, `CommandLine|contains: -WindowStyle`).
