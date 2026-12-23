# WP03-A2 Reconciliation of Actual Offline A5.5 Artifacts

## 1. Re-Run Totals Under WP03-A1 Corrections (11 Dev/Pilot Cases)

| Metric | Historical A5.5 | WP03-A2 Re-Run |
|---|---:|---:|
| M2 selected / admitted / prompt included | 87 / 87 / 87 | 87 / 87 / 87 |
| M3 selected / admitted / prompt included | 88 / 88 / 88 | 88 / 88 / 88 |
| Graph discovery instances | 37 | 37 |
| Relational contribution instances | 11 (9 dual, 2 KG-only) | 11 (9 dual, 2 KG-only) |
| Zero-discovery parity cases (`DEV-AMBIG-01`, `DEV-GENERIC-01`, `DEV-NEG-01`, `DEV-HYP-01`, `DEV-BENIGN-01`, `DEV-INVALID-01`, `P02`) | 7 / 7 | 7 / 7 |

## 2. Priority KG-Only Evidence Audit (Actual Artifacts)

- **`DEV-NL-01` — `facf1181-42cf-5013-b93a-dc9d0e0d7845`:**
  - Originating seed: `entity:attack_technique:T1547.001`
  - Path relations: `SUBTECHNIQUE_OF -> EVIDENCE_REFERS_TO`
  - M2 context/prompt: `False`; M3 context/prompt: `True` (verified in `WP03_A_EXACT_PROMPT_INCLUSION_TRACE.json` and `artifacts/dev_prompts/DEV-NL-01_M3_prompt.json`).
- **`DEV-NONSTIX-01` — `55efacab-f33d-5aa9-8b41-f569e68f9b37`:**
  - Originating seed: `entity:tool:S0002`
  - Path relation: `EVIDENCE_REFERS_TO`
  - M2 context/prompt: `False`; M3 context/prompt: `True` (verified in `WP03_A_EXACT_PROMPT_INCLUSION_TRACE.json` and `artifacts/dev_prompts/DEV-NONSTIX-01_M3_prompt.json`).
