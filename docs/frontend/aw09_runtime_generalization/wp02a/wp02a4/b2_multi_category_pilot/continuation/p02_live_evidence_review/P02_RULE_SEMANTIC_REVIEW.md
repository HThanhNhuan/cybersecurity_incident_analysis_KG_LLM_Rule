# AW09-WP02A.4-B2 — P02 Sigma Rule Semantic & Specificity Review

- **Rule ID:** `305e6d80-4240-4b45-b283-a660b7d41f76`
- **Exported YAML:** `P02_GENERATED_SIGMA_RULE.yml` (`525` bytes, SHA-256 `3b004114abcd1ffb1e00a5b16e6165a2f5690a015dc363bb800b23b7bd28a277`)

## 1. Observed Rule Structure

- **Logsource:** `category: network_connection`
- **Detection Selection (`sel_1`):** `DestinationIp|contains: '10.'`
- **Condition:** `sel_1`
- **`DestinationPort` Used:** No (`DestinationPort` is absent from `detection`)
- **ATT&CK Tags:** `attack.t1041` (`T1041` — Exfiltration Over C2 Channel) and `attack.t1665` (`T1665` — Hide Infrastructure)

## 2. Grounding & Specificity Assessment

- **Syntax Correctness (`PASS`):** `pysigma_valid = 1`, `schema_valid = 1`, `CONFORMANCE_VERIFIED`, `issues = []`.
- **Semantic-Validator Acceptance (`PASS`):**
  - `T1041` is grounded in `ae640bf8-b7c7-5bea-a070-1e327f35fcbc` (`FLAT_ONLY`, `SUPPORTS_CLAIM`).
  - `T1665` is grounded in `54523049-f59c-53bc-829d-ff655fa7dd4c` (`FLAT_ONLY`, `SUPPORTS_CLAIM`).
  - `DestinationIp` is in the `network_connection` schema and was accepted against `850021ee-995f-553b-ba1f-f9743381e122` (`DET0053`, `Detect Obfuscated C2 via Network Traffic Analysis`, `context: ""`).
- **Detection Specificity (`OVERBROAD / LOW SPECIFICITY`):**
  - `850021ee-995f-553b-ba1f-f9743381e122` contains no `'10.'` indicator, and `TICKET-DS-003` contained `0` extracted IP/port observables (`observables_count = 0`).
  - `DestinationIp|contains: '10.'` will match **ordinary private-network traffic** in `10.0.0.0/8` as well as any IP address containing the substring `'10.'` (e.g. `192.168.10.x`, `172.16.10.x`, `110.x.x.x`) without `DestinationPort`, protocol, or process constraints.
- **Empirical Detection Effectiveness (`NOT_EVALUATED`):** No telemetry replay or ground-truth evaluation run was executed; Precision, Recall, F1, and FPR are not inferred.
