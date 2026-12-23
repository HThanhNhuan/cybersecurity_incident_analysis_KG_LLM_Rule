# APP-4.4D D2.12 — Splunk Execution Parity

## Environment

- Splunk Enterprise: 10.6.1.1
- Build: b2ae2962645c
- Server: Pro-HTN-Future
- Index: `sigmagen_parity`
- Dataset: 45 synthetic controlled events
- Evidence: exported Splunk CSV results
- Status: DIAGNOSTIC_ONLY

## Overall results

- PARITY: 29
- MISMATCH: 1
- INDETERMINATE: 15
- ERROR: 0
- Comparable events: 30
- Observed parity: 96.6667%
- EventID-constrained observed parity: 100.0000%

## Per-case results

| Case | PARITY | MISMATCH | INDETERMINATE |
|---|---:|---:|---:|
| case_01_powershell_encoded | 9 | 1 | 5 |
| case_02_scheduled_task | 10 | 0 | 5 |
| case_03_c2_network_connection | 10 | 0 | 5 |

## Counterexamples

- `SGD212_012`: case_01_powershell_encoded, scenario=wrong_event_id, EventID=3, Python=MATCH, Splunk=NO_MATCH

## Interpretation

The PowerShell Sysmon pipeline adds EventID=1.
The specification replay does not enforce this restriction.
This produces a counterexample outside the constrained domain.
The constrained result is finite observed parity, not a proof
of universal equivalence or production readiness.

## Reproducibility

Dataset SHA256: `ec82618a0757b0fff88ed2b014f45930e7ae4fe12f658d74be3edaa9680442c7`

### Splunk CSV hashes

- `splunk_matches_case01.csv`: `e5a7ce55c605bcf1a1a7f37adaa8f230e47c310a665bcb9a3d137dfbe4630aac`
- `splunk_matches_case02.csv`: `72337a2045c29052b65a9a6cb57d39681928d35b1709829cc3e3c6b750412fef`
- `splunk_matches_case03.csv`: `f62ee71217a3906dd4bb6b89d918c5a7be1ec1fb967a088f351847015296d7ab`

### Generated SPL hashes

- `case_01_powershell_encoded`: `fa8476483952195549490154253c93945d50656529359cc28a24324d6adc14b9`
- `case_02_scheduled_task`: `33325c1fd581137fbc914747308c8b0224b6b570203d14d09a2ee2711e785687`
- `case_03_c2_network_connection`: `4e06788907ebaca55196680396498323913a2a39458845891a2e4bef2e6f5a13`

## Limitations

- Synthetic controlled events only
- NO_MATCH requires verified complete ingestion and finished searches
- CSV exports are evidence of MATCH sets, not full job metadata
- Missing-field events are excluded from binary parity denominator
- Domain constraint only addresses known PowerShell EventID restriction
- No universal semantic equivalence proof
- No production detection-effectiveness claim
