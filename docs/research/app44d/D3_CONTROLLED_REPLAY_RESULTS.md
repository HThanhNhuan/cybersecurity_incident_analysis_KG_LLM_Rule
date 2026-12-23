# APP-4.4D D3.5 ? Controlled Replay Results

## 1. Experiment information

- Experiment ID: `20261118T040153919179Z`
- Status: `DIAGNOSTIC_ONLY`
- Evaluation scope: `SPECIFICATION_LEVEL_CONTROLLED_REPLAY`
- Dataset: 15 controlled procedure-derived fixtures
- Labels: 7 ATTACK, 8 BENIGN
- Case profiles: Windows/Sysmon, declared experimental mapping
- APP-4.4D targeted test suite: 77 passed, 1 expected failure
- Original database SHA-256: `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`

## 2. Results

| Case | Events | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| PowerShell | 6 | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Scheduled Task | 5 | 2 | 1 | 2 | 0 | 0.6667 | 1.0000 | 0.8000 |
| C2 Network | 4 | 2 | 0 | 2 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **Micro total** | **15** | **7** | **1** | **7** | **0** | **0.8750** | **1.0000** | **0.9333** |

- False positive rate: 1/8 = 0.1250
- Accuracy: 14/15 = 0.9333
- Controlled evaluation coverage: 15/15 = 1.0000

## 3. False-positive cases

- `case_02_scheduled_task` / `bm_st_ben_03`: BENIGN classified as MATCH

These results identify event-level mismatches in the controlled
benchmark; the underlying semantic cause requires separate review.

## 4. Scope and limitations

1. This is controlled synthetic/fixture-based evaluation, not
   independent production telemetry.
2. Logsource compatibility uses declared case profiles and is not
   empirical verification of the event collection source.
3. Replay executes Detection Specification predicates, not Sigma
   YAML or converted SIEM queries directly.
4. Independent post-generation leakage clearance has not been established.
5. Fifteen events are too few to establish broad detection effectiveness.
6. The existing legacy Boolean evaluator has one documented XFAIL;
   APP-4.4D uses a separate tri-state execution path.
7. Zero observed false negatives does not establish a zero
   false-negative rate in deployment.

## 5. Artifact integrity

| Artifact | SHA-256 |
|---|---|
| `outputs/experiments/app44d_controlled/20261118T040153919179Z/case_01_powershell_encoded/metrics.json` | `6f0964bc6dda6ec788a3dd379d7d86deec39a2bcb3bdde1e3524f1efc9dfe7b4` |
| `outputs/experiments/app44d_controlled/20261118T040153919179Z/case_02_scheduled_task/metrics.json` | `8c019276995dfc0e99e71659e6ffaf49d23ccd01a0035798be6a99141704f14e` |
| `outputs/experiments/app44d_controlled/20261118T040153919179Z/case_03_c2_network_connection/metrics.json` | `f7af192dcb0a520ced09fd0df6e9c92179e2c725bbb04f5eadfea52c6c278b6d` |
| `outputs/experiments/app44d_controlled/20261118T040153919179Z/manifest.json` | `7d43c49c64332c23c1ac10f62d76eafcfac7d3cb8becc34d8ec2cf190ecb6d64` |
| `outputs/experiments/app44d_controlled/20261118T040153919179Z/summary.json` | `4de1a68f77e2fae6debe6e689c052fbc612d1b250a2304aae96fab5b58fbb70c` |
| `outputs/experiments/app44d_controlled/20261118T040153919179Z/case_01_powershell_encoded/per_event_trace.jsonl` | `9e4364071f44d0f5d31faf9300de9c48c52c2395633b80e49dc69d86c7d9989a` |
| `outputs/experiments/app44d_controlled/20261118T040153919179Z/case_02_scheduled_task/per_event_trace.jsonl` | `e81eb406e0fc273531639213f6e82eb3839c8bd62cf870e1ac2bbede61c0fa73` |
| `outputs/experiments/app44d_controlled/20261118T040153919179Z/case_03_c2_network_connection/per_event_trace.jsonl` | `300b383887e04e2f26a67ef73edc90a21536daabd288cdc7b6e4154c44f623a6` |

## 6. Next evaluation

APP-4.4D D2: verify Specification-to-Sigma compilation,
pySigma validation, backend conversion, and semantic consistency.
Do not interpret successful parsing or conversion as proof of
real SIEM execution.
