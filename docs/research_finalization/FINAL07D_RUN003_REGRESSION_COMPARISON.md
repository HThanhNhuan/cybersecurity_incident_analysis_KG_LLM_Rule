# FINAL07D — Run 003 vs POS-01 Regression Comparison

| Dimension | Historical Run 003 (`b16c392e-b54a-4709-ba1e-cdbce02d89d9`) | Isolated `POS-01` (`7b57d7ba-fcc2-480e-8cb8-9fa2c33ab302`) |
|---|---|---|
| **Rule / Sigma UUID** | `dba23720-...` / `1df7adf8-...` | `dcc394da-...` / `929ac244-...` |
| **Canonical Detection** | `Image|endswith: \powershell.exe` AND `CommandLine|contains: -WindowStyle` | `Image|endswith: \powershell.exe` AND `CommandLine|contains: -WindowStyle` |
| **Dataset & Telemetry** | `app_eval_smoke003_hidden_window_v1@1.0.0` (`telemetry_sha256: 0cb1d679...`) | `app_eval_smoke003_hidden_window_v1@1.0.0` (`telemetry_sha256: 0cb1d679...`) |
| **Event-Level Agreement** | `8/8` (`EV-01`..`EV-08`) | `8/8` (**100% identical** event classifications & engine statuses) |
| **Confusion Matrix (`n=7`)** | `TP=2, FP=2, TN=3, FN=0` | `TP=2, FP=2, TN=3, FN=0` |
| **Coverage** | `7/8` (`0.875`) | `7/8` (`0.875`) |
| **Precision / Recall / F1 / FPR** | `0.500000 / 1.000000 / 0.666667 / 0.400000` | `0.500000 / 1.000000 / 0.666667 / 0.400000` |

**Conclusion**: Full regression consistency is confirmed within this development-exposed synthetic fixture. This does not establish unseen generalization or scientific improvement.
