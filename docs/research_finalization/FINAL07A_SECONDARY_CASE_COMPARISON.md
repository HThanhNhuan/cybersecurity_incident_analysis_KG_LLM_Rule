# FINAL07A — Secondary Case Comparison (Checkpoint A4)

| Run ID | Ticket | Outcome | Immediate Stopping Mechanism | Root Cause / Mechanism |
|---|---|---|---|---|
| `2ba17182-411b-4fa6-864b-bc0123930691` | `E2-M3-SYN_07_STARTUP_FOLDER_DROP` | `ABSTAINED` (`INSUFFICIENT_EVIDENCE`) | `observed_records=[]`, `canonical_candidates=0` | Prose-only synthetic description (`"Inert synthetic scenario..."`) without structured telemetry or ST-1 observables → expected method boundary. |
| `073637e9-2101-4f85-9e0c-ca8957be994c` | `TKT-FINAL04C-SMOKE-001` | `ABSTAINED` (`NO_SUPPORTED_CANDIDATE_MAPPING`) | `REQ_02` (ACTION `-EncodedCommand`) unmapped (`1` candidate total) | Top-10 retrieved references lacked literal/semantic support for `-EncodedCommand`, so only `Image` candidate (`C01`) existed → evidence availability/ranking limitation. |
| `79dea520-7115-4e02-bf46-dd8107e354ed` | `TKT-FINAL04C-SMOKE-002` | `FAILED` (`BEHAVIORAL_VERIFICATION_REJECTED`) | `INVALID_MODEL_OBSERVATION_ID:REQ_02` | `gpt-oss:20b` emitted `OBS-TKT-TGT-...` instead of long 28-char `OBS-TKT-TKT-...`; P43–P46 correctly rejected ungrounded ID. (Fixed in `e2_adapter.py` via short `OBS-01` aliases.) |
| `4b388066-3ed8-4ed0-8f16-5f69cc3bb568` | `TKT-FINAL04C-SMOKE-003` | `COMPLETED` (`RULE_READY`, `dba23720...`) | Compiled (`TP=2, FP=2, TN=3, FN=0`, `P=0.50, R=1.00`) | Structurally valid & pySigma-compliant, but **behaviorally broad**: `CommandLine\|contains: -WindowStyle` omits `Hidden`, matching `Normal`/`Minimized` near-neighbors (EV-03, EV-04). |

- **Cross-Case Synthesis:** The failures do **not** share a single defect: prose-only benchmark projections (`79907452...`, `2ba17182...`) fail at observation handoff/telemetry availability; `Smoke-001` fails at retrieval support for `-EncodedCommand`; `Smoke-002` failed at long observation ID aliasing (already fixed); `Smoke-003` succeeded structurally but exposed predicate granularity (`-WindowStyle` vs `-WindowStyle Hidden`).
