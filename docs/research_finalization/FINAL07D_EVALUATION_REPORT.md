# FINAL07D — Application Regression Evaluation Report (`POS-01`)

## 1. Evaluation Identity
- **Evaluation ID**: `7b57d7ba-fcc2-480e-8cb8-9fa2c33ab302`
- **Database**: `data/app_final07c_verify.db`
- **Target Rule**: `dcc394da-e58f-4715-be4b-e5af6ab46fc5` (`LR-TKT-FINAL07C-POS-01`, Sigma UUID `929ac244-1ab4-5623-b9b2-ec87935c1416`, `SHA-256 = ef706c7a6904ffac5fac668e440510b89a839355a1a496eca3f56637277db2b8`)
- **Dataset**: `app_eval_smoke003_hidden_window_v1@1.0.0` (`CLEAN`, `8` synthetic events)
- **Execution Status**: `EVALUATED` (`artifact_sha256 = d939151fe3551e15d2f56a80d68cab6ff3e819e48681a1e2096d7ed1c1cc4f88`)

## 2. Event Accounting & Confusion Matrix
- **Total Fixture Events**: `8`
- **Determinate Eligible Events**: `7` (`coverage_ratio = 0.875`)
- **Non-Determinate / Skipped**: `1` (`EV-08`, `ground_truth = UNKNOWN`, missing `CommandLine`, `engine_status = INDETERMINATE` / `INSUFFICIENT_TELEMETRY`, excluded from confusion matrix)
- **Execution Errors**: `0`
- **Confusion Matrix (`n = 7` determinate events)**:
  - `TP = 2` (`EV-01`, `EV-02`)
  - `FP = 2` (`EV-03` `-WindowStyle Normal`, `EV-04` `-WindowStyle Minimized`)
  - `TN = 3` (`EV-05`, `EV-06`, `EV-07`)
  - `FN = 0`
- **Eligible Metrics**:
  - **Precision**: `0.500000` (`2 / 4`)
  - **Recall**: `1.000000` (`2 / 2`)
  - **F1**: `0.666667`
  - **FPR**: `0.400000` (`2 / 5`)

## 3. Interpretation Boundary
The `2` false positives (`EV-03`, `EV-04`) directly reflect the persisted single-token `CommandLine|contains: -WindowStyle` specificity limitation rather than an execution or schema defect.
