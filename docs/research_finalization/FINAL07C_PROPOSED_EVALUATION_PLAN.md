# FINAL07C — Proposed Evaluation Plan (PROPOSAL ONLY — NOT EXECUTED)

## 1. Target Rule Identity
- **Application Rule ID**: `dcc394da-e58f-4715-be4b-e5af6ab46fc5`
- **Sigma UUID**: `929ac244-1ab4-5623-b9b2-ec87935c1416`
- **Sigma YAML SHA-256**: `ef706c7a6904ffac5fac668e440510b89a839355a1a496eca3f56637277db2b8`
- **Generation Run**: `fd261149-130d-4cc9-817b-36dc5d43e997` (`data/app_final07c_verify.db`)

## 2. Proposed Approved Dataset
- **Dataset ID / Version**: `app_eval_smoke003_hidden_window_v1@1.0.0` (synthetic Windows `process_creation` fixture with frozen pre-execution behavior-level ground truth).
- **Event Coverage**:
  - `EV-01`, `EV-02`: `POSITIVE` (`powershell.exe` with `-WindowStyle Hidden` / `-w hidden` variant)
  - `EV-03`–`EV-07`: `NEGATIVE` (including near-neighbor non-hidden `-WindowStyle Normal` to test specificity)
  - `EV-08`: `UNKNOWN` (missing `CommandLine`, excluded from determinate confusion matrix)
- **Determinate Metric Eligibility**: `7/8` determinate events (`EV-01`–`EV-07`); expected near-neighbor specificity limitation on `-WindowStyle Normal` because the compiled rule uses single-token `-WindowStyle`.
- **Limitation**: Synthetic, development-exposed fixture; requires explicit researcher approval before execution.
