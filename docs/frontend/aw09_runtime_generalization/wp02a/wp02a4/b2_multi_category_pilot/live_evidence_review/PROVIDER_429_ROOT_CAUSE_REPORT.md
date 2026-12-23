# AW09-WP02A.4-B2 — Provider HTTP 429 Root-Cause Report (`P02`–`P06`)

## 1. Recorded Evidence per Case

| Slot | HTTP Status | Sanitized Error Code | Provider `type` / `code` | Provider Request ID | Recorded `retry_after_seconds` | Recorded Tokens | Model Response / Local Validation |
|---|---|---|---|---|---|---|---|
| `P02` | `429` | `GROQ_QUOTA_EXHAUSTED` | `tokens` / `rate_limit_exceeded` | `req_01m904g6g2ezzv0zhar69qggrh` | `None` (`NOT_RECORDED`; message says `40.035s`) | `NOT_RECORDED` | None (`NOT_EXECUTED_HTTP_REJECTED`) |
| `P03` | `429` | `GROQ_QUOTA_EXHAUSTED` | `tokens` / `rate_limit_exceeded` | `req_01m904g7x7ec1t0gyp3hspe4s5` | `None` (`NOT_RECORDED`; message says `43.98s`) | `NOT_RECORDED` | None (`NOT_EXECUTED_HTTP_REJECTED`) |
| `P04` | `429` | `GROQ_QUOTA_EXHAUSTED` | `tokens` / `rate_limit_exceeded` | `req_01m904g9edeerar9kh1hrm6fbb` | `None` (`NOT_RECORDED`; message says `45.4425s`) | `NOT_RECORDED` | None (`NOT_EXECUTED_HTTP_REJECTED`) |
| `P05` | `429` | `GROQ_QUOTA_EXHAUSTED` | `tokens` / `rate_limit_exceeded` | `req_01m904gagges19w5c457j0ed3g` | `None` (`NOT_RECORDED`; message says `36.165s`) | `NOT_RECORDED` | None (`NOT_EXECUTED_HTTP_REJECTED`) |
| `P06` | `429` | `GROQ_QUOTA_EXHAUSTED` | `tokens` / `rate_limit_exceeded` | `req_01m904gbyhekmspm4h1wsr84yp` | `None` (`NOT_RECORDED`; message says `36.6225s`) | `NOT_RECORDED` | None (`NOT_EXECUTED_HTTP_REJECTED`) |

## 2. Confirmed Quota Dimension & Root Cause

- **Confirmed Dimension**: **Tokens Per Minute (TPM)** — explicitly recorded in Groq's HTTP 429 error payload: `on tokens per minute (TPM): Limit 8000` (`type: 'tokens'`, `code: 'rate_limit_exceeded'`).
- **Mechanism**: `P01` consumed `~7616` TPM in the active 60-second window (leaving `384` TPM remaining). Immediate sequential dispatches for `P02` (`Requested 5722`), `P03` (`Requested 6455`), `P04` (`Requested 6846`), `P05` (`Requested 5756`), and `P06` (`Requested 6012`) each exceeded the remaining `8000` TPM window budget, even though each single request (`5722–6846` tokens) fits under `8000` TPM in isolation.
- **Classification**: Provider rate-limit rejection (`GROQ_QUOTA_EXHAUSTED`), **not** a semantic validation failure or schema rejection.
