# AW09-WP02A.4-B2 — Strict Schema V1 Live Schema Rejection Report

- **Timestamp:** `2026-12-04T05:26:29.400568+00:00`
- **Configuration:** `groq_strict_schema_v1` (`d5bfa0910c44fc556cc4b01d9f313fda8947fae8858ad3b88de117c8315a37fb`)
- **Generation Run ID:** `c2c06a81-c1fd-47f8-aa1c-e175c5c2d5f4`
- **Invocation ID:** `4a01ce8f-5d71-437d-8d68-6d8b14809ffd`
- **Provider Request ID:** `req_01m8zr9avgek3bgk1cadhh888b`
- **Endpoint:** `https://api.groq.com/openai/v1/chat/completions` (`HTTP 400`, `invalid_request_error`, param `response_format`, `577 ms`)
- **Sanitized Provider Message:**
  `invalid JSON schema for response_format: 'llm_detection_specification_draft': /$defs/DetectionFilter/properties/value/anyOf/4/items/anyOf: union of 'integer' and 'number' is ambiguous; choose one [integer_number_overlap]`
- **Accounting:** `1` primary external dispatch, `0` repair, `0` retry, `API key cleared: True`, `911/911` protected artifacts, `4/4` prior historical evidence files intact.
- **Scope Note:** This establishes provider-side schema rejection of `integer` + `number` `anyOf` unions in `groq_strict_schema_v1`. It does **not** establish the root cause of the earlier `json_object` generation failures.
