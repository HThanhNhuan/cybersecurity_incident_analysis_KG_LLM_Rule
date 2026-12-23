# Task 03J-E1 Runtime Contract Report (P38)

- Verified `_call_ollama_once(req_bytes: bytes) -> Dict[str, Any]` in `scripts/run_task03_experiment.py` (unmodified).
- `scripts/run_task03j_e1_benchmark.py` passes exact frozen `c["request_bytes"]` and inspects `transport_status`, `inference_latency_seconds`, `prompt_eval_count`, `eval_count`, `done_reason`, `content`, and `raw_response`.
- Fail-fast verified on `TIMEOUT`, `TRANSPORT_ERROR`, `EMPTY_RESPONSE_CONTENT`, and `JSON_PARSE_FAILED`.
