# Request Parameter Compatibility Matrix (`openai/gpt-oss-20b` on Groq)

**Traced Source Locations:**
- Manifest: `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/wp02a4_b2_pilot_manifest_r2.json`
- Runner: `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py` (L666–677)
- Provider: `backend/detection_spec/groq_provider.py` (`__init__` L385–464, `_build_response_format` L621–631, `generate_with_telemetry` L673–695, `request_kwargs` L993–1005)
- Service: `backend/detection_spec/detection_spec_service.py`

## Effective Request Parameters Sent to `https://api.groq.com/openai/v1/chat/completions`

| Parameter | Type | Sanitized Value / Structure | Groq `openai/gpt-oss-20b` Compatibility | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `model` | `str` | `"openai/gpt-oss-20b"` | **Supported** | Matches locked manifest `GROQ_MODEL`. |
| `messages` | `list[dict]` | `[{"role": "system", "content": <3519 chars>}, {"role": "user", "content": <12186 chars + JSON schema instruction>}]` | **Supported** | Roles (`system`, `user`) and string content match OpenAI Chat Completions spec; total ~15.7K chars (+ schema JSON) is well below 131,072-token context limit; explicitly instructs JSON output as required by `json_object` mode. |
| `response_format` | `dict` | `{"type": "json_object"}` | **Supported** | `GROQ_STRUCTURED_OUTPUT_MODE="json_object"`. Groq docs confirm `openai/gpt-oss-20b` supports `{"type": "json_object"}` when prompt instructs JSON. |
| `max_tokens` | *omitted* | `None` (`self.max_output_tokens is None`) | **Compatible (omitted)** | Optional; `openai/gpt-oss-20b` supports up to 65,536 output tokens. |
| `temperature` / `top_p` | *omitted* | `provider_default_sampling` | **Compatible (omitted)** | Not passed in `request_kwargs`. |
| `reasoning_effort` / `reasoning_format` | *omitted* | Not passed | **Compatible (omitted)** | Defaults to `medium` on Groq. |

**Compatibility Assessment:** Static inspection of `request_kwargs` against Groq's documented `openai/gpt-oss-20b` Chat Completions API reveals no unsupported or conflicting SDK parameter. Therefore, the HTTP 400 trigger cannot be confirmed without the retained provider error body (`ROOT_CAUSE_NOT_CONFIRMED`).
