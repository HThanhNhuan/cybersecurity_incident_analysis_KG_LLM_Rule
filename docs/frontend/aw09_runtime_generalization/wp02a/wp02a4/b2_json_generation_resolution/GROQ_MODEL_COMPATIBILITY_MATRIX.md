# Groq Model Compatibility Matrix (`openai/gpt-oss-20b`)

**Official Documentation Consulted (`console.groq.com`):**
- Structured Outputs: `https://console.groq.com/docs/structured-outputs`
- Reasoning Models / GPT-OSS: `https://console.groq.com/docs/reasoning`

| Capability / Parameter | `openai/gpt-oss-20b` Support on Groq | Current Pilot Setting | Compatibility & Risk Notes |
| :--- | :--- | :--- | :--- |
| **JSON Object Mode (`{"type": "json_object"}`)** | Supported; enforces valid JSON syntax only (no schema constrained decoding); prompt must instruct JSON. | `json_object` | **Fragile for complex schemas:** Model generates freely; any stray token, reasoning leak, or truncation triggers `400 json_validate_failed`. |
| **JSON Schema (`{"type": "json_schema", "strict": true}`)** | Supported via constrained decoding; guarantees token-level schema adherence when all properties are in `required` and `additionalProperties: false`. | Not used (`json_object`, `strict=false`) | **Recommended by Groq** for reliable structured JSON; `GroqProvider._normalize_strict_schema_node` already sets `additionalProperties: False` and `required` on all objects (`7,717` chars). |
| **JSON Schema (`strict: false`)** | Best-effort schema matching without strict token-level rejection. | `strict=false` | Less reliable than `strict: true` for nested schemas. |
| **Reasoning Parameters (`reasoning_effort`, `reasoning_format`)** | `reasoning_effort` supports `low`, `medium` (default), `high`; `reasoning_format` supports `parsed` / `raw`. | Omitted (default `medium`) | Hidden reasoning tokens count toward output budget; `raw` `<think>` tags conflict with JSON mode. |
| **Context & Output Limits** | Context window: `131,072` tokens; max output tokens: `65,536`. | `max_tokens` omitted (`None`) | Input (~6K tokens) is well within `131,072`; explicit `max_tokens` (e.g. `4096`) prevents unexpected low server defaults if any. |
| **System Prompt vs User Prompt** | Both `system` and `user` roles supported; Groq GPT-OSS guidance notes placing key formatting instructions in `user` message improves adherence. | Both `system` and `user` | Already includes formatting instruction in `user` message, though pseudo-schema uses `true/false` placeholders. |
