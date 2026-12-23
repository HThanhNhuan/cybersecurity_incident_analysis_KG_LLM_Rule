# AW09-WP02A.4-B2 — JSON Generation Correction Review Index

**Stop Gate:** `AW09_WP02A4_B2_JSON_GENERATION_CORRECTION_READY_FOR_REVIEW`  
**Live Execution Authorization:** `NOT_GRANTED`  
**Scope:** Read-only review package for proposed Option B (`GROQ_STRUCTURED_OUTPUT_MODE="json_schema"`, `GROQ_STRUCTURED_OUTPUT_STRICT="true"`). Option B is **NOT** implemented.

---

## 1. Authoritative Source Evidence Map (Read-Only Snapshots)

| Component | Repository Path | Exact Line Ranges |
| :--- | :--- | :--- |
| `PromptBuilder` & `USER_PROMPT_TEMPLATE` | `backend/detection_spec/prompt_builder.py` | `SYSTEM_PROMPT_TEMPLATE` L23–57; `USER_PROMPT_TEMPLATE` L59–115; `REPAIR_SYSTEM_PROMPT_TEMPLATE` L118+ |
| Detection Specification Pydantic Models & JSON Schema Generation | `backend/detection_spec/detection_spec_models.py` | `SelectionOperator` L20–28; `AttackTechniqueReference` L31–49; `DetectionLogSource` L52–64; `DetectionSelection` L67–78; `DetectionFilter` L81–92; `LLMDetectionSpecificationDraft` L95–122; `DetectionSpecification.from_draft` L160–176 |
| `GroqProvider` Config, `json_object` / `json_schema` Modes & Request Construction | `backend/detection_spec/groq_provider.py` | Constants & `GROQ_DOCUMENTED_STRUCTURED_OUTPUT_SUPPORT` L46–56; `__init__` (`GROQ_STRUCTURED_OUTPUT_MODE`, `GROQ_STRUCTURED_OUTPUT_STRICT`) L608–686; `_normalize_strict_schema_node` L817–840; `_build_strict_schema` L842–847; `_build_response_format` L849–859; `generate_with_telemetry` (`json_object` schema append L901–906, fingerprint L910–923, `request_kwargs` L1229–1241, local `model_validate` L1305–1313) |
| Local Schema & Semantic Verification | `backend/detection_spec/detection_spec_service.py`, `backend/detection_spec/detection_spec_validator.py` | `DetectionSpecificationService.generate_specification` (`model_json_schema()` L106, JSON parse & `SYSTEM_OWNED_FIELDS` check L137–168, `LLMDetectionSpecificationDraft.model_validate` L194–201); `DetectionSpecValidator` (`detection_spec_validator.py` L757–2251, operator/contradiction helpers L56–237) |
| Request Fingerprint Calculation | `backend/detection_spec/provider_telemetry.py` | `compute_request_fingerprint` L207–254 |
| Runtime Factory Selection | `backend/application/integration/llm_runtime_factory.py` | Groq provider construction & strict policy L772–825 |
| Existing Relevant Unit Tests (19/19 passing offline) | `tests/unit/test_wp02a4_b1_groq_and_transport.py`, `tests/unit/test_wp02a4_b2_groq_error_observability.py`, `tests/unit/test_wp02a4_b2_single_dispatch_diagnostic.py` | `test_groq_structured_output_modes_fingerprint_and_no_silent_fallback` (`test_wp02a4_b1_groq_and_transport.py` L130–181); error observability tests (`test_wp02a4_b2_groq_error_observability.py` L82–250); pre-dispatch fingerprint gate tests (`test_wp02a4_b2_single_dispatch_diagnostic.py` L37–280) |

---

## 2. Option B Review Questions & Evidence Index

1. **Does official Groq documentation explicitly support strict JSON Schema mode for `openai/gpt-oss-20b`?**  
   - **Documented YES / Live Runtime `NOT_VERIFIED`:** `GROQ_MODEL_COMPATIBILITY_MATRIX.md` (citing `console.groq.com/docs/structured-outputs`) and `groq_provider.py` L51–56 (`GROQ_DOCUMENTED_STRUCTURED_OUTPUT_SUPPORT["openai/gpt-oss-20b"] = {"json_schema_strict": True, "json_object": True}`). Actual account/runtime acceptance remains `NOT_VERIFIED` until an authorized live check runs.

2. **Does the existing Detection Specification schema satisfy the documented strict-mode requirements?**  
   - **After `_normalize_strict_schema_node` normalization: structural requirements verified offline; live Groq validator acceptance `NOT_VERIFIED`.** Raw `LLMDetectionSpecificationDraft.model_json_schema()` lists 4/12 top-level properties in `required` and omits `additionalProperties: false` on sub-objects. `GroqProvider._normalize_strict_schema_node` (`groq_provider.py` L817–840) sets `additionalProperties: False` and populates `required` with all property keys on the top-level schema (`12/12`) and all 4 object `$defs`.

3. **Are nested objects, optional fields, nullable fields, arrays, enums, references, and `additionalProperties` compatible?**  
   - **Offline Structure Verified / Live Groq Validator `NOT_VERIFIED`:**
     - **Nested objects:** `AttackTechniqueReference`, `DetectionFilter`, `DetectionLogSource`, `DetectionSelection` all have `additionalProperties: False` and `required == all properties`.
     - **Optional / nullable fields:** Represented as `anyOf` with `{"type": "null"}` and included in `required`.
     - **Arrays:** Represented with `"type": "array"` and `"items"`.
     - **Enums:** `SelectionOperator` in `$defs` uses `"type": "string"` + `"enum"`.
     - **References (`$defs` / `$ref`):** Used for sub-models and `SelectionOperator`. Note: `DetectionSelection.properties.operator` emits `{"$ref": "#/$defs/SelectionOperator", "default": "equals", "description": "Comparison operator."}` (sibling keywords alongside `$ref`).
     - **`additionalProperties`:** Explicitly `False` on root and all `$defs` object nodes.

4. **Are unsupported JSON Schema keywords present?**  
   - **Potential Risk / Live Acceptance `NOT_VERIFIED`:** Offline inspection of `_normalize_strict_schema_node(LLMDetectionSpecificationDraft.model_json_schema())` shows `minimum: 0.0` and `maximum: 1.0` (on `model_confidence` inside `anyOf`), `default`, `title`, `description`, and `$ref` with sibling `default`/`description` (on `operator`). While Groq docs show `minimum`/`maximum` support on numeric fields, whether Groq's `strict: true` validator for `openai/gpt-oss-20b` accepts `default`, `title`, `description`, `minimum`/`maximum` inside `anyOf`, or `$ref` sibling keywords is `NOT_VERIFIED`.

5. **Does the existing provider already implement JSON Schema mode correctly?**  
   - **Offline Request Construction YES / Live API Acceptance `NOT_VERIFIED`:** `GroqProvider._build_response_format` (`groq_provider.py` L849–859) builds `{"type": "json_schema", "json_schema": {"name": "llm_detection_specification_draft", "strict": self.strict_json_schema, "schema": self._build_strict_schema(schema_dict)}}` when `structured_output_mode == "json_schema"`. Verified offline by `test_groq_structured_output_modes_fingerprint_and_no_silent_fallback` (`test_wp02a4_b1_groq_and_transport.py` L130).

6. **Would switching modes eliminate the duplicated raw schema in the prompt?**  
   - **YES:** `groq_provider.py` L901–906 only appends the `7,363`-char `schema_dict` string when `self.structured_output_mode == "json_object"`. In `json_schema` mode, `effective_user_prompt` equals `user_prompt` (`12,186` chars instead of `~19,623` chars).

7. **Would the pseudo-JSON placeholders remain?**  
   - **YES:** `PromptBuilder.USER_PROMPT_TEMPLATE` (`prompt_builder.py` L61–100) is independent of Groq's `structured_output_mode`, so `"subtechnique": true/false`, `"parent_technique_id": "Txxxx" or null`, and `"model_confidence": <0.0 to 1.0>` remain unchanged.

8. **Would the correction require configuration changes only, or source code changes?**  
   - **Configuration changes only initially; conditional small source edit only if Groq rejects schema metadata keywords:** `GROQ_STRUCTURED_OUTPUT_MODE="json_schema"` and `GROQ_STRUCTURED_OUTPUT_STRICT="true"` are already read by `GroqProvider.__init__` (`groq_provider.py` L656–675). If Groq's `strict: true` validator rejects `default`/`title`/`minimum`/`maximum` or `$ref` sibling keywords, stripping them in `_normalize_strict_schema_node` would be required (currently `NOT_VERIFIED`).

9. **How will the original local Pydantic and semantic verification contracts remain unchanged?**  
   - `LLMDetectionSpecificationDraft` (`detection_spec_models.py` L95–122), `DetectionSpecificationService` (`detection_spec_service.py` L137–220), `DetectionSpecValidator` (`detection_spec_validator.py` L757+), and `GroqProvider`'s local `target_schema_cls.model_validate(parsed_json)` (`groq_provider.py` L1307) are completely unmodified by Option B.

10. **How will the new canonical request configuration version be distinguished from the two historical failed requests?**  
    - `compute_request_fingerprint` (`provider_telemetry.py` L207–254) includes `user_prompt` (no longer has appended raw schema), `structured_output_mode`, `strict_json_schema`, and `effective_response_format`, producing a new `request_fingerprint_sha256` distinct from `e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c`. Both historical `json_object` failed runs remain preserved as separate integration evidence.

11. **What exact offline tests must pass before a human-only live dispatch can be considered?**  
    - Existing Groq & diagnostic unit suites (`tests/unit/test_wp02a4_b1_groq_and_transport.py`, `tests/unit/test_wp02a4_b2_groq_error_observability.py`, `tests/unit/test_wp02a4_b2_single_dispatch_diagnostic.py` — `19 passed` offline).
    - Plus Option B pre-live offline checks (`RECOMMENDED_CORRECTION_AND_TEST_PLAN.md`):
      1. Offline verification of `_normalize_strict_schema_node(LLMDetectionSpecificationDraft.model_json_schema())`.
      2. Offline verification that `GroqProvider(structured_output_mode="json_schema", strict_json_schema=True)` emits the `json_schema` `strict: True` `response_format` without appending the raw schema to `effective_user_prompt`.
      3. Offline verification that the new canonical `request_fingerprint_sha256` differs from `e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c` and passes the diagnostic pre-dispatch fingerprint gate with `0` live calls.
