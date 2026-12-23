# AW09-WP02A.4-B2 — Strict Schema Compatibility Audit (`groq_strict_schema_v1`)

**Model:** `openai/gpt-oss-20b`  
**Structured Output Mode:** `json_schema` (`strict: true`)  
**Source Evidence:**
- `backend/detection_spec/detection_spec_models.py` (`LLMDetectionSpecificationDraft.model_json_schema()`, L20–122)
- `backend/detection_spec/groq_provider.py` (`GROQ_DOCUMENTED_STRUCTURED_OUTPUT_SUPPORT` L51–56, `_normalize_strict_schema_node` L817–840, `_build_strict_schema` L842–847, `_build_response_format` L849–859, `generate_with_telemetry` L874–923)
- Authoritative Groq Docs: `https://console.groq.com/docs/structured-outputs`

---

## 1. Schema Summary (Observed Offline)

- **Raw Schema (`RAW_SCHEMA_SANITIZED.json`):** `7,363` chars (compact JSON), `12` top-level properties, `4` top-level `required` (`title`, `detection_objective`, `log_source`, `rationale`), `5` `$defs` entries (`AttackTechniqueReference`, `DetectionFilter`, `DetectionLogSource`, `DetectionSelection`, `SelectionOperator`), `additionalProperties: false` on Pydantic models (`extra="forbid"`).
- **Normalized Strict Schema (`NORMALIZED_STRICT_SCHEMA_SANITIZED.json`):** `7,717` chars (compact JSON) produced by `GroqProvider._normalize_strict_schema_node`. All `5` object nodes (`$` + 4 object `$defs`) have `additionalProperties: false` and `100%` of their `properties` listed in `required` (`12/12`, `7/7`, `6/6`, `5/5`, `6/6`).

---

## 2. Node & Keyword Classification Matrix

| Feature / Keyword | Count | Exact Locations / Details | Classification | Evidence & Notes |
| :--- | ---: | :--- | :--- | :--- |
| **Root Object (`$`)** | 1 | `type: object`, `12/12` `required`, `additionalProperties: false` | `DOCUMENTED_SUPPORTED` / `OFFLINE_STRUCTURALLY_VALID` | Groq `strict: true` requires `additionalProperties: false` and all properties in `required`. Live acceptance: `PROVIDER_ACCEPTANCE_NOT_VERIFIED`. |
| **Nested Objects (`$defs` objects)** | 4 | `AttackTechniqueReference` (`7/7`), `DetectionFilter` (`6/6`), `DetectionLogSource` (`5/5`), `DetectionSelection` (`6/6`) | `DOCUMENTED_SUPPORTED` / `OFFLINE_STRUCTURALLY_VALID` | All 4 normalized with `additionalProperties: false` and complete `required` lists. Live acceptance: `PROVIDER_ACCEPTANCE_NOT_VERIFIED`. |
| **Reusable Definitions (`$defs`)** | 1 block (5 entries) | `AttackTechniqueReference`, `DetectionFilter`, `DetectionLogSource`, `DetectionSelection`, `SelectionOperator` | `DOCUMENTED_SUPPORTED` / `OFFLINE_STRUCTURALLY_VALID` | Supported in Draft 2020-12 / Groq structured outputs. Live acceptance: `PROVIDER_ACCEPTANCE_NOT_VERIFIED`. |
| **References (`$ref`)** | 6 | 4 from `$root` (`attack_techniques.items`, `log_source`, `selection_conditions.items`, `filters.items`); 2 from `DetectionSelection`/`DetectionFilter` (`operator`) | `DOCUMENTED_SUPPORTED` / `OFFLINE_STRUCTURALLY_VALID` | All 6 resolve to `#/$defs/...`; `0` unresolved references; `0` cycles. Live acceptance: `PROVIDER_ACCEPTANCE_NOT_VERIFIED`. |
| **Reference Sibling Keywords (`$ref` + `default`/`description`)** | 3 | `$.properties.log_source` (`description`); `DetectionSelection.properties.operator` & `DetectionFilter.properties.operator` (`default`, `description`) | `PROVIDER_ACCEPTANCE_NOT_VERIFIED` | Valid in JSON Schema Draft 2020-12, but some strict-decoding validators reject sibling keywords alongside `$ref`. Not removed speculatively; requires live check or separate approval if rejected. |
| **`anyOf` (Nullable Properties & Value Unions)** | 11 | 7 nullable fields (`anyOf: [..., {"type": "null"}]`); 2 `value` scalar/array unions; 2 `items` scalar unions | `OFFLINE_STRUCTURALLY_VALID` / `PROVIDER_ACCEPTANCE_NOT_VERIFIED` | Standard Pydantic v2 nullable/union encoding. Groq `strict: true` acceptance of multi-branch `anyOf` (including `minimum`/`maximum` inside `anyOf` on `model_confidence`) is `PROVIDER_ACCEPTANCE_NOT_VERIFIED`. |
| **Arrays & `items`** | 12 | `attack_techniques`, `required_fields`, `selection_conditions`, `filters`, `evidence_ids` (x4), `source_evidence_ids`, `limitations`, `value` array branches (x2) | `DOCUMENTED_SUPPORTED` / `OFFLINE_STRUCTURALLY_VALID` | All arrays define `type: "array"` and `items`. Live acceptance: `PROVIDER_ACCEPTANCE_NOT_VERIFIED`. |
| **Enum Definitions (`enum`)** | 1 | `$.$defs.SelectionOperator` (`type: "string"`, 7 values) | `DOCUMENTED_SUPPORTED` / `OFFLINE_STRUCTURALLY_VALID` | Supported by Groq `strict: true`. Live acceptance: `PROVIDER_ACCEPTANCE_NOT_VERIFIED`. |
| **Required Lists (`required`)** | 5 | `$` (`12`), `AttackTechniqueReference` (`7`), `DetectionFilter` (`6`), `DetectionLogSource` (`5`), `DetectionSelection` (`6`) | `DOCUMENTED_SUPPORTED` / `OFFLINE_STRUCTURALLY_VALID` | `_normalize_strict_schema_node` sets `required = sorted(props.keys())` on every object node. |
| **`additionalProperties: false`** | 5 | Present on `$` and all 4 object `$defs` | `DOCUMENTED_SUPPORTED` / `OFFLINE_STRUCTURALLY_VALID` | `_normalize_strict_schema_node` enforces `additionalProperties: False` on every object node. |
| **`minimum` / `maximum`** | 1 each | `$.properties.model_confidence.anyOf[0]` (`minimum: 0.0`, `maximum: 1.0`) | `DOCUMENTED_SUPPORTED` / `PROVIDER_ACCEPTANCE_NOT_VERIFIED` | Documented as supported on numeric fields in Groq structured outputs; placement inside `anyOf` for `openai/gpt-oss-20b` is `PROVIDER_ACCEPTANCE_NOT_VERIFIED`. |
| **`default` / `title` / `description`** | 13 / 40 / 42 | Emitted by Pydantic v2 across properties and `$defs` | `OFFLINE_STRUCTURALLY_VALID` / `PROVIDER_ACCEPTANCE_NOT_VERIFIED` | Valid JSON Schema metadata; live Groq strict-mode acceptance of `default`/`title`/`description` is `PROVIDER_ACCEPTANCE_NOT_VERIFIED`. |

---

## 3. F02 — `$defs` and Reference Graph Resolution

The prior test-plan note requesting "absence of `$defs`" conflicted with Pydantic v2's actual output for `LLMDetectionSpecificationDraft.model_json_schema()`. Resolving that contradiction:
- **Reusable definitions present (`$defs`):** `5` (`AttackTechniqueReference`, `DetectionFilter`, `DetectionLogSource`, `DetectionSelection`, `SelectionOperator`).
- **Resolvable references (`6/6`):**
  1. `$root.properties.attack_techniques.items` -> `#/$defs/AttackTechniqueReference`
  2. `$root.properties.log_source` -> `#/$defs/DetectionLogSource`
  3. `$root.properties.selection_conditions.items` -> `#/$defs/DetectionSelection`
  4. `$root.properties.filters.items` -> `#/$defs/DetectionFilter`
  5. `DetectionSelection.properties.operator` -> `#/$defs/SelectionOperator`
  6. `DetectionFilter.properties.operator` -> `#/$defs/SelectionOperator`
- **Unresolved references:** `0`.
- **Circular / recursive references:** `0` (`CYCLES: []`; the reference graph is a strict DAG of depth `2`).
- **Provider-specific reference support:** `PROVIDER_ACCEPTANCE_NOT_VERIFIED` until an authorized live check executes.
