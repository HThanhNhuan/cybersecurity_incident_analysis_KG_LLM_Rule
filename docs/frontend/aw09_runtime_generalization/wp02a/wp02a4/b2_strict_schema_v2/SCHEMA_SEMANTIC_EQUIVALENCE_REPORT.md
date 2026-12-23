# AW09-WP02A.4-B2 — Schema Semantic Equivalence Report (`V1` vs `V2`)

**Scope:** Offline semantic equivalence analysis between `V1_NORMALIZED_SCHEMA_SANITIZED.json` and `V2_NORMALIZED_SCHEMA_SANITIZED.json` under JSON Schema Draft 2020-12 (`jsonschema==4.26.0`) and `LLMDetectionSpecificationDraft.model_validate`.

---

## 1. Mathematical Basis & Distinction from Pydantic Runtime Coercion
- In JSON Schema, `"type": "number"` accepts every JSON number (both integers and fractional floats). Therefore, in an unconstrained `anyOf` union containing both `{"type": "integer"}` and `{"type": "number"}`, `{"type": "integer"}` is **provably subsumed** by `{"type": "number"}`: the set of JSON values accepted by `V2` is identical to `V1`.
- **JSON Schema Acceptance vs. Pydantic Coercion & Runtime Type Preservation:**
  - JSON Schema validation (`V1` and `V2`) is strictly a structural acceptance predicate over JSON values (`int` and `float` are both valid JSON numbers).
  - Downstream `LLMDetectionSpecificationDraft.model_validate` (`detection_spec_models.py` L74–76, L88–90) uses Pydantic's `Union[str, int, float, bool, List[Union[str, int, float, bool]]]`, which preserves Python `int` for integer JSON tokens (`42` -> `int`) and `float` for fractional JSON tokens (`3.14` -> `float`) regardless of whether the provider schema listed `integer` separately.
- **Limitation:** Representative test values corroborate equivalence on tested cases, while full equivalence rests on the JSON Schema type-inclusion relation (`integer ⊂ number`) for unconstrained branches; `V2` still requires `PROVIDER_ACCEPTANCE_NOT_VERIFIED` until an authorized live check runs.

---

## 2. Tested Value Matrix (`test_06_07_semantic_equivalence_jsonschema_and_unchanged_pydantic`)
- **Accepted in V1, V2, and Pydantic:** integer (`42`), negative integer (`-7`), float (`3.14`), negative float (`-0.5`), string (`"cmd.exe"`), boolean (`True`), empty array (`[]`), mixed array (`["a", 1, -2.5, False]`), nested filter array (`[1, 2.5, "ok", True]`), `model_confidence=None`, `0.0`, `1.0`.
- **Rejected in both V1 and V2:** object in `value` (`{"nested": 1}`), `model_confidence=-0.1`, `model_confidence=1.1`, extra top-level property (`additionalProperties: false`).
