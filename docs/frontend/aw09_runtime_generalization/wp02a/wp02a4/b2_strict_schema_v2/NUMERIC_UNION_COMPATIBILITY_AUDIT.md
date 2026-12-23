# AW09-WP02A.4-B2 — Numeric Union Compatibility Audit (`V1` vs `V2`)

**Source Inspected:**
- `backend/detection_spec/detection_spec_models.py` (`DetectionSelection.value` L74–76, `DetectionFilter.value` L88–90: `Union[str, int, float, bool, List[Union[str, int, float, bool]]]`)
- `backend/detection_spec/groq_provider.py` (`_normalize_strict_schema_node` L824–847, `_normalize_strict_schema_v2_node`)

---

## 1. Recursive Enumeration of All `integer`/`number` Overlaps in V1 Schema

Recursive inspection of `V1_NORMALIZED_SCHEMA_SANITIZED.json` (`11` total `anyOf` unions, `0` `oneOf` unions) identified **4** exact `integer`/`number` overlaps (not just the 1 pointer reported by Groq):

1. `/$defs/DetectionFilter/properties/value/anyOf`
   - V1 branches: `[{"type": "string"}, {"type": "integer"}, {"type": "number"}, {"type": "boolean"}, {"items": {"anyOf": [...]}, "type": "array"}]`
   - Constraints on `integer`/`number` branches: **None** (`set(branch.keys()) == {"type"}`).
2. `/$defs/DetectionFilter/properties/value/anyOf/4/items/anyOf` *(provider-reported pointer)*
   - V1 branches: `[{"type": "string"}, {"type": "integer"}, {"type": "number"}, {"type": "boolean"}]`
   - Constraints on `integer`/`number` branches: **None**.
3. `/$defs/DetectionSelection/properties/value/anyOf`
   - V1 branches: `[{"type": "string"}, {"type": "integer"}, {"type": "number"}, {"type": "boolean"}, {"items": {"anyOf": [...]}, "type": "array"}]`
   - Constraints on `integer`/`number` branches: **None**.
4. `/$defs/DetectionSelection/properties/value/anyOf/4/items/anyOf`
   - V1 branches: `[{"type": "string"}, {"type": "integer"}, {"type": "number"}, {"type": "boolean"}]`
   - Constraints on `integer`/`number` branches: **None**.

---

## 2. Preserved Nodes (Zero Unintended Changes)
- **Other `anyOf` unions (`7`):** All `['string', 'null']` nullable fields and `/properties/model_confidence/anyOf` (`[{"maximum": 1.0, "minimum": 0.0, "type": "number"}, {"type": "null"}]`) are unchanged.
- **`oneOf` unions:** `0` present; `_normalize_strict_schema_v2_node` explicitly leaves `oneOf` untouched.
- **Integer-only fields & constrained numeric branches:** Preserved untouched by `_is_unconstrained_numeric_branch` (`set(branch.keys()) == {"type"}`).
- **Remaining overlaps in `V2_NORMALIZED_SCHEMA_SANITIZED.json`:** `0`.
