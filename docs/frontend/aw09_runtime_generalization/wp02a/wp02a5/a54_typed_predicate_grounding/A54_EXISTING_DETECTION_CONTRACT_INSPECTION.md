# AW09-WP02A.5-A5.4 — Checkpoint D0: Existing Detection Contract Inspection

## 1. Inspected Repository Modules

| Module | Key Symbols | Contract Role |
|---|---|---|
| [detection_spec_models.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_models.py) | `SelectionOperator`, `AttackTechniqueReference`, `DetectionLogSource`, `DetectionSelection`, `DetectionFilter`, `ValidationStatus` | Grounded detection specification schema (`category`/`product`/`service`/`dataset`, controlled operators `equals`/`contains`/`startswith`/`endswith`/`regex`/`in`/`exists`). |
| [sigma_models.py](file:///c:/CT502H/thesis-cti/backend/rule_generation/sigma_models.py) | `SigmaLogSource`, `SigmaDetection`, `SigmaRule`, `SigmaModifier`, `SigmaCompilationStatus` | Vendor-neutral Sigma rule subset (`contains`, `startswith`, `endswith`, `re`, `all`). |
| [sigma_compiler.py](file:///c:/CT502H/thesis-cti/backend/rule_generation/sigma_compiler.py) | `SUPPORTED_OPERATOR_MAP`, `KNOWN_CONDITION_KEYWORDS` | Controlled operator-to-Sigma-modifier mapping (`SelectionOperator.EXISTS` excluded from `SUPPORTED_OPERATOR_MAP`). |
| [sigma_validator.py](file:///c:/CT502H/thesis-cti/backend/rule_generation/sigma_validator.py) | `SigmaRuleValidator` | Rule validation against Sigma syntax & predicate provenance. |
| [schema_validator_adapter.py](file:///c:/CT502H/thesis-cti/backend/rule_validation/schema_validator_adapter.py) | `SigmaSchemaValidatorAdapter`, `SCHEMA_PATH` | Official SigmaHQ Draft 2020-12 JSON Schema validation. |
| [context_assembler.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py) | `DetectionContextAssembler`, `FORBIDDEN_EVALUATION_KEYS`, `_scan_for_forbidden_keys` | Anti-leakage audit and bounded context construction (`DetectionGenerationContext`). |
| [complementary_kg_fusion_r2.py](file:///c:/CT502H/thesis-cti/backend/fusion/complementary_kg_fusion_r2.py) | `ComplementaryKGFusionServiceR2`, `QualificationStatus`, `SharedIDFReference` | Upstream A5.3-R2 fusion producing `selected_records`, `merged_knowledge_units`, and `budget_consumption`. |

## 2. Intended A5.3-R2 -> A5.4 Offline Adapter Contract

A5.4 consumes A5.3-R2 outputs through a bounded, fail-closed preflight (`D1`), promotes only verified evidence into typed detection components (`D2`), validates telemetry/schema/operator/value/condition compatibility (`D3`), classifies structured predicate support without fabricating missing components (`D4`), and outputs an offline context adapter (`D8`) with `serialized_to_llm=False`, `cited_in_output=False`, and `verified_contribution=False`.
