# AW09-WP02A.5-A5.4 — Typed Detection Support & Grounding Specification (`D2`–`D4`)

1. **Typed Components (`TypedComponentType`):** `ATTACK_TECHNIQUE`, `LOGSOURCE`, `TELEMETRY_SOURCE`, `DETECTION_FIELD`, `OPERATOR`, `VALUE`, `DETECTION_CONDITION`.
2. **Validation Statuses (`PredicateValidationStatus`):** `SUPPORTED`, `REFERENCE_GUIDANCE_ONLY`, `PARTIALLY_SUPPORTED`, `INCOMPLETE_SUPPORT`, `INCOMPATIBLE_SCHEMA`, `CONTRADICTED`, `UNSUPPORTED`, `NOT_EVALUATED`.
3. **Schema & Compatibility (`D3`):**
   - `SIGMA_SCHEMA_FIELDS` maps authoritative logsource categories/services (`process_creation`, `file_event`, `registry_event`, `dns_query`, `network_connection`, `process_access`, `sysmon`, `powershell`, `ps_script`, `security`) to valid Sigma fields.
   - `ScriptBlockText` under `sysmon` (`Monitor EventID 4104 ScriptBlockText in sysmon analytic`) is explicitly marked `INCOMPATIBLE_SCHEMA`.
   - `LOGSOURCE_PLATFORM_MAP` rejects incompatible platform/logsource pairs (e.g. `registry_event` on `Linux`).
   - Operators are validated against `SUPPORTED_OPERATOR_MAP` (`backend.rule_generation.sigma_compiler`) and never fabricated from field mentions.
   - Complete predicates require compatible `schema_key`, `field`, `operator`, and `value`; partial support abstains (`PARTIALLY_SUPPORTED` / `INSUFFICIENT_PREDICATE_COMPONENTS_NO_FABRICATION`).
