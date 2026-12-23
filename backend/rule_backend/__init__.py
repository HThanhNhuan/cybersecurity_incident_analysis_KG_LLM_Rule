"""RULE-3: Backend Translation and Telemetry Schema Compatibility Subsystem."""

from backend.rule_backend.backend_models import (
    BackendTranslationResult,
    CompatibilityStatus,
    ConversionStatus,
    FieldCompatibilityResult,
    PredicateMappingStatus,
    RequiredDetectionFields,
    RuleBackendCaseResult,
    RuleBackendExperimentSummary,
    SemanticPredicateMapping,
    TelemetryFieldMapping,
    TelemetrySchema,
    TelemetrySchemaField,
)
from backend.rule_backend.field_requirements import extract_required_detection_fields
from backend.rule_backend.splunk_backend_adapter import SplunkBackendAdapter
from backend.rule_backend.telemetry_schema import (
    discover_telemetry_schema,
    evaluate_field_compatibility,
    flatten_record,
)
from backend.rule_backend.backend_validation_runner import (
    derive_rule3_verdict,
    get_rule_backend_environment,
    run_rule_backend_pipeline,
)

__all__ = [
    "BackendTranslationResult",
    "CompatibilityStatus",
    "ConversionStatus",
    "FieldCompatibilityResult",
    "PredicateMappingStatus",
    "RequiredDetectionFields",
    "RuleBackendCaseResult",
    "RuleBackendExperimentSummary",
    "SemanticPredicateMapping",
    "TelemetryFieldMapping",
    "TelemetrySchema",
    "TelemetrySchemaField",
    "extract_required_detection_fields",
    "SplunkBackendAdapter",
    "discover_telemetry_schema",
    "evaluate_field_compatibility",
    "flatten_record",
    "derive_rule3_verdict",
    "get_rule_backend_environment",
    "run_rule_backend_pipeline",
]

