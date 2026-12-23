"""Typed Domain Models for Backend Translation and Telemetry Schema Compatibility (Phase RULE-3)."""

from datetime import datetime, timezone
from enum import Enum
import hashlib
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ConversionStatus(str, Enum):
    """Status of backend query translation."""
    PASS = "PASS"
    FAIL = "FAIL"
    TOOL_UNAVAILABLE = "TOOL_UNAVAILABLE"
    UNSUPPORTED = "UNSUPPORTED"


class CompatibilityStatus(str, Enum):
    """Status of telemetry schema compatibility."""
    PASS = "PASS"
    PARTIAL = "PARTIAL"
    FAIL = "FAIL"


class PredicateMappingStatus(str, Enum):
    """Status of semantic predicate trace between Sigma and target query."""
    PROVEN = "PROVEN"
    NOT_PROVEN = "NOT_PROVEN"


class SemanticPredicateMapping(BaseModel):
    """Audit record mapping a single Sigma predicate to its translated query representation."""
    model_config = ConfigDict(extra="forbid")

    selection_id: str = Field(..., description="Sigma selection identifier (e.g. sel_cmd, sel_image).")
    source_field: str = Field(..., description="Source field in Sigma rule (e.g. CommandLine, Image).")
    modifier: Optional[str] = Field(default=None, description="Sigma field modifier (e.g. contains, endswith).")
    source_value: Any = Field(..., description="Source value in Sigma predicate.")
    target_query_fragment: Optional[str] = Field(default=None, description="Corresponding fragment in generated query.")
    status: PredicateMappingStatus = Field(..., description="Whether semantic mapping was proven or not.")
    notes: Optional[str] = Field(default=None, description="Explanatory notes on mapping or normalization.")


class BackendTranslationResult(BaseModel):
    """Result of translating an externally conformant Sigma rule into target SIEM query (Splunk SPL)."""
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., description="UUID identifier of the Sigma rule.")
    rule_hash: str = Field(..., description="SHA-256 hash of the source Sigma YAML.")
    source_sigma_path: Optional[str] = Field(default=None, description="Path to source Sigma YAML file.")
    backend_name: str = Field(default="splunk", description="Target backend identifier.")
    backend_package: str = Field(default="pysigma-backend-splunk", description="Installed backend package name.")
    backend_version: str = Field(..., description="Installed version of the backend package.")
    processing_pipeline: Optional[str] = Field(default=None, description="Processing pipeline identifier applied.")
    conversion_status: ConversionStatus = Field(..., description="Translation outcome status.")
    generated_query: Optional[str] = Field(default=None, description="Raw generated target query string.")
    generated_query_sha256: Optional[str] = Field(default=None, description="Deterministic SHA-256 of generated query.")
    conversion_errors: List[str] = Field(default_factory=list, description="Errors encountered during translation.")
    conversion_warnings: List[str] = Field(default_factory=list, description="Warnings encountered during translation.")
    semantic_predicate_mappings: List[SemanticPredicateMapping] = Field(
        default_factory=list, description="Semantic mapping between Sigma predicates and target query."
    )
    translated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO timestamp of translation."
    )


class RequiredDetectionFields(BaseModel):
    """Fields strictly required by the detection block of a Sigma rule."""
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., description="UUID identifier of the Sigma rule.")
    logsource_category: Optional[str] = Field(default=None, description="Logsource category (e.g. process_creation).")
    logsource_product: Optional[str] = Field(default=None, description="Logsource product (e.g. windows).")
    logsource_service: Optional[str] = Field(default=None, description="Logsource service (e.g. sysmon).")
    required_fields: List[str] = Field(..., description="List of unique field names extracted from detection items.")


class TelemetryFieldMapping(BaseModel):
    """Provenance and comparison record for a required detection field."""
    model_config = ConfigDict(extra="forbid")

    sigma_field: str = Field(..., description="Canonical field name in Sigma rule.")
    backend_field: Optional[str] = Field(default=None, description="Field name after backend/pipeline transformation.")
    telemetry_field: Optional[str] = Field(default=None, description="Field name actually observed in telemetry.")
    mapping_source: str = Field(..., description="Source of mapping: official processing pipeline, raw canonical match, or unmapped.")
    compatible: bool = Field(..., description="Whether this field is available in the target telemetry schema.")
    notes: Optional[str] = Field(default=None, description="Contextual note on field match/absence.")


class TelemetrySchemaField(BaseModel):
    """Descriptor for an observed field in a telemetry dataset."""
    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., description="Canonical path of the field (dotted for nested JSON).")
    data_type: str = Field(..., description="Inferred data type (string, integer, float, boolean, object, list).")
    sample_values: List[str] = Field(default_factory=list, description="Representative sample values.")


class TelemetrySchema(BaseModel):
    """Schema discovered from actual empirical telemetry records."""
    model_config = ConfigDict(extra="forbid")

    source_name: str = Field(..., description="Identifier of the telemetry dataset (e.g. DeviceProcessEvents).")
    source_path: str = Field(..., description="File path to the inspected telemetry data.")
    records_inspected: int = Field(..., description="Number of telemetry records inspected.")
    canonical_fields: List[str] = Field(..., description="Sorted list of all discovered field paths.")
    nested_fields: List[str] = Field(default_factory=list, description="Discovered nested field paths.")
    field_details: Dict[str, TelemetrySchemaField] = Field(
        default_factory=dict, description="Field details including data type and samples."
    )
    provenance: Dict[str, Any] = Field(
        default_factory=dict, description="Metadata regarding dataset source, format, and audit date."
    )


class FieldCompatibilityResult(BaseModel):
    """Structured evaluation of required detection fields against available telemetry schema."""
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., description="UUID identifier of the Sigma rule.")
    telemetry_source: str = Field(..., description="Telemetry source evaluated against.")
    required_fields: List[str] = Field(..., description="Fields required by rule detection.")
    available_fields: List[str] = Field(..., description="Fields present in telemetry schema.")
    matched_fields: List[str] = Field(..., description="Required fields present in telemetry.")
    missing_fields: List[str] = Field(..., description="Required fields absent from telemetry.")
    field_coverage: float = Field(..., description="Ratio of matched required fields to total required fields (0.0 - 1.0).")
    compatibility_status: CompatibilityStatus = Field(..., description="PASS (1.0), PARTIAL (>0.0), FAIL (0.0).")
    field_mappings: List[TelemetryFieldMapping] = Field(default_factory=list, description="Detailed per-field mapping entries.")
    notes: Optional[str] = Field(default=None, description="Evaluation summary or explanation.")


class RuleBackendCaseResult(BaseModel):
    """Complete multi-source evaluation bundle for a single rule case in RULE-3."""
    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(..., description="Case directory identifier (e.g. case_01_powershell_encoded).")
    rule_id: str = Field(..., description="UUID identifier of the Sigma rule.")
    ticket_id: Optional[str] = Field(default=None, description="Security ticket identifier if available.")
    detection_spec_provenance: Optional[Dict[str, Any]] = Field(default=None, description="Provenance from DetectionSpecification.")
    rule1_manifest_ref: Optional[str] = Field(default=None, description="Relative path to RULE-1 compilation manifest.")
    rule2_validation_ref: Optional[str] = Field(default=None, description="Relative path to RULE-2 external validation result.")
    translation_result: BackendTranslationResult = Field(..., description="Programmatic pySigma translation result.")
    cli_translation: Optional[Dict[str, Any]] = Field(default=None, description="Independent sigma-cli translation result.")
    required_fields: RequiredDetectionFields = Field(..., description="Extracted detection field requirements.")
    raw_field_compatibility: FieldCompatibilityResult = Field(..., description="Compatibility against raw unmapped telemetry.")
    pipeline_field_compatibility: Optional[FieldCompatibilityResult] = Field(
        default=None, description="Compatibility against telemetry using official pipeline mappings if applicable."
    )


class RuleBackendExperimentSummary(BaseModel):
    """Aggregate thesis metrics and environment provenance for RULE-3."""
    model_config = ConfigDict(extra="forbid")

    environment: Dict[str, Any] = Field(..., description="Pinned toolchain and package versions.")
    cases_evaluated: int = Field(..., description="Total number of rule cases evaluated.")
    conversion_success_rate: float = Field(..., description="Successful translations / attempted translations.")
    conversion_failure_rate: float = Field(..., description="Failed translations / attempted translations.")
    unsupported_feature_rate: float = Field(..., description="Unsupported features / attempted translations.")
    schema_compatible_rule_rate: float = Field(..., description="Rules with all required fields available / rules evaluated.")
    missing_field_count: int = Field(..., description="Total count of missing required field instances across cases.")
    missing_field_frequency: Dict[str, int] = Field(default_factory=dict, description="Frequency count of missing required fields.")
    cli_independent_checks: Dict[str, Any] = Field(default_factory=dict, description="Summary of independent CLI conversion runs.")
    verdict: str = Field(..., description="Final thesis verdict for Phase RULE-3.")
    evaluated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO timestamp of summary generation."
    )

