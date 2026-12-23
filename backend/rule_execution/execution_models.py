"""Typed Domain Models for Telemetry Replay / Execution (Phase RULE-4)."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class LabelType(str, Enum):
    """Ground-truth classification of an event."""
    ATTACK = "ATTACK"
    BENIGN = "BENIGN"
    UNKNOWN = "UNKNOWN"


class PredicateOperator(str, Enum):
    """Supported detection predicate operators in frozen RULE-1/RULE-2 subset."""
    EQUALS = "equals"
    CONTAINS = "contains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"
    REGEX = "regex"


class ReplayStatus(str, Enum):
    """Status of telemetry replay execution for a rule."""
    PASS = "PASS"
    NO_MATCH = "NO_MATCH"
    NOT_EXECUTABLE = "NOT_EXECUTABLE"
    TELEMETRY_MISSING = "TELEMETRY_MISSING"
    FIELD_MAPPING_UNAVAILABLE = "FIELD_MAPPING_UNAVAILABLE"
    EXECUTION_UNSUPPORTED = "EXECUTION_UNSUPPORTED"
    TOOL_ERROR = "TOOL_ERROR"


class FeasibilityStatus(str, Enum):
    """Replay feasibility status for a detection rule."""
    REPLAY_READY = "REPLAY_READY"
    REPLAY_READY_WITH_PROVEN_MAPPING = "REPLAY_READY_WITH_PROVEN_MAPPING"
    TELEMETRY_MISSING = "TELEMETRY_MISSING"
    FIELD_MAPPING_UNAVAILABLE = "FIELD_MAPPING_UNAVAILABLE"
    LABELS_UNAVAILABLE = "LABELS_UNAVAILABLE"
    NOT_EXECUTABLE = "NOT_EXECUTABLE"


class NormalizationType(str, Enum):
    """Classification of field mapping origin."""
    DIRECT = "DIRECT"
    OFFICIAL_MAPPING = "OFFICIAL_MAPPING"
    THESIS_NORMALIZATION = "THESIS_NORMALIZATION"


class Verdict(str, Enum):
    """Dynamically derived final verdict for Phase RULE-4."""
    PASS = "PASS"
    PASS_WITH_TELEMETRY_LIMITATION = "PASS WITH TELEMETRY LIMITATION"
    PASS_WITH_NORMALIZATION_LIMITATION = "PASS WITH NORMALIZATION LIMITATION"
    PASS_WITH_LABEL_LIMITATION = "PASS WITH LABEL LIMITATION"
    PASS_WITH_EXECUTION_LIMITATION = "PASS WITH EXECUTION LIMITATION"
    UPSTREAM_COMPATIBILITY_REVIEW_REQUIRED = "UPSTREAM COMPATIBILITY REVIEW REQUIRED"
    FAIL = "FAIL"


class FieldMappingDefinition(BaseModel):
    """Definition of a single field mapping between telemetry and detection schemas."""
    model_config = ConfigDict(extra="forbid")

    target_field: str = Field(..., description="Canonical target field (e.g. CommandLine, Image).")
    source_fields: List[str] = Field(..., description="Source fields in telemetry schema.")
    transform: str = Field(default="identity", description="Transformation function (e.g. identity, fallback).")
    evidence: str = Field(..., description="Semantic justification / documentation basis.")
    confidence: Optional[float] = Field(default=None, description="Empirical confidence score if justified.")
    rationale: str = Field(..., description="Explanation of why this mapping preserves detection semantics.")


class NormalizationConfig(BaseModel):
    """Configuration artifact for field normalization between telemetry and detection models."""
    model_config = ConfigDict(extra="forbid")

    normalization_id: str = Field(..., description="Unique identifier of this normalization policy.")
    source_schema: str = Field(..., description="Source telemetry schema identifier (e.g. DeviceProcessEvents).")
    target_schema: str = Field(..., description="Target execution schema (e.g. Sigma/Sysmon process_creation).")
    mapping_type: NormalizationType = Field(..., description="Category of mapping (DIRECT, OFFICIAL_MAPPING, THESIS_NORMALIZATION).")
    mappings: List[FieldMappingDefinition] = Field(default_factory=list, description="List of mapped fields.")
    is_official: bool = Field(default=False, description="Whether this mapping is from an official vendor standard.")
    version: str = Field(default="1.0.0", description="Semantic version of this normalization config.")


class ReplayEvent(BaseModel):
    """Canonical representation of a single telemetry event during replay."""
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., description="Stable event identifier or sequential index identifier.")
    source_name: str = Field(..., description="Source telemetry file or table name.")
    source_record_index: int = Field(..., description="0-based line/record index in source.")
    timestamp: Optional[str] = Field(default=None, description="ISO timestamp of event occurrence.")
    original_record: Dict[str, Any] = Field(..., description="Raw unprocessed telemetry record.")
    normalized_fields: Dict[str, Any] = Field(default_factory=dict, description="Fields mapped to canonical detection schema.")
    normalization_provenance: Dict[str, str] = Field(
        default_factory=dict, description="Field-by-field provenance string indicating mapping source."
    )
    label: LabelType = Field(default=LabelType.UNKNOWN, description="Ground truth label: ATTACK, BENIGN, UNKNOWN.")
    label_source: Optional[str] = Field(default=None, description="Field or authority providing the label if present.")


class ExecutablePredicate(BaseModel):
    """Executable detection predicate derived from frozen Sigma / DetectionSpecification."""
    model_config = ConfigDict(extra="forbid")

    selection_id: str = Field(..., description="Sigma selection block identifier (e.g. sel_image, sel_cmd).")
    field: str = Field(..., description="Canonical target field to evaluate.")
    operator: PredicateOperator = Field(..., description="Predicate operator.")
    expected_value: Any = Field(..., description="Expected scalar value or list of alternative values.")
    case_sensitive: bool = Field(default=False, description="Whether evaluation is case sensitive.")
    evidence_ids: List[str] = Field(default_factory=list, description="Upstream grounding evidence identifiers.")
    rationale: Optional[str] = Field(default=None, description="Rationale for this detection predicate.")


class ConditionNodeType(str, Enum):
    """AST node types for boolean condition parsing."""
    AND = "and"
    OR = "or"
    NOT = "not"
    IDENTIFIER = "identifier"


class ConditionASTNode(BaseModel):
    """Safe abstract syntax tree node for boolean condition expressions."""
    model_config = ConfigDict(extra="forbid")

    node_type: ConditionNodeType = Field(..., description="Type of AST node.")
    identifier: Optional[str] = Field(default=None, description="Selection identifier if node_type is IDENTIFIER.")
    children: List["ConditionASTNode"] = Field(default_factory=list, description="Child AST nodes.")


class ExecutableCondition(BaseModel):
    """Parsed boolean condition expression for detection selection combination."""
    model_config = ConfigDict(extra="forbid")

    condition_raw: str = Field(..., description="Raw condition expression string (e.g. 'sel_image and sel_cmd').")
    ast_node: Optional[ConditionASTNode] = Field(default=None, description="Parsed safe AST tree.")
    required_selection_ids: List[str] = Field(default_factory=list, description="Unique selection identifiers required.")


class ExecutableRule(BaseModel):
    """Executable detection rule model representing frozen Sigma detection logic."""
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., description="UUID of the rule.")
    case_id: str = Field(..., description="Representative case identifier (e.g. case_01_powershell_encoded).")
    title: str = Field(..., description="Title of the detection rule.")
    logsource: Dict[str, Any] = Field(..., description="Logsource specification (category, product, service).")
    predicates: List[ExecutablePredicate] = Field(..., description="List of executable predicates.")
    condition: ExecutableCondition = Field(..., description="Parsed executable boolean condition.")
    provenance_refs: Dict[str, Any] = Field(default_factory=dict, description="References to upstream manifests/translations.")


class RawDetectionAlert(BaseModel):
    """Structured raw alert artifact produced when an event matches an executable rule."""
    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(..., description="Deterministic unique identifier for this alert.")
    rule_id: str = Field(..., description="UUID of triggered detection rule.")
    case_id: str = Field(..., description="Case identifier.")
    event_id: str = Field(..., description="Identifier of matched telemetry event.")
    event_source: str = Field(..., description="Source telemetry file/stream.")
    timestamp: Optional[str] = Field(default=None, description="Event timestamp.")
    matched_predicates: List[str] = Field(..., description="List of selection_ids that evaluated to True.")
    condition_result: bool = Field(..., description="Final result of boolean condition evaluation.")
    selected_field_values: Dict[str, Any] = Field(..., description="Values of required fields for this event.")
    rule1_manifest_ref: Optional[str] = Field(default=None, description="Provenance ref to RULE-1 compilation manifest.")
    rule2_validation_ref: Optional[str] = Field(default=None, description="Provenance ref to RULE-2 conformance result.")
    rule3_translation_ref: Optional[str] = Field(default=None, description="Provenance ref to RULE-3 translation result.")
    normalization_ref: Optional[str] = Field(default=None, description="Normalization config identifier applied.")
    notice: str = Field(
        default="Raw predicate match only. Does NOT constitute confirmed threat or TP/FP. Metric evaluation reserved for RULE-5.",
        description="Scientific scope notice."
    )


class TelemetrySourceAuditRecord(BaseModel):
    """Audit descriptor for an empirical telemetry data source."""
    model_config = ConfigDict(extra="forbid")

    source_name: str = Field(..., description="Basename of the telemetry file or table name.")
    source_path: str = Field(..., description="Path to the telemetry dataset.")
    file_exists: bool = Field(..., description="Whether the file exists on disk.")
    file_size_bytes: int = Field(..., description="Size of file in bytes.")
    records_inspected: int = Field(..., description="Number of records inspected during audit.")
    event_type: str = Field(..., description="Semantic event type (e.g. ProcessCreation, FileEvent).")
    available_fields: List[str] = Field(default_factory=list, description="Observed fields in inspected records.")
    timestamp_field: Optional[str] = Field(default=None, description="Field used for event timestamp.")
    event_id_field: Optional[str] = Field(default=None, description="Field used for event ID.")
    labels_available: bool = Field(..., description="Whether explicit attack/benign labels exist.")
    label_field: Optional[str] = Field(default=None, description="Field containing label if available.")
    label_provenance: Optional[str] = Field(default=None, description="Provenance of ground truth labels.")
    attack_samples: int = Field(default=0, description="Count of attack samples if labeled.")
    benign_samples: int = Field(default=0, description="Count of benign samples if labeled.")
    unknown_samples: int = Field(default=0, description="Count of unlabeled / unknown samples.")


class CaseFeasibilityAudit(BaseModel):
    """Feasibility audit result for a specific representative case."""
    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(..., description="Case identifier.")
    rule_id: str = Field(..., description="Rule UUID.")
    category: str = Field(..., description="Logsource category.")
    telemetry_source_file: Optional[str] = Field(default=None, description="Target telemetry file name.")
    telemetry_exists: bool = Field(..., description="Whether required telemetry file exists.")
    required_fields: List[str] = Field(..., description="List of required detection fields.")
    fields_present_directly: bool = Field(..., description="Whether required fields exist directly without mapping.")
    official_mapping_available: bool = Field(..., description="Whether an official mapping exists.")
    labels_available: bool = Field(..., description="Whether ground-truth labels exist.")
    feasibility_status: FeasibilityStatus = Field(..., description="Structured feasibility classification.")
    rationale: str = Field(..., description="Defensible rationale for feasibility classification.")


class LabelReadinessReport(BaseModel):
    """Audit of ground-truth label readiness for subsequent Phase RULE-5 evaluation."""
    model_config = ConfigDict(extra="forbid")

    labels_available: bool = Field(..., description="Whether ground truth labels are present.")
    multiclass_labels_available: bool = Field(
        default=False, description="Whether both attack and benign reference classes are present."
    )
    label_field: Optional[str] = Field(default=None, description="Name of label field if present.")
    label_values: List[str] = Field(default_factory=list, description="Unique label values observed.")
    source_provenance: str = Field(..., description="Source dataset provenance.")
    attack_samples: int = Field(default=0, description="Attack sample count.")
    benign_samples: int = Field(default=0, description="Benign sample count.")
    unknown_samples: int = Field(default=0, description="Unknown / unlabeled sample count.")
    rule5_label_blocker: bool = Field(..., description="Whether absence of multi-class ground-truth labels blocks RULE-5 evaluation.")
    notes: str = Field(..., description="Research finding notes on label availability.")


class CaseReplaySummary(BaseModel):
    """Replay execution summary for a single representative case."""
    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(..., description="Case identifier.")
    rule_id: str = Field(..., description="Rule UUID.")
    replay_status: ReplayStatus = Field(..., description="Execution outcome status.")
    feasibility_status: FeasibilityStatus = Field(..., description="Upstream feasibility status.")
    telemetry_source: Optional[str] = Field(default=None, description="Telemetry source used.")
    records_seen: int = Field(default=0, description="Total records examined.")
    records_executable: int = Field(default=0, description="Total records where required fields were present.")
    records_skipped: int = Field(default=0, description="Records skipped due to formatting or filtering.")
    records_errored: int = Field(default=0, description="Records where an execution error occurred during processing.")
    matched_event_count: int = Field(default=0, description="Records satisfying rule detection logic.")
    unmatched_event_count: int = Field(default=0, description="Records not satisfying rule logic.")
    execution_error_count: int = Field(default=0, description="Errors encountered during record execution.")
    matched_event_ids: List[str] = Field(default_factory=list, description="Identifiers of matched events.")
    execution_errors: List[str] = Field(default_factory=list, description="Descriptive list of execution errors.")
    normalization_id: Optional[str] = Field(default=None, description="Normalization config applied.")
    normalization_coverage: float = Field(default=0.0, description="Field mapping coverage ratio [0.0 - 1.0].")
    duration_seconds: float = Field(default=0.0, description="Execution duration in seconds.")
    records_per_second: float = Field(default=0.0, description="Throughput in records per second.")
    executed_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO execution timestamp."
    )


class ReplaySuiteSummary(BaseModel):
    """Aggregate execution summary for all representative detection cases."""
    model_config = ConfigDict(extra="forbid")

    suite_version: str = Field(default="1.0.0", description="RULE-4 suite version.")
    targeted_rule_count: int = Field(..., description="Total detection rules targeted for evaluation.")
    replayable_rule_count: int = Field(..., description="Count of rules where telemetry dataset and mapping exist.")
    replay_attempted_count: int = Field(..., description="Count of rules where execution was attempted against telemetry.")
    replay_execution_success_count: int = Field(..., description="Count of attempted replays that completed execution without tool error.")
    replayable_rule_rate: float = Field(..., description="Ratio of replayable rules over targeted rules (replayable / targeted).")
    execution_success_rate: float = Field(..., description="Ratio of successful executions over attempted replays (success / attempted).")
    total_records_seen: int = Field(..., description="Total telemetry records scanned across all cases.")
    total_records_executable: int = Field(..., description="Total records executable across all cases.")
    total_records_skipped: int = Field(..., description="Total records skipped across all cases.")
    total_records_errored: int = Field(default=0, description="Total records where an execution error occurred across all cases.")
    total_matched_events: int = Field(..., description="Total raw matched alerts across all cases.")
    total_unmatched_events: int = Field(..., description="Total unmatched records across all cases.")
    total_execution_errors: int = Field(..., description="Total record-level execution errors.")
    rules_with_at_least_one_match: int = Field(..., description="Count of rules that generated >= 1 raw match.")
    verdict: Verdict = Field(..., description="Dynamically derived Phase RULE-4 verdict.")
    verdict_limitations: List[str] = Field(default_factory=list, description="Explicit research limitations identified.")
    label_readiness: LabelReadinessReport = Field(..., description="Ground-truth label readiness report.")
    case_summaries: Dict[str, CaseReplaySummary] = Field(..., description="Case summaries keyed by case_id.")
    executed_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO timestamp of suite execution."
    )

