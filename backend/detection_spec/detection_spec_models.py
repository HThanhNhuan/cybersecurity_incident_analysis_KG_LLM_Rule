"""Pydantic Models for Grounded Detection Specification (Phase LLM-1)."""

from enum import Enum
import re
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, ConfigDict, Field, field_validator


ATTACK_ID_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class ValidationStatus(str, Enum):
    """Lifecycle and validation state of a DetectionSpecification."""
    DRAFT = "DRAFT"
    VERIFIED = "VERIFIED"
    NEEDS_REVISION = "NEEDS_REVISION"
    REJECTED = "REJECTED"


class SelectionOperator(str, Enum):
    """Controlled operators for detection selectors and filters."""
    EQUALS = "equals"
    CONTAINS = "contains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"
    REGEX = "regex"
    IN = "in"
    EXISTS = "exists"


class AttackTechniqueReference(BaseModel):
    """Authoritative reference to a MITRE ATT&CK technique or sub-technique."""
    model_config = ConfigDict(extra="forbid")

    attack_id: str = Field(..., description="MITRE ATT&CK technique ID (e.g. T1059, T1059.001).")
    technique_name: str = Field(..., description="Official MITRE ATT&CK technique name.")
    subtechnique: bool = Field(default=False, description="Whether this is an ATT&CK sub-technique.")
    parent_technique_id: Optional[str] = Field(default=None, description="Parent technique ID if subtechnique.")
    evidence_ids: List[str] = Field(default_factory=list, description="IDs of evidence records supporting this technique.")
    revoked: bool = Field(default=False, description="Whether technique is marked revoked in MITRE STIX 2.1.")
    deprecated: bool = Field(default=False, description="Whether technique is marked deprecated in MITRE STIX 2.1.")

    @field_validator("attack_id")
    @classmethod
    def validate_attack_id_format(cls, v: str) -> str:
        val = v.strip().upper()
        if not ATTACK_ID_PATTERN.match(val):
            raise ValueError(f"Invalid ATT&CK technique ID '{v}': must match pattern ^T\\d{{4}}(?:\\.\\d{{3}})?$")
        return val


class DetectionLogSource(BaseModel):
    """Grounded telemetry and log source requirement."""
    model_config = ConfigDict(extra="forbid")

    category: Optional[str] = Field(default=None, description="Telemetry category (e.g. process_creation, network_connection).")
    product: Optional[str] = Field(default=None, description="Platform product (e.g. windows, linux, zeek).")
    service: Optional[str] = Field(default=None, description="Service name (e.g. sysmon, powershell, auditd).")
    dataset: Optional[str] = Field(default=None, description="Specific telemetry dataset or table name.")
    source_evidence_ids: List[str] = Field(default_factory=list, description="Evidence IDs supporting log source requirement.")

    def has_identifying_field(self) -> bool:
        """Return True if at least one identifying log-source field is populated."""
        return any(bool(f and f.strip()) for f in (self.category, self.product, self.service, self.dataset))


class DetectionSelection(BaseModel):
    """Specific detection selection condition asserting telemetric criteria."""
    model_config = ConfigDict(extra="forbid")

    selection_id: str = Field(..., description="Identifier for this selection criterion (e.g. sel_process_name).")
    field: str = Field(..., description="Telemetry event field name (e.g. Image, CommandLine, DestinationIp).")
    operator: SelectionOperator = Field(default=SelectionOperator.EQUALS, description="Comparison operator.")
    value: Union[str, int, float, bool, List[Union[str, int, float, bool]]] = Field(
        ..., description="Target value or pattern for match."
    )
    evidence_ids: List[str] = Field(..., description="Evidence records explicitly supporting this selection condition.")
    rationale: Optional[str] = Field(default=None, description="Concise rationale for this selection criterion.")


class DetectionFilter(BaseModel):
    """Optional exclusion or noise-reduction filter asserting benign conditions."""
    model_config = ConfigDict(extra="forbid")

    filter_id: str = Field(..., description="Identifier for this filter criterion (e.g. flt_trusted_parent).")
    field: str = Field(..., description="Telemetry event field name for exclusion.")
    operator: SelectionOperator = Field(default=SelectionOperator.EQUALS, description="Comparison operator.")
    value: Union[str, int, float, bool, List[Union[str, int, float, bool]]] = Field(
        ..., description="Value or pattern to exclude."
    )
    reason: str = Field(..., description="Justification for exclusion filter.")
    evidence_ids: List[str] = Field(default_factory=list, description="Evidence records supporting this exclusion.")


class LLMDetectionSpecificationDraft(BaseModel):
    """Untrusted model-generated draft detection specification.

    Contains ONLY fields that the LLM is permitted to propose.
    Strictly forbids system-owned identity, validation, and provenance fields.
    """
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., description="Descriptive title of the detection specification.")
    detection_objective: str = Field(..., description="Clear explanation of the behavioral or technical threat detected.")
    attack_techniques: List[AttackTechniqueReference] = Field(
        default_factory=list, description="Authoritative MITRE ATT&CK techniques grounded in evidence."
    )
    log_source: DetectionLogSource = Field(..., description="Grounded telemetry and log source requirements.")
    required_fields: List[str] = Field(default_factory=list, description="Telemetry fields required to implement this detection.")

    selection_conditions: List[DetectionSelection] = Field(
        default_factory=list, description="Explicit criteria that define a positive detection match."
    )
    filters: List[DetectionFilter] = Field(
        default_factory=list, description="Optional exclusion filters to minimize false positives."
    )
    condition: str = Field(default="selection", description="Logical expression combining selections and filters.")
    rationale: str = Field(..., description="Concise explanation of detection logic and evidence citations.")

    evidence_ids: List[str] = Field(default_factory=list, description="Comprehensive list of evidence IDs cited across specification.")
    model_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Untrusted confidence proposed by model.")
    limitations: List[str] = Field(default_factory=list, description="Known evasion possibilities, blind spots, or constraints.")


class DetectionSpecification(BaseModel):
    """Structured, evidence-grounded detection specification for LLM-1."""
    model_config = ConfigDict(extra="forbid")

    spec_version: str = Field(default="1.0", description="Detection specification schema version.")
    ticket_id: str = Field(..., description="Originating SecurityTicket identifier.")
    evidence_bundle_id: str = Field(..., description="Supporting EvidenceBundle identifier.")
    title: str = Field(..., description="Descriptive title of the detection specification.")
    detection_objective: str = Field(..., description="Clear explanation of the behavioral or technical threat detected.")

    attack_techniques: List[AttackTechniqueReference] = Field(
        default_factory=list, description="Authoritative MITRE ATT&CK techniques grounded in evidence."
    )
    log_source: DetectionLogSource = Field(..., description="Grounded telemetry and log source requirements.")
    required_fields: List[str] = Field(default_factory=list, description="Telemetry fields required to implement this detection.")

    selection_conditions: List[DetectionSelection] = Field(
        default_factory=list, description="Explicit criteria that define a positive detection match."
    )
    filters: List[DetectionFilter] = Field(
        default_factory=list, description="Optional exclusion filters to minimize false positives."
    )
    condition: str = Field(default="selection", description="Logical expression combining selections and filters.")
    rationale: str = Field(..., description="Concise explanation of detection logic and evidence citations.")

    evidence_ids: List[str] = Field(default_factory=list, description="Comprehensive list of evidence IDs cited across specification.")
    confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Grounded specification support confidence.")
    model_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Untrusted confidence proposed by model.")
    validated_confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Deterministically validated confidence score.")

    limitations: List[str] = Field(default_factory=list, description="Known evasion possibilities, blind spots, or constraints.")
    validation_status: ValidationStatus = Field(default=ValidationStatus.DRAFT, description="Validation status of specification.")
    validation_messages: List[str] = Field(default_factory=list, description="Diagnostic messages from post-generation validator.")
    generated_at: Optional[str] = Field(default=None, description="Generation ISO 8601 UTC timestamp (volatile).")

    @classmethod
    def from_draft(
        cls,
        draft: LLMDetectionSpecificationDraft,
        ticket_id: str,
        evidence_bundle_id: str,
        spec_version: str = "1.0",
        generated_at: Optional[str] = None,
    ) -> "DetectionSpecification":
        """Construct DetectionSpecification from untrusted draft by injecting trusted system identity fields."""
        data = draft.model_dump()
        data["ticket_id"] = ticket_id
        data["evidence_bundle_id"] = evidence_bundle_id
        data["spec_version"] = spec_version
        if generated_at is not None:
            data["generated_at"] = generated_at
        return cls(**data)


class DetectionSpecificationResult(BaseModel):
    """End-to-end result container emitted by DetectionSpecificationService."""
    model_config = ConfigDict(extra="forbid")

    specification: DetectionSpecification = Field(..., description="The validated DetectionSpecification object.")
    context: Any = Field(..., description="The bounded generation context supplied to the LLM.")
    spec_hash: str = Field(..., description="Deterministic canonical SHA-256 digest of specification.")
    system_prompt: str = Field(..., description="Exact system prompt dispatched to provider.")
    user_prompt: str = Field(..., description="Exact user prompt dispatched to provider.")
    raw_provider_output: Any = Field(default=None, description="Raw, unparsed output emitted by the provider.")
    repair_attempted: bool = Field(default=False, description="Whether an automated repair iteration was executed.")
    repair_system_prompt: Optional[str] = Field(default=None, description="Exact system prompt dispatched during repair.")
    repair_user_prompt: Optional[str] = Field(default=None, description="Exact user prompt dispatched during repair.")
    raw_repair_output: Any = Field(default=None, description="Raw provider output emitted during repair.")
    provider_telemetry: Optional[Any] = Field(
        default=None,
        description="Request-scoped ProviderExecutionTelemetry captured for primary generation call.",
    )
    repair_provider_telemetry: Optional[Any] = Field(
        default=None,
        description="Request-scoped ProviderExecutionTelemetry captured for repair call if executed.",
    )
