"""Typed Domain Models for Deterministic Sigma Rule Generation (Phase RULE-1)."""

from enum import Enum
import hashlib
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, ConfigDict, Field


class SigmaLevel(str, Enum):
    """Controlled severity levels for Sigma detection rules."""
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SigmaStatus(str, Enum):
    """Maturity lifecycle status for Sigma rules."""
    STABLE = "stable"
    TEST = "test"
    EXPERIMENTAL = "experimental"
    DEPRECATED = "deprecated"
    UNSUPPORTED = "unsupported"


class SigmaCompilationStatus(str, Enum):
    """Deterministic compilation status for RULE-1 compiler."""
    COMPILED = "COMPILED"
    UNSUPPORTED = "UNSUPPORTED"
    INVALID_SPECIFICATION = "INVALID_SPECIFICATION"
    UNGROUNDED = "UNGROUNDED"


class SigmaModifier(str, Enum):
    """Supported field value modifiers in vendor-neutral Sigma subset."""
    CONTAINS = "contains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"
    RE = "re"
    ALL = "all"


class SigmaLogSource(BaseModel):
    """Vendor-neutral telemetry and log source specification for Sigma."""
    model_config = ConfigDict(extra="forbid")

    category: Optional[str] = Field(default=None, description="Event category (e.g. process_creation).")
    product: Optional[str] = Field(default=None, description="Platform product (e.g. windows).")
    service: Optional[str] = Field(default=None, description="Platform service (e.g. sysmon).")
    definition: Optional[str] = Field(default=None, description="Optional logsource definition string.")

    def has_identifying_field(self) -> bool:
        """Return True if at least one identifying logsource field is present."""
        return any(bool(f and f.strip()) for f in (self.category, self.product, self.service, self.definition))

    def to_dict(self) -> Dict[str, str]:
        """Convert to clean dictionary omitting None or empty fields."""
        d: Dict[str, str] = {}
        if self.category and self.category.strip():
            d["category"] = self.category.strip()
        if self.product and self.product.strip():
            d["product"] = self.product.strip()
        if self.service and self.service.strip():
            d["service"] = self.service.strip()
        if self.definition and self.definition.strip():
            d["definition"] = self.definition.strip()
        return d


class SigmaDetection(BaseModel):
    """Detection criteria and boolean condition container."""
    model_config = ConfigDict(extra="forbid")

    selections: Dict[str, Dict[str, Any]] = Field(
        ..., description="Map of selection identifiers to field criteria dictionaries."
    )
    condition: str = Field(..., description="Boolean condition string combining selections.")

    def to_dict(self) -> Dict[str, Any]:
        """Convert to ordered dictionary for serialization with condition last."""
        out: Dict[str, Any] = {}
        for sel_id in sorted(self.selections.keys()):
            out[sel_id] = self.selections[sel_id]
        out["condition"] = self.condition
        return out


class SigmaRule(BaseModel):
    """Standardized, vendor-neutral Sigma rule definition for the supported RULE-1 subset."""
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., description="Concise rule title.")
    id: str = Field(..., description="Deterministic UUID identifier.")
    status: SigmaStatus = Field(default=SigmaStatus.EXPERIMENTAL, description="Rule maturity status.")
    description: str = Field(..., description="Explanation of behavioral or technical detection objective.")
    references: List[str] = Field(default_factory=list, description="Grounding reference URLs.")
    author: Optional[str] = Field(default="CTI-Detection-Engineering-Pipeline", description="Rule author.")
    date: Optional[str] = Field(default=None, description="Rule compilation date (YYYY-MM-DD), if authoritatively present.")
    tags: List[str] = Field(default_factory=list, description="Taxonomy tags (e.g. attack.t1059.001).")
    logsource: SigmaLogSource = Field(..., description="Log source specification.")
    detection: SigmaDetection = Field(..., description="Detection selections and boolean condition.")
    falsepositives: Optional[List[str]] = Field(default=None, description="Known false positive scenarios, if authoritatively grounded.")
    level: Optional[SigmaLevel] = Field(default=None, description="Rule severity level, if authoritatively grounded.")

    def to_dict(self) -> Dict[str, Any]:
        """Export rule as ordered dictionary matching canonical Sigma field hierarchy."""
        d: Dict[str, Any] = {
            "title": self.title,
            "id": self.id,
            "status": self.status.value,
            "description": self.description,
        }
        if self.references:
            d["references"] = list(self.references)
        if self.author:
            d["author"] = self.author
        if self.date:
            d["date"] = self.date
        if self.tags:
            d["tags"] = list(self.tags)
        d["logsource"] = self.logsource.to_dict()
        d["detection"] = self.detection.to_dict()
        if self.falsepositives:
            d["falsepositives"] = list(self.falsepositives)
        if self.level:
            d["level"] = self.level.value
        return d


class SigmaCompilationIssue(BaseModel):
    """Structured diagnostic or error record from compilation."""
    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., description="Machine-readable error/issue code.")
    message: str = Field(..., description="Human-readable explanation of issue.")
    field: Optional[str] = Field(default=None, description="Associated field or selection if applicable.")
    details: Dict[str, Any] = Field(default_factory=dict, description="Diagnostic contextual metadata.")


class SigmaPredicateProvenance(BaseModel):
    """Granular provenance link tracing a compiled Sigma predicate back to DetectionSpecification and evidence."""
    model_config = ConfigDict(extra="forbid")

    sigma_selection_id: str = Field(..., description="Selection ID in Sigma detection block.")
    field: str = Field(..., description="Telemetry event field name.")
    modifier: Optional[str] = Field(default=None, description="Sigma field modifier applied.")
    value: Any = Field(..., description="Target predicate value.")
    specification_path: str = Field(..., description="Path within source DetectionSpecification.")
    evidence_ids: List[str] = Field(..., description="Cited evidence IDs explicitly supporting this predicate.")
    rationale: Optional[str] = Field(default=None, description="Rationale for predicate.")
    spec_field: Optional[str] = Field(default=None, description="Original specification field name.")
    sigma_field: Optional[str] = Field(default=None, description="Compiled Sigma field name.")
    spec_operator: Optional[str] = Field(default=None, description="Original specification operator.")
    sigma_modifier: Optional[str] = Field(default=None, description="Applied Sigma modifier.")
    spec_value: Optional[Any] = Field(default=None, description="Original specification value.")
    sigma_value: Optional[Any] = Field(default=None, description="Compiled Sigma value.")


class SigmaCompilationManifest(BaseModel):
    """Machine-readable provenance and mapping manifest for RULE-1 verification."""
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., description="Deterministic Sigma rule ID.")
    ticket_id: str = Field(..., description="Originating SecurityTicket identifier.")
    evidence_bundle_id: str = Field(..., description="Supporting EvidenceBundle identifier.")
    spec_hash: str = Field(..., description="Digest of input DetectionSpecification.")
    predicate_mappings: List[SigmaPredicateProvenance] = Field(
        default_factory=list, description="Granular provenance links for detection predicates."
    )
    attack_tag_mappings: Dict[str, str] = Field(
        default_factory=dict, description="Mapping from MITRE ATT&CK technique IDs to Sigma tags."
    )
    logsource_mapping: Dict[str, Optional[str]] = Field(
        default_factory=dict, description="Mapping of log source fields."
    )
    limitations: List[str] = Field(
        default_factory=list, description="Detection limitations / false negative blind spots from specification."
    )
    diagnostic_preview: bool = Field(
        default=False, description="Whether rule is a non-authoritative diagnostic preview."
    )
    compiled_at: Optional[str] = Field(default=None, description="Compilation timestamp (ISO 8601).")
    yaml_hash: Optional[str] = Field(default=None, description="SHA-256 digest of serialized Sigma YAML.")
    spec_sha256: Optional[str] = Field(default=None, description="Canonical SHA-256 digest of input DetectionSpecification.")
    yaml_sha256: Optional[str] = Field(default=None, description="Canonical SHA-256 digest of serialized Sigma YAML.")
    condition_mapping: Optional[Dict[str, Any]] = Field(default=None, description="Specification to Sigma condition mapping.")
    compiler_version: Optional[str] = Field(default="v1.0.0-deterministic", description="Compiler implementation version.")


class SigmaCompilationResult(BaseModel):
    """End-to-end result container emitted by DeterministicSigmaCompiler."""
    model_config = ConfigDict(extra="forbid")

    status: SigmaCompilationStatus = Field(..., description="Status of compilation.")
    rule: Optional[SigmaRule] = Field(default=None, description="Compiled Sigma rule object if successful.")
    yaml_rule: Optional[str] = Field(default=None, description="Serialized Sigma YAML if successful.")
    manifest: Optional[SigmaCompilationManifest] = Field(default=None, description="Provenance manifest if successful.")
    issues: List[SigmaCompilationIssue] = Field(default_factory=list, description="Diagnostics and errors.")
    spec_hash: str = Field(..., description="Canonical hash of input DetectionSpecification.")
    rule_hash: Optional[str] = Field(default=None, description="Canonical SHA-256 digest of serialized rule.")

