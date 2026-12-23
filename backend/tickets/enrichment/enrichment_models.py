"""Data models for ST-2: Runtime-Safe Security Ticket Grounding & Enrichment.

Defines provenance-preserving models for grounded evidence, canonical entities,
MITRE ATT&CK references, enrichment quality, and the EnrichedSecurityTicket.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator

from backend.models.evidence import EvidenceRole
from backend.tickets.ticket_models import NormalizedSecurityTicket


class MatchStrength(StrEnum):
    """Strength level of reference/entity grounding match."""
    EXACT = "EXACT"
    CANONICAL = "CANONICAL"
    DETERMINISTIC = "DETERMINISTIC"
    STRONG = "STRONG"


class GroundedEvidenceReference(BaseModel):
    """Reference to an authentic runtime-safe evidence record matching an observable."""
    observable_value: str = Field(..., description="Normalized observable value that matched.")
    observable_type: str = Field(..., description="Observable type (ipv4, domain, sha256, etc.).")
    evidence_id: str = Field(..., description="UUID/ID of the matched evidence record.")
    evidence_role: str = Field(..., description="Role of evidence (observation, source_claim, reference_knowledge).")
    match_type: str = Field(..., description="Match category: exact_normalized_value, exact_raw_value, etc.")
    source_collection: str = Field(..., description="Source collection name (e.g. cti_realm_reports, digitalside).")
    source_family: Optional[str] = Field(default=None, description="Broad source collection family (e.g. digitalside, cti_realm, mitre_attack).")
    correlation_group_id: Optional[str] = Field(default=None, description="Diagnostic correlation group ID (e.g. shared indicator or feed attribute).")
    representation_count: int = Field(default=1, description="Number of multi-format representations observed for this evidence item in ST-2.")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Diagnostic metadata for matched evidence.")

    @field_validator("evidence_role")
    @classmethod
    def validate_runtime_safe_role(cls, v: str) -> str:
        """Enforce strict runtime isolation: benchmark ground truth evidence must never be grounded."""
        if v == "benchmark_ground_truth" or v == EvidenceRole.BENCHMARK_GROUND_TRUTH.value:
            raise ValueError(
                "Benchmark ground-truth evidence cannot be attached to a runtime EnrichedSecurityTicket."
            )
        return v


class GroundedEntity(BaseModel):
    """Grounded canonical entity resolved from the offline knowledge graph / canonical entity index."""
    observable_value: str = Field(..., description="Normalized observable value.")
    observable_type: str = Field(..., description="Observable type.")
    canonical_entity_id: str = Field(..., description="Canonical entity identifier (e.g. ipv4:1.2.3.4, threat_actor:TeamTNT).")
    entity_type: str = Field(..., description="Entity type.")
    canonical_value: str = Field(..., description="Canonical entity primary value.")
    display_name: str = Field(..., description="Human-readable display name.")
    match_strength: str = Field(..., description="DETERMINISTIC or STRONG.")
    supporting_evidence_ids: List[str] = Field(default_factory=list, description="Legacy field: Evidence IDs supporting this canonical entity.")
    entity_resolution_supporting_evidence_ids: List[str] = Field(
        default_factory=list,
        description="Evidence IDs supporting this canonical entity in offline Entity Resolution.",
    )
    legacy_display_name: Optional[str] = Field(default=None, description="Legacy display name if overridden by authoritative ATT&CK STIX grounding.")
    legacy_aliases: List[str] = Field(default_factory=list, description="Legacy aliases from canonical entity index.")

    def model_post_init(self, __context: Any) -> None:
        """Synchronize legacy supporting_evidence_ids and entity_resolution_supporting_evidence_ids."""
        super().model_post_init(__context)
        if not self.entity_resolution_supporting_evidence_ids and self.supporting_evidence_ids:
            self.entity_resolution_supporting_evidence_ids = list(self.supporting_evidence_ids)
        elif not self.supporting_evidence_ids and self.entity_resolution_supporting_evidence_ids:
            self.supporting_evidence_ids = list(self.entity_resolution_supporting_evidence_ids)

    @field_validator("match_strength")
    @classmethod
    def validate_strength(cls, v: str) -> str:
        """Ensure entity match strength is valid and not CANDIDATE or NONE."""
        allowed = {"DETERMINISTIC", "STRONG", "EXACT", "CANONICAL"}
        if v not in allowed:
            raise ValueError(f"Invalid match strength '{v}'; only {allowed} permitted.")
        return v


class AttackGrounding(BaseModel):
    """Deterministic MITRE ATT&CK reference grounding for explicit technique identifiers."""
    attack_id: str = Field(..., description="Literal ATT&CK ID (e.g. T1059.001).")
    technique_name: str = Field(..., description="Official technique name from STIX reference.")
    is_subtechnique: bool = Field(..., description="True if ID contains a subtechnique dot notation.")
    parent_technique_id: Optional[str] = Field(default=None, description="Parent technique ID if subtechnique.")
    tactics: List[str] = Field(default_factory=list, description="Kill chain phases / tactics associated with technique.")
    platforms: List[str] = Field(default_factory=list, description="Target platforms (e.g. Windows, Linux).")
    reference_source: str = Field(default="enterprise-attack-stix", description="Knowledge source.")
    revoked: bool = Field(default=False, description="Whether technique has been revoked in MITRE ATT&CK.")
    deprecated: bool = Field(default=False, description="Whether technique has been deprecated in MITRE ATT&CK.")


class EnrichmentProvenance(BaseModel):
    """Provenance tracking record capturing the runtime grounding context."""
    enriched_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Timestamp of enrichment.")
    enricher_version: str = Field(default="1.0", description="Enrichment engine version.")
    config_hash: str = Field(..., description="SHA-256 hash of enrichment configuration.")
    allow_strong_grounding: bool = Field(default=False, description="Whether STRONG tier entity grounding was enabled.")
    runtime_evidence_records_indexed: int = Field(default=0, description="Count of safe evidence records indexed.")
    canonical_entities_indexed: int = Field(default=0, description="Count of canonical entities indexed.")
    attack_objects_indexed: int = Field(default=0, description="Count of ATT&CK reference objects indexed.")
    runtime_unsafe_matches_rejected: int = Field(default=0, description="Count of benchmark ground truth matches rejected.")

    # ST-2.1 Artifact-level provenance
    evidence_catalog_sha256: str = Field(default="", description="SHA-256 hash of the evidence catalog file or fixture.")
    canonical_entities_sha256: str = Field(default="", description="SHA-256 hash of the canonical entities file or fixture.")
    attack_stix_sha256: str = Field(default="", description="SHA-256 hash of the ATT&CK STIX 2.1 dataset file or fixture.")
    attack_dataset_revision: Optional[str] = Field(default=None, description="ATT&CK collection version/revision if available.")
    runtime_sources_used: List[str] = Field(default_factory=list, description="Authentic CTI and reference sources indexed.")


class EnrichmentQualityReport(BaseModel):
    """Quality diagnostic report produced during ticket enrichment."""
    total_observables: int = Field(default=0, description="Total unique observables on ticket.")
    eligible_grounding_observables: int = Field(default=0, description="Observables eligible for threat/evidence grounding (excludes SOURCE_CONTEXT).")
    grounded_eligible_observables: int = Field(default=0, description="Eligible observables successfully grounded.")
    eligible_grounding_coverage: float = Field(default=0.0, ge=0.0, le=1.0, description="Ratio of grounded eligible observables to total eligible observables.")
    attack_reference_count: int = Field(default=0, description="Count of ATT&CK reference observables.")
    grounded_attack_reference_count: int = Field(default=0, description="Count of successfully grounded ATT&CK references.")

    # Historical metrics for backward compatibility
    grounded_observable_count: int = Field(default=0, description="Observables with at least one evidence or entity grounding.")
    grounded_evidence_count: int = Field(default=0, description="Total evidence references attached.")
    grounded_entity_count: int = Field(default=0, description="Total canonical entities attached.")
    grounded_attack_count: int = Field(default=0, description="Total ATT&CK reference groundings attached.")
    observable_grounding_coverage: float = Field(default=0.0, ge=0.0, le=1.0, description="Ratio of grounded observables to total observables.")
    evidence_grounding_coverage: float = Field(default=0.0, ge=0.0, le=1.0, description="Ratio of observables grounded to evidence.")
    warnings: List[str] = Field(default_factory=list, description="Diagnostic warnings.")
    errors: List[str] = Field(default_factory=list, description="Encountered errors.")


class EnrichedSecurityTicket(NormalizedSecurityTicket):
    """Enriched, runtime-safe SecurityTicket with grounded evidence, entities, and ATT&CK references.

    Inherits from NormalizedSecurityTicket to preserve all ST-1 fields while establishing
    pre-retrieval grounding contracts.
    """
    grounded_evidence: List[GroundedEvidenceReference] = Field(default_factory=list, description="Grounded runtime-safe evidence records.")
    grounded_entities: List[GroundedEntity] = Field(default_factory=list, description="Grounded canonical entities.")
    grounded_attacks: List[AttackGrounding] = Field(default_factory=list, description="Grounded ATT&CK reference objects.")
    enrichment_provenance: EnrichmentProvenance = Field(..., description="Enrichment provenance record.")
    enrichment_quality: EnrichmentQualityReport = Field(..., description="Enrichment diagnostic quality report.")
    enrichment_hash: str = Field(default="", description="Deterministic SHA-256 content hash excluding volatile timestamps.")

    @property
    def ticket_matched_evidence_ids(self) -> List[str]:
        """Evidence IDs directly matched by ticket observables in ST-2."""
        return [e.evidence_id for e in self.grounded_evidence]

    def get_pre_llm_context(self) -> Dict[str, Any]:
        """Produce structured context view for downstream LLM detection engineering."""
        from backend.tickets.enrichment.enrichment_serializer import build_pre_llm_context
        return build_pre_llm_context(self)

