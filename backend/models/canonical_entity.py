"""Canonical Entity and Evidence Correlation Models for Multi-Source Threat Intelligence.

Strictly supports 13 entity types:
- ipv4
- domain
- url
- md5
- sha1
- sha256
- cve
- threat_actor
- malware
- tool
- attack_technique
- attack_tactic
- campaign

Provides:
- ResolutionStrength: DETERMINISTIC, STRONG, CANDIDATE, NONE
- CorrelationType: same_indicator, same_attack_technique, same_threat_actor, same_malware,
  same_campaign, same_cve, same_entity
- CanonicalEntity: Unified canonical entity record preserving provenance and multi-source evidence
- EvidenceCorrelation: Cross-source correlation link connecting multiple evidence items
"""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

CANONICAL_ENTITY_NAMESPACE = uuid.UUID("a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d")


class ResolutionStrength(str, Enum):
    """Strength level of entity resolution and correlation."""
    DETERMINISTIC = "DETERMINISTIC"
    STRONG = "STRONG"
    CANDIDATE = "CANDIDATE"
    NONE = "NONE"


class CorrelationType(str, Enum):
    """Categorization of evidence correlation across sources."""
    SAME_INDICATOR = "same_indicator"
    SAME_ATTACK_TECHNIQUE = "same_attack_technique"
    SAME_THREAT_ACTOR = "same_threat_actor"
    SAME_MALWARE = "same_malware"
    SAME_CAMPAIGN = "same_campaign"
    SAME_CVE = "same_cve"
    SAME_ENTITY = "same_entity"


SUPPORTED_ENTITY_TYPES = {
    "ipv4",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
    "cve",
    "threat_actor",
    "malware",
    "tool",
    "attack_technique",
    "attack_tactic",
    "campaign",
}


def normalize_entity_type_name(entity_type: str) -> str:
    """Normalize raw or legacy entity type to one of the 13 supported types.

    Unclassified generic hashes ('hash') and unsupported STIX types ('course-of-action')
    are returned as-is and rejected by ontology validators without coercion.
    """
    et = entity_type.strip().lower()
    mapping = {
        "tactic": "attack_tactic",
        "technique": "attack_technique",
        "vulnerability": "cve",
        "ip": "ipv4",
        "intrusion-set": "threat_actor",
        "intrusion_set": "threat_actor",
        "threat-actor": "threat_actor",
        "attack-pattern": "attack_technique",
    }
    return mapping.get(et, et)


class CanonicalEntity(BaseModel):
    """Canonical representation of an entity merged across multi-source threat intelligence."""

    canonical_entity_id: str = Field(description="Deterministic identifier, e.g. 'cve:CVE-2021-25742' or UUIDv5")
    entity_type: str = Field(description="Strict ontology type (one of 13 supported types)")
    canonical_value: str = Field(description="Canonical normalized string representation")
    display_name: str = Field(description="Human-friendly label/title")
    aliases: List[str] = Field(default_factory=list, description="All verified aliases and synonymous names")
    source_evidence_ids: List[str] = Field(default_factory=list, description="IDs of all UnifiedEvidenceRecords merged into this entity")
    source_names: List[str] = Field(default_factory=list, description="Unique source systems, e.g. ['cti_realm', 'mitre_attack']")
    resolution_strength: ResolutionStrength = Field(default=ResolutionStrength.NONE, description="Resolution confidence: DETERMINISTIC, STRONG, CANDIDATE, NONE")
    resolution_basis: List[str] = Field(default_factory=list, description="Documented justification rules applied during resolution")
    authoritative_refs: List[Dict[str, Any]] = Field(default_factory=list, description="Authoritative external references (e.g. STIX ID, ATT&CK ID, CVE URI)")
    first_seen: Optional[str] = Field(default=None, description="ISO-8601 earliest observed/extracted timestamp")
    last_seen: Optional[str] = Field(default=None, description="ISO-8601 latest observed/extracted timestamp")
    quality_flags: List[str] = Field(default_factory=list, description="Preserved evidence quality flags (e.g. benign_infrastructure, documentation_reference)")

    model_config = ConfigDict(extra="forbid")

    @field_validator("entity_type")
    @classmethod
    def validate_entity_type(cls, v: str) -> str:
        norm_v = normalize_entity_type_name(v)
        if norm_v not in SUPPORTED_ENTITY_TYPES:
            raise ValueError(f"Unsupported entity_type '{v}'. Must be one of: {sorted(SUPPORTED_ENTITY_TYPES)}")
        return norm_v


class EvidenceCorrelation(BaseModel):
    """Cross-source correlation record linking evidence items to a resolved canonical entity."""

    correlation_id: str = Field(description="Deterministic UUIDv5 correlation identifier")
    canonical_entity_id: str = Field(description="Referenced canonical entity identifier")
    evidence_ids: List[str] = Field(description="Correlated UnifiedEvidenceRecord identifiers")
    sources: List[str] = Field(description="Sources providing the correlated evidence")
    correlation_type: CorrelationType = Field(description="Semantic nature of correlation (same_indicator, same_attack_technique, etc.)")
    strength: ResolutionStrength = Field(description="Correlation strength: DETERMINISTIC, STRONG, CANDIDATE")
    rationale: str = Field(description="Human-readable explanation of why this correlation was established")
    source_count: int = Field(description="Number of distinct sources contributing evidence")

    model_config = ConfigDict(extra="forbid")
