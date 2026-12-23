"""Formal data contracts for MECH-01 (E3-03-R1 D1 & D2, revised E3-04-R1)."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class RepresentationType(str, Enum):
    ATOMIC_PREDICATE = "ATOMIC_PREDICATE"
    UNORDERED_CONJUNCTION = "UNORDERED_CONJUNCTION"
    ORDERED_PHRASE = "ORDERED_PHRASE"
    BOUND_QUALIFIER_PAIR = "BOUND_QUALIFIER_PAIR"
    VERIFIED_EQUIVALENT_ALT = "VERIFIED_EQUIVALENT_ALT"
    UNSUPPORTED_RELATION = "UNSUPPORTED_RELATION"


class CompatibilityLevel(str, Enum):
    EXACT_SEMANTIC_SUPPORT = "EXACT_SEMANTIC_SUPPORT"
    VERIFIED_EQUIVALENT_REPRESENTATION = "VERIFIED_EQUIVALENT_REPRESENTATION"
    CONSERVATIVE_APPROXIMATION = "CONSERVATIVE_APPROXIMATION"
    REPRESENTATION_TOO_WEAK = "REPRESENTATION_TOO_WEAK"
    UNSUPPORTED_RELATION = "UNSUPPORTED_RELATION"


class Modality(str, Enum):
    GLOBAL_REQUIRED = "GLOBAL_REQUIRED"
    BRANCH_LOCAL_REQUIRED = "BRANCH_LOCAL_REQUIRED"
    ALTERNATIVE_GROUP = "ALTERNATIVE_GROUP"
    OPTIONAL_QUALIFIER = "OPTIONAL_QUALIFIER"


class CoreTier(str, Enum):
    CORE_MANDATORY = "CORE_MANDATORY"
    OPTIONAL_DETAIL = "OPTIONAL_DETAIL"


class ClauseKind(str, Enum):
    OBSERVABLE_BEHAVIOR = "OBSERVABLE_BEHAVIOR"
    NON_OBSERVABLE_CONTEXT = "NON_OBSERVABLE_CONTEXT"
    NEGATED_OR_UNCERTAIN = "NEGATED_OR_UNCERTAIN"
    METADATA_HEADER = "METADATA_HEADER"


class SourceClauseRecord(BaseModel):
    source_clause_id: str
    source_doc_id: str
    char_span: List[int]
    raw_clause_text: str
    clause_kind: ClauseKind
    observation_ids: List[str] = Field(default_factory=list)
    role_hints: List[str] = Field(default_factory=list)
    obligation_tokens: List[str] = Field(default_factory=list)
    linkage_reason: str = ""
    authorization_status: str = "UNBOUND"
    uncertainty_or_negation: bool = False
    core_tier_hint: CoreTier = CoreTier.CORE_MANDATORY
    required_representation_hint: RepresentationType = RepresentationType.ATOMIC_PREDICATE


class SourceClauseInventory(BaseModel):
    case_id: str
    clauses: List[SourceClauseRecord] = Field(default_factory=list)
    inventory_completeness_status: str = "COMPLETE"  # COMPLETE | INCOMPLETE_OR_AMBIGUOUS | UNVERIFIABLE
    ambiguity_notes: List[str] = Field(default_factory=list)


class Mech01RequirementNode(BaseModel):
    requirement_id: str
    source_clause_id: str
    role: str
    modality: Modality
    core_vs_optional_tier: CoreTier
    branch_group_id: Optional[str] = None
    alternative_group_id: Optional[str] = None
    qualifier_parent_id: Optional[str] = None
    required_representation_type: RepresentationType
    semantic_target_field: Optional[str] = None
    source_span: str
    expected_tokens: List[str] = Field(default_factory=list)
    expected_phrase: Optional[str] = None
    observation_bindings: List[str] = Field(default_factory=list)
    evidence_bindings: List[str] = Field(default_factory=list)
    extraction_status: str = "EXTRACTED"  # EXTRACTED | LOST_AT_EXTRACTION


class CompositeCandidateRecord(BaseModel):
    candidate_id: str
    field: str
    operator: str
    value: Any
    representation_type: RepresentationType
    constituent_tokens: List[str] = Field(default_factory=list)
    bound_requirement_ids: List[str] = Field(default_factory=list)
    qualifier_parent_id: Optional[str] = None
    authorized_observation_ids: List[str] = Field(default_factory=list)
    observation_field_sources: Dict[str, str] = Field(default_factory=dict)
    supporting_reference_ids: List[str] = Field(default_factory=list)
    evidence_supported: bool = False
    source_origin: str = "MECH01_COMPOSITE"


class RequirementCandidateBinding(BaseModel):
    requirement_id: str
    candidate_id: str
    branch_index: int = 0
    satisfied: bool
    compatibility_level: CompatibilityLevel
    reason: str


class RequirementLineageRecord(BaseModel):
    join_key: str
    case_id: str
    requirement_id: str
    source_clause_id: str
    source_inventory_state: str
    observation_auth_state: str
    extraction_state: str
    candidate_representation_state: str
    compatibility_level: CompatibilityLevel
    evidence_support_state: str
    verification_state: str
    first_loss_boundary: str
