"""Unified Evidence Schema for Multi-Source Cyber Threat Intelligence.

This module defines the canonical evidence representation across:
1. CTI-REALM (Narrative Reports & Detection Benchmark)
2. MITRE ATT&CK STIX 2.1 (Enterprise, Mobile, ICS)
3. DigitalSide Threat-Intel (CSV, MISP JSON, STIX 2.1)
4. Browser Extension & Sensor Telemetry

Key Architectural Guarantees:
- Independent orthogonal dimensions for EvidenceRole and EvidenceType.
- Non-lossy preservation: raw values, canonical values, and exact source fields.
- Deterministic provenance tracking down to file SHA-256, record canonical SHA-256, and Unicode code-point spans.
- Explicit relation provenance hierarchy (source_explicit, source_structured, normalized_mapping, inferred).
- DigitalSide multi-representation deduplication (DETERMINISTIC, STRONG, CANDIDATE, NONE).
- Strict version/revision awareness with no hardcoded versions.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

from pydantic import BaseModel, ConfigDict, Field


# =====================================================================
# ENUMS
# =====================================================================

class EvidenceRole(str, Enum):
    """The epistemological role of the evidence in the intelligence lifecycle."""
    OBSERVATION = "observation"                    # Raw sensor event, network packet, host telemetry
    SOURCE_CLAIM = "source_claim"                  # Unstructured narrative text, claim, or assertion in CTI report
    REFERENCE_KNOWLEDGE = "reference_knowledge"    # Curated authoritative knowledge base fact (e.g. MITRE ATT&CK)
    BENCHMARK_GROUND_TRUTH = "benchmark_ground_truth"  # Evaluation ground-truth label/scenario (e.g. CTI-REALM benchmark)
    DERIVED = "derived"                            # Synthesized or inferred artifact produced by the pipeline


class EvidenceType(str, Enum):
    """The ontological type of the item encapsulated by the evidence."""
    OBSERVATION = "observation"
    INDICATOR = "indicator"
    ENTITY = "entity"
    RELATIONSHIP = "relationship"
    ATTACK_MAPPING = "attack_mapping"
    DETECTION = "detection"
    TELEMETRY = "telemetry"
    SOURCE_CONTEXT = "source_context"


class EvidenceSource(str, Enum):
    """The originating data source system."""
    CTI_REALM = "cti_realm"
    MITRE_ATTACK = "mitre_attack"
    DIGITALSIDE = "digitalside"
    BROWSER_EXTENSION = "browser_extension"


class DedupStrength(str, Enum):
    """Confidence level in multi-representation cross-format deduplication."""
    DETERMINISTIC = "deterministic"  # Exact event UUID / attribute UUID match across formats
    STRONG = "strong"                # Explicit structured reference or authoritative linkage
    CANDIDATE = "candidate"          # Shared indicator value + timestamp / weak heuristic (flagged only, not merged)
    NONE = "none"                    # No deduplication identified


class RecordHashBasis(str, Enum):
    """The input representation basis used to compute source_record_hash."""
    RAW_BYTES = "raw_bytes"
    RAW_JSONL_LINE = "raw_jsonl_line"
    CANONICAL_JSON = "canonical_json"


class RelationProvenanceType(str, Enum):
    """The ontological origin and rigor of an entity relationship."""
    SOURCE_EXPLICIT = "source_explicit"        # Directly asserted in raw unstructured narrative text
    SOURCE_STRUCTURED = "source_structured"    # Extracted from a formal STIX relationship / MISP relation object
    NORMALIZED_MAPPING = "normalized_mapping"  # Derived from authoritative taxonomy (e.g. technique -> tactic)
    INFERRED = "inferred"                      # Deduced via heuristic logic, graph traversal, or model reasoning


# =====================================================================
# CONFIDENCE & CONTEXT MODELS
# =====================================================================

class EvidenceConfidence(BaseModel):
    """Multi-dimensional confidence scores [0.0, 1.0].
    
    All dimensions default to None unless substantiated by an explicit methodology.
    """
    extraction_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    normalization_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    entity_resolution_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    source_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)

    model_config = ConfigDict(extra="forbid")


class MitreMatrixContext(BaseModel):
    """Preserves MITRE ATT&CK matrix domain, schema version, and raw terminology without alteration."""
    matrix: str = Field(description="Matrix domain, e.g., 'enterprise', 'mobile', 'ics'")
    stix_id: str = Field(description="Canonical STIX 2.1 object ID, e.g. 'attack-pattern--...'")
    external_id: Optional[str] = Field(default=None, description="ATT&CK ID, e.g. 'T1036.003' or 'TA0005'")
    name_from_source: str = Field(description="Raw object name directly from source (e.g. 'Stealth' for TA0005)")
    x_mitre_version: Optional[str] = Field(default=None, description="Object-level ATT&CK version")
    x_mitre_attack_spec_version: Optional[str] = Field(default=None, description="Spec version, e.g. '3.3.0'")
    spec_version: Optional[str] = Field(default=None, description="STIX specification version, e.g. '2.1'")
    modified: Optional[str] = Field(default=None, description="ISO-8601 modified timestamp from STIX")
    revoked: bool = Field(default=False, description="Whether the object has been revoked")
    deprecated: bool = Field(default=False, description="Whether the object has been deprecated")
    raw_source_name: Optional[str] = Field(default=None, description="Raw external reference source name, e.g. 'mitre-attack'")
    source_revision: Optional[str] = Field(default=None, description="Git commit hash of the dataset repository")
    retrieved_at: Optional[str] = Field(default=None, description="Dataset ingestion or retrieval timestamp")

    model_config = ConfigDict(extra="forbid")


# =====================================================================
# PROVENANCE & RECORD HASHING
# =====================================================================

def compute_record_hash(record: Any, basis: RecordHashBasis = RecordHashBasis.CANONICAL_JSON) -> str:
    """Computes a deterministic hash of a record according to the specified basis.
    
    - RAW_BYTES: expects bytes, hashed directly.
    - RAW_JSONL_LINE: expects str (raw line from JSONL file), stripped of trailing newline, encoded to UTF-8 then hashed.
    - CANONICAL_JSON: expects dict/list/object, serialized to canonical JSON (sort_keys=True, ensure_ascii=False, separators=(',', ':')) in UTF-8 then hashed.
    """
    if basis == RecordHashBasis.RAW_BYTES:
        if isinstance(record, bytes):
            raw_bytes = record
        else:
            raw_bytes = str(record).encode("utf-8")
    elif basis == RecordHashBasis.RAW_JSONL_LINE:
        if isinstance(record, str):
            line_str = record.rstrip("\r\n")
            raw_bytes = line_str.encode("utf-8")
        elif isinstance(record, bytes):
            raw_bytes = record.rstrip(b"\r\n")
        else:
            raw_bytes = str(record).rstrip("\r\n").encode("utf-8")
    elif basis == RecordHashBasis.CANONICAL_JSON:
        if isinstance(record, (dict, list)):
            canonical_str = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            raw_bytes = canonical_str.encode("utf-8")
        elif isinstance(record, bytes):
            raw_bytes = record
        else:
            raw_bytes = str(record).encode("utf-8")
    else:
        raise ValueError(f"Unsupported record_hash_basis: {basis}")

    return hashlib.sha256(raw_bytes).hexdigest()


compute_canonical_record_hash = compute_record_hash


class EvidenceProvenance(BaseModel):
    """Detailed reproducible provenance tracing evidence back to source file, record, and span."""
    source: EvidenceSource
    source_collection: str = Field(description="Collection name, e.g., 'cti_realm_reports' vs 'cti_realm_benchmark'")
    source_object_type: str = Field(description="Type in source system, e.g., 'attack-pattern', 'misp_attribute', 'cti_report'")
    source_file: str = Field(description="File basename, e.g., 'reports.jsonl'")
    source_path: str = Field(description="Relative path from workspace root, e.g. 'datasets/inspect_evals/...'")
    source_revision: Optional[str] = Field(default=None, description="Git commit hash or dataset release version")
    source_file_hash: Optional[str] = Field(default=None, description="SHA-256 hash of the complete source file")
    source_record_hash: Optional[str] = Field(default=None, description="Deterministic SHA-256 of the raw record / canonical JSON")
    record_hash_basis: RecordHashBasis = Field(default=RecordHashBasis.CANONICAL_JSON, description="Input representation basis: raw_bytes, raw_jsonl_line, or canonical_json")
    hash_algorithm: str = Field(default="sha256", description="Cryptographic hash algorithm, e.g., 'sha256'")
    source_record_id: Optional[str] = Field(default=None, description="ID in source dataset if available (e.g. '1', 'aks_001', UUID)")
    source_field: Optional[str] = Field(default=None, description="Field name in source record (e.g. 'content', 'value', 'description')")
    span_start: Optional[int] = Field(default=None, description="0-indexed Python Unicode code-point start offset on RAW source field")
    span_end: Optional[int] = Field(default=None, description="0-indexed Python Unicode code-point end offset on RAW source field")
    original_value: Any = Field(description="Raw unmodified value from the source record")
    extracted_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    observed_at: Optional[datetime] = Field(default=None, description="Timestamp when threat activity was observed if given in source")
    source_url: Optional[str] = Field(default=None, description="Origin URL from source if present")
    dedup_group_id: Optional[str] = Field(default=None, description="Correlation identifier across multi-format representations")
    dedup_strength: DedupStrength = Field(default=DedupStrength.NONE)
    representation_type: Optional[str] = Field(default=None, description="Format representation: 'csv', 'misp', 'stix2'")

    model_config = ConfigDict(extra="forbid")


# =====================================================================
# DETERMINISTIC EVIDENCE ID GENERATION
# =====================================================================

# Dedicated UUIDv5 namespace for UnifiedEvidenceRecord
EVIDENCE_NAMESPACE = uuid.UUID("3c7b9e8a-4d2f-4a6b-8f1e-9c0d2e3f4a5b")


def generate_deterministic_evidence_id(
    source: EvidenceSource,
    source_collection: str,
    source_record_id: Optional[str],
    source_field: Optional[str],
    span: Optional[Tuple[Optional[int], Optional[int]]],
    raw_value: Any,
) -> str:
    """Generates a stable, reproducible evidence_id via UUIDv5.
    
    Guarantees that re-parsing identical raw evidence yields the exact same ID.
    """
    val_repr = str(raw_value) if not isinstance(raw_value, (dict, list)) else json.dumps(raw_value, sort_keys=True, ensure_ascii=False)
    span_str = f"{span[0]}:{span[1]}" if span and span[0] is not None and span[1] is not None else "none"
    seed = (
        f"{source.value}|{source_collection}|{source_record_id or 'none'}|"
        f"{source_field or 'none'}|{span_str}|{val_repr}"
    )
    return str(uuid.uuid5(EVIDENCE_NAMESPACE, seed))


def generate_deterministic_relationship_id(
    source_entity_id: str,
    relation: str,
    target_entity_id: str,
    provenance_type: RelationProvenanceType,
    evidence_ids: List[str],
) -> str:
    """Generates a stable, reproducible relationship_id via UUIDv5."""
    sorted_evidence = ",".join(sorted(evidence_ids))
    seed = f"{source_entity_id}|{relation}|{target_entity_id}|{provenance_type.value}|{sorted_evidence}"
    return str(uuid.uuid5(EVIDENCE_NAMESPACE, seed))


# =====================================================================
# ENTITY REFERENCES & UNIFIED EVIDENCE RECORD
# =====================================================================

class EvidenceEntityRef(BaseModel):
    """Reference to an entity grounded within the evidence record."""
    entity_type: str = Field(description="Ontological entity type (e.g. 'threat_actor', 'malware', 'attack_technique', 'ioc')")
    canonical_id: str = Field(description="Normalized canonical ID (e.g. 'T1036.003', 'cve-2023-1234', MD5 hash)")
    canonical_value: str = Field(description="Normalized value")
    display_value: str = Field(description="Human-readable display string")
    aliases: List[str] = Field(default_factory=list, description="Known aliases from source")

    model_config = ConfigDict(extra="forbid")


class UnifiedEvidenceRecord(BaseModel):
    """The canonical non-lossy multi-source evidence record."""
    evidence_id: str = Field(description="Deterministic UUIDv5 computed from source provenance and raw value")
    evidence_role: EvidenceRole = Field(description="Epistemological role (source_claim, observation, reference_knowledge, benchmark_ground_truth, derived)")
    evidence_type: EvidenceType = Field(description="Ontological type of the evidence content")
    source: EvidenceSource = Field(description="Source system identifier")
    raw_value: Any = Field(description="Raw unmodified payload as provided by source")
    normalized_value: Any = Field(description="Canonical normalized representation")
    context: str = Field(default="", description="Surrounding sentence, description, or execution context")
    entity_refs: List[EvidenceEntityRef] = Field(default_factory=list, description="Entities anchored in this evidence")
    related_evidence_ids: List[str] = Field(default_factory=list, description="IDs of correlated or co-occurring evidence")
    provenance: EvidenceProvenance = Field(description="Complete reproducible provenance metadata")
    confidence: EvidenceConfidence = Field(default_factory=EvidenceConfidence, description="Granular multi-dimensional confidence")
    mitre_context: Optional[MitreMatrixContext] = Field(default=None, description="Contextual MITRE metadata when applicable")
    quality_flags: List[str] = Field(default_factory=list, description="Data quality flags, warnings, or annotations")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Source-specific adapter metadata without schema dilution")

    model_config = ConfigDict(extra="forbid")


class EvidenceRelationship(BaseModel):
    """Directed relationship between entities supported by underlying evidence."""
    relationship_id: str = Field(description="Deterministic UUIDv5 relationship ID")
    source_entity_id: str = Field(description="Canonical ID of the source entity")
    relation: str = Field(description="Standardized predicate (e.g. 'uses', 'detects', 'indicates', 'mitigates')")
    target_entity_id: str = Field(description="Canonical ID of the target entity")
    relation_provenance_type: RelationProvenanceType = Field(description="Origin: source_explicit, source_structured, normalized_mapping, inferred")
    evidence_ids: List[str] = Field(default_factory=list, description="Supporting evidence IDs")
    provenance: EvidenceProvenance = Field(description="Provenance of the relationship object or extraction")
    confidence: EvidenceConfidence = Field(default_factory=EvidenceConfidence)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    model_config = ConfigDict(extra="forbid")

