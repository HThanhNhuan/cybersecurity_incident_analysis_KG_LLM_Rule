"""Base Evidence Extractor Abstraction and Quality Accounting Models.

Provides:
- SkippedExtraction: Records candidate items explicitly evaluated but discarded with rationale.
- ExtractionResult: Container for evidence, relationships, skipped items, and telemetry.
- BaseEvidenceExtractor: Abstract base class providing common provenance builders.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from backend.adapters.base_adapter import RawSourceRecord
from backend.models.evidence import (
    DedupStrength,
    EvidenceProvenance,
    EvidenceRelationship,
    UnifiedEvidenceRecord,
)


class SkippedExtraction(BaseModel):
    """Records an item or candidate that was explicitly evaluated by an extractor but discarded.
    
    Ensures complete transparency for why certain potential indicators or entities
    were not accepted into the UnifiedEvidenceRecord catalog.
    """
    source_record_id: Optional[str] = Field(default=None, description="Originating raw record ID")
    source_collection: str = Field(description="Collection name")
    source_object_type: str = Field(description="Object type in source")
    item_value: Any = Field(description="Raw candidate value that was discarded")
    reason: str = Field(description="Explicit rationale, e.g., 'invalid_ipv4_format', 'not_found_in_enterprise_matrix', 'ambiguous_alias_filtered'")
    raw_context: Optional[str] = Field(default=None, description="Surrounding context snippet if applicable")
    found_in_other_matrix: bool = Field(default=False, description="Whether technique/tactic exists in Mobile or ICS matrix")
    matrix: Optional[str] = Field(default=None, description="ATT&CK matrix where candidate was found, e.g., 'mobile', 'ics'")

    model_config = ConfigDict(extra="forbid")


class ExtractionResult(BaseModel):
    """Aggregate result from an evidence extraction run over raw source records."""
    evidence_records: List[UnifiedEvidenceRecord] = Field(default_factory=list)
    relationships: List[EvidenceRelationship] = Field(default_factory=list)
    skipped_items: List[SkippedExtraction] = Field(default_factory=list)
    total_records_processed: int = 0
    stats: Dict[str, Any] = Field(default_factory=dict)

    model_config = ConfigDict(extra="forbid")

    def merge(self, other: ExtractionResult) -> ExtractionResult:
        """Merge another ExtractionResult into this result."""
        self.evidence_records.extend(other.evidence_records)
        self.relationships.extend(other.relationships)
        self.skipped_items.extend(other.skipped_items)
        self.total_records_processed += other.total_records_processed
        for k, v in other.stats.items():
            if isinstance(v, int):
                self.stats[k] = self.stats.get(k, 0) + v
            elif isinstance(v, dict):
                sub = self.stats.setdefault(k, {})
                for sub_k, sub_v in v.items():
                    if isinstance(sub_v, int):
                        sub[sub_k] = sub.get(sub_k, 0) + sub_v
        return self


class BaseEvidenceExtractor(ABC):
    """Abstract Base Class for deterministic threat intelligence evidence extractors."""

    @abstractmethod
    def extract(self, record: RawSourceRecord) -> ExtractionResult:
        """Transform a single RawSourceRecord into an ExtractionResult."""
        raise NotImplementedError

    def build_provenance_from_raw(
        self,
        record: RawSourceRecord,
        source_field: Optional[str],
        original_value: Any,
        span_start: Optional[int] = None,
        span_end: Optional[int] = None,
        dedup_group_id: Optional[str] = None,
        dedup_strength: DedupStrength = DedupStrength.NONE,
        representation_type: Optional[str] = None,
    ) -> EvidenceProvenance:
        """Construct EvidenceProvenance directly from RawSourceRecord without re-reading filesystem."""
        return EvidenceProvenance(
            source=record.source,
            source_collection=record.source_collection,
            source_object_type=record.source_object_type,
            source_file=record.source_file,
            source_path=record.source_path,
            source_revision=record.source_revision,
            source_file_hash=record.source_file_hash,
            source_record_hash=record.source_record_hash,
            record_hash_basis=record.record_hash_basis,
            hash_algorithm=record.hash_algorithm,
            source_record_id=record.source_record_id,
            source_field=source_field,
            span_start=span_start,
            span_end=span_end,
            original_value=original_value,
            source_url=record.source_url,
            dedup_group_id=dedup_group_id,
            dedup_strength=dedup_strength,
            representation_type=representation_type or record.metadata.get("representation_type"),
        )

