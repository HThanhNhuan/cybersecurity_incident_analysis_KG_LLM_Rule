"""Data models for ST-1: Raw input, normalized observables, quality reports, and NormalizedSecurityTicket."""

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Dict, List, Optional, Tuple
from pydantic import BaseModel, Field

from backend.models.security_ticket import (
    BrowserTelemetry,
    IOCItem,
    IOCType,
    SecurityTicket,
    TicketSeverity,
)


class QualityStatus(StrEnum):
    """Overall outcome of the ticket quality evaluation."""
    PASS = "PASS"
    PASS_WITH_WARNINGS = "PASS_WITH_WARNINGS"
    REJECT = "REJECT"


class ObservableRole(StrEnum):
    """Semantic role of an observable in security analysis."""
    INDICATOR = "INDICATOR"
    DERIVED_INDICATOR = "DERIVED_INDICATOR"
    SOURCE_CONTEXT = "SOURCE_CONTEXT"
    ATTACK_REFERENCE = "ATTACK_REFERENCE"


class NetworkScope(StrEnum):
    """Network address scope categorization for IP observables."""
    PUBLIC = "public"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link_local"
    RESERVED = "reserved"
    DOCUMENTATION = "documentation"
    OTHER = "other"


class ValidationStatus(StrEnum):
    """Validation outcome for an individual extracted observable."""
    VALID = "valid"
    INVALID = "invalid"


class ObservableOccurrence(BaseModel):
    """Single provenance occurrence of an observable within raw ticket inputs."""
    source: str = Field(..., description="Extraction origin: raw_text, source_url, analyst_note, or submitted.")
    raw_value: str = Field(..., description="Original verbatim text prior to normalization.")
    char_span: Optional[Tuple[int, int]] = Field(default=None, description="Character offset (start, end) if text-extracted.")
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class SubmittedObservable(BaseModel):
    """Optional user- or extension-submitted observable in raw ticket input."""
    type: str = Field(..., description="User-reported observable type (e.g. ipv4, domain, hash).")
    value: str = Field(..., description="User-reported observable value.")
    extraction_source: Optional[str] = "submitted"
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    tags: List[str] = Field(default_factory=list)


class RawSecurityTicketInput(BaseModel):
    """Raw transport model accepting untrusted security ticket inputs from extensions, analysts, or alerts."""
    source: str = Field(default="browser_extension", description="Ingestion channel origin (e.g. browser_extension, analyst_manual, alert_replay).")
    source_url: Optional[str] = Field(default=None, description="Origin URL of alert/CTI post if applicable.")
    page_title: Optional[str] = Field(default=None, description="Page title or alert headline.")
    raw_text: Optional[str] = Field(default=None, description="Unsanitized security narrative, body text, or log snippet.")
    analyst_note: Optional[str] = Field(default=None, description="Optional annotations provided by security analyst.")
    submitted_observables: List[SubmittedObservable] = Field(default_factory=list, description="Explicit observables submitted with ticket.")
    severity: Optional[TicketSeverity] = Field(default=TicketSeverity.INFO, description="Reported or initial ticket severity.")
    captured_at: Optional[datetime] = Field(default=None, description="Timestamp of alert capture or ticket creation.")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Arbitrary transport metadata (excluded from evaluation scope).")


class NormalizedObservable(BaseModel):
    """Deterministic, validated, and provenance-preserving security observable."""
    type: str = Field(..., description="Observable type: ipv4, ipv6, domain, url, md5, sha1, sha256, cve, attack_technique_id, email.")
    raw_value: str = Field(..., description="Original raw representation before normalization.")
    normalized_value: str = Field(..., description="Canonical refanged representation.")
    extraction_source: str = Field(..., description="Origin channel or aggregated extraction sources.")
    char_span: Optional[Tuple[int, int]] = Field(default=None, description="Primary character span if extracted from text.")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Extraction and validation confidence.")
    validation_status: ValidationStatus = Field(default=ValidationStatus.VALID, description="Validation status: valid or invalid.")
    normalization_actions: List[str] = Field(default_factory=list, description="Defensive refanging and normalization operations applied.")
    network_scope: Optional[NetworkScope] = Field(default=None, description="Network scope if observable is an IP address.")
    role: ObservableRole = Field(
        default=ObservableRole.INDICATOR,
        description="Semantic role: INDICATOR, DERIVED_INDICATOR, SOURCE_CONTEXT, ATTACK_REFERENCE.",
    )
    occurrences: List[ObservableOccurrence] = Field(default_factory=list, description="All recorded source occurrences for provenance.")
    tags: List[str] = Field(default_factory=list, description="Aggregated security tags.")

    def to_ioc_item(self) -> IOCItem:
        """Convert to legacy/base IOCItem for backward compatibility with downstream retrieval."""
        try:
            ioc_type = IOCType(self.type)
        except ValueError:
            ioc_type = IOCType.OTHER

        return IOCItem(
            type=ioc_type,
            value=self.normalized_value,
            extraction_source=self.extraction_source,
            confidence=self.confidence,
            tags=list(self.tags),
        )


class TicketQualityReport(BaseModel):
    """Quality diagnostic report produced by TicketQualityGate."""
    status: QualityStatus = Field(..., description="Quality gate decision: PASS, PASS_WITH_WARNINGS, or REJECT.")
    quality_score: float = Field(..., ge=0.0, le=1.0, description="Overall composite diagnostic quality score.")
    completeness_score: float = Field(..., ge=0.0, le=1.0, description="Input completeness score.")
    observable_validity_score: float = Field(..., ge=0.0, le=1.0, description="Ratio of valid observables to candidate observables.")
    content_signal_score: float = Field(..., ge=0.0, le=1.0, description="Diagnostic narrative signal score.")
    provenance_completeness: float = Field(..., ge=0.0, le=1.0, description="Provenance completeness score.")

    valid_observable_count: int = Field(default=0, description="Number of valid unique observables.")
    invalid_observable_count: int = Field(default=0, description="Number of malformed/rejected observables.")
    duplicate_observable_count: int = Field(default=0, description="Number of duplicate occurrences collapsed.")
    observable_candidates_truncated: int = Field(default=0, description="Observable candidates truncated due to budget limit.")
    pre_extraction_truncation_count: int = Field(default=0, description="Number of pre-extraction truncation events.")

    warnings: List[str] = Field(default_factory=list, description="Non-fatal quality warnings.")
    errors: List[str] = Field(default_factory=list, description="Fatal quality errors causing rejection.")
    rejected_observables: List[Dict[str, Any]] = Field(default_factory=list, description="Diagnostic records of rejected candidate observables.")

    quality_gate_passed: bool = Field(..., description="True if status in (PASS, PASS_WITH_WARNINGS); False if REJECT.")


class IngestionProvenance(BaseModel):
    """Provenance tracking record capturing the raw ingestion context."""
    ingestion_source: str = Field(..., description="Origin source identifier.")
    source_url: Optional[str] = Field(default=None, description="Canonical source URL if present.")
    captured_at: Optional[datetime] = Field(default=None, description="Timestamp of alert capture or ticket creation if provided by source.")
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Timestamp of backend ingestion processing.")
    parser_version: str = Field(default="1.0", description="Parser version.")
    normalization_version: str = Field(default="1.0", description="Normalization service version.")
    raw_content_hash: str = Field(..., description="SHA-256 hash of raw input content.")
    submitted_observable_count: int = Field(default=0, description="Count of submitted observables.")
    extracted_observable_count: int = Field(default=0, description="Count of raw extracted observables.")
    observable_candidates_total: int = Field(default=0, description="Total observable candidates extracted before budget.")
    observable_candidates_processed: int = Field(default=0, description="Observable candidates processed within budget.")
    observable_candidates_truncated: int = Field(default=0, description="Observable candidates truncated due to budget limit.")
    raw_text_extraction_truncated: bool = Field(default=False, description="True if raw_text was truncated to max_raw_text_length before extraction.")
    analyst_note_extraction_truncated: bool = Field(default=False, description="True if analyst_note was truncated before extraction.")
    submitted_observables_truncated: int = Field(
        default=0,
        ge=0,
        description="Number of submitted observables truncated before extraction."
    )
    pre_extraction_truncation_count: int = Field(default=0, description="Total pre-extraction truncation count.")


class NormalizedSecurityTicket(SecurityTicket):
    """Normalized, validated, and quality-gated SecurityTicket suitable for downstream retrieval and evidence fusion.

    Inherits from SecurityTicket to preserve backward compatibility with tested downstream
    components while strictly defining ST-1 runtime contracts.
    """
    title: str = Field(default="", description="Sanitized ticket headline or page title.")
    description: str = Field(default="", description="Sanitized security narrative context.")
    source_url: Optional[str] = Field(default=None, description="Normalized source URL.")
    source_domain: Optional[str] = Field(default=None, description="Derived source FQDN domain.")
    analyst_note: Optional[str] = Field(default=None, description="Sanitized analyst notes.")

    # Ingestion and event timestamps
    captured_at: Optional[datetime] = Field(default=None, description="Source/event capture timestamp if provided by upstream source.")
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Timestamp of backend ingestion processing.")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Historical alias retained for backward compatibility.")

    # ST-1 rich observables
    observables: List[NormalizedObservable] = Field(default_factory=list, description="Validated, deduplicated observables.")

    # Quality and provenance
    quality: TicketQualityReport = Field(..., description="Diagnostic quality report from TicketQualityGate.")
    ingestion_provenance: IngestionProvenance = Field(..., description="Ingestion provenance record.")
    normalization_metadata: Dict[str, Any] = Field(default_factory=dict, description="Metadata including content trust tags and counters.")

    def model_post_init(self, __context: Any) -> None:
        """Synchronize base SecurityTicket fields (telemetry and iocs) for complete downstream interoperability."""
        super().model_post_init(__context)

        # Synchronize telemetry if not explicitly set
        if not self.telemetry.domain and self.source_domain:
            self.telemetry.domain = self.source_domain
        if not self.telemetry.url and self.source_url:
            self.telemetry.url = self.source_url
        if not self.telemetry.page_title and self.title:
            self.telemetry.page_title = self.title
        if not self.telemetry.page_context and self.description:
            self.telemetry.page_context = self.description

        # Synchronize base iocs list from normalized observables
        if not self.iocs and self.observables:
            self.iocs = [obs.to_ioc_item() for obs in self.observables]

