"""Phase ST-1: Security Ticket Ingestion, Observable Extraction, Normalization & Quality Gate."""

from backend.tickets.observable_extractor import ObservableExtractor, RawCandidateObservable
from backend.tickets.observable_normalizer import ObservableNormalizer
from backend.tickets.st1_config import SecurityTicketConfig
from backend.tickets.ticket_ingestion_service import ST1_TICKET_NAMESPACE, TicketIngestionService
from backend.tickets.ticket_models import (
    IngestionProvenance,
    NetworkScope,
    NormalizedObservable,
    NormalizedSecurityTicket,
    ObservableOccurrence,
    ObservableRole,
    QualityStatus,
    RawSecurityTicketInput,
    SubmittedObservable,
    TicketQualityReport,
    ValidationStatus,
)
from backend.tickets.ticket_quality_gate import TicketQualityGate
from backend.tickets.ticket_serializer import TicketSerializer
from backend.tickets.enrichment import (
    AttackGrounding,
    AttackReferenceGrounder,
    CanonicalGrounder,
    EnrichedSecurityTicket,
    EnrichmentProvenance,
    EnrichmentQualityReport,
    GroundedEntity,
    GroundedEvidenceReference,
    MatchStrength,
    RuntimeEvidenceIndex,
    SecurityTicketEnrichmentConfig,
    TicketEnrichmentService,
    compute_enrichment_hash,
    enriched_ticket_to_retrieval_input,
    serialize_enriched_ticket,
    to_canonical_json,
)

__all__ = [
    "SecurityTicketConfig",
    "QualityStatus",
    "NetworkScope",
    "ValidationStatus",
    "ObservableOccurrence",
    "SubmittedObservable",
    "RawSecurityTicketInput",
    "ObservableRole",
    "NormalizedObservable",
    "TicketQualityReport",
    "IngestionProvenance",
    "NormalizedSecurityTicket",
    "RawCandidateObservable",
    "ObservableExtractor",
    "ObservableNormalizer",
    "TicketQualityGate",
    "TicketIngestionService",
    "ST1_TICKET_NAMESPACE",
    "TicketSerializer",
    # ST-2 Grounding & Enrichment
    "AttackGrounding",
    "AttackReferenceGrounder",
    "CanonicalGrounder",
    "EnrichedSecurityTicket",
    "EnrichmentProvenance",
    "EnrichmentQualityReport",
    "GroundedEntity",
    "GroundedEvidenceReference",
    "MatchStrength",
    "RuntimeEvidenceIndex",
    "SecurityTicketEnrichmentConfig",
    "TicketEnrichmentService",
    "compute_enrichment_hash",
    "enriched_ticket_to_retrieval_input",
    "serialize_enriched_ticket",
    "to_canonical_json",
]

