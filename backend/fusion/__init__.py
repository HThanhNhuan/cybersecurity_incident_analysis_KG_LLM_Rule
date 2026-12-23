"""Evidence Fusion Package for Phase EF-1.

Exports:
- EvidenceBundle, FusedEvidenceItem, GraphContextItem, DetectionContext, ProvenanceSummary, TicketSummary
- CandidateOrigin, ScoreTrace
- EvidenceFusionConfig, DEFAULT_SOURCE_RELIABILITY_POLICY
- ScoreNormalizer
- BundleSerializer, EF1_BUNDLE_NAMESPACE
- EvidenceFusionService
"""

from backend.fusion.bundle_serializer import BundleSerializer, EF1_BUNDLE_NAMESPACE
from backend.fusion.evidence_fusion_service import EvidenceFusionService
from backend.fusion.fusion_config import (
    DEFAULT_SOURCE_RELIABILITY_POLICY,
    EvidenceFusionConfig,
)
from backend.fusion.fusion_models import (
    CandidateOrigin,
    DetectionContext,
    EvidenceBundle,
    FusedEvidenceItem,
    GraphContextItem,
    GraphContextOrigin,
    ProvenanceSummary,
    ScoreTrace,
    TicketSummary,
)
from backend.fusion.score_normalizer import ScoreNormalizer

__all__ = [
    "BundleSerializer",
    "CandidateOrigin",
    "DetectionContext",
    "DEFAULT_SOURCE_RELIABILITY_POLICY",
    "EF1_BUNDLE_NAMESPACE",
    "EvidenceBundle",
    "EvidenceFusionConfig",
    "EvidenceFusionService",
    "FusedEvidenceItem",
    "GraphContextItem",
    "GraphContextOrigin",
    "ProvenanceSummary",
    "ScoreNormalizer",
    "ScoreTrace",
    "TicketSummary",
]

