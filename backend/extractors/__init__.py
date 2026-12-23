"""Evidence Extractors package for Multi-Source Threat Intelligence."""

from backend.extractors.base_extractor import (
    BaseEvidenceExtractor,
    ExtractionResult,
    SkippedExtraction,
)
from backend.extractors.cti_text_evidence_extractor import CTITextEvidenceExtractor
from backend.extractors.structured_evidence_extractor import StructuredEvidenceExtractor

__all__ = [
    "BaseEvidenceExtractor",
    "ExtractionResult",
    "SkippedExtraction",
    "StructuredEvidenceExtractor",
    "CTITextEvidenceExtractor",
]

