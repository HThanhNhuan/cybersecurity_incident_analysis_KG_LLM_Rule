"""Configuration for ST-1: Security Ticket Ingestion, Normalization & Quality Gate."""

import hashlib
import json
from typing import Any, Dict
from pydantic import BaseModel, Field


class SecurityTicketConfig(BaseModel):
    """Configuration governing ticket ingestion, text sanitization, and quality gate scoring."""

    schema_version: str = "1.0"
    parser_version: str = "1.0"
    normalization_version: str = "1.0"

    # Input text and pre-extraction bounds
    max_raw_text_length: int = 65536
    max_title_length: int = 1000
    max_analyst_note_length: int = 10000
    max_source_url_length: int = 2048
    min_narrative_length: int = 30
    min_reject_length: int = 15

    # Extraction limits
    max_observables_per_ticket: int = 200
    max_submitted_observables: int = 200

    # Content trust annotation
    content_trust_tag: str = "untrusted_external_text"

    # Deterministic ID fingerprint options
    include_captured_at_in_fingerprint: bool = False

    # Quality Gate Weights (pre-declared engineering defaults)
    quality_weights: Dict[str, float] = Field(
        default_factory=lambda: {
            "completeness": 0.25,
            "observable_validity": 0.35,
            "content_signal": 0.25,
            "provenance": 0.15,
        }
    )

    def compute_config_hash(self) -> str:
        """Compute stable SHA-256 digest of configuration parameters."""
        d = self.model_dump(mode="json")
        canonical_json = json.dumps(d, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

