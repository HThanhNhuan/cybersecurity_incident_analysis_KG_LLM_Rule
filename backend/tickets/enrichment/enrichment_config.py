"""Configuration for ST-2: Security Ticket Enrichment and Grounding."""

import hashlib
import json
from typing import Any, Dict
from pydantic import BaseModel, Field


class SecurityTicketEnrichmentConfig(BaseModel):
    """Configuration options governing runtime-safe security ticket grounding."""
    evidence_catalog_path: str = Field(
        default="outputs/retrieval_v1/evidence_catalog_cache.json",
        description="Path to unified evidence catalog cache.",
    )
    canonical_entities_path: str = Field(
        default="outputs/v1_2_comparison/canonical_entities_v1_2.json",
        description="Path to authoritative canonical entities index.",
    )
    attack_stix_path: str = Field(
        default="datasets/attack-stix-data/enterprise-attack/enterprise-attack.json",
        description="Path to Enterprise ATT&CK STIX 2.1 JSON dataset.",
    )
    allow_strong_grounding: bool = Field(
        default=False,
        description="Whether to permit STRONG tier canonical entity resolution (default False: DETERMINISTIC only).",
    )
    max_evidence_matches_per_observable: int = Field(
        default=10,
        ge=1,
        description="Maximum evidence records to link per observable.",
    )
    max_entities_per_observable: int = Field(
        default=5,
        ge=1,
        description="Maximum canonical entities to link per observable.",
    )

    def compute_config_hash(self) -> str:
        """Compute deterministic SHA-256 hash of configuration parameters."""
        canonical = {
            "allow_strong_grounding": self.allow_strong_grounding,
            "attack_stix_path": self.attack_stix_path.replace("\\", "/"),
            "canonical_entities_path": self.canonical_entities_path.replace("\\", "/"),
            "evidence_catalog_path": self.evidence_catalog_path.replace("\\", "/"),
            "max_entities_per_observable": self.max_entities_per_observable,
            "max_evidence_matches_per_observable": self.max_evidence_matches_per_observable,
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

