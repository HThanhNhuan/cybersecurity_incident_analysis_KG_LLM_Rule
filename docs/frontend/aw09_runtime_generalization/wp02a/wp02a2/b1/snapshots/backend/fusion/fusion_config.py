"""Configuration Specification for Phase EF-1: Evidence Fusion.

Defines deterministic weights, source reliability policy, candidate budgets,
and normalization parameters for EvidenceBundle generation.

IMPORTANT SCIENTIFIC NOTE:
The initial fusion weights (w_retrieval=0.40, w_graph=0.25, w_source=0.20, w_ticket=0.15)
are engineering defaults reflecting the relative confidence of entry-point retrieval,
graph corroboration, source catalog authority, and lexical ticket alignment.
They are NOT empirically tuned or optimized on HOLDOUT-Q01..Q10 benchmark labels.

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase EF-1)
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional


# Default source reliability policy based on catalog epistemological authority
DEFAULT_SOURCE_RELIABILITY_POLICY: Dict[str, float] = {
    # Curated authoritative reference taxonomies
    "mitre_attack": 1.00,
    "mitre_attack:reference_knowledge": 1.00,
    # Curated CTI-REALM technical reporting (runtime-safe portions only)
    "cti_realm": 0.85,
    "cti_realm:reference_knowledge": 0.95,
    "cti_realm:source_claim": 0.85,
    "cti_realm:observation": 0.80,
    # OSINT empirical observation feeds
    "digitalside": 0.70,
    "digitalside:observation": 0.70,
    # Direct sensor telemetry / browser events
    "browser_extension": 0.75,
    "browser_extension:observation": 0.75,
    # Fallback for unlisted or neutral sources
    "default": 0.50,
}


@dataclass
class EvidenceFusionConfig:
    """Explicit configuration parameters for deterministic EvidenceBundle fusion."""

    schema_version: str = "1.0"

    # Multi-component fusion weights (must sum to 1.0)
    w_retrieval: float = 0.40
    w_graph: float = 0.25
    w_source: float = 0.20
    w_ticket: float = 0.15

    # Evidence bundle candidate budget
    max_supporting_evidence: int = 10

    # Source catalog reliability policy mapping (source[:role] -> score in [0.0, 1.0])
    source_reliability_policy: Dict[str, float] = field(
        default_factory=lambda: dict(DEFAULT_SOURCE_RELIABILITY_POLICY)
    )

    # Retrieval score normalization parameters
    rank_decay_factor: float = 0.10  # S_rank = 1.0 / (1.0 + rank_decay_factor * (rank - 1))
    exact_match_retrieval_boost: float = 1.00  # Exact match retrieval maps to 1.0

    # Ticket match scoring parameters
    exact_observable_match_score: float = 0.90
    exact_technique_match_score: float = 0.85
    token_overlap_scale: float = 0.80
    max_token_denominator: int = 15

    # Graph context parameters
    max_graph_context_edges: int = 25
    include_graph_path_strings: bool = True

    # Explicit flat anchor protection policy (B0-F06): protects eligible exact_match flat anchors
    exact_match_anchor_protection: bool = True

    # Provenance and safety
    enforce_runtime_isolation: bool = True
    forbid_evaluation_scope: bool = True
    forbid_benchmark_ground_truth: bool = True

    def __post_init__(self) -> None:
        """Validate configuration constraints."""
        self.validate()

    def validate(self) -> None:
        """Verify weight sum constraints and boundary conditions."""
        total_weight = self.w_retrieval + self.w_graph + self.w_source + self.w_ticket
        if abs(total_weight - 1.0) > 1e-6:
            raise ValueError(
                f"Fusion weights must sum to 1.0, got {total_weight:.6f} "
                f"(retrieval={self.w_retrieval}, graph={self.w_graph}, "
                f"source={self.w_source}, ticket={self.w_ticket})"
            )

        for w_name, w_val in [
            ("w_retrieval", self.w_retrieval),
            ("w_graph", self.w_graph),
            ("w_source", self.w_source),
            ("w_ticket", self.w_ticket),
        ]:
            if not (0.0 <= w_val <= 1.0):
                raise ValueError(f"Weight {w_name} must be within [0.0, 1.0], got {w_val}")

        if self.max_supporting_evidence <= 0:
            raise ValueError(f"max_supporting_evidence must be > 0, got {self.max_supporting_evidence}")

        for k, v in self.source_reliability_policy.items():
            if not (0.0 <= v <= 1.0):
                raise ValueError(f"Source reliability for '{k}' must be within [0.0, 1.0], got {v}")

    def compute_config_hash(self) -> str:
        """Compute deterministic SHA-256 hash of the canonical configuration."""
        data = {
            "schema_version": self.schema_version,
            "w_retrieval": round(self.w_retrieval, 6),
            "w_graph": round(self.w_graph, 6),
            "w_source": round(self.w_source, 6),
            "w_ticket": round(self.w_ticket, 6),
            "max_supporting_evidence": self.max_supporting_evidence,
            "source_reliability_policy": dict(sorted(self.source_reliability_policy.items())),
            "rank_decay_factor": round(self.rank_decay_factor, 6),
            "exact_observable_match_score": round(self.exact_observable_match_score, 6),
            "exact_technique_match_score": round(self.exact_technique_match_score, 6),
            "token_overlap_scale": round(self.token_overlap_scale, 6),
        }
        canonical_json = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        """Convert config to serializable dictionary."""
        d = asdict(self)
        d["config_hash"] = self.compute_config_hash()
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EvidenceFusionConfig:
        """Instantiate config from dictionary, ignoring extra keys like config_hash."""
        valid_keys = {
            "schema_version",
            "w_retrieval",
            "w_graph",
            "w_source",
            "w_ticket",
            "max_supporting_evidence",
            "source_reliability_policy",
            "rank_decay_factor",
            "exact_match_retrieval_boost",
            "exact_observable_match_score",
            "exact_technique_match_score",
            "token_overlap_scale",
            "max_token_denominator",
            "max_graph_context_edges",
            "include_graph_path_strings",
            "exact_match_anchor_protection",
            "enforce_runtime_isolation",
            "forbid_evaluation_scope",
            "forbid_benchmark_ground_truth",
        }
        filtered = {k: v for k, v in data.items() if k in valid_keys}
        return cls(**filtered)

    def save_json(self, path: Union[str, Path]) -> None:
        """Save canonical JSON configuration to disk."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, sort_keys=True)
            f.write("\n")

    @classmethod
    def load_json(cls, path: Union[str, Path]) -> EvidenceFusionConfig:
        """Load configuration from JSON file."""
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return cls.from_dict(data)

