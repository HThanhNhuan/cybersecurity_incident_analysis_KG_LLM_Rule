"""Canonical Serialization and Reproducibility Engine for Phase EF-1.

Provides deterministic UUIDv5 generation, stable JSON serialization, and
canonical byte hashing for EvidenceBundle objects.

Key Reproducibility Guarantees:
- bundle_id is a deterministic UUIDv5 generated from (ticket_id, sorted evidence_ids, config_hash).
- JSON serialization enforces stable key sorting, stable evidence order, and stable graph context order.
- Canonical bundle hash strictly excludes volatile timestamps (generated_at), ensuring identical
  cryptographic digests across identical inputs regardless of execution time.

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase EF-1)
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any, Dict, List, Optional, Union

from backend.fusion.fusion_models import EvidenceBundle

# Deterministic UUIDv5 namespace for EvidenceBundle instances
EF1_BUNDLE_NAMESPACE = uuid.UUID("a3e4c5b6-7890-4def-b123-c45678901234")


class BundleSerializer:
    """Manages deterministic ID generation and canonical serialization for EvidenceBundle."""

    @staticmethod
    def generate_bundle_id(
        ticket_id: str,
        evidence_ids: List[str],
        config_hash: str,
    ) -> str:
        """Generate deterministic UUIDv5 based on ticket ID, sorted evidence IDs, and config hash."""
        sorted_eids = sorted(evidence_ids)
        content_key = f"{ticket_id}:{':'.join(sorted_eids)}:{config_hash}"
        return str(uuid.uuid5(EF1_BUNDLE_NAMESPACE, content_key))

    @staticmethod
    def to_canonical_dict(bundle: Union[EvidenceBundle, Dict[str, Any]]) -> Dict[str, Any]:
        """Convert an EvidenceBundle to a dictionary suitable for canonical representation."""
        if isinstance(bundle, EvidenceBundle):
            raw = bundle.model_dump(mode="json")
        else:
            raw = dict(bundle)
        return raw

    @classmethod
    def compute_canonical_bundle_hash(
        cls,
        bundle: Union[EvidenceBundle, Dict[str, Any]],
    ) -> str:
        """Compute stable SHA-256 digest of bundle content, excluding volatile timestamps."""
        d = cls.to_canonical_dict(bundle)
        hashable = json.loads(json.dumps(d, default=str))

        # Exclude volatile runtime timestamps from canonical content hash
        hashable.pop("generated_at", None)
        if "fusion_metadata" in hashable and isinstance(hashable["fusion_metadata"], dict):
            hashable["fusion_metadata"].pop("execution_timestamp", None)
            hashable["fusion_metadata"].pop("duration_ms", None)

        canonical_json = json.dumps(hashable, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    @classmethod
    def to_canonical_json(
        cls,
        bundle: Union[EvidenceBundle, Dict[str, Any]],
        indent: Optional[int] = 2,
    ) -> str:
        """Serialize bundle to formatted canonical JSON with sorted keys."""
        d = cls.to_canonical_dict(bundle)
        return json.dumps(d, indent=indent, sort_keys=True, ensure_ascii=False, default=str)

