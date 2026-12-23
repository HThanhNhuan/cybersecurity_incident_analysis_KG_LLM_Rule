"""Canonical Serialization and Content Hashing for Detection Specifications (Phase LLM-1)."""

import hashlib
import json
from typing import Any, Dict

from backend.detection_spec.context_models import DetectionGenerationContext
from backend.detection_spec.detection_spec_models import DetectionSpecification


def serialize_detection_spec(spec: DetectionSpecification, indent: int = 2) -> str:
    """Deterministically serialize DetectionSpecification to indented JSON string with sorted keys."""
    spec_dict = spec.model_dump()
    return json.dumps(spec_dict, indent=indent, sort_keys=True)


def compute_detection_spec_hash(spec: DetectionSpecification) -> str:
    """Compute deterministic SHA-256 content digest of DetectionSpecification excluding volatile fields.

    Volatile fields excluded from canonical hash:
    - generated_at: volatile ISO timestamp
    """
    spec_dict = spec.model_dump()
    # Strip volatile fields
    spec_dict.pop("generated_at", None)

    canonical_json = json.dumps(spec_dict, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def serialize_context(context: DetectionGenerationContext, indent: int = 2) -> str:
    """Deterministically serialize DetectionGenerationContext to indented JSON string with sorted keys."""
    ctx_dict = context.model_dump()
    return json.dumps(ctx_dict, indent=indent, sort_keys=True)


def compute_context_hash(context: DetectionGenerationContext) -> str:
    """Compute deterministic SHA-256 content digest of DetectionGenerationContext excluding volatile timestamps."""
    ctx_dict = context.model_dump()
    if "context_provenance" in ctx_dict and isinstance(ctx_dict["context_provenance"], dict):
        ctx_dict["context_provenance"] = dict(ctx_dict["context_provenance"])
        ctx_dict["context_provenance"].pop("assembled_at", None)
        ctx_dict["context_provenance"].pop("bundle_generated_at", None)
    if "evidence_bundle_summary" in ctx_dict and isinstance(ctx_dict["evidence_bundle_summary"], dict):
        ctx_dict["evidence_bundle_summary"] = dict(ctx_dict["evidence_bundle_summary"])
        ctx_dict["evidence_bundle_summary"].pop("generated_at", None)

    canonical_json = json.dumps(ctx_dict, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

