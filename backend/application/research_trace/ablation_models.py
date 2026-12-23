"""Data models for Controlled Research Ablation (Phase APP-3.6B).

Defines structured comparison schemas for controlled experiments comparing:
Architecture A: FLAT_RETRIEVAL_NO_KG
Architecture B: KG_ASSISTED
under identical synthetic inputs, CTI catalogs, grounding policies, and controlled LLM providers.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class AblationMetrics(BaseModel):
    """Observable factual metrics collected across generation stages."""
    model_config = ConfigDict(extra="ignore")

    retrieved_evidence_count: int = Field(default=0)
    unique_evidence_count: int = Field(default=0)
    fusion_supporting_evidence_count: int = Field(default=0)
    attack_technique_coverage: List[str] = Field(default_factory=list)
    kg_candidate_count: int = Field(default=0)
    kg_path_count: int = Field(default=0)
    context_evidence_count: int = Field(default=0)
    spec_verification_status: str = Field(default="NOT_AVAILABLE")
    sigma_conformance_status: str = Field(default="NOT_AVAILABLE")
    generation_completed_status: str = Field(default="NOT_AVAILABLE")


class AblationComparison(BaseModel):
    """Structured ablation comparison between FLAT_RETRIEVAL_NO_KG and KG_ASSISTED."""
    model_config = ConfigDict(extra="ignore")

    experiment_id: str = Field(...)
    ticket_fingerprint: str = Field(...)
    ticket_id: str = Field(...)
    provider_mode: str = Field(...)
    flat_run_id: str = Field(...)
    kg_run_id: str = Field(...)

    flat_metrics: AblationMetrics = Field(...)
    kg_metrics: AblationMetrics = Field(...)

    evidence_difference: Dict[str, Any] = Field(default_factory=dict)
    scientific_claims_supported: List[str] = Field(default_factory=list)
    scientific_claims_rejected: List[str] = Field(default_factory=list)
    summary: str = Field(default="")

