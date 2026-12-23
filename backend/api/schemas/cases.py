"""Authoritative case domain API schemas."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field

from backend.api.schemas.generation import GenerationRunResponse
from backend.api.schemas.rules import RuleSummaryResponse


class AuthoritativeCaseSummary(BaseModel):
    """Summary of an authoritative frozen research case."""

    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(
        ...,
        description="Case identifier: case_01_powershell_encoded, case_02_scheduled_task, case_03_c2_network_connection",
    )
    ticket_id: str = Field(
        ..., description="Authoritative ticket business ID (e.g. TICKET-LLM-001)"
    )
    title: str = Field(..., description="Case title")
    severity: str = Field(..., description="Severity level")
    logical_rule_id: str = Field(
        ..., description="Associated logical rule group ID (e.g. LR-WIN-PS-001)"
    )
    research_checkpoint: str = Field(
        ..., description="Frozen research checkpoint git SHA (f38dd00)"
    )
    generation_run_id: Optional[str] = Field(
        None, description="Persisted generation run UUID if seeded or opened"
    )
    rule_id: Optional[str] = Field(
        None, description="Persisted compiled Sigma rule UUID if seeded or opened"
    )
    generation_architecture: Optional[str] = Field(
        None, description="Generation architecture (e.g. FROZEN_DEMO)"
    )
    replay_status: Optional[str] = Field(
        None, description="Replay status if executed (e.g. PASS, NO_MATCH, TOOL_ERROR)"
    )
    evaluation_status: Optional[str] = Field(
        None,
        description="Evaluation status if executed (e.g. EVALUATED, PARTIALLY_EVALUATED, GROUND_TRUTH_UNAVAILABLE)",
    )
    cti_sources: Optional[List[str]] = Field(
        None, description="Factually sourced CTI references if available"
    )


class AuthoritativeCaseDetail(BaseModel):
    """Full metadata and projected state of an authoritative frozen case."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    ticket_id: str
    logical_rule_id: str
    title: str
    severity: str
    threat_behavior: str
    cti_sources: List[str]
    research_checkpoint: str
    generation_architecture: str
    generation_run_id: Optional[str] = None
    rule_id: Optional[str] = None
    replay_status: Optional[str] = None
    evaluation_status: Optional[str] = None
    known_scientific_limitations: List[str] = Field(default_factory=list)


class OpenFrozenCaseResponse(BaseModel):
    """Response returned upon idempotent frozen case projection."""

    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(..., description="Projected case ID")
    generation_run: GenerationRunResponse = Field(
        ..., description="Projected generation run"
    )
    rule: Optional[RuleSummaryResponse] = Field(
        None, description="Projected Sigma rule summary"
    )


class FrozenE2CaseSummary(BaseModel):
    """Summary of a frozen E2 M3 benchmark case (task03j_e2_brgdg_v1)."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    case_role: str
    title: str
    logsource_category: str
    platform: Optional[str] = None
    description: Optional[str] = None
    incident_logsource: Optional[str] = None
    required_logsource: Optional[str] = None
    compiled_logsource: Optional[str] = None
    overall_status: str
    compiled: bool
    provisional_alignment: str
    provisional_scope: str
    sied_tp_fp_tn_fn: str
    manifest_sha256: str
    methodology_version: str
    execution_mode: str
    projected_run_id: Optional[str] = None
    projected_rule_id: Optional[str] = None
    limitations: List[str] = Field(default_factory=list)


class FrozenE2CaseDetail(FrozenE2CaseSummary):
    """Read-only, manifest-verified frozen E2 M3 case detail for Benchmark Case Modal."""

    model_config = ConfigDict(extra="forbid")

    abstained: bool = False
    abstention_reason: Optional[str] = None
    manifest_verified: bool = True
    sied_events: List[Dict[str, Any]] = Field(default_factory=list)
    observed_facts: List[Any] = Field(default_factory=list)
    reference_guidance: List[Any] = Field(default_factory=list)
    graph_evidence: List[Any] = Field(default_factory=list)
    llm_cited_graph_evidence_ids: List[str] = Field(default_factory=list)
    requirements: List[Any] = Field(default_factory=list)
    canonical_candidates: List[Any] = Field(default_factory=list)
    selected_candidate_ids: List[str] = Field(default_factory=list)
    candidate_alias_to_id: Dict[str, str] = Field(default_factory=dict)
    candidate_id_to_alias: Dict[str, str] = Field(default_factory=dict)
    model_selected_aliases: List[str] = Field(default_factory=list)
    model_selected_original_ids: List[str] = Field(default_factory=list)
    model_selected_canonical_ids: List[str] = Field(default_factory=list)
    compiled_canonical_ids: List[str] = Field(default_factory=list)
    requirement_to_candidate_support: Any = Field(default_factory=dict)
    extraction_completeness_status: Optional[str] = None
    provider_model: Optional[str] = None
    dispatch_action: Optional[str] = None
    response_recorded: bool = False
    inference_latency_seconds: Optional[float] = None
    c0_accepted: Optional[bool] = None
    behavioral_verification: Optional[Any] = None
    final_spec_dict: Optional[Dict[str, Any]] = None
    sigma_yaml: Optional[str] = None
    errors: List[Any] = Field(default_factory=list)
    artifacts: List[Dict[str, Any]] = Field(default_factory=list)
    artifact_hashes: Dict[str, Any] = Field(default_factory=dict)

