"""Sigma rule catalog and verification domain API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class RuleSummaryResponse(BaseModel):
    """Concise representation of a compiled Sigma rule."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Rule UUID")
    logical_rule_id: str = Field(
        ..., description="Logical rule group ID (e.g. LR-WIN-PS-001)"
    )
    version: int = Field(..., ge=1, description="Rule version number")
    title: str = Field(..., description="Rule title")
    level: str = Field(
        ..., description="Severity level: critical, high, medium, low"
    )
    status: str = Field(..., description="Rule status: ACTIVE, INVALID")
    artifact_sha256: str = Field(
        ..., description="SHA-256 digest of compiled Sigma YAML"
    )
    authoritative_case_id: Optional[str] = Field(
        None, description="Authoritative case ID if seeded"
    )
    created_at: datetime = Field(..., description="Creation UTC timestamp")
    generation_run_id: Optional[str] = Field(
        None, description="Parent generation run UUID"
    )
    ticket_id: Optional[str] = Field(
        None, description="Source security ticket UUID"
    )
    ticket_business_id: Optional[str] = Field(
        None, description="Human readable ticket identifier"
    )
    ticket_severity: Optional[str] = Field(
        None, description="Source security ticket severity"
    )
    last_validation_score: Optional[float] = Field(
        None, description="Latest validation score (null: pySigma conformance does not produce numeric accuracy percentages)"
    )
    last_validation_status: Optional[str] = Field(
        None, description="Latest validation conformance status: PASS, FAIL, WARNING, NOT_EVALUATED, UNKNOWN"
    )
    execution_origin: Optional[str] = Field(
        None, description="Authoritative execution origin resolved from parent generation run mode (LIVE_GENERATION, FROZEN_DEMO, FROZEN_E2_RESEARCH_REPLAY, UNKNOWN)"
    )


class RuleListResponse(BaseModel):
    """Paginated collection of Sigma rules."""

    model_config = ConfigDict(extra="forbid")

    items: List[RuleSummaryResponse] = Field(
        ..., description="Page of rule summaries"
    )
    total: int = Field(..., description="Total matching rules in database")
    limit: int = Field(..., description="Applied pagination limit")
    offset: int = Field(..., description="Applied pagination offset")


class ValidationRunResponse(BaseModel):
    """External Sigma conformance validation record (RULE-2)."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Validation run UUID")
    rule_id: str = Field(..., description="Associated rule UUID")
    conformance_status: str = Field(
        ..., description="CONFORMANCE_VERIFIED, CONFORMANCE_FAILED"
    )
    pysigma_valid: bool = Field(
        ..., description="True if pySigma AST parser passed"
    )
    schema_valid: bool = Field(
        ..., description="True if official Sigma JSON Schema passed"
    )
    issues: List[Dict[str, Any]] = Field(
        default_factory=list, description="Validation warnings and errors"
    )
    evaluated_at: datetime = Field(..., description="Evaluation UTC timestamp")


class TranslationRunResponse(BaseModel):
    """Backend query translation record (RULE-3)."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Translation run UUID")
    rule_id: str = Field(..., description="Associated rule UUID")
    target_backend: str = Field(
        ..., description="Target SIEM backend (e.g. splunk)"
    )
    pipeline: Optional[str] = Field(
        None, description="Processing pipeline (e.g. sysmon)"
    )
    conversion_status: str = Field(..., description="SUCCESS, FAILED")
    query_text: Optional[str] = Field(None, description="Generated target query")
    field_compatibility: Optional[Dict[str, Any]] = Field(
        None, description="Field mapping compatibility"
    )
    pipeline_field_compatibility: Optional[Dict[str, Any]] = Field(
        None, description="Pipeline compatibility"
    )
    error_message: Optional[str] = Field(
        None, description="Error message if translation failed"
    )
    translated_at: datetime = Field(..., description="Translation UTC timestamp")


class RuleDetailResponse(RuleSummaryResponse):
    """Complete detail of a Sigma rule including YAML text and history."""

    generation_run_id: Optional[str] = Field(
        None, description="Parent generation run UUID"
    )
    detection_specification_id: Optional[str] = Field(
        None, description="Parent detection spec UUID"
    )
    sigma_yaml: str = Field(
        ..., description="Complete compiled Sigma rule YAML text"
    )
    manifest: Dict[str, Any] = Field(
        default_factory=dict, description="Compilation manifest"
    )
    artifact_path: Optional[str] = Field(
        None, description="Relative POSIX artifact path"
    )
    validations: List[ValidationRunResponse] = Field(
        default_factory=list, description="Validation history"
    )
    translations: List[TranslationRunResponse] = Field(
        default_factory=list, description="Translation history"
    )

