"""Data Transfer Objects for Sigma rules, validation, and translation runs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from backend.persistence.models import (
    SigmaRuleRecord,
    TranslationRunRecord,
    ValidationRunRecord,
)


class ValidationRunDTO(BaseModel):
    """DTO representing an external Sigma validation run (RULE-2)."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    rule_id: str
    conformance_status: str
    pysigma_valid: bool
    schema_valid: bool
    issues: List[Dict[str, Any]] = Field(default_factory=list)
    evaluated_at: datetime

    @classmethod
    def from_record(cls, record: ValidationRunRecord) -> ValidationRunDTO:
        return cls(
            id=record.id,
            rule_id=record.rule_id,
            conformance_status=record.conformance_status,
            pysigma_valid=record.pysigma_valid,
            schema_valid=record.schema_valid,
            issues=record.issues or [],
            evaluated_at=record.evaluated_at,
        )


class TranslationRunDTO(BaseModel):
    """DTO representing a backend query translation run (RULE-3)."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    rule_id: str
    target_backend: str
    pipeline: Optional[str] = None
    conversion_status: str
    query_text: Optional[str] = None
    field_compatibility: Optional[Dict[str, Any]] = None
    pipeline_field_compatibility: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    translated_at: datetime

    @classmethod
    def from_record(cls, record: TranslationRunRecord) -> TranslationRunDTO:
        return cls(
            id=record.id,
            rule_id=record.rule_id,
            target_backend=record.target_backend,
            pipeline=record.pipeline,
            conversion_status=record.conversion_status,
            query_text=record.query_text,
            field_compatibility=record.field_compatibility,
            pipeline_field_compatibility=record.pipeline_field_compatibility,
            error_message=record.error_message,
            translated_at=record.translated_at,
        )


class SigmaRuleDTO(BaseModel):
    """DTO representing a compiled, immutable Sigma rule."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    logical_rule_id: str
    version: int
    generation_run_id: Optional[str] = None
    detection_specification_id: Optional[str] = None
    title: str
    level: str
    sigma_yaml: str
    manifest: Dict[str, Any] = Field(default_factory=dict)
    artifact_path: Optional[str] = None
    artifact_sha256: str
    authoritative_case_id: Optional[str] = None
    status: str
    created_at: datetime
    validations: List[ValidationRunDTO] = Field(default_factory=list)
    translations: List[TranslationRunDTO] = Field(default_factory=list)

    @classmethod
    def from_record(cls, record: SigmaRuleRecord) -> SigmaRuleDTO:
        return cls(
            id=record.id,
            logical_rule_id=record.logical_rule_id,
            version=record.version,
            generation_run_id=record.generation_run_id,
            detection_specification_id=record.detection_specification_id,
            title=record.title,
            level=record.level,
            sigma_yaml=record.sigma_yaml,
            manifest=record.manifest or {},
            artifact_path=record.artifact_path,
            artifact_sha256=record.artifact_sha256,
            authoritative_case_id=getattr(record, "authoritative_case_id", None),
            status=record.status,
            created_at=record.created_at,
            validations=(
                [ValidationRunDTO.from_record(v) for v in record.validation_runs]
                if record.validation_runs
                else []
            ),
            translations=(
                [TranslationRunDTO.from_record(t) for t in record.translation_runs]
                if record.translation_runs
                else []
            ),
        )

