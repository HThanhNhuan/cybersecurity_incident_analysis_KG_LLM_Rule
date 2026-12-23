"""SQLAlchemy ORM models for the application layer.

Implements the 10 approved relational tables:
1. security_tickets
2. generation_runs
3. generation_steps
4. evidence_snapshots
5. detection_specifications
6. sigma_rules
7. validation_runs
8. translation_runs
9. replay_runs
10. evaluation_runs

All primary and foreign keys are UUID strings (String(36)).
Timestamps are UTC DateTime objects.
Rules enforce append-only immutability with UniqueConstraint(logical_rule_id, version).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.persistence.database import Base


def generate_uuid() -> str:
    """Generate a canonical UUID4 string."""
    return str(uuid.uuid4())


def utc_now() -> datetime:
    """Return current UTC datetime."""
    return datetime.now(timezone.utc)


class SecurityTicketRecord(Base):
    """Represents ingested security tickets (ST-1)."""

    __tablename__ = "security_tickets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    ticket_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    raw_content: Mapped[str] = mapped_column(Text, nullable=False)
    raw_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    observables: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    quality_gate_result: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    # Relationships
    generation_runs: Mapped[List[GenerationRunRecord]] = relationship(
        "GenerationRunRecord", back_populates="ticket"
    )


class GenerationRunRecord(Base):
    """Tracks the lifecycle of detection rule generation."""

    __tablename__ = "generation_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    ticket_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_tickets.id"), index=True, nullable=False
    )
    mode: Mapped[str] = mapped_column(String(32), nullable=False)  # FROZEN_DEMO or LIVE_GENERATION
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # RUNNING, COMPLETED, FAILED
    current_stage: Mapped[str] = mapped_column(String(32), nullable=False)
    research_checkpoint: Mapped[str] = mapped_column(String(32), nullable=False, default="f38dd00")
    authoritative_case_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, default=None)
    generation_architecture: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, default=None)
    error_code: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    safe_error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    internal_debug_trace: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    ticket: Mapped[SecurityTicketRecord] = relationship(
        "SecurityTicketRecord", back_populates="generation_runs"
    )
    steps: Mapped[List[GenerationStepRecord]] = relationship(
        "GenerationStepRecord",
        back_populates="generation_run",
        order_by="GenerationStepRecord.step_order",
    )
    evidence_snapshot: Mapped[Optional[EvidenceSnapshotRecord]] = relationship(
        "EvidenceSnapshotRecord", back_populates="generation_run", uselist=False
    )
    detection_specification: Mapped[Optional[DetectionSpecificationRecord]] = relationship(
        "DetectionSpecificationRecord", back_populates="generation_run", uselist=False
    )
    sigma_rules: Mapped[List[SigmaRuleRecord]] = relationship(
        "SigmaRuleRecord", back_populates="generation_run"
    )


class GenerationStepRecord(Base):
    """Granular stage execution audit trail for a generation run."""

    __tablename__ = "generation_steps"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    generation_run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("generation_runs.id"), index=True, nullable=False
    )
    stage_name: Mapped[str] = mapped_column(String(32), nullable=False)
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # SUCCESS, FAILED, SKIPPED, NOT_AVAILABLE
    execution_mode: Mapped[str] = mapped_column(
        String(32), nullable=False, default="EXECUTED"
    )  # EXECUTED, IMPORTED_FROZEN, NOT_AVAILABLE, SKIPPED
    duration_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    source_artifact_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    source_artifact_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    step_metadata: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    generation_run: Mapped[GenerationRunRecord] = relationship(
        "GenerationRunRecord", back_populates="steps"
    )


class EvidenceSnapshotRecord(Base):
    """Provenance pointers linking relational records to file-backed research assets."""

    __tablename__ = "evidence_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    generation_run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("generation_runs.id"), unique=True, index=True, nullable=False
    )
    retrieval_artifact_path: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    retrieval_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    kg_artifact_path: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    kg_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    fusion_artifact_path: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    fusion_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    bundle_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    summary_json: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    generation_run: Mapped[GenerationRunRecord] = relationship(
        "GenerationRunRecord", back_populates="evidence_snapshot"
    )


class DetectionSpecificationRecord(Base):
    """Authoritative validated detection specifications produced during generation."""

    __tablename__ = "detection_specifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    generation_run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("generation_runs.id"), unique=True, index=True, nullable=False
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    validation_status: Mapped[str] = mapped_column(String(32), nullable=False)  # VERIFIED, NEEDS_REVISION
    validated_confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    attack_techniques: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    log_source: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    selection_conditions: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    filters: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    condition: Mapped[str] = mapped_column(String(255), nullable=False)
    spec_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    generation_run: Mapped[GenerationRunRecord] = relationship(
        "GenerationRunRecord", back_populates="detection_specification"
    )
    sigma_rules: Mapped[List[SigmaRuleRecord]] = relationship(
        "SigmaRuleRecord", back_populates="detection_specification"
    )


class SigmaRuleRecord(Base):
    """Append-only detection rule repository."""

    __tablename__ = "sigma_rules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    logical_rule_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    generation_run_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("generation_runs.id"), nullable=True
    )
    detection_specification_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("detection_specifications.id"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    level: Mapped[str] = mapped_column(String(32), nullable=False)  # critical, high, medium, low
    sigma_yaml: Mapped[str] = mapped_column(Text, nullable=False)
    manifest: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    artifact_path: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    authoritative_case_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, default=None)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    __table_args__ = (
        UniqueConstraint("logical_rule_id", "version", name="uq_sigma_rule_logical_version"),
    )

    # Relationships
    generation_run: Mapped[Optional[GenerationRunRecord]] = relationship(
        "GenerationRunRecord", back_populates="sigma_rules"
    )
    detection_specification: Mapped[Optional[DetectionSpecificationRecord]] = relationship(
        "DetectionSpecificationRecord", back_populates="sigma_rules"
    )
    validation_runs: Mapped[List[ValidationRunRecord]] = relationship(
        "ValidationRunRecord", back_populates="sigma_rule"
    )
    translation_runs: Mapped[List[TranslationRunRecord]] = relationship(
        "TranslationRunRecord", back_populates="sigma_rule"
    )
    replay_runs: Mapped[List[ReplayRunRecord]] = relationship(
        "ReplayRunRecord", back_populates="sigma_rule"
    )
    evaluation_runs: Mapped[List[EvaluationRunRecord]] = relationship(
        "EvaluationRunRecord", back_populates="sigma_rule"
    )


class ValidationRunRecord(Base):
    """Results of external Sigma conformance validation (RULE-2)."""

    __tablename__ = "validation_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("sigma_rules.id"), index=True, nullable=False
    )
    conformance_status: Mapped[str] = mapped_column(String(32), nullable=False)
    pysigma_valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    schema_valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    issues: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    sigma_rule: Mapped[SigmaRuleRecord] = relationship(
        "SigmaRuleRecord", back_populates="validation_runs"
    )


class TranslationRunRecord(Base):
    """Results of backend query translation and schema compatibility (RULE-3)."""

    __tablename__ = "translation_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("sigma_rules.id"), index=True, nullable=False
    )
    target_backend: Mapped[str] = mapped_column(String(32), nullable=False, default="splunk")
    pipeline: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    conversion_status: Mapped[str] = mapped_column(String(32), nullable=False)  # SUCCESS, FAILED
    query_text: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    field_compatibility: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    pipeline_field_compatibility: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    translated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    sigma_rule: Mapped[SigmaRuleRecord] = relationship(
        "SigmaRuleRecord", back_populates="translation_runs"
    )


class ReplayRunRecord(Base):
    """Telemetry execution and raw alert capture (RULE-4)."""

    __tablename__ = "replay_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("sigma_rules.id"), index=True, nullable=False
    )
    replay_status: Mapped[str] = mapped_column(String(32), nullable=False)  # PASS, NO_MATCH, TOOL_ERROR
    telemetry_source: Mapped[str] = mapped_column(String(128), nullable=False)
    events_evaluated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    match_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    execution_error_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    raw_matches: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    sigma_rule: Mapped[SigmaRuleRecord] = relationship(
        "SigmaRuleRecord", back_populates="replay_runs"
    )


class EvaluationRunRecord(Base):
    """Independent benchmark evaluation results (RULE-5)."""

    __tablename__ = "evaluation_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("sigma_rules.id"), index=True, nullable=False
    )
    evaluation_status: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # EVALUATED, PARTIALLY_EVALUATED, GROUND_TRUTH_UNAVAILABLE
    ground_truth_status: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # AVAILABLE, GROUND_TRUTH_UNAVAILABLE, LEAKAGE_EXCLUDED
    benchmark_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # CONTROLLED_PROCEDURE_DERIVED, EMPIRICAL_LABELED, NONE
    leakage_status: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # CLEAN, UNRESOLVED, LEAKAGE_CONFIRMED
    tp: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    fp: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    tn: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    fn: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    precision: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    recall: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    f1_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    false_positive_rate: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    evidence_card_json: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    sigma_rule: Mapped[SigmaRuleRecord] = relationship(
        "SigmaRuleRecord", back_populates="evaluation_runs"
    )


class WebhookDeliveryRecord(Base):
    """Outbound webhook delivery event log."""

    __tablename__ = "webhook_deliveries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    event_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    target_url: Mapped[str] = mapped_column(String(512), nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    delivery_status: Mapped[str] = mapped_column(
        String(32), default="PENDING", nullable=False
    )  # PENDING, DELIVERED, FAILED, DISABLED
    last_http_status: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    last_attempt_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    delivered_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )




class DraftRevisionAttemptRecord(Base):
    """Immutable, additive revision-attempt record (APP-4.4C-SUP).

    Subordinate to canonical Stage 8/9 (NOT a pipeline stage). Rows are insert-only; the original
    draft and earlier attempts are never overwritten.
    """

    __tablename__ = "draft_revision_attempts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    revision_session_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    generation_run_id: Mapped[Optional[str]] = mapped_column(String(36), index=True, nullable=True)
    ticket_ref: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    policy: Mapped[str] = mapped_column(String(32), nullable=False)
    original_draft_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    original_draft_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    parent_attempt_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    attempt_index: Mapped[int] = mapped_column(Integer, nullable=False)
    engine_class: Mapped[str] = mapped_column(String(64), nullable=False)
    execution_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    provenance_category: Mapped[str] = mapped_column(String(32), nullable=False)
    prompt_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    feedback_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    original_validation_status: Mapped[str] = mapped_column(String(32), nullable=False)
    applied_error_codes: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    payload: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    revised_draft_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(48), nullable=False)
    failure_reason: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    duration_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
