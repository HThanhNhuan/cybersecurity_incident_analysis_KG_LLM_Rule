"""Data Transfer Objects for security tickets."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from backend.persistence.models import SecurityTicketRecord


class CreateTicketInputDTO(BaseModel):
    """Input DTO for creating/ingesting a security ticket."""

    model_config = ConfigDict(extra="forbid")

    ticket_id: Optional[str] = Field(default=None, description="Optional business ticket ID")
    title: str = Field(..., min_length=1, max_length=255, description="Ticket title or subject")
    severity: str = Field(..., description="Ticket severity (e.g. HIGH, MEDIUM, LOW, INFO)")
    raw_content: str = Field(..., min_length=1, description="Raw report or alert content text")
    source: Optional[str] = Field(default="threat_report", description="CTI or alert source")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Arbitrary ticket metadata")


class SecurityTicketDTO(BaseModel):
    """Application DTO for a persisted security ticket."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    ticket_id: str
    title: str
    severity: str
    status: str
    raw_content: str
    raw_hash: str
    observables: List[Dict[str, Any]] = Field(default_factory=list)
    quality_gate_result: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_record(cls, record: SecurityTicketRecord) -> SecurityTicketDTO:
        """Convert a SecurityTicketRecord ORM entity to a DTO."""
        return cls(
            id=record.id,
            ticket_id=record.ticket_id,
            title=record.title,
            severity=record.severity,
            status=record.status,
            raw_content=record.raw_content,
            raw_hash=record.raw_hash,
            observables=record.observables or [],
            quality_gate_result=record.quality_gate_result or {},
            created_at=record.created_at,
            updated_at=record.updated_at,
        )

