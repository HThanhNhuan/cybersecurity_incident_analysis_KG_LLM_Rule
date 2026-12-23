"""Security ticket domain API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List
from pydantic import BaseModel, ConfigDict, Field


class TicketCreateRequest(BaseModel):
    """Input payload to ingest a new security ticket."""

    model_config = ConfigDict(extra="forbid")

    ticket_id: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Unique business ticket ID (e.g. TICKET-CUSTOM-001)",
    )
    title: str = Field(
        ..., min_length=1, max_length=255, description="Threat report or incident title"
    )
    severity: str = Field(
        ..., description="Severity level: CRITICAL, HIGH, MEDIUM, LOW, INFO"
    )
    raw_content: str = Field(
        ..., min_length=1, description="Raw CTI report text or analyst observation"
    )


class TicketResponse(BaseModel):
    """Persisted security ticket representation."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Internal primary key UUID")
    ticket_id: str = Field(..., description="Unique business ticket ID")
    title: str = Field(..., description="Ticket title")
    severity: str = Field(..., description="Severity level")
    status: str = Field(..., description="Ingestion status: INGESTED, ENRICHED")
    raw_content: str = Field(..., description="Raw report text")
    raw_hash: str = Field(..., description="SHA-256 digest of raw_content")
    observables: List[Dict[str, Any]] = Field(
        default_factory=list, description="Extracted ST-1 observables"
    )
    quality_gate_result: Dict[str, Any] = Field(
        default_factory=dict, description="ST-1 quality gate evaluation"
    )
    created_at: datetime = Field(..., description="Ingestion UTC timestamp")
    updated_at: datetime = Field(..., description="Last update UTC timestamp")


class TicketListResponse(BaseModel):
    """Paginated collection of security tickets."""

    model_config = ConfigDict(extra="forbid")

    items: List[TicketResponse] = Field(..., description="Page of ticket records")
    total: int = Field(..., description="Total matching tickets in database")
    limit: int = Field(..., description="Applied pagination limit")
    offset: int = Field(..., description="Applied pagination offset")

