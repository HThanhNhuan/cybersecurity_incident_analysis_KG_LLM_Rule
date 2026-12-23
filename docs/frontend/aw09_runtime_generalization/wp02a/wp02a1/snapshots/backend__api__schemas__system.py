"""System domain API schemas."""

from __future__ import annotations

from typing import Any, Dict
from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    """System health check and frozen checkpoint verification."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(..., description="System status: HEALTHY")
    application: str = Field(..., description="Application name")
    api_version: str = Field(..., description="API version: v1")
    research_checkpoint: str = Field(
        ..., description="Frozen research checkpoint git SHA (f38dd00)"
    )
    app_checkpoint: str = Field(
        ..., description="Frozen persistence checkpoint git SHA (2ff3ad7)"
    )
    database: str = Field(..., description="SQLite connection status: CONNECTED")
    frozen_demo_available: bool = Field(
        ..., description="True if authoritative cases exist on disk"
    )


class CapabilitiesResponse(BaseModel):
    """Runtime component and adapter capability inspection."""

    model_config = ConfigDict(extra="forbid")

    frozen_demo: Dict[str, Any] = Field(
        ..., description="Frozen demo availability status (status: AVAILABLE)"
    )
    live_generation: Dict[str, Any] = Field(
        ...,
        description="Live generation capability description (status: AVAILABLE | CONTROLLED_ONLY | LIMITED)",
    )
    replay: Dict[str, Any] = Field(
        ..., description="Telemetry replay execution capability (status: AVAILABLE)"
    )
    controlled_evaluation: Dict[str, Any] = Field(
        ...,
        description="Scientific evaluation capability (status: AVAILABLE, scope: authoritative frozen cases only)",
    )
    components: Dict[str, str] = Field(
        ...,
        description="Status of individual adapters (retrieval, knowledge_graph, grounding_adapter, llm_drafting, webhooks). Allowed values: AVAILABLE, AVAILABLE_CONTROLLED, CONTROLLED_ONLY, LIMITED, NOT_CONFIGURED, DISABLED",
    )

