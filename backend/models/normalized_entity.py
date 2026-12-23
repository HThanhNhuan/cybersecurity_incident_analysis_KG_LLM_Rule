from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class NormalizedEntity(BaseModel):
    """Represents a canonicalized entity with aliases and provenance tracking."""

    canonical_id: str
    entity_type: str
    canonical_value: str
    display_value: str
    source: Optional[str] = None
    aliases: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)

