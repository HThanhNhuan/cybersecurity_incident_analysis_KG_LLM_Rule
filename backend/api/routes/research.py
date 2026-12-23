"""Read-only E2 Research Summary API route (FINAL06B, 0 LLM calls)."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, HTTPException

from backend.application.services.e2_research_service import (
    E2ResearchArtifactError,
    build_e2_research_summary,
)

router = APIRouter(tags=["Research"])


@router.get("/research/e2-summary")
def get_e2_research_summary() -> Dict[str, Any]:
    """Return authoritative source-derived E2 research summary (read-only)."""
    try:
        return build_e2_research_summary()
    except E2ResearchArtifactError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
