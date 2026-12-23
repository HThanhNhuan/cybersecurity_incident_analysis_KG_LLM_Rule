"""Evidence Resolution and Phase 3 Scientific Trace API routes."""

from __future__ import annotations

import logging
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.api.dependencies import get_db
from backend.api.errors import NotFoundException
from backend.api.schemas.evidence import (
    EvidenceDetailResponse,
    Phase3ScientificTraceResponse,
    RunScopedEvidenceResponse,
)
from backend.application.services.evidence_resolution_service import EvidenceResolutionService

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Evidence & Trace"])
_service = EvidenceResolutionService()


@router.get(
    "/evidence/{evidence_id}",
    response_model=EvidenceDetailResponse,
    summary="Resolve evidence record from authoritative catalogs or frozen benchmarks",
)
def get_evidence_detail(evidence_id: str) -> EvidenceDetailResponse:
    """Resolve an evidence record globally across catalog and frozen benchmarks."""
    res = _service.resolve_global(evidence_id)
    if res.get("resolution_status") == "REFERENCE_UNRESOLVED":
        logger.debug("Evidence '%s' could not be resolved from authoritative catalog.", evidence_id)
    return EvidenceDetailResponse.model_validate(res)


@router.get(
    "/generation-runs/{run_id}/evidence/{evidence_id}",
    response_model=RunScopedEvidenceResponse,
    summary="Resolve evidence record with run-scoped execution lifecycle attribution",
)
def get_run_scoped_evidence(
    run_id: str,
    evidence_id: str,
    db: Session = Depends(get_db),
) -> RunScopedEvidenceResponse:
    """Resolve evidence with run-specific retrieval, KG, fusion, prompt injection, and claim support trace."""
    res = _service.resolve_run_scoped(run_id=run_id, evidence_id=evidence_id, session=db)
    if res.get("resolution_status") == "RUN_NOT_FOUND":
        raise NotFoundException(message=f"Generation run '{run_id}' was not found.")
    return RunScopedEvidenceResponse.model_validate(res)


@router.get(
    "/generation-runs/{run_id}/phase3-scientific-trace",
    response_model=Phase3ScientificTraceResponse,
    summary="Retrieve comprehensive Phase 3 Scientific Trace for a generation run",
)
def get_phase3_scientific_trace(
    run_id: str,
    db: Session = Depends(get_db),
) -> Phase3ScientificTraceResponse:
    """Retrieve full Phase 3 intelligence-to-detection trace across retrieval, KG, fusion, draft, and verification."""
    try:
        trace_data = _service.build_phase3_scientific_trace(run_id=run_id, session=db)
        return Phase3ScientificTraceResponse.model_validate(trace_data)
    except ValueError as exc:
        raise NotFoundException(message=str(exc))
    except Exception as exc:
        logger.exception("Error building Phase 3 scientific trace for run '%s': %s", run_id, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate Phase 3 scientific trace: {exc}",
        )
