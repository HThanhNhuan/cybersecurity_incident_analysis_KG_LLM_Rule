"""Tickets routes for threat intelligence ticket ingestion, listing, and inspection."""

from __future__ import annotations

import hashlib
import os
import uuid
from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from backend.api.dependencies import get_db, get_ticket_repo
from backend.api.errors import (
    AppAPIException,
    ConflictException,
    NotFoundException,
    UnprocessableException,
)
from backend.api.schemas.tickets import (
    TicketCreateRequest,
    TicketListResponse,
    TicketResponse,
)
from backend.application.research_trace.ablation_models import AblationComparison

from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository
from backend.tickets.ticket_ingestion_service import TicketIngestionService
from backend.tickets.ticket_models import RawSecurityTicketInput
from backend.models.security_ticket import TicketSeverity

router = APIRouter(tags=["Tickets"])

ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


@router.post(
    "/tickets",
    response_model=TicketResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_ticket(
    payload: TicketCreateRequest,
    repo: SecurityTicketRepository = Depends(get_ticket_repo),
    db: Session = Depends(get_db),
) -> TicketResponse:
    """Ingest a new unstructured threat report or security ticket.

    Architectural Boundary (ST-1/ST-2 Separation):
    This endpoint strictly performs raw ticket ingestion and persistence (Phase APP-2 / ST-1 boundary).
    It does NOT trigger background pipelines, CTI enrichment, or rule generation.
    The live generation pipeline is decoupled and explicitly initiated via
    POST /api/v1/tickets/{ticket_id}/generation-runs.
    """
    sev = payload.severity.strip().upper()
    if sev not in ALLOWED_SEVERITIES:
        raise UnprocessableException(
            code="VALIDATION_ERROR",
            message=f"Invalid severity '{payload.severity}'. Allowed: {sorted(ALLOWED_SEVERITIES)}",
        )

    existing = repo.get_by_ticket_id(payload.ticket_id)
    if existing:
        raise ConflictException(
            code="DUPLICATE_TICKET_ID",
            message=f"Ticket with business ID '{payload.ticket_id}' already exists.",
        )

    raw_hash = hashlib.sha256(payload.raw_content.encode("utf-8")).hexdigest()

    # Authoritative ST-1 Ingestion & Quality Gate (reuse frozen ST-1)
    sev_enum = getattr(TicketSeverity, sev, TicketSeverity.INFO)
    raw_input = RawSecurityTicketInput(
        source="analyst_manual",
        page_title=payload.title,
        raw_text=payload.raw_content,
        severity=sev_enum,
    )
    normalized = TicketIngestionService().ingest(raw_input)
    observables_data = [obs.model_dump(mode="json") for obs in normalized.observables]
    quality_gate_data = normalized.quality.model_dump(mode="json")

    ticket_record = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id=payload.ticket_id,
        title=payload.title,
        severity=sev,
        status="INGESTED",
        raw_content=payload.raw_content,
        raw_hash=raw_hash,
        observables=observables_data,
        quality_gate_result=quality_gate_data,
    )

    saved = repo.save(ticket_record)
    db.commit()

    return TicketResponse.model_validate(saved)


@router.get(
    "/tickets",
    response_model=TicketListResponse,
)
def list_tickets(
    severity: Optional[str] = Query(None, description="Filter by severity level"),
    status: Optional[str] = Query(None, description="Filter by status (e.g. INGESTED, ENRICHED)"),
    limit: int = Query(50, ge=1, le=200, description="Pagination limit"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    repo: SecurityTicketRepository = Depends(get_ticket_repo),
) -> TicketListResponse:
    """List ingested security tickets with optional filtering and pagination."""
    items = repo.list_tickets(
        severity=severity.upper() if severity else None,
        status=status.upper() if status else None,
        limit=limit,
        offset=offset,
    )
    total = repo.count(
        severity=severity.upper() if severity else None,
        status=status.upper() if status else None,
    )

    return TicketListResponse(
        items=[TicketResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/tickets/{ticket_id}",
    response_model=TicketResponse,
)
def get_ticket(
    ticket_id: str,
    repo: SecurityTicketRepository = Depends(get_ticket_repo),
) -> TicketResponse:
    """Retrieve ticket details by internal UUID or business ticket ID."""
    ticket = repo.get_by_id(ticket_id)
    if not ticket:
        ticket = repo.get_by_ticket_id(ticket_id)

    if not ticket:
        raise NotFoundException(message=f"Ticket not found: {ticket_id}")

    return TicketResponse.model_validate(ticket)


@router.post(
    "/tickets/{ticket_id}/research-ablation",
    response_model=AblationComparison,
    status_code=status.HTTP_200_OK,
    summary="Run controlled ablation experiment comparing Flat Retrieval vs KG-Assisted",
)
def run_research_ablation(
    ticket_id: str,
    request: Request,
    experiment_id: Optional[str] = Query(None, description="Optional experiment identifier"),
    repo: SecurityTicketRepository = Depends(get_ticket_repo),
    db: Session = Depends(get_db),
) -> AblationComparison:
    """Execute a controlled ablation run on a ticket comparing Flat Retrieval vs KG-Assisted.

    Enforces:
    - Same synthetic input ticket.
    - Same upstream retrieval results.
    - Fail-closed if research runtime is disabled (APPLICATION_INTEGRATION_BLOCKER).
    - Fail-closed if no LLM provider is available (LLM_GENERATION_DISABLED).
    - Invariant violation detection (ABLATION_INVARIANT_VIOLATION).
    """
    ticket = repo.get_by_id(ticket_id)
    if not ticket:
        ticket = repo.get_by_ticket_id(ticket_id)

    if not ticket:
        raise NotFoundException(message=f"Ticket not found: {ticket_id}")

    from backend.application.integration import LLMRuntimeFactory, ResearchRuntimeFactory
    from backend.application.research_trace.ablation_runner import AblationRunner

    if not ResearchRuntimeFactory.is_enabled():
        raise ConflictException(
            code="APPLICATION_INTEGRATION_BLOCKER",
            message="Research runtime dependencies are not initialized or available.",
        )

    # Permit test provider injection via FastAPI app.state or explicit ALLOW_CONTROLLED_ABLATION_PROVIDER flag
    provider = getattr(request.app.state, "ablation_llm_provider", None)
    if provider is None and os.getenv("ALLOW_CONTROLLED_ABLATION_PROVIDER") == "true":
        try:
            from scripts.run_app44b_paired_ablation import RobustAblationControlledLLMProvider
            provider = RobustAblationControlledLLMProvider()
        except Exception:
            provider = None

    if provider is None:
        provider = LLMRuntimeFactory.get_llm_provider()

    if provider is None:
        raise ConflictException(
            code="LLM_GENERATION_DISABLED",
            message="Controlled ablation requires an operational LLM provider (live external LLM is not configured).",
        )

    runner = AblationRunner(
        session=db,
        runtime=ResearchRuntimeFactory.get_research_runtime(),
        llm_provider=provider,
    )

    try:
        comparison = runner.run_ablation(ticket, experiment_id=experiment_id)
        return comparison
    except ValueError as exc:
        err_msg = str(exc)
        if "experimental-invariant" in err_msg.lower() or "invariant" in err_msg.lower():
            raise ConflictException(
                code="ABLATION_INVARIANT_VIOLATION",
                message=err_msg,
            )
        raise AppAPIException(
            status_code=500,
            code="INTERNAL_SERVER_ERROR",
            message=err_msg,
        )


@router.get(
    "/research/ablation-results",
    status_code=status.HTTP_200_OK,
    summary="Retrieve structured results of the pre-computed APP-4.4B paired ablation experiment suite",
)
def get_ablation_results(
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return the structured empirical findings and paired ledger of the APP-4.4B ablation suite.

    Dynamically checks whether each pair's flat_run_id and kg_run_id exist in the currently
    connected database so the UI can distinguish live database runs from isolated archived runs.
    """
    from pathlib import Path
    import json
    from backend.persistence.models import GenerationRunRecord

    repo_root = Path(__file__).resolve().parent.parent.parent.parent
    results_path = repo_root / "docs" / "frontend" / "app44_scientific_completeness" / "kg_paired_ablation_results.json"
    if not results_path.exists():
        raise NotFoundException(message="Ablation results artifact not found.")
    with open(results_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    pairs = data.get("pairs", [])
    run_ids = set()
    for p in pairs:
        if p.get("flat_run_id"):
            run_ids.add(p["flat_run_id"])
        if p.get("kg_run_id"):
            run_ids.add(p["kg_run_id"])

    existing_ids = set()
    if run_ids:
        rows = db.query(GenerationRunRecord.id).filter(GenerationRunRecord.id.in_(list(run_ids))).all()
        existing_ids = {r[0] for r in rows}

    for p in pairs:
        p["flat_run_live_in_db"] = p.get("flat_run_id") in existing_ids
        p["kg_run_live_in_db"] = p.get("kg_run_id") in existing_ids

    return data



