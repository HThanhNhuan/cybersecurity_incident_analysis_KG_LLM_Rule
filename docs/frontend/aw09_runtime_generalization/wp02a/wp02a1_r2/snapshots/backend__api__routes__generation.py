"""Rule generation routes for live runs and stage execution inspection."""

from __future__ import annotations

import logging
from typing import List, Optional
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from backend.api.dependencies import (
    get_db,
    get_generation_repo,
    get_generation_workflow,
    get_rule_repo,
    get_ticket_repo,
    get_webhook_service,
)
from backend.api.errors import (
    AppAPIException,
    ConflictException,
    NotFoundException,
    UnprocessableException,
)
from backend.api.schemas.generation import (
    GenerationCreateRequest,
    GenerationRunListResponse,
    GenerationRunResponse,
)
from backend.application.dto import GenerationRunDTO
from backend.application.research_trace import ResearchTraceService
from backend.application.research_trace.trace_models import ResearchIntegrationTrace
from backend.application.services.phase4_evidence_service import Phase4EvidenceService
from backend.api.schemas.phase4 import (
    Stage9DiagnosticsResponse,
    SpecificationToSigmaTraceResponse,
    RuleConformanceEvidenceResponse,
    ArtifactIntegrityResponse,
)
from backend.application.services import GenerationWorkflowService
from backend.application.webhooks import WebhookEventFactory, WebhookService
from backend.persistence.repositories import (
    GenerationRunRepository,
    SecurityTicketRepository,
    SigmaRuleRepository,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Generation"])

CONFLICT_ERRORS = {
    "APPLICATION_INTEGRATION_BLOCKER",
    "LLM_GENERATION_DISABLED",
    "LLM_CONFIGURATION_ERROR",
    "CONFLICTING_LLM_POLICY_FLAGS",
    "CONFLICTING_LLM_PROVIDER_FLAGS",
    "AMBIGUOUS_DUAL_LIVE_PROVIDERS",
    "INVALID_EXECUTION_POLICY",
    "UNSUPPORTED_LLM_PROVIDER",
    "EXTERNAL_STRICT_REJECTS_CONTROLLED_OVERRIDE",
    "EXTERNAL_STRICT_REJECTS_DIRECT_INJECTION",
    "UNTRUSTED_UNKNOWN_PROVIDER_REJECTED",
    "CONTROLLED_ONLY_REJECTS_OVERRIDE",
    "CONTROLLED_ONLY_REJECTS_EXTERNAL_INJECTION",
    "CONTROLLED_ONLY_REJECTS_UNKNOWN_PROVIDER",
    "PROVIDER_VENDOR_MISMATCH",
    "CONFIGURED_MODEL_MISMATCH",
    "SPOOFED_PROVIDER_IDENTITY_REJECTED",
    "CONTROLLED_LLM_DISABLED",
    "GEMINI_LIVE_DISABLED",
    "GEMINI_KEY_MISSING",
    "GEMINI_MODEL_MISSING",
    "OPENAI_LIVE_DISABLED",
    "OPENAI_KEY_MISSING",
    "OPENAI_MODEL_MISSING",
}
UNPROCESSABLE_ERRORS = {
    "DETECTION_SPEC_NOT_VERIFIED",
    "COMPILATION_FAILED",
    "SIGMA_CONFORMANCE_FAILED",
    "VALIDATION_ERROR",
}


@router.post(
    "/tickets/{ticket_id}/generation-runs",
    response_model=GenerationRunResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_generation_run(
    ticket_id: str,
    payload: GenerationCreateRequest,
    ticket_repo: SecurityTicketRepository = Depends(get_ticket_repo),
    workflow: GenerationWorkflowService = Depends(get_generation_workflow),
    webhook_service: WebhookService = Depends(get_webhook_service),
) -> GenerationRunResponse:
    """Execute live rule generation starting from an ingested security ticket.

    Architectural Boundary (Generation Pipeline Scope):
    Unlike POST /api/v1/tickets which only persists raw input (ST-1), this endpoint
    triggers the rule generation pipeline, orchestrating:
      Security Ticket
      → ST-1 Ticket Ingestion
      → ST-2 Ticket Enrichment
      → Hybrid Retrieval
      → optional Runtime KG
      → Evidence Fusion
      → Detection Context Assembly
      → LLM-assisted DetectionSpecificationDraft
      → DetectionSpecValidator
      → authoritative DetectionSpecification
      → Deterministic Sigma Compilation
      → External Sigma Conformance
      → RULE_READY

    Downstream Workflow Separation:
    - Generation terminates at RULE_READY upon successful Sigma compilation and
      external Sigma conformance validation.
    - Optional Splunk translation is downstream and does not define RULE_READY.
    - ReplayWorkflowService is an independent workflow triggered via
      POST /api/v1/rules/{rule_id}/replay-runs.
    - EvaluationWorkflowService is an independent workflow triggered via
      POST /api/v1/rules/{rule_id}/evaluation-runs.
    - Generation runs do NOT execute replay or evaluation.
    """
    ticket = ticket_repo.get_by_id(ticket_id)
    if not ticket:
        ticket = ticket_repo.get_by_ticket_id(ticket_id)

    if not ticket:
        raise NotFoundException(message=f"Ticket '{ticket_id}' was not found.")

    logical_rule_id = payload.logical_rule_id or f"LR-{ticket.ticket_id}"

    run_dto, rule_dto = workflow.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id=logical_rule_id,
    )

    if run_dto.status == "FAILED":
        # Failure isolation: post-commit emission for generation.failed
        try:
            failed_event = WebhookEventFactory.create_generation_failed_event(
                generation_run_id=run_dto.id,
                ticket_id=ticket.ticket_id,
                status="FAILED",
                mode=run_dto.mode,
                error_stage=run_dto.current_stage,
                error_message=run_dto.safe_error_message or "Generation execution failed.",
            )
            webhook_service.dispatch_event(failed_event)
        except Exception as wh_exc:
            logger.warning("Failed to dispatch generation.failed webhook: %s", wh_exc)

        code = run_dto.error_code or "INTERNAL_SERVER_ERROR"
        msg = run_dto.safe_error_message or "Generation execution failed."
        stage = run_dto.current_stage

        if code in CONFLICT_ERRORS:
            raise ConflictException(
                code=code,
                message=msg,
                stage=stage,
                generation_run_id=run_dto.id,
            )
        elif code in UNPROCESSABLE_ERRORS:
            raise UnprocessableException(
                code=code,
                message=msg,
                stage=stage,
                generation_run_id=run_dto.id,
            )
        else:
            raise AppAPIException(
                status_code=500,
                code=code,
                message=msg,
                stage=stage,
                generation_run_id=run_dto.id,
            )

    # Failure isolation: post-commit emission for generation.completed and rule.ready
    try:
        completed_event = WebhookEventFactory.create_generation_completed_event(
            generation_run_id=run_dto.id,
            ticket_id=ticket.ticket_id,
            status=run_dto.status,
            generation_architecture=run_dto.generation_architecture,
            mode=run_dto.mode,
            rule_id=rule_dto.id if rule_dto else None,
            logical_rule_id=logical_rule_id,
            rule_title=rule_dto.title if rule_dto else None,
        )
        webhook_service.dispatch_event(completed_event)

        if rule_dto:
            rule_event = WebhookEventFactory.create_rule_ready_event(
                rule_id=rule_dto.id,
                logical_rule_id=rule_dto.logical_rule_id,
                title=rule_dto.title,
                version=rule_dto.version,
                status=rule_dto.status,
                generation_run_id=run_dto.id,
            )
            webhook_service.dispatch_event(rule_event)
    except Exception as wh_exc:
        logger.warning("Failed to dispatch generation success webhooks: %s", wh_exc)

    return GenerationRunResponse.model_validate(run_dto)


def _enrich_generation_dto(
    dto: GenerationRunDTO,
    ticket_repo: SecurityTicketRepository,
    rule_repo: SigmaRuleRepository,
) -> GenerationRunDTO:
    """Enrich generation run DTO with linked ticket business identifiers and generated rule details."""
    try:
        ticket = ticket_repo.get_by_id(dto.ticket_id)
        if not ticket:
            ticket = ticket_repo.get_by_ticket_id(dto.ticket_id)
        if ticket:
            dto.ticket_business_id = ticket.ticket_id
            dto.ticket_title = ticket.title
    except Exception:
        pass

    try:
        rule = rule_repo.get_by_generation_run_id(dto.id)
        if rule:
            dto.rule_id = rule.id
            dto.logical_rule_id = rule.logical_rule_id
            dto.rule_yaml = rule.sigma_yaml
        elif dto.detection_specification:
            dto.logical_rule_id = f"LR-{dto.ticket_business_id or 'GEN'}"
    except Exception:
        pass

    return dto


@router.get(
    "/generation-runs",
    response_model=GenerationRunListResponse,
    summary="List all generation runs with pagination and status filter",
)
def list_generation_runs(
    status: Optional[str] = Query(None, description="Filter by status (e.g. COMPLETED, FAILED, RUNNING)"),
    limit: int = Query(50, ge=1, le=200, description="Pagination limit"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    gen_repo: GenerationRunRepository = Depends(get_generation_repo),
    ticket_repo: SecurityTicketRepository = Depends(get_ticket_repo),
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
) -> GenerationRunListResponse:
    """List generation runs ordered by newest first with full 12-stage audit steps and metadata."""
    status_filter = status.upper() if isinstance(status, str) and status.upper() != "ALL" else None
    records = gen_repo.list_all(limit=limit, offset=offset, status=status_filter)
    total = gen_repo.count(status=status_filter)

    items: List[GenerationRunResponse] = []
    for r in records:
        steps = gen_repo.get_steps(r.id)
        dto = GenerationRunDTO.from_record(r, steps=steps)
        dto = _enrich_generation_dto(dto, ticket_repo=ticket_repo, rule_repo=rule_repo)
        items.append(GenerationRunResponse.model_validate(dto))

    return GenerationRunListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/generation-runs/{run_id}",
    response_model=GenerationRunResponse,
)
def get_generation_run(
    run_id: str,
    gen_repo: GenerationRunRepository = Depends(get_generation_repo),
    ticket_repo: SecurityTicketRepository = Depends(get_ticket_repo),
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
) -> GenerationRunResponse:
    """Retrieve full stage-by-stage audit details of a specific generation run."""
    run_record = gen_repo.get_by_id(run_id)
    if not run_record:
        raise NotFoundException(message=f"Generation run '{run_id}' was not found.")

    steps = gen_repo.get_steps(run_id)
    dto = GenerationRunDTO.from_record(run_record, steps=steps)
    dto = _enrich_generation_dto(dto, ticket_repo=ticket_repo, rule_repo=rule_repo)
    return GenerationRunResponse.model_validate(dto)


@router.get(
    "/generation-runs/{generation_run_id}/research-trace",
    response_model=ResearchIntegrationTrace,
    summary="Retrieve scientific research integration trace for a generation run",
)
def get_research_trace(
    generation_run_id: str,
    db: Session = Depends(get_db),
) -> ResearchIntegrationTrace:
    """Reconstruct complete ResearchIntegrationTrace from persisted generation artifacts.

    Enforces:
    - Zero re-run of retrieval, graph, or LLM algorithms.
    - Zero evaluation label or ground truth leakage (anti-leakage gate).
    - Privacy protection (no CoT, prompts, or API keys).
    """
    try:
        service = ResearchTraceService(session=db)
        return service.build_trace(generation_run_id)
    except ValueError as exc:
        err_msg = str(exc)
        if "not found" in err_msg.lower():
            raise NotFoundException(message=err_msg)
        raise AppAPIException(
            status_code=500,
            code="RESEARCH_TRACE_ISOLATION_VIOLATION",
            message=err_msg,
        )


@router.get(
    "/generation-runs/{generation_run_id}/stage9-diagnostics",
    response_model=Stage9DiagnosticsResponse,
    summary="Retrieve Stage 9 (SPEC_VERIFIED) verification diagnostics and constraint trace",
)
def get_stage9_diagnostics(
    generation_run_id: str,
    db: Session = Depends(get_db),
) -> Stage9DiagnosticsResponse:
    """Retrieve Stage 9 verification diagnostics, confidence breakdown, and derived failure constraints."""
    try:
        service = Phase4EvidenceService()
        data = service.get_stage9_diagnostics(run_id=generation_run_id, session=db)
        return Stage9DiagnosticsResponse.model_validate(data)
    except ValueError as exc:
        raise NotFoundException(message=str(exc))


@router.get(
    "/generation-runs/{generation_run_id}/transformation-trace",
    response_model=SpecificationToSigmaTraceResponse,
    summary="Retrieve specification-to-Sigma transformation trace for a generation run",
)
def get_run_transformation_trace(
    generation_run_id: str,
    db: Session = Depends(get_db),
) -> SpecificationToSigmaTraceResponse:
    """Retrieve predicate alignments, boolean logic comparison, and compiler metadata."""
    try:
        service = Phase4EvidenceService()
        data = service.get_transformation_trace(identifier=generation_run_id, session=db)
        return SpecificationToSigmaTraceResponse.model_validate(data)
    except ValueError as exc:
        raise NotFoundException(message=str(exc))


@router.get(
    "/generation-runs/{generation_run_id}/conformance-evidence",
    response_model=RuleConformanceEvidenceResponse,
    summary="Retrieve 5-dimensional rule conformance and Splunk translation evidence",
)
def get_run_conformance_evidence(
    generation_run_id: str,
    db: Session = Depends(get_db),
) -> RuleConformanceEvidenceResponse:
    """Retrieve 5D rule conformance validation details and Splunk SPL translation results."""
    try:
        service = Phase4EvidenceService()
        data = service.get_conformance_evidence(identifier=generation_run_id, session=db)
        return RuleConformanceEvidenceResponse.model_validate(data)
    except ValueError as exc:
        raise NotFoundException(message=str(exc))


@router.get(
    "/generation-runs/{generation_run_id}/rule-integrity",
    response_model=ArtifactIntegrityResponse,
    summary="Verify cryptographic SHA-256 integrity and artifact boundaries for a run's rule",
)
def get_run_rule_integrity(
    generation_run_id: str,
    db: Session = Depends(get_db),
) -> ArtifactIntegrityResponse:
    """Recompute SHA-256 over inline YAML and physical artifacts, comparing with stored hash."""
    try:
        service = Phase4EvidenceService()
        data = service.get_artifact_integrity(identifier=generation_run_id, session=db)
        return ArtifactIntegrityResponse.model_validate(data)
    except ValueError as exc:
        raise NotFoundException(message=str(exc))




