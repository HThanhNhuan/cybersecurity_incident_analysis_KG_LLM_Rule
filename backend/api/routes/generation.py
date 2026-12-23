"""Rule generation routes for live runs and stage execution inspection."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, List, Optional
from fastapi import APIRouter, BackgroundTasks, Depends, Query, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session, sessionmaker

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


def _execute_async_generation_run(
    *,
    bind: Any,
    run_id: str,
    ticket_id: str,
    logical_rule_id: str,
    methodology: str,
    provider_mode: Optional[str],
    retriever: Any,
    graph_service: Any,
) -> None:
    """Execute generation workflow in an independent DB session for async_exec."""
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    from backend.persistence.models import GenerationRunRecord

    SessionLocal = sessionmaker(bind=bind, autocommit=False, autoflush=False, expire_on_commit=False)
    bg_db = SessionLocal()
    try:
        bg_workflow = GenerationWorkflowService(
            session=bg_db,
            retriever=retriever,
            graph_service=graph_service,
        )
        bg_workflow.run_generation(
            ticket_id=ticket_id,
            mode="LIVE_GENERATION",
            logical_rule_id=logical_rule_id,
            methodology=methodology,
            provider_mode=provider_mode,
            existing_run_id=run_id,
        )
    except Exception as exc:
        logger.exception("Async generation run %s failed unexpectedly: %s", run_id, exc)
        try:
            rec = bg_db.query(GenerationRunRecord).filter(GenerationRunRecord.id == run_id).first()
            if rec is not None and rec.status == "RUNNING":
                rec.status = "FAILED"
                rec.error_code = "ASYNC_EXECUTION_FAILED"
                rec.safe_error_message = str(exc)
                rec.completed_at = datetime.now(timezone.utc)
                bg_db.commit()
        except Exception:
            bg_db.rollback()
    finally:
        bg_db.close()


@router.post(
    "/tickets/{ticket_id}/generation-runs",
    response_model=GenerationRunResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_generation_run(
    ticket_id: str,
    payload: GenerationCreateRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    ticket_repo: SecurityTicketRepository = Depends(get_ticket_repo),
    workflow: GenerationWorkflowService = Depends(get_generation_workflow),
    webhook_service: WebhookService = Depends(get_webhook_service),
):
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

    if payload.methodology not in ("task03j_e2_brgdg_v1", "legacy_v1"):
        raise AppAPIException(
            status_code=400,
            code="UNKNOWN_METHODOLOGY",
            message=f"Unsupported methodology '{payload.methodology}'.",
        )

    logical_rule_id = payload.logical_rule_id or f"LR-{ticket.ticket_id}"

    if payload.async_exec:
        if payload.methodology == "task03j_e2_brgdg_v1":
            from backend.application.e2_methodology import E2ProviderUnavailableError, resolve_e2_provider

            try:
                resolve_e2_provider(payload.provider_mode)
            except E2ProviderUnavailableError as exc:
                raise AppAPIException(
                    status_code=400 if exc.error_code == "UNKNOWN_PROVIDER" else 503,
                    code=exc.error_code,
                    message=str(exc),
                )
        try:
            pending_dto = workflow.create_pending_run(
                ticket_id=ticket.id,
                methodology=payload.methodology,
            )
        except RuntimeError as exc:
            msg = str(exc)
            if msg.startswith("DUPLICATE_RUNNING_GENERATION:"):
                raise ConflictException(
                    code="DUPLICATE_RUNNING_GENERATION",
                    message=f"Ticket '{ticket.ticket_id}' already has an active RUNNING generation run.",
                    generation_run_id=msg.split(":", 1)[1],
                )
            raise

        background_tasks.add_task(
            _execute_async_generation_run,
            bind=db.get_bind(),
            run_id=pending_dto.id,
            ticket_id=ticket.id,
            logical_rule_id=logical_rule_id,
            methodology=payload.methodology,
            provider_mode=payload.provider_mode,
            retriever=workflow.retriever,
            graph_service=workflow.graph_service,
        )
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content=GenerationRunResponse.model_validate(pending_dto).model_dump(mode="json"),
        )

    run_dto, rule_dto = workflow.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id=logical_rule_id,
        methodology=payload.methodology,
        provider_mode=payload.provider_mode,
    )

    if run_dto.status == "ABSTAINED":
        return GenerationRunResponse.model_validate(run_dto)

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
    status: Optional[str] = Query(None, description="Filter by status (e.g. COMPLETED, SUCCEEDED, ABSTAINED, FAILED, RUNNING)"),
    ticket_id: Optional[str] = Query(None, description="Filter by source security ticket UUID"),
    limit: int = Query(50, ge=1, le=200, description="Pagination limit"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    gen_repo: GenerationRunRepository = Depends(get_generation_repo),
    ticket_repo: SecurityTicketRepository = Depends(get_ticket_repo),
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
) -> GenerationRunListResponse:
    """List generation runs ordered by newest first with full 12-stage audit steps and metadata."""
    status_filter = status.upper() if isinstance(status, str) and status.upper() != "ALL" else None
    if isinstance(ticket_id, str) and ticket_id.strip():
        tid = ticket_id.strip()
        all_records = gen_repo.list_all(limit=500, offset=0, status=status_filter)
        matching = [r for r in all_records if r.ticket_id == tid]
        total = len(matching)
        records = matching[offset : offset + limit]
    else:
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
    "/generation-runs/{generation_run_id}/e2-investigation",
    summary="Retrieve SHA-256-verified E2 investigation bundle for a generation run",
)
def get_e2_investigation(
    generation_run_id: str,
    db: Session = Depends(get_db),
    gen_repo: GenerationRunRepository = Depends(get_generation_repo),
):
    """Return typed E2 investigation data from verified run_artifacts/{run_id}/ + DB stages."""
    from backend.application.e2_methodology import (
        ArtifactResolutionError,
        load_e2_investigation_bundle,
    )
    from backend.application.e2_methodology.artifact_resolver import (
        load_frozen_replay_e2_investigation_bundle,
    )
    from backend.persistence.models import EvaluationRunRecord, SigmaRuleRecord, ValidationRunRecord

    run_record = gen_repo.get_by_id(generation_run_id)
    if not run_record:
        raise NotFoundException(message=f"Generation run '{generation_run_id}' was not found.")

    try:
        bundle = load_e2_investigation_bundle(run_id=generation_run_id)
    except ArtifactResolutionError as exc:
        raise AppAPIException(
            status_code=400 if exc.error_code in ("INVALID_RUN_ID", "INVALID_ARTIFACT_PATH") else 500,
            code=exc.error_code,
            message=str(exc),
        )

    steps = gen_repo.get_steps(generation_run_id)
    steps_by_name = {s.stage_name: s for s in steps}
    ret_meta = (steps_by_name.get("RETRIEVAL_COMPLETED").step_metadata or {}) if steps_by_name.get("RETRIEVAL_COMPLETED") else {}
    kg_meta = (steps_by_name.get("KG_COMPLETED").step_metadata or {}) if steps_by_name.get("KG_COMPLETED") else {}
    fus_meta = (steps_by_name.get("FUSION_COMPLETED").step_metadata or {}) if steps_by_name.get("FUSION_COMPLETED") else {}
    ctx_meta = (steps_by_name.get("CONTEXT_BUILT").step_metadata or {}) if steps_by_name.get("CONTEXT_BUILT") else {}

    rule_rec = (
        db.query(SigmaRuleRecord)
        .filter(SigmaRuleRecord.generation_run_id == generation_run_id)
        .first()
    )
    rule_id = rule_rec.id if rule_rec else None
    latest_eval = None
    if rule_id:
        latest_eval = (
            db.query(EvaluationRunRecord)
            .filter(EvaluationRunRecord.rule_id == rule_id)
            .order_by(EvaluationRunRecord.evaluated_at.desc())
            .first()
        )
    if latest_eval is not None:
        eval_status = latest_eval.evaluation_status
    elif rule_id:
        eval_status = "NOT_EVALUATED"
    else:
        eval_status = "NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE"

    if bundle is None and run_record.mode == "FROZEN_E2_RESEARCH_REPLAY":
        tkt_ing_meta = (steps_by_name.get("TICKET_INGESTED").step_metadata or {}) if steps_by_name.get("TICKET_INGESTED") else {}
        crt_meta = (steps_by_name.get("CREATED").step_metadata or {}) if steps_by_name.get("CREATED") else {}
        rule_manifest = (rule_rec.manifest if rule_rec and isinstance(rule_rec.manifest, dict) else {})
        resolved_case_id = (
            run_record.authoritative_case_id
            or tkt_ing_meta.get("case_id")
            or crt_meta.get("case_id")
            or rule_manifest.get("case_id")
        )
        resolved_ckpt = run_record.research_checkpoint or rule_manifest.get("research_checkpoint")
        val_rec = (
            db.query(ValidationRunRecord)
            .filter(ValidationRunRecord.rule_id == rule_id)
            .order_by(ValidationRunRecord.evaluated_at.desc())
            .first()
            if rule_id
            else None
        )
        if resolved_case_id and resolved_ckpt:
            bundle = load_frozen_replay_e2_investigation_bundle(
                run_id=generation_run_id,
                case_id=str(resolved_case_id),
                checkpoint_id=str(resolved_ckpt),
                steps_by_name=steps_by_name,
                validation_record=val_rec,
            )

    if bundle is None:
        return {
            "run_id": generation_run_id,
            "generation_architecture": run_record.generation_architecture,
            "run_status": run_record.status,
            "current_stage": run_record.current_stage,
            "artifact_bundle_available": False,
            "rule_id": rule_id,
            "evaluation_status": eval_status,
        }

    if not bundle.get("feasibility_assessment") and ctx_meta.get("feasibility"):
        bundle["feasibility_assessment"] = ctx_meta.get("feasibility")
    if bundle.get("stage7_diagnostics") is None and ctx_meta.get("stage7_diagnostics") is not None:
        bundle["stage7_diagnostics"] = ctx_meta.get("stage7_diagnostics")
    bundle["artifact_bundle_available"] = True
    bundle["run_status"] = run_record.status
    bundle["current_stage"] = run_record.current_stage
    bundle["generation_architecture"] = run_record.generation_architecture
    bundle["rule_id"] = rule_id
    bundle["evaluation_status"] = eval_status
    bundle["field_level_trace"] = ctx_meta.get("field_level_trace")
    bundle["stage_evidence_summary"] = {
        "retrieved_count": ret_meta.get("retrieved_count"),
        "kg_candidate_count": kg_meta.get("kg_candidate_count"),
        "kg_path_count": kg_meta.get("path_count"),
        "fusion_pooled_count": fus_meta.get("candidate_count"),
        "fusion_supporting_count": fus_meta.get("supporting_evidence_count"),
        "fusion_excluded_count": len(fus_meta.get("excluded_candidates") or []),
        "selected_evidence_ids_by_origin": fus_meta.get("selected_evidence_ids_by_origin"),
        "graph_context_selected_triples_count": len(fus_meta.get("graph_context_selected_triples") or []),
    }
    return bundle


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




