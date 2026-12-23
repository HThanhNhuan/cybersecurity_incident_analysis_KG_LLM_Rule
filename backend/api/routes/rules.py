"""Sigma rule catalog, validation history, and SIEM translation routes."""

from __future__ import annotations

from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from backend.api.dependencies import (
    get_db,
    get_generation_repo,
    get_rule_repo,
    get_ticket_repo,
    get_translation_repo,
    get_validation_repo,
)
from backend.api.errors import NotFoundException
from backend.api.schemas.rules import (
    RuleDetailResponse,
    RuleListResponse,
    RuleSummaryResponse,
    TranslationRunResponse,
    ValidationRunResponse,
)
from backend.api.schemas.phase4 import (
    SpecificationToSigmaTraceResponse,
    RuleConformanceEvidenceResponse,
    ArtifactIntegrityResponse,
)
from backend.application.services.phase4_evidence_service import Phase4EvidenceService
from backend.persistence.models import SigmaRuleRecord
from backend.persistence.repositories import (
    GenerationRunRepository,
    SecurityTicketRepository,
    SigmaRuleRepository,
    TranslationRunRepository,
    ValidationRunRepository,
)

router = APIRouter(tags=["Rules"])


def _enrich_rule_summary(
    item: SigmaRuleRecord,
    ticket_repo: Optional[SecurityTicketRepository] = None,
    gen_repo: Optional[GenerationRunRepository] = None,
) -> RuleSummaryResponse:
    run = getattr(item, "generation_run", None)
    if run is None and getattr(item, "generation_run_id", None) and gen_repo is not None:
        run = gen_repo.get_by_id(item.generation_run_id)
    ticket_id = run.ticket_id if run else None
    execution_origin = str(run.mode).upper() if (run and getattr(run, "mode", None)) else "UNKNOWN"
    if execution_origin == "UNKNOWN" and getattr(item, "authoritative_case_id", None):
        execution_origin = "FROZEN_DEMO"
    ticket_b_id = None
    ticket_sev = None
    if ticket_id and ticket_repo:
        try:
            t = ticket_repo.get_by_id(ticket_id)
            if t:
                ticket_b_id = t.ticket_id
                ticket_sev = t.severity
        except Exception:
            pass

    # Conformance status resolution (Phase APP-2: strictly no synthetic numeric percentages)
    val_score = None  # Strictly null: pySigma conformance does not emit numeric accuracy scores
    val_status = "NOT_EVALUATED"
    vals = getattr(item, "validation_runs", [])
    if vals:
        latest_val = vals[-1]
        raw_status = (getattr(latest_val, "conformance_status", "") or "").upper()
        if raw_status in ("CONFORMANCE_VERIFIED", "PASS"):
            # Distinguish warning if validation issues are present
            has_warning = any(
                (isinstance(issue, dict) and issue.get("severity") == "warning")
                for issue in (latest_val.issues or [])
            )
            val_status = "WARNING" if has_warning else "PASS"
        elif raw_status in ("CONFORMANCE_FAILED", "FAIL"):
            val_status = "FAIL"
        elif raw_status == "WARNING":
            val_status = "WARNING"
        elif latest_val.pysigma_valid and latest_val.schema_valid:
            has_warning = bool(latest_val.issues)
            val_status = "WARNING" if has_warning else "PASS"
        elif not latest_val.pysigma_valid or not latest_val.schema_valid:
            val_status = "FAIL"
        else:
            val_status = "UNKNOWN"
    else:
        val_status = "NOT_EVALUATED"

    return RuleSummaryResponse(
        id=item.id,
        logical_rule_id=item.logical_rule_id,
        version=item.version,
        title=item.title,
        level=item.level,
        status=item.status,
        artifact_sha256=item.artifact_sha256,
        authoritative_case_id=item.authoritative_case_id,
        created_at=item.created_at,
        generation_run_id=item.generation_run_id,
        ticket_id=ticket_id,
        ticket_business_id=ticket_b_id or (f"TKT-{ticket_id[:4].upper()}" if ticket_id else None),
        ticket_severity=ticket_sev,
        last_validation_score=val_score,
        last_validation_status=val_status,
        execution_origin=execution_origin,
    )


@router.get(
    "/rules",
    response_model=RuleListResponse,
)
def list_rules(
    status: Optional[str] = Query(None, description="Filter by status (ACTIVE, INVALID)"),
    logical_rule_id: Optional[str] = Query(None, description="Filter by logical rule group ID"),
    authoritative_case_id: Optional[str] = Query(None, description="Filter by authoritative case ID"),
    limit: int = Query(50, ge=1, le=200, description="Pagination limit"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    repo: SigmaRuleRepository = Depends(get_rule_repo),
    ticket_repo: SecurityTicketRepository = Depends(get_ticket_repo),
    gen_repo: GenerationRunRepository = Depends(get_generation_repo),
) -> RuleListResponse:
    """List compiled Sigma rules with filtering and pagination."""
    status_str = status.upper() if (isinstance(status, str) and status.upper() != "ALL") else None
    log_id = logical_rule_id if isinstance(logical_rule_id, str) else None
    case_id = authoritative_case_id if isinstance(authoritative_case_id, str) else None
    lim = limit if isinstance(limit, int) else 50
    off = offset if isinstance(offset, int) else 0

    items = repo.list_rules(
        logical_rule_id=log_id,
        status=status_str,
        authoritative_case_id=case_id,
        limit=lim,
        offset=off,
    )
    total = repo.count(
        logical_rule_id=log_id,
        status=status_str,
        authoritative_case_id=case_id,
    )

    return RuleListResponse(
        items=[_enrich_rule_summary(item, ticket_repo, gen_repo) for item in items],
        total=total,
        limit=lim,
        offset=off,
    )


@router.get(
    "/rules/{rule_id}",
    response_model=RuleDetailResponse,
)
def get_rule_detail(
    rule_id: str,
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
    val_repo: ValidationRunRepository = Depends(get_validation_repo),
    trans_repo: TranslationRunRepository = Depends(get_translation_repo),
    ticket_repo: SecurityTicketRepository = Depends(get_ticket_repo),
    gen_repo: GenerationRunRepository = Depends(get_generation_repo),
) -> RuleDetailResponse:
    """Retrieve complete detail of a Sigma rule including YAML and execution history."""
    rule = rule_repo.get_by_id(rule_id)
    if not rule:
        raise NotFoundException(message=f"Rule '{rule_id}' was not found.")

    validations = val_repo.list_by_rule_id(rule.id)
    translations = trans_repo.list_by_rule_id(rule.id)

    enriched = _enrich_rule_summary(rule, ticket_repo, gen_repo)

    return RuleDetailResponse(
        id=rule.id,
        logical_rule_id=rule.logical_rule_id,
        version=rule.version,
        title=rule.title,
        level=rule.level,
        status=rule.status,
        artifact_sha256=rule.artifact_sha256,
        authoritative_case_id=rule.authoritative_case_id,
        created_at=rule.created_at,
        generation_run_id=rule.generation_run_id,
        ticket_id=enriched.ticket_id,
        ticket_business_id=enriched.ticket_business_id,
        ticket_severity=enriched.ticket_severity,
        last_validation_score=enriched.last_validation_score,
        last_validation_status=enriched.last_validation_status,
        execution_origin=enriched.execution_origin,
        detection_specification_id=rule.detection_specification_id,
        sigma_yaml=rule.sigma_yaml,
        manifest=rule.manifest or {},
        artifact_path=rule.artifact_path,
        validations=[ValidationRunResponse.model_validate(v) for v in validations],
        translations=[TranslationRunResponse.model_validate(t) for t in translations],
    )


@router.get(
    "/rules/{rule_id}/validations",
    response_model=List[ValidationRunResponse],
)
def get_rule_validations(
    rule_id: str,
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
    val_repo: ValidationRunRepository = Depends(get_validation_repo),
) -> List[ValidationRunResponse]:
    """List external Sigma conformance validation records for a rule."""
    rule = rule_repo.get_by_id(rule_id)
    if not rule:
        raise NotFoundException(message=f"Rule '{rule_id}' was not found.")

    validations = val_repo.list_by_rule_id(rule_id)
    return [ValidationRunResponse.model_validate(v) for v in validations]


@router.get(
    "/rules/{rule_id}/translations",
    response_model=List[TranslationRunResponse],
)
def get_rule_translations(
    rule_id: str,
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
    trans_repo: TranslationRunRepository = Depends(get_translation_repo),
) -> List[TranslationRunResponse]:
    """List SIEM query translation records for a rule."""
    rule = rule_repo.get_by_id(rule_id)
    if not rule:
        raise NotFoundException(message=f"Rule '{rule_id}' was not found.")

    translations = trans_repo.list_by_rule_id(rule_id)
    return [TranslationRunResponse.model_validate(t) for t in translations]


@router.get(
    "/rules/{rule_id}/transformation-trace",
    response_model=SpecificationToSigmaTraceResponse,
    summary="Retrieve specification-to-Sigma transformation trace for a rule",
)
def get_rule_transformation_trace(
    rule_id: str,
    db: Session = Depends(get_db),
) -> SpecificationToSigmaTraceResponse:
    """Retrieve predicate alignments, boolean logic comparison, and compiler metadata for a rule."""
    try:
        service = Phase4EvidenceService()
        data = service.get_transformation_trace(identifier=rule_id, session=db)
        return SpecificationToSigmaTraceResponse.model_validate(data)
    except ValueError as exc:
        raise NotFoundException(message=str(exc))


@router.get(
    "/rules/{rule_id}/conformance-evidence",
    response_model=RuleConformanceEvidenceResponse,
    summary="Retrieve 5-dimensional rule conformance and Splunk translation evidence",
)
def get_rule_conformance_evidence(
    rule_id: str,
    db: Session = Depends(get_db),
) -> RuleConformanceEvidenceResponse:
    """Retrieve 5D rule conformance validation details and Splunk SPL translation results."""
    try:
        service = Phase4EvidenceService()
        data = service.get_conformance_evidence(identifier=rule_id, session=db)
        return RuleConformanceEvidenceResponse.model_validate(data)
    except ValueError as exc:
        raise NotFoundException(message=str(exc))


@router.get(
    "/rules/{rule_id}/integrity-check",
    response_model=ArtifactIntegrityResponse,
    summary="Verify cryptographic SHA-256 integrity and artifact boundaries for a rule",
)
def get_rule_artifact_integrity(
    rule_id: str,
    db: Session = Depends(get_db),
) -> ArtifactIntegrityResponse:
    """Recompute SHA-256 over inline YAML and physical artifacts, comparing with stored hash."""
    try:
        service = Phase4EvidenceService()
        data = service.get_artifact_integrity(identifier=rule_id, session=db)
        return ArtifactIntegrityResponse.model_validate(data)
    except ValueError as exc:
        raise NotFoundException(message=str(exc))


