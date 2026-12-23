"""Authoritative cases routes for discovery, metadata inspection, and idempotent projection."""

from __future__ import annotations

from typing import List
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.dependencies import (
    get_case_query_service,
    get_db,
    get_generation_workflow,
)
from backend.api.errors import NotFoundException
from backend.api.schemas.cases import (
    AuthoritativeCaseDetail,
    AuthoritativeCaseSummary,
    FrozenE2CaseDetail,
    FrozenE2CaseSummary,
    OpenFrozenCaseResponse,
)
from backend.api.schemas.generation import GenerationRunResponse
from backend.api.schemas.rules import RuleSummaryResponse
from backend.application.dto import GenerationRunDTO, SigmaRuleDTO
from backend.application.queries import AuthoritativeCaseQueryService
from backend.application.seed.authoritative_seed_loader import AUTHORITATIVE_CASES
from backend.application.seed.frozen_e2_replay_loader import (
    FrozenE2ReplayError,
    FrozenE2ReplayLoader,
)
from backend.application.services import GenerationWorkflowService

router = APIRouter(tags=["Authoritative Cases"])

VALID_CASE_IDS = {c["case_id"] for c in AUTHORITATIVE_CASES}


@router.get(
    "/cases/authoritative",
    response_model=List[AuthoritativeCaseSummary],
)
def list_authoritative_cases(
    service: AuthoritativeCaseQueryService = Depends(get_case_query_service),
) -> List[AuthoritativeCaseSummary]:
    """List summary descriptions of the three authoritative frozen research cases.

    Semantic Distinction:
    - Authoritative Case API: Normalized canonical view representing validated case-level
      scientific interpretation (Case 01: NO_MATCH / EVALUATED, Case 02: PASS / EVALUATED,
      Case 03: TOOL_ERROR / PARTIALLY_EVALUATED).
    - Evaluation API (/api/v1/rules/{id}/evaluation-runs): Raw execution records persisted
      from historical or live execution artifacts.
    """
    cases = service.list_cases()
    return [AuthoritativeCaseSummary(**c) for c in cases]


@router.get(
    "/cases/authoritative/{case_id}",
    response_model=AuthoritativeCaseDetail,
)
def get_authoritative_case_detail(
    case_id: str,
    service: AuthoritativeCaseQueryService = Depends(get_case_query_service),
) -> AuthoritativeCaseDetail:
    """Inspect full metadata and projected state of an authoritative frozen case.

    Semantic Distinction:
    - Authoritative Case API: Normalized canonical view representing validated case-level
      scientific interpretation and limitations.
    - Evaluation API (/api/v1/evaluation-runs/{id}): Raw execution record with detailed
      per-event predictions and confusion matrix entries.
    """
    if case_id not in VALID_CASE_IDS:
        raise NotFoundException(message=f"Authoritative case '{case_id}' was not found.")

    detail = service.get_case(case_id)
    if not detail:
        raise NotFoundException(message=f"Authoritative case '{case_id}' was not found.")

    return AuthoritativeCaseDetail(**detail)


@router.post(
    "/cases/authoritative/{case_id}/open",
    response_model=OpenFrozenCaseResponse,
)
def open_authoritative_case(
    case_id: str,
    workflow: GenerationWorkflowService = Depends(get_generation_workflow),
) -> OpenFrozenCaseResponse:
    """Idempotently project an authoritative frozen case into SQLite."""
    if case_id not in VALID_CASE_IDS:
        raise NotFoundException(message=f"Authoritative case '{case_id}' was not found.")

    run_dto, rule_dto = workflow.open_frozen_case(case_id)

    return OpenFrozenCaseResponse(
        case_id=case_id,
        generation_run=GenerationRunResponse.model_validate(run_dto),
        rule=RuleSummaryResponse.model_validate(rule_dto) if rule_dto else None,
    )


@router.get(
    "/cases/e2-research",
    response_model=List[FrozenE2CaseSummary],
)
def list_frozen_e2_research_cases(
    db: Session = Depends(get_db),
) -> List[FrozenE2CaseSummary]:
    """List all 16 frozen E2 M3 research cases (task03j_e2_brgdg_v1, 0 LLM calls)."""
    loader = FrozenE2ReplayLoader(db)
    return [FrozenE2CaseSummary(**item) for item in loader.list_m3_cases()]


@router.get(
    "/cases/e2-research/{case_id}/detail",
    response_model=FrozenE2CaseDetail,
)
def get_frozen_e2_research_case_detail(
    case_id: str,
    db: Session = Depends(get_db),
) -> FrozenE2CaseDetail:
    """Read-only, manifest-verified frozen E2 M3 case detail (0 DB writes, 0 LLM calls)."""
    loader = FrozenE2ReplayLoader(db)
    try:
        detail = loader.get_m3_case_detail(case_id)
    except FrozenE2ReplayError as exc:
        if "UNKNOWN_CASE_ID" in str(exc):
            raise NotFoundException(message=f"Frozen E2 M3 case '{case_id}' was not found.")
        raise
    return FrozenE2CaseDetail(**detail)


@router.post(
    "/cases/e2-research/{case_id}/open",
    response_model=OpenFrozenCaseResponse,
)
def open_frozen_e2_research_case(
    case_id: str,
    db: Session = Depends(get_db),
) -> OpenFrozenCaseResponse:
    """Idempotently project a frozen E2 M3 research case into SQLite."""
    loader = FrozenE2ReplayLoader(db)
    try:
        projected = loader.project_m3_case(case_id)
    except FrozenE2ReplayError as exc:
        if "UNKNOWN_CASE_ID" in str(exc):
            raise NotFoundException(message=f"Frozen E2 M3 case '{case_id}' was not found.")
        raise
    run_dto = GenerationRunDTO.model_validate(projected["generation_run"])
    rule_dto = SigmaRuleDTO.model_validate(projected["rule"]) if projected["rule"] else None
    return OpenFrozenCaseResponse(
        case_id=case_id,
        generation_run=GenerationRunResponse.model_validate(run_dto),
        rule=RuleSummaryResponse.model_validate(rule_dto) if rule_dto else None,
    )

