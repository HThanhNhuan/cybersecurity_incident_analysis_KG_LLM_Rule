"""Rule provenance route for end-to-end scientific lineage inspection."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.api.dependencies import get_provenance_query_service
from backend.api.errors import NotFoundException
from backend.api.schemas.provenance import RuleProvenanceResponse
from backend.application.queries import RuleProvenanceQueryService

router = APIRouter(tags=["Provenance"])


@router.get(
    "/rules/{rule_id}/provenance",
    response_model=RuleProvenanceResponse,
)
def get_rule_provenance(
    rule_id: str,
    provenance_service: RuleProvenanceQueryService = Depends(get_provenance_query_service),
) -> RuleProvenanceResponse:
    """Retrieve complete relational lineage graph linking ticket to evaluation."""
    data = provenance_service.get_provenance(rule_id)
    if not data:
        raise NotFoundException(message=f"Rule '{rule_id}' was not found.")

    return RuleProvenanceResponse(**data)

