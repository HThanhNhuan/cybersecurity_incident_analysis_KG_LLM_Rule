"""Dashboard overview route aggregating demonstrator counts and research benchmark summary."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.api.dependencies import get_dashboard_query_service
from backend.api.schemas.dashboard import DashboardSummaryResponse
from backend.application.queries import DashboardQueryService

router = APIRouter(tags=["Dashboard"])


@router.get(
    "/dashboard/summary",
    response_model=DashboardSummaryResponse,
)
def get_dashboard_summary(
    dashboard_service: DashboardQueryService = Depends(get_dashboard_query_service),
) -> DashboardSummaryResponse:
    """Retrieve high-level demonstrator counts and frozen research benchmark summary."""
    data = dashboard_service.get_summary()
    return DashboardSummaryResponse(**data)

