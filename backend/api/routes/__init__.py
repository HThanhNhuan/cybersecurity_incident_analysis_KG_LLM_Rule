"""Router aggregation for all APP-3 API domains under /api/v1."""

from fastapi import APIRouter

from backend.api.routes.cases import router as cases_router
from backend.api.routes.dashboard import router as dashboard_router
from backend.api.routes.evaluation import router as evaluation_router
from backend.api.routes.evidence import router as evidence_router
from backend.api.routes.generation import router as generation_router
from backend.api.routes.provenance import router as provenance_router
from backend.api.routes.replay import router as replay_router
from backend.api.routes.research import router as research_router
from backend.api.routes.rules import router as rules_router
from backend.api.routes.system import router as system_router
from backend.api.routes.tickets import router as tickets_router
from backend.api.routes.webhooks import router as webhooks_router

api_router = APIRouter(prefix="/api/v1")

api_router.include_router(system_router)
api_router.include_router(tickets_router)
api_router.include_router(cases_router)
api_router.include_router(evidence_router)
api_router.include_router(generation_router)
api_router.include_router(rules_router)
api_router.include_router(replay_router)
api_router.include_router(evaluation_router)
api_router.include_router(provenance_router)
api_router.include_router(dashboard_router)
api_router.include_router(research_router)
api_router.include_router(webhooks_router)


__all__ = ["api_router"]

