"""FastAPI dependency injection providers."""

from __future__ import annotations

from typing import Generator
from fastapi import Depends, Request
from sqlalchemy.orm import Session

from backend.application.queries import (
    AuthoritativeCaseQueryService,
    DashboardQueryService,
    RuleProvenanceQueryService,
)
from backend.application.services import (
    EvaluationWorkflowService,
    GenerationWorkflowService,
    ReplayWorkflowService,
)
from backend.persistence.database import get_session_factory
from backend.persistence.repositories import (
    EvaluationRunRepository,
    GenerationRunRepository,
    ReplayRunRepository,
    SecurityTicketRepository,
    SigmaRuleRepository,
    TranslationRunRepository,
    ValidationRunRepository,
    WebhookDeliveryRepository,
)
from backend.application.webhooks import WebhookService



def get_db(request: Request) -> Generator[Session, None, None]:
    """Provide a transactional SQLAlchemy session per request."""
    factory = getattr(request.app.state, "session_factory", None)
    if factory is not None:
        session = factory()
    else:
        engine = getattr(request.app.state, "engine", None)
        factory = get_session_factory(engine=engine)
        session = factory()
    try:
        yield session
    finally:
        session.close()


def get_ticket_repo(
    db: Session = Depends(get_db),
) -> SecurityTicketRepository:
    """Provide SecurityTicketRepository."""
    return SecurityTicketRepository(db)


def get_generation_repo(
    db: Session = Depends(get_db),
) -> GenerationRunRepository:
    """Provide GenerationRunRepository."""
    return GenerationRunRepository(db)


def get_rule_repo(
    db: Session = Depends(get_db),
) -> SigmaRuleRepository:
    """Provide SigmaRuleRepository."""
    return SigmaRuleRepository(db)


def get_validation_repo(
    db: Session = Depends(get_db),
) -> ValidationRunRepository:
    """Provide ValidationRunRepository."""
    return ValidationRunRepository(db)


def get_translation_repo(
    db: Session = Depends(get_db),
) -> TranslationRunRepository:
    """Provide TranslationRunRepository."""
    return TranslationRunRepository(db)


def get_replay_repo(
    db: Session = Depends(get_db),
) -> ReplayRunRepository:
    """Provide ReplayRunRepository."""
    return ReplayRunRepository(db)


def get_evaluation_repo(
    db: Session = Depends(get_db),
) -> EvaluationRunRepository:
    """Provide EvaluationRunRepository."""
    return EvaluationRunRepository(db)


def get_case_query_service(
    db: Session = Depends(get_db),
) -> AuthoritativeCaseQueryService:
    """Provide AuthoritativeCaseQueryService."""
    return AuthoritativeCaseQueryService(db)


def get_provenance_query_service(
    db: Session = Depends(get_db),
) -> RuleProvenanceQueryService:
    """Provide RuleProvenanceQueryService."""
    return RuleProvenanceQueryService(db)


def get_dashboard_query_service(
    db: Session = Depends(get_db),
) -> DashboardQueryService:
    """Provide DashboardQueryService."""
    return DashboardQueryService(db)


def get_generation_workflow(
    db: Session = Depends(get_db),
) -> GenerationWorkflowService:
    """Provide GenerationWorkflowService with live research runtime dependencies when configured."""
    from backend.application.integration import ResearchRuntimeFactory

    if ResearchRuntimeFactory.is_enabled():
        runtime = ResearchRuntimeFactory.get_research_runtime(defer_llm_errors=True)
        return GenerationWorkflowService(
            session=db,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            llm_provider=runtime.llm_provider,
        )
    return GenerationWorkflowService(session=db)


def get_replay_workflow(
    db: Session = Depends(get_db),
) -> ReplayWorkflowService:
    """Provide ReplayWorkflowService."""
    return ReplayWorkflowService(db)


def get_evaluation_workflow(
    db: Session = Depends(get_db),
) -> EvaluationWorkflowService:
    """Provide EvaluationWorkflowService."""
    return EvaluationWorkflowService(db)


def get_webhook_repo(
    db: Session = Depends(get_db),
) -> WebhookDeliveryRepository:
    """Provide WebhookDeliveryRepository."""
    return WebhookDeliveryRepository(db)


def get_webhook_service(
    request: Request,
    db: Session = Depends(get_db),
) -> WebhookService:
    """Provide WebhookService, allowing test configuration overrides from app.state."""
    dispatcher = getattr(request.app.state, "webhook_dispatcher", None)
    config = getattr(request.app.state, "webhook_config", None)
    return WebhookService(session=db, dispatcher=dispatcher, config=config)


