"""Telemetry replay execution and inspection routes."""

from __future__ import annotations

import logging
from typing import List
from fastapi import APIRouter, Depends, status

from backend.api.dependencies import (
    get_replay_repo,
    get_replay_workflow,
    get_rule_repo,
    get_webhook_service,
)
from backend.api.errors import NotFoundException
from backend.api.schemas.replay import ReplayRunResponse
from backend.application.services import ReplayWorkflowService
from backend.application.webhooks import WebhookEventFactory, WebhookService
from backend.persistence.repositories import (
    ReplayRunRepository,
    SigmaRuleRepository,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Replay"])


@router.post(
    "/rules/{rule_id}/replay-runs",
    response_model=ReplayRunResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_replay_run(
    rule_id: str,
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
    workflow: ReplayWorkflowService = Depends(get_replay_workflow),
    webhook_service: WebhookService = Depends(get_webhook_service),
) -> ReplayRunResponse:
    """Execute an empirical telemetry replay run for a compiled Sigma rule."""
    rule = rule_repo.get_by_id(rule_id)
    if not rule:
        raise NotFoundException(message=f"Rule '{rule_id}' was not found.")

    dto = workflow.run_replay(rule.id)

    try:
        event = WebhookEventFactory.create_replay_completed_event(
            replay_id=dto.id,
            rule_id=dto.rule_id,
            replay_status=dto.replay_status,
            events_evaluated=dto.events_evaluated,
            match_count=dto.match_count,
            execution_error_count=dto.execution_error_count,
        )
        webhook_service.dispatch_event(event)
    except Exception as exc:
        logger.warning("Failed to dispatch replay.completed webhook: %s", exc)

    return ReplayRunResponse.model_validate(dto)



@router.get(
    "/rules/{rule_id}/replay-runs",
    response_model=List[ReplayRunResponse],
)
def list_rule_replay_runs(
    rule_id: str,
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
    replay_repo: ReplayRunRepository = Depends(get_replay_repo),
) -> List[ReplayRunResponse]:
    """List historical telemetry replay runs for a specific rule."""
    rule = rule_repo.get_by_id(rule_id)
    if not rule:
        raise NotFoundException(message=f"Rule '{rule_id}' was not found.")

    runs = replay_repo.list_by_rule_id(rule_id)
    return [ReplayRunResponse.model_validate(r) for r in runs]


@router.get(
    "/replay-runs/{run_id}",
    response_model=ReplayRunResponse,
)
def get_replay_run(
    run_id: str,
    replay_repo: ReplayRunRepository = Depends(get_replay_repo),
) -> ReplayRunResponse:
    """Retrieve full details and raw alert matches for a single replay execution."""
    record = replay_repo.get_by_id(run_id)
    if not record:
        raise NotFoundException(message=f"Replay run '{run_id}' was not found.")

    return ReplayRunResponse.model_validate(record)

