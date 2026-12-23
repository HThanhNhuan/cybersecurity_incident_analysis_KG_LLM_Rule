"""Rule benchmark evaluation routes for confusion matrix metrics and evidence cards."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional
from fastapi import APIRouter, Body, Depends, status

from backend.api.dependencies import (
    get_evaluation_repo,
    get_evaluation_workflow,
    get_rule_repo,
    get_webhook_service,
)
from backend.api.errors import NotFoundException
from backend.api.schemas.evaluation import (
    ApprovedDatasetSummaryResponse,
    EvaluationCreateRequest,
    EvaluationEventDetailResponse,
    EvaluationRunResponse,
)
from backend.application.dto.evaluation_dto import EvaluationRunDTO
from backend.application.services import EvaluationWorkflowService
from backend.application.services.application_evaluation_dataset import (
    list_approved_datasets,
    load_approved_dataset,
)
from backend.application.webhooks import WebhookEventFactory, WebhookService
from backend.persistence.repositories import (
    EvaluationRunRepository,
    SigmaRuleRepository,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Evaluation"])


@router.post(
    "/rules/{rule_id}/evaluation-runs",
    response_model=EvaluationRunResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_evaluation_run(
    rule_id: str,
    payload: Optional[EvaluationCreateRequest] = Body(default=None),
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
    workflow: EvaluationWorkflowService = Depends(get_evaluation_workflow),
    webhook_service: WebhookService = Depends(get_webhook_service),
) -> EvaluationRunResponse:
    """Execute scientific benchmark evaluation for a Sigma rule against ground truth."""
    rule = rule_repo.get_by_id(rule_id)
    if not rule:
        raise NotFoundException(message=f"Rule '{rule_id}' was not found.")

    case_id_hint = payload.case_id if payload else None
    dataset_id = payload.dataset_id if payload else None
    dataset_version = payload.dataset_version if payload else None
    dto = workflow.run_evaluation(
        rule_id=rule.id,
        case_id=case_id_hint,
        dataset_id=dataset_id,
        dataset_version=dataset_version,
    )

    try:
        event = WebhookEventFactory.create_evaluation_completed_event(
            evaluation_id=dto.id,
            rule_id=dto.rule_id,
            evaluation_status=dto.evaluation_status,
            ground_truth_status=dto.ground_truth_status,
            precision=dto.precision,
            recall=dto.recall,
            f1_score=dto.f1_score,
        )
        webhook_service.dispatch_event(event)
    except Exception as exc:
        logger.warning("Failed to dispatch evaluation.completed webhook: %s", exc)

    return EvaluationRunResponse.model_validate(dto)



@router.get(
    "/rules/{rule_id}/evaluation-runs",
    response_model=List[EvaluationRunResponse],
)
def list_rule_evaluation_runs(
    rule_id: str,
    rule_repo: SigmaRuleRepository = Depends(get_rule_repo),
    eval_repo: EvaluationRunRepository = Depends(get_evaluation_repo),
) -> List[EvaluationRunResponse]:
    """List historical benchmark evaluation runs for a specific rule.

    Semantic Distinction:
    - Evaluation API: Exposes persisted execution records directly from EvaluationRunRepository,
      representing raw execution outputs from historical artifacts or live evaluation runs.
    - Authoritative Case API (/api/v1/cases/authoritative): Exposes canonical case-level
      scientific interpretation.
    """
    rule = rule_repo.get_by_id(rule_id)
    if not rule:
        raise NotFoundException(message=f"Rule '{rule_id}' was not found.")

    runs = eval_repo.list_by_rule_id(rule_id)
    return [EvaluationRunResponse.model_validate(EvaluationRunDTO.from_record(r)) for r in runs]


@router.get(
    "/evaluation-datasets",
    response_model=List[ApprovedDatasetSummaryResponse],
)
def get_approved_evaluation_datasets() -> List[ApprovedDatasetSummaryResponse]:
    """List approved application evaluation datasets (read-only, no filesystem paths)."""
    repo_root = Path(__file__).resolve().parent.parent.parent.parent
    return [ApprovedDatasetSummaryResponse(**item) for item in list_approved_datasets(repo_root)]


@router.get(
    "/evaluation-runs/{run_id}",
    response_model=EvaluationRunResponse,
)
def get_evaluation_run(
    run_id: str,
    eval_repo: EvaluationRunRepository = Depends(get_evaluation_repo),
) -> EvaluationRunResponse:
    """Retrieve full metrics, confusion matrix, and evidence card for a single evaluation.

    Semantic Distinction:
    - Exposes the raw persisted EvaluationRunRecord including ground truth status,
      leakage status, and evidence card JSON.
    """
    record = eval_repo.get_by_id(run_id)
    if not record:
        raise NotFoundException(message=f"Evaluation run '{run_id}' was not found.")

    return EvaluationRunResponse.model_validate(EvaluationRunDTO.from_record(record))


@router.get(
    "/evaluation-runs/{run_id}/events/{event_id}",
    response_model=EvaluationEventDetailResponse,
)
def get_evaluation_event_detail(
    run_id: str,
    event_id: str,
    eval_repo: EvaluationRunRepository = Depends(get_evaluation_repo),
) -> EvaluationEventDetailResponse:
    """Read-only projection of telemetry fields and ground-truth rationale for one evaluated event."""
    record = eval_repo.get_by_id(run_id)
    if not record:
        raise NotFoundException(message=f"Evaluation run '{run_id}' was not found.")

    card = record.evidence_card_json if isinstance(record.evidence_card_json, dict) else {}
    dataset_id = card.get("dataset_id")
    dataset_version = card.get("dataset_version")
    if not dataset_id:
        raise NotFoundException(
            message=f"Evaluation run '{run_id}' does not have an approved dataset reference."
        )

    repo_root = Path(__file__).resolve().parent.parent.parent.parent
    bundle = load_approved_dataset(
        repo_root=repo_root,
        dataset_id=str(dataset_id),
        expected_version=str(dataset_version) if dataset_version else None,
    )
    if event_id not in bundle.raw_events or event_id not in bundle.label_details:
        raise NotFoundException(
            message=f"Event '{event_id}' was not found in dataset '{dataset_id}'."
        )

    raw_ev = bundle.raw_events[event_id]
    gt_info = bundle.label_details[event_id]
    ev_result = next(
        (item for item in (card.get("event_results") or []) if item.get("event_id") == event_id),
        {},
    )
    return EvaluationEventDetailResponse(
        evaluation_id=record.id,
        event_id=event_id,
        dataset_id=bundle.dataset_id,
        dataset_version=bundle.version,
        evaluation_unit=bundle.evaluation_unit,
        timestamp=raw_ev.get("timestamp"),
        logsource=dict(raw_ev.get("logsource") or {}),
        telemetry_fields=dict(raw_ev.get("fields") or {}),
        ground_truth_label=gt_info["raw_label"],
        ground_truth_rationale=gt_info.get("rationale"),
        category=gt_info.get("category"),
        predicted_positive=ev_result.get("predicted_positive"),
        matched_predicates=list(ev_result.get("matched_predicates") or []),
        missing_fields=list(ev_result.get("missing_fields") or []),
        classification=ev_result.get("classification"),
        determinate_eligible=bool(ev_result.get("determinate_eligible", False)),
        engine_status=ev_result.get("engine_status"),
        engine_reason=ev_result.get("engine_reason"),
        execution_error=ev_result.get("execution_error"),
    )

