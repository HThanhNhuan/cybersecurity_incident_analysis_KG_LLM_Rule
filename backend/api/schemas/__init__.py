"""Public Pydantic schemas for the APP-3 REST API."""

from backend.api.schemas.cases import (
    AuthoritativeCaseDetail,
    AuthoritativeCaseSummary,
    OpenFrozenCaseResponse,
)
from backend.api.schemas.common import ErrorDetail, ErrorResponse
from backend.api.schemas.dashboard import DashboardSummaryResponse
from backend.api.schemas.evaluation import (
    EvaluationCreateRequest,
    EvaluationRunResponse,
)
from backend.api.schemas.generation import (
    DetectionSpecificationResponse,
    EvidenceSnapshotResponse,
    GenerationCreateRequest,
    GenerationRunResponse,
    GenerationStepResponse,
)
from backend.api.schemas.provenance import RuleProvenanceResponse
from backend.api.schemas.replay import ReplayRunResponse
from backend.api.schemas.rules import (
    RuleDetailResponse,
    RuleListResponse,
    RuleSummaryResponse,
    TranslationRunResponse,
    ValidationRunResponse,
)
from backend.api.schemas.system import CapabilitiesResponse, HealthResponse
from backend.api.schemas.tickets import (
    TicketCreateRequest,
    TicketListResponse,
    TicketResponse,
)
from backend.api.schemas.webhooks import (
    WebhookDeliveryListResponse,
    WebhookDeliveryResponse,
)

__all__ = [
    # 1. System Models (2)
    "HealthResponse",
    "CapabilitiesResponse",
    # 2. Ticket Models (3)
    "TicketCreateRequest",
    "TicketResponse",
    "TicketListResponse",
    # 3. Authoritative Case Models (3)
    "AuthoritativeCaseSummary",
    "AuthoritativeCaseDetail",
    "OpenFrozenCaseResponse",
    # 4. Generation Models (5)
    "GenerationCreateRequest",
    "GenerationStepResponse",
    "EvidenceSnapshotResponse",
    "DetectionSpecificationResponse",
    "GenerationRunResponse",
    # 5. Rule Models (5)
    "RuleSummaryResponse",
    "RuleListResponse",
    "ValidationRunResponse",
    "TranslationRunResponse",
    "RuleDetailResponse",
    # 6. Replay & Evaluation Models (3)
    "ReplayRunResponse",
    "EvaluationCreateRequest",
    "EvaluationRunResponse",
    # 7. Provenance & Dashboard Models (2)
    "RuleProvenanceResponse",
    "DashboardSummaryResponse",
    # 8. Error Models (2)
    "ErrorDetail",
    "ErrorResponse",
    # 9. Webhook Models (2)
    "WebhookDeliveryResponse",
    "WebhookDeliveryListResponse",
]

