"""Phase LLM-1: Grounded Detection Specification Package."""

from backend.detection_spec.context_assembler import (
    DetectionContextAssembler,
    FORBIDDEN_EVALUATION_KEYS,
)
from backend.detection_spec.context_models import (
    ContextAttackReference,
    ContextEvidenceItem,
    ContextSecurityIndicator,
    ContextSourceContext,
    ContextTicketSummary,
    DetectionContextBudget,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import (
    AttackTechniqueReference,
    DetectionFilter,
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    DetectionSpecificationResult,
    LLMDetectionSpecificationDraft,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.detection_spec_serializer import (
    compute_context_hash,
    compute_detection_spec_hash,
    serialize_context,
    serialize_detection_spec,
)
from backend.detection_spec.detection_spec_service import DetectionSpecificationService
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.llm_provider import (
    FakeLLMProvider,
    LiveLLMProvider,
    LLMProvider,
)
from backend.detection_spec.openai_provider import (
    OpenAIAuthenticationError,
    OpenAIKeyMissingError,
    OpenAILiveDisabledError,
    OpenAIMalformedResponseError,
    OpenAIModelMissingError,
    OpenAIPermissionDeniedError,
    OpenAIProviderError,
    OpenAIQuotaError,
    OpenAIRateLimitError,
    OpenAIResponsesProvider,
    OpenAIServerError,
    OpenAITimeoutError,
    SafeProviderMetadata,
)
from backend.detection_spec.prompt_builder import DetectionPromptBuilder, RepairPromptBuilder

__all__ = [
    "AttackTechniqueReference",
    "ContextAttackReference",
    "ContextEvidenceItem",
    "ContextSecurityIndicator",
    "ContextSourceContext",
    "ContextTicketSummary",
    "DetectionContextAssembler",
    "DetectionContextBudget",
    "DetectionFilter",
    "DetectionGenerationContext",
    "DetectionLogSource",
    "DetectionPromptBuilder",
    "DetectionSelection",
    "DetectionSpecification",
    "DetectionSpecificationResult",
    "DetectionSpecificationService",
    "DetectionSpecValidator",
    "FakeLLMProvider",
    "FORBIDDEN_EVALUATION_KEYS",
    "LiveLLMProvider",
    "LLMDetectionSpecificationDraft",
    "LLMProvider",
    "OpenAIAuthenticationError",
    "OpenAIKeyMissingError",
    "OpenAILiveDisabledError",
    "OpenAIMalformedResponseError",
    "OpenAIModelMissingError",
    "OpenAIPermissionDeniedError",
    "OpenAIProviderError",
    "OpenAIQuotaError",
    "OpenAIRateLimitError",
    "OpenAIResponsesProvider",
    "OpenAIServerError",
    "OpenAITimeoutError",
    "RepairPromptBuilder",
    "SafeProviderMetadata",
    "SelectionOperator",
    "ValidationStatus",
    "compute_context_hash",
    "compute_detection_spec_hash",
    "serialize_context",
    "serialize_detection_spec",
]
