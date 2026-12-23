"""Phase RULE-4 — Telemetry Replay / Execution Subsystem."""

from backend.rule_execution.execution_models import (
    CaseFeasibilityAudit,
    CaseReplaySummary,
    ConditionASTNode,
    ConditionNodeType,
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    FeasibilityStatus,
    FieldMappingDefinition,
    LabelReadinessReport,
    LabelType,
    NormalizationConfig,
    NormalizationType,
    PredicateOperator,
    RawDetectionAlert,
    ReplayEvent,
    ReplayStatus,
    ReplaySuiteSummary,
    TelemetrySourceAuditRecord,
    Verdict,
)
from backend.rule_execution.field_normalization import (
    FieldNormalizer,
    get_mde_process_normalization_config,
)
from backend.rule_execution.predicate_evaluator import (
    ConditionSyntaxError,
    evaluate_condition_ast,
    evaluate_predicate,
    parse_condition,
)
from backend.rule_execution.replay_engine import ReplayEngine
from backend.rule_execution.replay_runner import ReplayRunner, derive_verdict
from backend.rule_execution.telemetry_loader import (
    compute_composite_event_id,
    inspect_telemetry_source,
    stream_telemetry,
)

__all__ = [
    "CaseFeasibilityAudit",
    "CaseReplaySummary",
    "ConditionASTNode",
    "ConditionNodeType",
    "ConditionSyntaxError",
    "ExecutableCondition",
    "ExecutablePredicate",
    "ExecutableRule",
    "FeasibilityStatus",
    "FieldMappingDefinition",
    "FieldNormalizer",
    "LabelReadinessReport",
    "LabelType",
    "NormalizationConfig",
    "NormalizationType",
    "PredicateOperator",
    "RawDetectionAlert",
    "ReplayEngine",
    "ReplayEvent",
    "ReplayRunner",
    "ReplayStatus",
    "ReplaySuiteSummary",
    "TelemetrySourceAuditRecord",
    "Verdict",
    "compute_composite_event_id",
    "derive_verdict",
    "evaluate_condition_ast",
    "evaluate_predicate",
    "get_mde_process_normalization_config",
    "inspect_telemetry_source",
    "parse_condition",
    "stream_telemetry",
]

