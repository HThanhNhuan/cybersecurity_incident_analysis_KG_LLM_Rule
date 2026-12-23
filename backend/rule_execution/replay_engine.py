"""Offline Deterministic Replay Engine for Evaluated Detection Rules (Phase RULE-4)."""

import time
from typing import Any, Dict, Iterable, List, Optional, Tuple
from backend.rule_execution.execution_models import (
    CaseReplaySummary,
    ExecutableRule,
    FeasibilityStatus,
    RawDetectionAlert,
    ReplayEvent,
    ReplayStatus,
)
from backend.rule_execution.field_normalization import FieldNormalizer
from backend.rule_execution.predicate_evaluator import (
    ConditionSyntaxError,
    evaluate_condition_ast,
    evaluate_predicate,
    parse_condition,
)


class ReplayEngine:
    """Deterministic offline replay engine executing frozen detection predicates against telemetry record streams."""

    def __init__(self, normalizer: Optional[FieldNormalizer] = None) -> None:
        self.normalizer = normalizer

    def execute_rule(
        self,
        rule: ExecutableRule,
        events: Iterable[ReplayEvent],
        feasibility_status: FeasibilityStatus = FeasibilityStatus.REPLAY_READY,
        telemetry_source_name: Optional[str] = None,
    ) -> Tuple[CaseReplaySummary, List[RawDetectionAlert]]:
        """Execute an ExecutableRule against a stream of telemetry events.
        
        Args:
            rule: Frozen detection rule representation.
            events: Telemetry record stream.
            feasibility_status: Feasibility classification from upstream audit.
            telemetry_source_name: Optional telemetry source identifier.
            
        Returns:
            Tuple of (CaseReplaySummary, List[RawDetectionAlert]).
        """
        # If upstream telemetry is missing or field mapping unavailable, fail closed deterministically
        if feasibility_status == FeasibilityStatus.TELEMETRY_MISSING:
            summary = CaseReplaySummary(
                case_id=rule.case_id,
                rule_id=rule.rule_id,
                replay_status=ReplayStatus.TELEMETRY_MISSING,
                feasibility_status=feasibility_status,
                telemetry_source=telemetry_source_name,
                records_seen=0,
                records_executable=0,
                records_skipped=0,
                records_errored=0,
                matched_event_count=0,
                unmatched_event_count=0,
                execution_error_count=0,
                matched_event_ids=[],
                execution_errors=["Telemetry dataset is absent from repository; execution blocked to avoid fabrication."],
                normalization_id=None,
                normalization_coverage=0.0,
                duration_seconds=0.0,
                records_per_second=0.0,
            )
            return summary, []

        if feasibility_status == FeasibilityStatus.FIELD_MAPPING_UNAVAILABLE:
            summary = CaseReplaySummary(
                case_id=rule.case_id,
                rule_id=rule.rule_id,
                replay_status=ReplayStatus.FIELD_MAPPING_UNAVAILABLE,
                feasibility_status=feasibility_status,
                telemetry_source=telemetry_source_name,
                records_seen=0,
                records_executable=0,
                records_skipped=0,
                records_errored=0,
                matched_event_count=0,
                unmatched_event_count=0,
                execution_error_count=0,
                matched_event_ids=[],
                execution_errors=["Defensible field normalization unavailable; execution blocked."],
                normalization_id=None,
                normalization_coverage=0.0,
                duration_seconds=0.0,
                records_per_second=0.0,
            )
            return summary, []

        # Ensure AST node is parsed and valid
        ast_node = rule.condition.ast_node
        if ast_node is None:
            try:
                ast_node = parse_condition(rule.condition.condition_raw)
            except ConditionSyntaxError as e:
                summary = CaseReplaySummary(
                    case_id=rule.case_id,
                    rule_id=rule.rule_id,
                    replay_status=ReplayStatus.EXECUTION_UNSUPPORTED,
                    feasibility_status=feasibility_status,
                    telemetry_source=telemetry_source_name,
                    records_seen=0,
                    records_executable=0,
                    records_skipped=0,
                    records_errored=0,
                    matched_event_count=0,
                    unmatched_event_count=0,
                    execution_error_count=1,
                    matched_event_ids=[],
                    execution_errors=[f"Unsupported condition syntax: {e}"],
                    normalization_id=None,
                    normalization_coverage=0.0,
                    duration_seconds=0.0,
                    records_per_second=0.0,
                )
                return summary, []

        required_fields = list({p.field for p in rule.predicates})
        records_seen = 0
        records_executable = 0
        records_skipped = 0
        records_errored = 0
        matched_event_count = 0
        unmatched_event_count = 0
        execution_errors: List[str] = []
        matched_event_ids: List[str] = []
        raw_alerts: List[RawDetectionAlert] = []
        total_coverage = 0.0

        start_time = time.perf_counter()

        for event in events:
            records_seen += 1
            try:
                # Normalization
                if self.normalizer:
                    norm_fields, provenance = self.normalizer.normalize_record(
                        event.original_record, required_fields
                    )
                    event.normalized_fields = norm_fields
                    event.normalization_provenance = provenance
                    coverage = self.normalizer.compute_coverage(required_fields, norm_fields)
                else:
                    norm_fields = event.original_record
                    event.normalized_fields = norm_fields
                    coverage = FieldNormalizer.compute_coverage(required_fields, norm_fields)

                total_coverage += coverage

                # Check executable status
                has_all_required = all(
                    fld in norm_fields and norm_fields[fld] is not None for fld in required_fields
                )
                if not has_all_required:
                    records_skipped += 1
                    continue

                # Evaluate predicates
                predicate_results: Dict[str, bool] = {}
                for pred in rule.predicates:
                    predicate_results[pred.selection_id] = evaluate_predicate(pred, norm_fields)

                # Evaluate condition
                condition_result = evaluate_condition_ast(ast_node, predicate_results)

                if condition_result:
                    matched_event_count += 1
                    matched_event_ids.append(event.event_id)

                    selected_vals = {fld: norm_fields.get(fld) for fld in required_fields}
                    matched_selections = [
                        pred.selection_id for pred in rule.predicates
                        if predicate_results.get(pred.selection_id, False)
                    ]

                    alert = RawDetectionAlert(
                        alert_id=f"alert_{rule.case_id}_{event.event_id}",
                        rule_id=rule.rule_id,
                        case_id=rule.case_id,
                        event_id=event.event_id,
                        event_source=event.source_name,
                        timestamp=event.timestamp,
                        matched_predicates=matched_selections,
                        condition_result=True,
                        selected_field_values=selected_vals,
                        rule1_manifest_ref=rule.provenance_refs.get("rule1_manifest"),
                        rule2_validation_ref=rule.provenance_refs.get("rule2_validation"),
                        rule3_translation_ref=rule.provenance_refs.get("rule3_translation"),
                        normalization_ref=(
                            self.normalizer.config.normalization_id
                            if self.normalizer and self.normalizer.config
                            else None
                        ),
                    )
                    raw_alerts.append(alert)
                else:
                    unmatched_event_count += 1

                # Successfully evaluated predicate/condition -> records_executable
                records_executable += 1

            except Exception as ex:
                records_errored += 1
                if len(execution_errors) < 20:
                    execution_errors.append(f"Error on record {event.event_id}: {str(ex)}")

        duration = time.perf_counter() - start_time
        records_per_sec = (records_seen / duration) if duration > 0 else 0.0
        avg_coverage = (total_coverage / records_seen) if records_seen > 0 else 0.0

        if len(execution_errors) > 0 and records_executable == 0 and records_seen > 0:
            status = ReplayStatus.TOOL_ERROR
        elif matched_event_count > 0:
            status = ReplayStatus.PASS
        else:
            status = ReplayStatus.NO_MATCH

        summary = CaseReplaySummary(
            case_id=rule.case_id,
            rule_id=rule.rule_id,
            replay_status=status,
            feasibility_status=feasibility_status,
            telemetry_source=telemetry_source_name or (events[0].source_name if isinstance(events, list) and events else None),
            records_seen=records_seen,
            records_executable=records_executable,
            records_skipped=records_skipped,
            records_errored=records_errored,
            matched_event_count=matched_event_count,
            unmatched_event_count=unmatched_event_count,
            execution_error_count=records_errored,
            matched_event_ids=matched_event_ids,
            execution_errors=execution_errors,
            normalization_id=(
                self.normalizer.config.normalization_id
                if self.normalizer and self.normalizer.config
                else None
            ),
            normalization_coverage=avg_coverage,
            duration_seconds=duration,
            records_per_second=records_per_sec,
        )

        return summary, raw_alerts

