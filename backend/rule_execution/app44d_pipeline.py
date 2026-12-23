import json
from dataclasses import asdict
from pathlib import Path

from backend.rule_execution.replay_runner import ReplayRunner
from backend.rule_execution.app44d_raw_spec_guard import (
    validate_raw_specification,
)
from backend.rule_execution.app44d_rule_preflight import (
    validate_replay_rule,
)
from backend.rule_execution.app44d_replay_adapter import (
    evaluate_event_tristate,
)


class App44DReplayError(ValueError):
    pass


def load_validated_rule(repo_root, case_id):
    """Validate raw spec BEFORE invoking the legacy extractor."""
    root = Path(repo_root)

    spec_path = (
        root / "outputs" / "rule_generation"
        / "examples" / case_id
        / "detection_specification.json"
    )

    if not spec_path.is_file():
        raise App44DReplayError(
            f"SPECIFICATION_NOT_FOUND: {spec_path}"
        )

    with spec_path.open(encoding="utf-8") as f:
        raw_spec = json.load(f)

    raw_errors = validate_raw_specification(raw_spec)
    if raw_errors:
        raise App44DReplayError(
            f"RAW_SPEC_REJECTED: {raw_errors}"
        )

    rule = ReplayRunner(root).extract_executable_rule(case_id)

    preflight_errors = validate_replay_rule(rule)
    if preflight_errors:
        raise App44DReplayError(
            f"RULE_PREFLIGHT_REJECTED: {preflight_errors}"
        )

    return rule


def replay_events(rule, events, event_logsource_getter):
    """Replay with explicit event logsource metadata.

    No assumptions are made about absent logsource metadata.
    No confusion matrix is computed in this function.
    """
    if not callable(event_logsource_getter):
        raise TypeError("event_logsource_getter must be callable")

    preflight_errors = validate_replay_rule(rule)
    if preflight_errors:
        raise App44DReplayError(
            f"RULE_PREFLIGHT_REJECTED: {preflight_errors}"
        )

    rule_source = rule.logsource
    if not isinstance(rule_source, dict) or not rule_source:
        raise App44DReplayError("RULE_LOGSOURCE_UNAVAILABLE")

    traces = []

    for event in events:
        event_id = getattr(event, "benchmark_event_id", None)
        trace = {
            "event_id": event_id,
            "status": None,
            "reason": None,
            "missing_fields": [],
            "matched_selections": [],
            "ground_truth_label": str(
                getattr(event, "ground_truth_label", "UNKNOWN").value
                if hasattr(
                    getattr(event, "ground_truth_label", None),
                    "value"
                )
                else getattr(
                    event, "ground_truth_label", "UNKNOWN"
                )
            ),
        }

        try:
            if not event_id:
                raise ValueError("MISSING_EVENT_ID")

            targets = getattr(event, "target_case_ids", [])
            if targets is None:
                targets = []

            if targets and rule.case_id not in targets:
                trace["status"] = "SKIPPED"
                trace["reason"] = "OUTSIDE_TARGET_CASE"
                traces.append(trace)
                continue

            event_source = event_logsource_getter(event)
            if not isinstance(event_source, dict) or not event_source:
                trace["status"] = "SKIPPED"
                trace["reason"] = "EVENT_LOGSOURCE_UNAVAILABLE"
                traces.append(trace)
                continue

            compatibility_keys = (
                "category", "product", "service", "dataset"
            )
            if any(
                event_source.get(key) != rule_source[key]
                for key in compatibility_keys
                if rule_source.get(key) is not None
            ):
                trace["status"] = "SKIPPED"
                trace["reason"] = "LOGSOURCE_INCOMPATIBLE"
                traces.append(trace)
                continue

            fields = getattr(event, "normalized_fields")
            if not isinstance(fields, dict):
                raise TypeError("INVALID_NORMALIZED_FIELDS")

            decision = evaluate_event_tristate(rule, fields)
            trace.update(asdict(decision))
            trace["missing_fields"] = list(
                decision.missing_fields
            )
            trace["matched_selections"] = list(
                decision.matched_selections
            )

        except Exception as exc:
            trace["status"] = "ERROR"
            trace["reason"] = (
                f"{type(exc).__name__}: {exc}"
            )

        traces.append(trace)

    return traces
