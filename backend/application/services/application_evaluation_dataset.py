"""Approved application evaluation dataset loader and Sigma YAML rule adapter."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import yaml

from backend.api.errors import NotFoundException, UnprocessableException
from backend.persistence.models import SigmaRuleRecord
from backend.rule_evaluation.evaluation_models import (
    BenchmarkEvent,
    GroundTruthLabel,
    LeakageStatus,
    SplitType,
)
from backend.rule_execution.execution_models import (
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import (
    extract_selection_identifiers,
    parse_condition,
)

_DATASET_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")

_LABEL_MAP: Dict[str, GroundTruthLabel] = {
    "POSITIVE": GroundTruthLabel.ATTACK,
    "NEGATIVE": GroundTruthLabel.BENIGN,
    "UNKNOWN": GroundTruthLabel.UNKNOWN,
}

_SIGMA_OPERATOR_MAP: Dict[str, PredicateOperator] = {
    "equals": PredicateOperator.EQUALS,
    "contains": PredicateOperator.CONTAINS,
    "startswith": PredicateOperator.STARTSWITH,
    "endswith": PredicateOperator.ENDSWITH,
    "re": PredicateOperator.REGEX,
    "regex": PredicateOperator.REGEX,
}


@dataclass(frozen=True)
class ApprovedDatasetBundle:
    """Validated, hash-verified application evaluation dataset."""

    dataset_id: str
    version: str
    benchmark_type: str
    leakage_status: LeakageStatus
    evaluation_objective: str
    evaluation_unit: str
    logsource: Dict[str, Any]
    required_fields: List[str]
    telemetry_artifact: str
    telemetry_sha256: str
    ground_truth_artifact: str
    ground_truth_sha256: str
    manifest_sha256: str
    scope_disclaimer: str
    events: List[BenchmarkEvent]
    raw_events: Dict[str, Dict[str, Any]]
    label_details: Dict[str, Dict[str, Any]]


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_within(base_dir: Path, rel_path: str, label: str) -> Path:
    resolved_base = base_dir.resolve()
    candidate = (resolved_base.parent.parent / rel_path).resolve()
    if not candidate.is_relative_to(resolved_base):
        raise UnprocessableException(
            code="INVALID_DATASET_PATH",
            message=f"{label} path escapes the approved dataset directory.",
        )
    if not candidate.is_file():
        raise NotFoundException(
            code="DATASET_ARTIFACT_NOT_FOUND",
            message=f"{label} artifact '{rel_path}' was not found.",
        )
    return candidate


def load_approved_dataset(
    repo_root: Path,
    dataset_id: str,
    expected_version: Optional[str] = None,
) -> ApprovedDatasetBundle:
    """Load and hash-verify an explicitly registered application evaluation dataset."""
    if not dataset_id or not _DATASET_ID_RE.match(dataset_id):
        raise UnprocessableException(
            code="INVALID_DATASET_ID",
            message="Dataset identifier must contain only alphanumeric characters, underscores, or hyphens.",
        )

    datasets_root = (repo_root / "datasets" / "application_evaluations").resolve()
    registry_path = datasets_root / "registry.json"
    if not registry_path.is_file():
        raise NotFoundException(
            code="DATASET_REGISTRY_NOT_FOUND",
            message="Application evaluation dataset registry is unavailable.",
        )

    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    entry = (registry.get("datasets") or {}).get(dataset_id)
    if not entry or entry.get("status") != "APPROVED":
        raise NotFoundException(
            code="UNSUPPORTED_EVALUATION_DATASET",
            message=f"Evaluation dataset '{dataset_id}' is not registered as APPROVED.",
        )

    manifest_rel = entry.get("manifest_path")
    if not manifest_rel:
        raise UnprocessableException(
            code="INVALID_DATASET_MANIFEST",
            message=f"Dataset '{dataset_id}' registry entry is missing manifest_path.",
        )

    manifest_path = _resolve_within(datasets_root, manifest_rel, "Manifest")
    manifest_sha256 = _sha256_file(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    version = str(manifest.get("version") or entry.get("version") or "").strip()
    if not version:
        raise UnprocessableException(
            code="INVALID_DATASET_VERSION",
            message=f"Dataset '{dataset_id}' is missing a version string.",
        )
    if expected_version and expected_version != version:
        raise UnprocessableException(
            code="DATASET_VERSION_MISMATCH",
            message=f"Requested version '{expected_version}' does not match registered version '{version}'.",
        )

    telemetry_rel = manifest.get("telemetry_artifact")
    gt_rel = manifest.get("ground_truth_artifact")
    if not telemetry_rel or not gt_rel:
        raise UnprocessableException(
            code="GROUND_TRUTH_UNAVAILABLE",
            message=f"Dataset '{dataset_id}' is missing telemetry or ground-truth artifact references.",
        )

    telemetry_path = _resolve_within(datasets_root, telemetry_rel, "Telemetry")
    gt_path = _resolve_within(datasets_root, gt_rel, "Ground-truth")

    actual_tel_sha = _sha256_file(telemetry_path)
    actual_gt_sha = _sha256_file(gt_path)
    if actual_tel_sha != manifest.get("telemetry_sha256"):
        raise UnprocessableException(
            code="DATASET_HASH_MISMATCH",
            message=f"Telemetry artifact SHA-256 mismatch for dataset '{dataset_id}'.",
        )
    if actual_gt_sha != manifest.get("ground_truth_sha256"):
        raise UnprocessableException(
            code="DATASET_HASH_MISMATCH",
            message=f"Ground-truth artifact SHA-256 mismatch for dataset '{dataset_id}'.",
        )

    gt_doc = json.loads(gt_path.read_text(encoding="utf-8"))
    label_details: Dict[str, Dict[str, Any]] = {}
    for item in gt_doc.get("labels", []):
        ev_id = str(item.get("event_id") or "").strip()
        raw_label = str(item.get("label") or "").strip().upper()
        if not ev_id or raw_label not in _LABEL_MAP:
            raise UnprocessableException(
                code="INVALID_GROUND_TRUTH_LABEL",
                message=f"Invalid ground-truth label '{raw_label}' for event '{ev_id}'.",
            )
        label_details[ev_id] = {
            "raw_label": raw_label,
            "mapped_label": _LABEL_MAP[raw_label],
            "category": item.get("category"),
            "rationale": item.get("rationale", ""),
        }

    events: List[BenchmarkEvent] = []
    raw_events: Dict[str, Dict[str, Any]] = {}
    for line in telemetry_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        ev_id = str(row.get("event_id") or "").strip()
        if not ev_id or ev_id not in label_details:
            raise UnprocessableException(
                code="MISSING_EVENT_GROUND_TRUTH",
                message=f"Telemetry event '{ev_id}' has no corresponding frozen ground-truth label.",
            )
        fields = dict(row.get("fields") or {})
        raw_events[ev_id] = {
            "event_id": ev_id,
            "timestamp": row.get("timestamp"),
            "logsource": row.get("logsource") or {},
            "fields": fields,
        }
        gt_info = label_details[ev_id]
        events.append(
            BenchmarkEvent(
                benchmark_event_id=ev_id,
                source_event_id=ev_id,
                source_dataset=dataset_id,
                timestamp=row.get("timestamp"),
                normalized_fields=fields,
                ground_truth_label=gt_info["mapped_label"],
                ground_truth_source=gt_rel,
                ground_truth_method=str(gt_doc.get("evaluation_unit") or "synthetic_behavior_label"),
                split=SplitType.EVALUATION,
                target_case_ids=[],
                provenance={"rationale": gt_info["rationale"], "category": gt_info["category"]},
            )
        )

    if not events:
        raise UnprocessableException(
            code="EMPTY_EVALUATION_DATASET",
            message=f"Dataset '{dataset_id}' contains no telemetry events.",
        )

    leak_raw = str(manifest.get("leakage_status") or "CLEAN").upper()
    try:
        leak_status = LeakageStatus(leak_raw)
    except ValueError as exc:
        raise UnprocessableException(
            code="INVALID_LEAKAGE_STATUS",
            message=f"Unsupported leakage_status '{leak_raw}' in dataset '{dataset_id}'.",
        ) from exc

    return ApprovedDatasetBundle(
        dataset_id=dataset_id,
        version=version,
        benchmark_type=str(manifest.get("benchmark_type") or "SYNTHETIC_APPLICATION_APPROVED"),
        leakage_status=leak_status,
        evaluation_objective=str(manifest.get("evaluation_objective") or gt_doc.get("evaluation_objective") or ""),
        evaluation_unit=str(manifest.get("evaluation_unit") or gt_doc.get("evaluation_unit") or ""),
        logsource=dict(manifest.get("logsource") or {}),
        required_fields=list(manifest.get("required_fields") or []),
        telemetry_artifact=telemetry_rel,
        telemetry_sha256=actual_tel_sha,
        ground_truth_artifact=gt_rel,
        ground_truth_sha256=actual_gt_sha,
        manifest_sha256=manifest_sha256,
        scope_disclaimer=str(manifest.get("scope_disclaimer") or ""),
        events=events,
        raw_events=raw_events,
        label_details=label_details,
    )


def parse_sigma_yaml_to_executable_rule(rule_rec: SigmaRuleRecord) -> ExecutableRule:
    """Parse a persisted SigmaRuleRecord's YAML into an ExecutableRule without modifying it."""
    parsed = yaml.safe_load(rule_rec.sigma_yaml)
    if not isinstance(parsed, dict):
        raise UnprocessableException(
            code="INVALID_SIGMA_YAML",
            message=f"Rule '{rule_rec.id}' does not contain a valid Sigma YAML mapping.",
        )

    detection = parsed.get("detection")
    if not isinstance(detection, dict) or not detection.get("condition"):
        raise UnprocessableException(
            code="INVALID_SIGMA_DETECTION",
            message=f"Rule '{rule_rec.id}' is missing detection selections or condition.",
        )

    predicates: List[ExecutablePredicate] = []
    for sel_id, sel_body in detection.items():
        if sel_id == "condition":
            continue
        if not isinstance(sel_body, dict) or len(sel_body) != 1:
            raise UnprocessableException(
                code="UNSUPPORTED_SIGMA_SELECTION",
                message=f"Selection '{sel_id}' must map exactly one field/operator predicate.",
            )
        field_expr, expected_val = next(iter(sel_body.items()))
        if "|" in field_expr:
            field_name, op_token = field_expr.split("|", 1)
            op = _SIGMA_OPERATOR_MAP.get(op_token.strip().lower())
            if not op:
                raise UnprocessableException(
                    code="UNSUPPORTED_SIGMA_OPERATOR",
                    message=f"Operator '{op_token}' in selection '{sel_id}' is not supported.",
                )
        else:
            field_name = field_expr
            op = PredicateOperator.EQUALS

        predicates.append(
            ExecutablePredicate(
                selection_id=str(sel_id),
                field=field_name.strip(),
                operator=op,
                expected_value=expected_val,
                case_sensitive=False,
            )
        )

    raw_cond = str(detection["condition"]).strip()
    ast_node = parse_condition(raw_cond)
    req_sel_ids = sorted(list(extract_selection_identifiers(ast_node)))

    return ExecutableRule(
        rule_id=str(parsed.get("id") or rule_rec.id),
        case_id=rule_rec.logical_rule_id,
        title=str(parsed.get("title") or rule_rec.title),
        logsource=dict(parsed.get("logsource") or {}),
        predicates=predicates,
        condition=ExecutableCondition(
            condition_raw=raw_cond,
            ast_node=ast_node,
            required_selection_ids=req_sel_ids,
        ),
        provenance_refs={
            "application_rule_id": rule_rec.id,
            "logical_rule_id": rule_rec.logical_rule_id,
            "rule_version": str(rule_rec.version),
            "artifact_sha256": rule_rec.artifact_sha256,
        },
    )


def validate_rule_dataset_compatibility(
    executable_rule: ExecutableRule,
    dataset: ApprovedDatasetBundle,
) -> Tuple[List[str], int]:
    """Validate logsource and required field availability between rule and dataset."""
    rule_ls = {k: str(v).strip().lower() for k, v in (executable_rule.logsource or {}).items() if v}
    ds_ls = {k: str(v).strip().lower() for k, v in (dataset.logsource or {}).items() if v}
    for key in ("category", "product"):
        if key in ds_ls and rule_ls.get(key) != ds_ls[key]:
            raise UnprocessableException(
                code="INCOMPATIBLE_LOGSOURCE",
                message=(
                    f"Rule logsource {executable_rule.logsource} is incompatible with "
                    f"dataset '{dataset.dataset_id}' logsource {dataset.logsource}."
                ),
            )

    rule_required_fields = sorted({p.field for p in executable_rule.predicates})
    if not rule_required_fields:
        raise UnprocessableException(
            code="NO_RULE_PREDICATES",
            message="Rule has no evaluable predicates.",
        )

    ds_declared = set(dataset.required_fields or [])
    if ds_declared and not set(rule_required_fields).issubset(ds_declared):
        missing_decl = sorted(set(rule_required_fields) - ds_declared)
        raise UnprocessableException(
            code="REQUIRED_FIELDS_UNAVAILABLE",
            message=f"Dataset '{dataset.dataset_id}' does not provide required rule fields: {missing_decl}.",
        )

    complete_events = sum(
        1
        for ev in dataset.events
        if all(f in ev.normalized_fields and ev.normalized_fields[f] is not None for f in rule_required_fields)
    )
    if complete_events == 0:
        raise UnprocessableException(
            code="REQUIRED_FIELDS_UNAVAILABLE",
            message=f"Zero events in dataset '{dataset.dataset_id}' contain all required fields {rule_required_fields}.",
        )

    return rule_required_fields, complete_events


def list_approved_datasets(repo_root: Path) -> List[Dict[str, Any]]:
    """Return read-only metadata for all APPROVED datasets without exposing filesystem paths."""
    datasets_root = (repo_root / "datasets" / "application_evaluations").resolve()
    registry_path = datasets_root / "registry.json"
    if not registry_path.is_file():
        return []

    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    results: List[Dict[str, Any]] = []
    for ds_id, entry in (registry.get("datasets") or {}).items():
        if not isinstance(entry, dict) or entry.get("status") != "APPROVED":
            continue
        if not _DATASET_ID_RE.match(ds_id):
            continue
        manifest_rel = entry.get("manifest_path")
        if not manifest_rel:
            continue
        try:
            manifest_path = _resolve_within(datasets_root, manifest_rel, "Manifest")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        results.append(
            {
                "dataset_id": ds_id,
                "version": str(manifest.get("version") or entry.get("version") or ""),
                "status": "APPROVED",
                "benchmark_type": str(manifest.get("benchmark_type") or "SYNTHETIC_APPLICATION_APPROVED"),
                "evaluation_objective": str(manifest.get("evaluation_objective") or ""),
                "logsource": dict(manifest.get("logsource") or {}),
                "required_fields": list(manifest.get("required_fields") or []),
                "event_counts": dict(manifest.get("event_counts") or {}),
            }
        )
    return results
