"""Telemetry Schema Discovery and Field Compatibility Evaluator (Phase RULE-3)."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Union

from backend.rule_backend.backend_models import (
    CompatibilityStatus,
    FieldCompatibilityResult,
    RequiredDetectionFields,
    TelemetryFieldMapping,
    TelemetrySchema,
    TelemetrySchemaField,
)


def flatten_record(data: Dict[str, Any], prefix: str = "", sep: str = ".") -> Dict[str, Any]:
    """Recursively flatten nested dictionary and objects into canonical dotted paths.

    Args:
        data: Dict representing a single telemetry event.
        prefix: Current path prefix.
        sep: Separator for nested keys (default '.').

    Returns:
        Flat dictionary of canonical_path -> leaf_value.
    """
    flat: Dict[str, Any] = {}
    if not isinstance(data, dict):
        return flat

    for key, value in data.items():
        clean_key = str(key).strip()
        new_key = f"{prefix}{sep}{clean_key}" if prefix else clean_key

        if isinstance(value, dict):
            flat.update(flatten_record(value, prefix=new_key, sep=sep))
        elif isinstance(value, list):
            # For lists of primitives, preserve leaf key; for list of dicts, flatten first item if non-empty
            if value and isinstance(value[0], dict):
                flat.update(flatten_record(value[0], prefix=new_key, sep=sep))
            else:
                flat[new_key] = value
        else:
            flat[new_key] = value

    return flat


def _infer_type_name(value: Any) -> str:
    """Infer string data type for a value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "float"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "list"
    return "string"


def discover_telemetry_schema(
    source: Union[str, Path, Iterable[Dict[str, Any]]],
    max_records: int = 5000,
    source_name: Optional[str] = None,
) -> TelemetrySchema:
    """Discover schema from actual telemetry records or files.

    Supports nested JSON structures deterministically.

    Args:
        source: File path (str/Path) or iterable of record dictionaries.
        max_records: Maximum records to inspect for schema discovery.
        source_name: Optional explicit name for the telemetry source.

    Returns:
        TelemetrySchema domain model.
    """
    records_inspected = 0
    all_fields: Set[str] = set()
    nested_fields: Set[str] = set()
    field_types: Dict[str, Set[str]] = {}
    field_samples: Dict[str, List[str]] = {}

    file_provenance: Dict[str, Any] = {
        "discovery_timestamp": datetime.now(timezone.utc).isoformat(),
        "max_records_limit": max_records,
    }

    if isinstance(source, (str, Path)):
        source_path = Path(source)
        source_path_str = str(source_path.resolve())
        derived_name = source_name or source_path.stem
        file_provenance["file_size_bytes"] = source_path.stat().st_size if source_path.exists() else 0
        file_provenance["file_name"] = source_path.name

        if not source_path.exists():
            return TelemetrySchema(
                source_name=derived_name,
                source_path=source_path_str,
                records_inspected=0,
                canonical_fields=[],
                nested_fields=[],
                field_details={},
                provenance={**file_provenance, "error": "File does not exist"},
            )

        with open(source_path, "r", encoding="utf-8") as f:
            for line in f:
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    record = json.loads(line_str)
                    if isinstance(record, dict):
                        records_inspected += 1
                        _process_single_record(
                            record, all_fields, nested_fields, field_types, field_samples
                        )
                except Exception:
                    continue

                if records_inspected >= max_records:
                    break
    else:
        source_path_str = "in_memory"
        derived_name = source_name or "in_memory_records"
        for record in source:
            if isinstance(record, dict):
                records_inspected += 1
                _process_single_record(
                    record, all_fields, nested_fields, field_types, field_samples
                )
            if records_inspected >= max_records:
                break

    # Build field details
    field_details: Dict[str, TelemetrySchemaField] = {}
    for fld in sorted(all_fields):
        types_list = sorted(field_types.get(fld, {"string"}))
        primary_type = types_list[0] if len(types_list) == 1 else "/".join(types_list)
        field_details[fld] = TelemetrySchemaField(
            path=fld,
            data_type=primary_type,
            sample_values=field_samples.get(fld, [])[:3],
        )

    return TelemetrySchema(
        source_name=derived_name,
        source_path=source_path_str,
        records_inspected=records_inspected,
        canonical_fields=sorted(all_fields),
        nested_fields=sorted(nested_fields),
        field_details=field_details,
        provenance=file_provenance,
    )


def _process_single_record(
    record: Dict[str, Any],
    all_fields: Set[str],
    nested_fields: Set[str],
    field_types: Dict[str, Set[str]],
    field_samples: Dict[str, List[str]],
) -> None:
    """Helper to process a single record dictionary and update schema sets."""
    flat = flatten_record(record)
    for path, val in flat.items():
        all_fields.add(path)
        if "." in path:
            nested_fields.add(path)

        inferred = _infer_type_name(val)
        field_types.setdefault(path, set()).add(inferred)

        if val is not None and len(field_samples.get(path, [])) < 3:
            s_val = str(val)
            if len(s_val) > 100:
                s_val = s_val[:97] + "..."
            field_samples.setdefault(path, []).append(s_val)


def evaluate_field_compatibility(
    required: RequiredDetectionFields,
    telemetry_schema: TelemetrySchema,
    pipeline_mappings: Optional[Dict[str, str]] = None,
    mapping_source: Optional[str] = None,
) -> FieldCompatibilityResult:
    """Evaluate whether required detection fields exist in the target telemetry schema.

    Distinguishes raw canonical field names from pipeline-transformed field names.

    Args:
        required: Extracted detection fields for the Sigma rule.
        telemetry_schema: Schema discovered from target telemetry dataset.
        pipeline_mappings: Optional dictionary of {sigma_field: transformed_backend_field} from official pipeline.
        mapping_source: Provenance string for the mapping (e.g. 'official processing pipeline: splunk_cim').

    Returns:
        FieldCompatibilityResult domain model.
    """
    avail_set = set(telemetry_schema.canonical_fields)
    matched_fields: List[str] = []
    missing_fields: List[str] = []
    mappings: List[TelemetryFieldMapping] = []

    for fld in required.required_fields:
        if pipeline_mappings is not None and fld in pipeline_mappings:
            transformed = pipeline_mappings[fld]
            is_compat = transformed in avail_set
            source_tag = mapping_source or "official processing pipeline"
            mappings.append(
                TelemetryFieldMapping(
                    sigma_field=fld,
                    backend_field=transformed,
                    telemetry_field=transformed if is_compat else None,
                    mapping_source=source_tag,
                    compatible=is_compat,
                    notes=f"Mapped via {source_tag} -> '{transformed}'"
                    if is_compat
                    else f"Mapped to '{transformed}' but not present in telemetry schema",
                )
            )
            if is_compat:
                matched_fields.append(fld)
            else:
                missing_fields.append(fld)
        else:
            # Raw canonical match check (no invented aliases)
            is_compat = fld in avail_set
            source_tag = "raw canonical match"
            mappings.append(
                TelemetryFieldMapping(
                    sigma_field=fld,
                    backend_field=fld,
                    telemetry_field=fld if is_compat else None,
                    mapping_source=source_tag,
                    compatible=is_compat,
                    notes="Direct canonical name match in telemetry schema"
                    if is_compat
                    else "Canonical Sigma field name absent from observed telemetry schema",
                )
            )
            if is_compat:
                matched_fields.append(fld)
            else:
                missing_fields.append(fld)

    total_req = len(required.required_fields)
    if total_req == 0:
        coverage = 1.0
        status = CompatibilityStatus.PASS
    else:
        coverage = round(len(matched_fields) / total_req, 4)
        if coverage == 1.0:
            status = CompatibilityStatus.PASS
        elif coverage > 0.0:
            status = CompatibilityStatus.PARTIAL
        else:
            status = CompatibilityStatus.FAIL

    return FieldCompatibilityResult(
        rule_id=required.rule_id,
        telemetry_source=telemetry_schema.source_name,
        required_fields=sorted(required.required_fields),
        available_fields=sorted(telemetry_schema.canonical_fields),
        matched_fields=sorted(matched_fields),
        missing_fields=sorted(missing_fields),
        field_coverage=coverage,
        compatibility_status=status,
        field_mappings=mappings,
        notes=f"Coverage: {coverage * 100:.1f}%. Matched {len(matched_fields)}/{total_req} fields.",
    )

