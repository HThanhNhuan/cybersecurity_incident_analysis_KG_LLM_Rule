"""Streaming Telemetry Loader and Dataset Audit Utilities (Phase RULE-4)."""

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Union
from backend.rule_execution.execution_models import (
    LabelType,
    ReplayEvent,
    TelemetrySourceAuditRecord,
)


def compute_composite_event_id(
    record: Dict[str, Any],
    source_name: str,
    line_index: int,
) -> str:
    """Compute a deterministic, collision-resistant composite event identifier.

    POLICY:
    For Microsoft Defender (MDE) events (e.g. DeviceProcessEvents), ReportId is a repeating
    counter per device/session and not globally unique across devices or reboots. We construct
    a canonical composite string using available stable dimensions:
    - DeviceName (or DeviceId)
    - TimeGenerated (or Timestamp)
    - ReportId
    When device or timestamp is missing, include deterministic source context (source_name, line_index)
    to prevent multiple incomplete records with the same ReportId from collapsing onto the same identifier.
    Derives a full SHA-256 deterministic hex digest.
    """
    if "ReportId" in record and record["ReportId"] is not None:
        raw_device = record.get("DeviceName") or record.get("DeviceId")
        raw_timestamp = record.get("TimeGenerated") or record.get("Timestamp")
        device = str(raw_device).strip() if raw_device is not None and str(raw_device).strip() else None
        timestamp = str(raw_timestamp).strip() if raw_timestamp is not None and str(raw_timestamp).strip() else None
        report_id = str(record["ReportId"]).strip()

        if device and timestamp:
            canonical_str = f"mde:{device}|{timestamp}|{report_id}"
        else:
            dev_str = device if device else "none"
            ts_str = timestamp if timestamp else "none"
            canonical_str = f"mde:{source_name}:{line_index}:{dev_str}|{ts_str}|{report_id}"

        hash_digest = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()
        return f"mde_{hash_digest}"

    if "AuditId" in record and record["AuditId"] is not None:
        raw_tenant = record.get("TenantId")
        raw_timestamp = record.get("TimeGenerated") or record.get("RequestReceivedTime")
        tenant = str(raw_tenant).strip() if raw_tenant is not None and str(raw_tenant).strip() else None
        timestamp = str(raw_timestamp).strip() if raw_timestamp is not None and str(raw_timestamp).strip() else None
        audit_id = str(record["AuditId"]).strip()

        if tenant and timestamp:
            canonical_str = f"aks:{tenant}|{timestamp}|{audit_id}"
        else:
            canonical_str = f"aks:{source_name}:{line_index}:{audit_id}"

        hash_digest = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()
        return f"aks_{hash_digest}"

    for id_field in ("_ItemId", "id", "EventRecordID"):
        if id_field in record and record[id_field] is not None:
            raw_id = str(record[id_field]).strip()
            hash_digest = hashlib.sha256(f"raw:{source_name}:{line_index}:{raw_id}".encode("utf-8")).hexdigest()
            return f"evt_{hash_digest}"

    canonical_str = f"{source_name}:{line_index}"
    hash_digest = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()
    return f"idx_{hash_digest}"


def stream_telemetry(
    file_path: Union[str, Path],
    max_records: Optional[int] = None,
    source_name: Optional[str] = None,
) -> Iterator[ReplayEvent]:
    """Stream telemetry events line-by-line from a JSONL file without loading entire dataset into memory.
    
    Args:
        file_path: Path to the .jsonl telemetry file.
        max_records: Maximum number of valid records to yield.
        source_name: Optional descriptive source name (defaults to file basename).
        
    Yields:
        ReplayEvent instances for each valid record.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Telemetry file not found: {path}")

    actual_source_name = source_name or path.name
    yielded_count = 0
    line_index = 0

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue

            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                # Safely skip corrupted lines while tracking index
                line_index += 1
                continue

            if not isinstance(record, dict):
                line_index += 1
                continue

            # Deterministic composite event identifier
            event_id = compute_composite_event_id(record, actual_source_name, line_index)

            # Resolve timestamp
            timestamp = None
            for ts_field in ("TimeGenerated", "Timestamp", "RequestReceivedTime", "created_at", "time"):
                if ts_field in record and record[ts_field] is not None:
                    timestamp = str(record[ts_field])
                    break

            # Resolve label if explicit ground-truth field exists
            label = LabelType.UNKNOWN
            label_source = None
            for lbl_field in ("Label", "is_attack", "malicious", "attack_id", "ground_truth"):
                if lbl_field in record and record[lbl_field] is not None:
                    val_str = str(record[lbl_field]).lower()
                    if val_str in ("attack", "malicious", "1", "true"):
                        label = LabelType.ATTACK
                    elif val_str in ("benign", "clean", "0", "false"):
                        label = LabelType.BENIGN
                    label_source = lbl_field
                    break

            event = ReplayEvent(
                event_id=event_id,
                source_name=actual_source_name,
                source_record_index=line_index,
                timestamp=timestamp,
                original_record=record,
                normalized_fields={},
                normalization_provenance={},
                label=label,
                label_source=label_source,
            )

            yield event
            yielded_count += 1
            line_index += 1

            if max_records is not None and yielded_count >= max_records:
                break


def inspect_telemetry_source(
    file_path: Union[str, Path],
    event_type: str,
    max_inspect: int = 5000,
    source_name: Optional[str] = None
) -> TelemetrySourceAuditRecord:
    """Inspect and audit a telemetry dataset file for schema fields, timestamps, identifiers, and ground truth labels."""
    path = Path(file_path)
    name = source_name or path.name

    if not path.is_file():
        return TelemetrySourceAuditRecord(
            source_name=name,
            source_path=str(path),
            file_exists=False,
            file_size_bytes=0,
            records_inspected=0,
            event_type=event_type,
            available_fields=[],
            timestamp_field=None,
            event_id_field=None,
            labels_available=False,
            label_field=None,
            label_provenance=None,
            attack_samples=0,
            benign_samples=0,
            unknown_samples=0,
        )

    file_size = path.stat().st_size
    fields: Set[str] = set()
    records_count = 0
    timestamp_field_found = None
    event_id_field_found = None
    label_field_found = None
    attack_count = 0
    benign_count = 0
    unknown_count = 0

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except Exception:
                continue

            if not isinstance(record, dict):
                continue

            records_count += 1
            fields.update(record.keys())

            if not timestamp_field_found:
                for ts in ("TimeGenerated", "Timestamp", "RequestReceivedTime"):
                    if ts in record:
                        timestamp_field_found = ts
                        break

            if not event_id_field_found:
                for id_fld in ("ReportId", "_ItemId", "AuditId", "id"):
                    if id_fld in record:
                        event_id_field_found = id_fld
                        break

            # Check for label fields
            if not label_field_found:
                for lbl in ("Label", "is_attack", "malicious", "attack_id", "ground_truth"):
                    if lbl in record:
                        label_field_found = lbl
                        break

            if label_field_found and label_field_found in record:
                val = str(record[label_field_found]).lower()
                if val in ("attack", "malicious", "1", "true"):
                    attack_count += 1
                elif val in ("benign", "clean", "0", "false"):
                    benign_count += 1
                else:
                    unknown_count += 1
            else:
                unknown_count += 1

            if records_count >= max_inspect:
                break

    return TelemetrySourceAuditRecord(
        source_name=name,
        source_path=str(path),
        file_exists=True,
        file_size_bytes=file_size,
        records_inspected=records_count,
        event_type=event_type,
        available_fields=sorted(list(fields)),
        timestamp_field=timestamp_field_found,
        event_id_field=event_id_field_found,
        labels_available=(label_field_found is not None),
        label_field=label_field_found,
        label_provenance=(f"Field '{label_field_found}' in {name}" if label_field_found else None),
        attack_samples=attack_count,
        benign_samples=benign_count,
        unknown_samples=unknown_count,
    )

