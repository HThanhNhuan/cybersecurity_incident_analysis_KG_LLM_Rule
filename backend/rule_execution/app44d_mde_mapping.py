import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from backend.rule_execution.execution_models import (
    FieldMappingDefinition,
    NormalizationConfig,
    NormalizationType,
)


MDE_NORMALIZATION_CONTRACT_VERSION = "app44d_mde_v1.1"
MDE_PATH_HEURISTIC_LIMITATIONS = (
    "DeviceFileEvents.CreationUtcTime stays strictly UNMAPPED (0/20,000 FileCreationTime rows in dataset). "
    "Path joining rejects URL-like strings, '.'/'..' dot segments, and short-alpha extension conflicts "
    "(^[A-Za-z]{1,6}$), while preserving dotted version/GUID directories and extensionless filenames; "
    "extensionless FileName values when FolderPath lacks a trailing separator remain heuristic."
)


@dataclass(frozen=True)
class MDEMappingResult:
    normalized_fields: dict[str, Any]
    mapping_status: str
    missing_fields: tuple[str, ...]
    provenance: dict[str, str]


def map_mde_process_event(
    event: Mapping[str, Any],
) -> MDEMappingResult:
    """Map MDE DeviceProcessEvents to canonical process fields.

    Conservative mapping for APP-4.4D controlled evaluation.
    No attack/benign label is inferred.
    """

    normalized = {}
    missing = []
    provenance = {}

    filename = event.get("FileName")
    folder_path = event.get("FolderPath")

    if (
        isinstance(filename, str)
        and filename.strip()
        and isinstance(folder_path, str)
        and folder_path.strip()
    ):
        basename = folder_path.replace("/", "\\").rsplit("\\", 1)[-1]

        if basename.casefold() == filename.casefold():
            normalized["Image"] = folder_path
            provenance["Image"] = "DeviceProcessEvents.FolderPath"
        else:
            missing.append("Image")
    else:
        missing.append("Image")

    command_line = event.get("ProcessCommandLine")

    if isinstance(command_line, str) and command_line.strip():
        normalized["CommandLine"] = command_line
        provenance["CommandLine"] = (
            "DeviceProcessEvents.ProcessCommandLine"
        )
    else:
        missing.append("CommandLine")

    return MDEMappingResult(
        normalized_fields=normalized,
        mapping_status=(
            "COMPLETE" if not missing else "PARTIAL"
        ),
        missing_fields=tuple(sorted(missing)),
        provenance=provenance,
    )


_KNOWN_FILE_EXTENSIONS_FOR_PATH_CONFLICT = frozenset({
    "exe", "dll", "bin", "msi", "apk", "bat", "cmd", "ps1", "vbs", "vbe",
    "jse", "wsf", "wsh", "scr", "cpl", "lnk", "reg", "hta", "ps1xml", "psm1",
    "jar", "so", "dylib", "sys", "drv", "ocx", "iso", "img", "elf", "sh",
    "py", "zip", "rar", "7z", "gz", "tar", "cab", "txt", "log", "json",
    "xml", "yaml", "yml", "ini", "cfg", "conf", "csv", "dat", "tmp", "bak",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
})

_MDE_FILE_SCHEMA_KEYS = frozenset({
    "FolderPath",
    "FileName",
    "PreviousFolderPath",
    "PreviousFileName",
    "InitiatingProcessFolderPath",
    "InitiatingProcessFileName",
    "InitiatingProcessCommandLine",
    "Timestamp",
    "TimeGenerated",
})

_CANONICAL_FILE_TARGET_KEYS = frozenset({
    "TargetFilename",
    "PreviousTargetFilename",
    "Image",
    "CommandLine",
    "EventTimestamp",
    "CreationUtcTime",
})


def _join_mde_path_and_filename(
    folder_val: Any,
    file_val: Any,
    folder_field_name: str,
    file_field_name: str,
    schema_name: str = "DeviceFileEvents",
) -> Tuple[Optional[str], Optional[str]]:
    """Conservatively resolve a full filesystem path from MDE folder + filename fields.

    Returns (mapped_path, provenance_label) or (None, None) when missing, incomplete,
    conflicting, malformed, or non-filesystem.
    """
    folder_clean = folder_val.strip() if isinstance(folder_val, str) and folder_val.strip() else None
    file_clean = file_val.strip() if isinstance(file_val, str) and file_val.strip() else None

    if not folder_clean or not file_clean:
        return None, None

    # Reject filenames containing path separators or empty directory roots.
    if "\\" in file_clean or "/" in file_clean:
        return None, None

    # Reject URL-like identifiers or dot segments.
    if "://" in folder_clean or "://" in file_clean or file_clean in (".", ".."):
        return None, None

    # Require a filesystem path separator; non-path strings (e.g. email addresses) stay unmapped.
    if "\\" not in folder_clean and "/" not in folder_clean:
        return None, None

    has_trailing_sep = folder_clean.endswith(("\\", "/"))
    folder_norm = folder_clean.rstrip("/\\")
    if not folder_norm:
        return None, None

    if any(seg in (".", "..") for seg in re.split(r"[\\/]", folder_norm) if seg != ""):
        return None, None

    sep = "\\" if "\\" in folder_clean else "/"
    if has_trailing_sep:
        return f"{folder_norm}{sep}{file_clean}", f"{schema_name}.{folder_field_name}+{file_field_name}"

    basename = folder_norm.replace("/", "\\").rsplit("\\", 1)[-1]
    if not basename:
        return None, None

    if basename.casefold() == file_clean.casefold():
        return folder_clean, f"{schema_name}.{folder_field_name}"

    # Guard against conflicting full file path + different filename (e.g., FolderPath=...\cmd.exe, FileName=evil.exe)
    # Match known extensions or short alpha extensions (1-6 letters) while preserving dotted version/GUID directories.
    if "." in basename:
        ext = basename.rsplit(".", 1)[-1].lower()
        if ext in _KNOWN_FILE_EXTENSIONS_FOR_PATH_CONFLICT or re.match(r"^[A-Za-z]{1,6}$", ext):
            return None, None

    joined = f"{folder_norm}{sep}{file_clean}"
    return joined, f"{schema_name}.{folder_field_name}+{file_field_name}"


def map_mde_file_event(
    event: Mapping[str, Any],
) -> MDEMappingResult:
    """Map MDE DeviceFileEvents to canonical Sigma file_event fields.

    Conservative mapping for AW09-WP02A.3-B1 controlled offline verification.
    Never fabricates missing paths, creation timestamps, or attack/benign labels.
    """
    normalized: Dict[str, Any] = {}
    missing: List[str] = []
    provenance: Dict[str, str] = {}

    target_filename, target_prov = _join_mde_path_and_filename(
        event.get("FolderPath"),
        event.get("FileName"),
        "FolderPath",
        "FileName",
    )
    if target_filename and target_prov:
        normalized["TargetFilename"] = target_filename
        provenance["TargetFilename"] = target_prov
    else:
        missing.append("TargetFilename")

    has_prev_any = any(
        isinstance(event.get(k), str) and event.get(k).strip()
        for k in ("PreviousFolderPath", "PreviousFileName")
    )
    prev_target, prev_prov = _join_mde_path_and_filename(
        event.get("PreviousFolderPath"),
        event.get("PreviousFileName"),
        "PreviousFolderPath",
        "PreviousFileName",
    )
    if prev_target and prev_prov:
        normalized["PreviousTargetFilename"] = prev_target
        provenance["PreviousTargetFilename"] = prev_prov
    elif has_prev_any:
        provenance["PreviousTargetFilename"] = "UNMAPPED_INCOMPLETE_RENAME"

    image_path, image_prov = _join_mde_path_and_filename(
        event.get("InitiatingProcessFolderPath"),
        event.get("InitiatingProcessFileName"),
        "InitiatingProcessFolderPath",
        "InitiatingProcessFileName",
    )
    if image_path and image_prov:
        normalized["Image"] = image_path
        provenance["Image"] = image_prov
    else:
        missing.append("Image")

    init_cmd = event.get("InitiatingProcessCommandLine")
    if isinstance(init_cmd, str) and init_cmd.strip():
        normalized["CommandLine"] = init_cmd
        provenance["CommandLine"] = "DeviceFileEvents.InitiatingProcessCommandLine"

    # Event timestamp is preserved separately as EventTimestamp, NOT mapped to CreationUtcTime.
    ts_val = event.get("Timestamp")
    ts_field = "Timestamp"
    if not (isinstance(ts_val, str) and ts_val.strip()):
        ts_val = event.get("TimeGenerated")
        ts_field = "TimeGenerated"
    if isinstance(ts_val, str) and ts_val.strip():
        normalized["EventTimestamp"] = ts_val.strip()
        provenance["EventTimestamp"] = f"DeviceFileEvents.{ts_field}"

    # MDE DeviceFileEvents has no authoritative target-file creation timestamp column
    # (RES-01 dataset check: 0/20,000 FileCreationTime rows); keep CreationUtcTime strictly UNMAPPED.
    provenance["CreationUtcTime"] = "UNMAPPED"

    if not missing:
        status = "COMPLETE"
    elif normalized:
        status = "PARTIAL"
    else:
        status = "UNMAPPED"

    return MDEMappingResult(
        normalized_fields=normalized,
        mapping_status=status,
        missing_fields=tuple(sorted(missing)),
        provenance=provenance,
    )


def get_mde_file_normalization_config() -> NormalizationConfig:
    """Build explicit thesis normalization metadata for MDE DeviceFileEvents."""
    return NormalizationConfig(
        normalization_id="mde_file_thesis_v1",
        source_schema="DeviceFileEvents",
        target_schema="Sigma/Sysmon-compatible file_event schema",
        mapping_type=NormalizationType.THESIS_NORMALIZATION,
        is_official=False,
        version="1.0.0",
        mappings=[
            FieldMappingDefinition(
                target_field="TargetFilename",
                source_fields=["FolderPath", "FileName"],
                transform="conservative_path_join_or_identity",
                evidence=(
                    "Empirical inspection of CTI-REALM DeviceFileEvents shows FolderPath "
                    "already terminates in FileName on 19,971/20,000 sampled rows; directory-only "
                    "FolderPath values are joined conservatively without duplicate filename "
                    "appending, and conflicting/incomplete/non-path records remain unmapped."
                ),
                confidence=None,
                rationale="Map MDE file target path to Sigma TargetFilename cleanly.",
            ),
            FieldMappingDefinition(
                target_field="PreviousTargetFilename",
                source_fields=["PreviousFolderPath", "PreviousFileName"],
                transform="conservative_path_join_or_identity",
                evidence="PreviousFolderPath carries directory prefix and PreviousFileName carries filename on rename events.",
                confidence=None,
                rationale="Support Sigma rename file_event correlation without fabricating incomplete paths.",
            ),
            FieldMappingDefinition(
                target_field="Image",
                source_fields=["InitiatingProcessFolderPath", "InitiatingProcessFileName"],
                transform="conservative_path_join_or_identity",
                evidence="InitiatingProcessFolderPath/FileName identify the initiating binary in DeviceFileEvents.",
                confidence=None,
                rationale="Map initiating binary path to Sigma Image cleanly.",
            ),
            FieldMappingDefinition(
                target_field="CommandLine",
                source_fields=["InitiatingProcessCommandLine"],
                transform="identity",
                evidence="InitiatingProcessCommandLine preserves initiating command line.",
                confidence=None,
                rationale="Direct identity copy when present.",
            ),
            FieldMappingDefinition(
                target_field="EventTimestamp",
                source_fields=["Timestamp", "TimeGenerated"],
                transform="identity",
                evidence="DeviceFileEvents Timestamp/TimeGenerated represent event occurrence time, not file creation time.",
                confidence=None,
                rationale="Preserve event timestamps separately without conflating with CreationUtcTime.",
            ),
        ],
    )


class MDEFileEventNormalizer:
    """Normalizer adapter matching FieldNormalizer contract for DeviceFileEvents replay."""

    def __init__(self, config: Optional[NormalizationConfig] = None) -> None:
        self.config = config or get_mde_file_normalization_config()

    def normalize_record(
        self,
        record: Dict[str, Any],
        required_fields: Optional[List[str]] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        normalized: Dict[str, Any] = {}
        provenance: Dict[str, str] = {}

        has_mde_schema = any(
            k in record and record[k] is not None for k in _MDE_FILE_SCHEMA_KEYS
        )

        if has_mde_schema:
            # Authoritative MDE mapping runs first; unverified raw canonical-looking keys
            # cannot silently override MDE schema semantics or bypass UNMAPPED CreationUtcTime.
            mapped = map_mde_file_event(record)
            for field, val in mapped.normalized_fields.items():
                normalized[field] = val
                src = mapped.provenance.get(field, "DeviceFileEvents")
                provenance[field] = f"{self.config.mapping_type.value}:{src}"
            for field, prov_val in mapped.provenance.items():
                if field not in normalized and prov_val.startswith("UNMAPPED"):
                    provenance[field] = prov_val
            for key, val in record.items():
                if val is not None and key not in _CANONICAL_FILE_TARGET_KEYS:
                    normalized[key] = val
                    provenance[key] = f"DIRECT:{key}"
        else:
            for key, val in record.items():
                if val is not None:
                    normalized[key] = val
                    provenance[key] = f"DIRECT:{key}"

        if required_fields:
            for req in required_fields:
                if req not in normalized or normalized[req] is None:
                    provenance.setdefault(req, "UNMAPPED")

        return normalized, provenance

    @staticmethod
    def compute_coverage(required_fields: List[str], normalized_fields: Dict[str, Any]) -> float:
        if not required_fields:
            return 1.0
        present_count = sum(
            1 for field in required_fields
            if field in normalized_fields and normalized_fields[field] is not None
        )
        return float(present_count) / float(len(required_fields))

