"""Field Normalization Service and Policies for Telemetry Replay (Phase RULE-4)."""

from typing import Any, Dict, List, Optional, Tuple
from backend.rule_execution.execution_models import (
    FieldMappingDefinition,
    NormalizationConfig,
    NormalizationType,
)


def get_mde_process_normalization_config() -> NormalizationConfig:
    """Build the thesis normalization configuration for Microsoft Defender for Endpoint (MDE) process events.
    
    POLICY NOTICE:
    This mapping is classified as THESIS_NORMALIZATION. It is an experimental preprocessing layer
    defined for academic thesis evaluation and must NEVER be described as an official vendor standard.
    """
    return NormalizationConfig(
        normalization_id="mde_process_thesis_v1",
        source_schema="DeviceProcessEvents",
        target_schema="Sigma/Sysmon-compatible process_creation schema",
        mapping_type=NormalizationType.THESIS_NORMALIZATION,
        is_official=False,
        version="1.0.0",
        mappings=[
            FieldMappingDefinition(
                target_field="CommandLine",
                source_fields=["ProcessCommandLine"],
                transform="identity",
                evidence=(
                    "Official Microsoft Defender for Endpoint schema documentation defines 'ProcessCommandLine' "
                    "as the command line used to create the new process. Dataset-observed behavior in CTI-REALM "
                    "DeviceProcessEvents demonstrates that this field contains the full invocation command string "
                    "including argument flags. Thesis normalization decision: mapped via identity transform to "
                    "canonical Sysmon/Sigma 'CommandLine' for predicate evaluation."
                ),
                confidence=None,
                rationale="Direct string preservation of process invocation command line based on official schema definition and empirical data inspection."
            ),
            FieldMappingDefinition(
                target_field="Image",
                source_fields=["FolderPath", "FileName"],
                transform="identity",
                evidence=(
                    "Official Microsoft Defender for Endpoint schema documentation defines 'FolderPath' as the "
                    "folder containing the executed binary. Dataset-observed behavior in CTI-REALM DeviceProcessEvents "
                    "empirically shows FolderPath contains the full filesystem path terminating in the binary name "
                    "(e.g. 'C:\\Windows\\System32\\schtasks.exe'), while 'FileName' contains only the basename "
                    "(e.g. 'schtasks.exe'). Thesis normalization decision: FolderPath is mapped to 'Image' (with "
                    "FileName as fallback) for suffix matching (endswith). Universal semantic identity across all MDE "
                    "deployments is not claimed beyond this empirical dataset."
                ),
                confidence=None,
                rationale="Dataset-observed behavior demonstrates FolderPath provides full binary paths suitable for Sigma 'Image|endswith' evaluation."
            ),
        ]
    )


class FieldNormalizer:
    """Applies structured field normalization to raw telemetry events with explicit provenance tracking."""

    def __init__(self, config: Optional[NormalizationConfig] = None) -> None:
        self.config = config
        self._mapping_dict: Dict[str, FieldMappingDefinition] = {}
        if self.config:
            for mapping in self.config.mappings:
                self._mapping_dict[mapping.target_field] = mapping

    def normalize_record(
        self,
        record: Dict[str, Any],
        required_fields: Optional[List[str]] = None
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        """Normalize fields in a raw telemetry record according to configuration.
        
        Args:
            record: Raw telemetry dictionary.
            required_fields: Optional list of fields needed by the detection rule.
            
        Returns:
            Tuple of (normalized_fields_dict, provenance_dict).
        """
        normalized: Dict[str, Any] = {}
        provenance: Dict[str, str] = {}

        # 1. Direct fields: if target field is already present in raw record
        for key, val in record.items():
            if val is not None:
                normalized[key] = val
                provenance[key] = f"DIRECT:{key}"

        # 2. Configured mappings: evaluate if config is present
        if self.config:
            target_keys = required_fields if required_fields is not None else list(self._mapping_dict.keys())
            for target_field in target_keys:
                # If target field already directly provided with non-null value, retain direct provenance
                if target_field in normalized and normalized[target_field] is not None:
                    continue

                mapping_def = self._mapping_dict.get(target_field)
                if not mapping_def:
                    if target_field not in provenance:
                        provenance[target_field] = "UNMAPPED"
                    continue

                # Search through source fields in preference order
                mapped_value = None
                matched_source_field = None
                for src in mapping_def.source_fields:
                    if src in record and record[src] is not None:
                        mapped_value = record[src]
                        matched_source_field = src
                        break

                if mapped_value is not None:
                    normalized[target_field] = mapped_value
                    provenance[target_field] = f"{self.config.mapping_type.value}:{matched_source_field}"
                else:
                    if target_field not in provenance:
                        provenance[target_field] = "UNMAPPED"

        return normalized, provenance

    @staticmethod
    def compute_coverage(required_fields: List[str], normalized_fields: Dict[str, Any]) -> float:
        """Calculate field coverage ratio for required detection fields.
        
        Args:
            required_fields: Fields required by the detection rule.
            normalized_fields: Normalized dictionary of available fields.
            
        Returns:
            Float between 0.0 and 1.0 indicating coverage.
        """
        if not required_fields:
            return 1.0
        present_count = sum(
            1 for field in required_fields
            if field in normalized_fields and normalized_fields[field] is not None
        )
        return float(present_count) / float(len(required_fields))

