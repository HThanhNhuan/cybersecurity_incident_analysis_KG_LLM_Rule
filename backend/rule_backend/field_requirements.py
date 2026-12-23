"""Field requirements extractor for Sigma detection rules (Phase RULE-3)."""

from typing import List, Optional, Set, Union
from pathlib import Path
import yaml

from backend.rule_backend.backend_models import RequiredDetectionFields


def extract_required_detection_fields(rule_source: Union[str, Path]) -> RequiredDetectionFields:
    """Extract strictly required telemetry detection fields from a Sigma rule.

    Excludes non-event metadata such as title, description, tags, references, level,
    status, condition names, author, and date. Only actual telemetry detection fields count.

    Args:
        rule_source: File path (str/Path) or raw Sigma YAML string.

    Returns:
        RequiredDetectionFields model containing rule_id, logsource info, and required_fields.
    """
    yaml_content: str
    if isinstance(rule_source, Path) or (isinstance(rule_source, str) and "\n" not in rule_source and Path(rule_source).exists()):
        with open(rule_source, "r", encoding="utf-8") as f:
            yaml_content = f.read()
    else:
        yaml_content = str(rule_source)

    rule_data = yaml.safe_load(yaml_content)
    if not isinstance(rule_data, dict):
        raise ValueError("Invalid Sigma rule: YAML did not parse to a dictionary.")

    rule_id = str(rule_data.get("id", ""))
    logsource = rule_data.get("logsource", {})
    if not isinstance(logsource, dict):
        logsource = {}

    category = logsource.get("category")
    product = logsource.get("product")
    service = logsource.get("service")

    detection_block = rule_data.get("detection", {})
    if not isinstance(detection_block, dict):
        raise ValueError("Invalid Sigma rule: missing or malformed 'detection' section.")

    required_fields_set: Set[str] = set()

    # Attempt extraction via pySigma first if available
    try:
        from sigma.collection import SigmaCollection
        collection = SigmaCollection.from_yaml(yaml_content)
        if collection.rules:
            sigma_rule = collection.rules[0]
            for _, det in sigma_rule.detection.detections.items():
                for item in det.detection_items:
                    if item.field is not None and item.field.strip():
                        required_fields_set.add(item.field.strip())
    except Exception:
        # Fallback to direct AST inspection of YAML detection block
        pass

    if not required_fields_set:
        # Direct parsing fallback
        for key, val in detection_block.items():
            if key == "condition":
                continue
            _extract_fields_from_selection_value(val, required_fields_set)

    return RequiredDetectionFields(
        rule_id=rule_id,
        logsource_category=str(category) if category else None,
        logsource_product=str(product) if product else None,
        logsource_service=str(service) if service else None,
        required_fields=sorted(required_fields_set),
    )


def _extract_fields_from_selection_value(val: Union[dict, list, str], field_set: Set[str]) -> None:
    """Recursively extract field names from a selection node."""
    if isinstance(val, dict):
        for k, v in val.items():
            # A field specification can have modifiers like CommandLine|contains
            field_name = k.split("|")[0].strip()
            if field_name:
                field_set.add(field_name)
    elif isinstance(val, list):
        for item in val:
            _extract_fields_from_selection_value(item, field_set)

