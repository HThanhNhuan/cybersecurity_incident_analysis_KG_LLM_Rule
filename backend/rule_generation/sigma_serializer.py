"""Deterministic YAML Serialization and Deserialization for Sigma Rules (Phase RULE-1)."""

import hashlib
from typing import Any, Dict, Union
import yaml

from backend.rule_generation.sigma_models import SigmaRule


class IndentedYamlDumper(yaml.SafeDumper):
    """Safe PyYAML Dumper that indents block sequence items with 2 spaces for standard Sigma styling."""

    def increase_indent(self, flow: bool = False, indentless: bool = False) -> Any:
        return super().increase_indent(flow=flow, indentless=False)


def serialize_sigma_rule(rule: Union[SigmaRule, Dict[str, Any]]) -> str:
    """Serialize a SigmaRule or rule dictionary into canonical, deterministic YAML format.

    Guarantees:
    - Stable key order matching canonical Sigma specification.
    - 2-space indentation on lists.
    - Uniform LF (\n) line endings.
    """
    if isinstance(rule, SigmaRule):
        data = rule.to_dict()
    elif isinstance(rule, dict):
        data = rule
    else:
        raise TypeError(f"Expected SigmaRule or dict, got {type(rule).__name__}")

    raw_yaml = yaml.dump(
        data,
        Dumper=IndentedYamlDumper,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
    )
    # Ensure uniform LF line endings and single trailing newline
    normalized = raw_yaml.replace("\r\n", "\n").rstrip() + "\n"
    return normalized


def deserialize_sigma_rule(yaml_str: str) -> Dict[str, Any]:
    """Parse a serialized Sigma YAML string back into a Python dictionary.

    Raises ValueError if string cannot be parsed or does not represent a YAML mapping.
    """
    if not isinstance(yaml_str, str) or not yaml_str.strip():
        raise ValueError("Cannot deserialize empty or non-string YAML input.")

    try:
        data = yaml.safe_load(yaml_str)
    except yaml.YAMLError as exc:
        raise ValueError(f"YAML parsing error: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"Parsed YAML must be a dictionary/mapping, got {type(data).__name__}")

    return data


def compute_sigma_rule_hash(yaml_str: str) -> str:
    """Compute the deterministic canonical SHA-256 digest of a serialized Sigma rule."""
    normalized = yaml_str.replace("\r\n", "\n").strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

