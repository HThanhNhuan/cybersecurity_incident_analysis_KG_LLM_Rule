"""Internal Structural Validator for the Supported RULE-1 Sigma Subset and Semantic Invariants."""

import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.detection_spec.detection_spec_models import DetectionSpecification
from backend.rule_generation.sigma_models import (
    SigmaCompilationManifest,
    SigmaLevel,
    SigmaModifier,
    SigmaRule,
    SigmaStatus,
)
from backend.rule_generation.sigma_serializer import deserialize_sigma_rule, serialize_sigma_rule


UUID_REGEX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SIGMA_TAG_REGEX = re.compile(r"^attack\.[a-z0-9_.]+$")
CONDITION_TOKEN_REGEX = re.compile(r"[A-Za-z0-9_*]+")
DATE_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}$")

KNOWN_CONDITION_KEYWORDS: Set[str] = {
    "and", "or", "not", "all", "any", "of", "them", "1", "2", "3", "4", "5", "true", "false", "in"
}


class SigmaRuleValidator:
    """Internal structural and semantic invariant validator for the supported RULE-1 Sigma subset.

    NOTE: This is an internal validator for the explicitly supported subset in RULE-1,
    NOT a full community SigmaHQ schema parser. Formal external schema validation is deferred to RULE-2.
    """

    def validate_yaml_serialization(self, yaml_str: str) -> Tuple[bool, List[str]]:
        """Validate that YAML can be deserialized and perfectly round-tripped."""
        messages: List[str] = []
        try:
            parsed = deserialize_sigma_rule(yaml_str)
        except Exception as exc:
            messages.append(f"YAML deserialization failed: {exc}")
            return False, messages

        try:
            reserialized = serialize_sigma_rule(parsed)
            reparsed = deserialize_sigma_rule(reserialized)
            if parsed != reparsed:
                messages.append("YAML round-trip mismatch: reparsed dictionary does not equal original.")
        except Exception as exc:
            messages.append(f"YAML round-trip serialization failed: {exc}")

        return len(messages) == 0, messages

    def validate_sigma_structure(
        self,
        rule_or_dict: Union[SigmaRule, Dict[str, Any]],
    ) -> Tuple[bool, List[str]]:
        """Validate internal structural schema for the supported RULE-1 Sigma subset."""
        messages: List[str] = []
        data = rule_or_dict.to_dict() if isinstance(rule_or_dict, SigmaRule) else rule_or_dict

        # 1. Mandatory top-level fields for supported subset
        required_fields = ["title", "id", "status", "description", "logsource", "detection"]
        for rf in required_fields:
            if rf not in data or data[rf] is None or (isinstance(data[rf], str) and not data[rf].strip()):
                messages.append(f"Missing mandatory Sigma field '{rf}'.")

        # 2. Rule ID format
        rule_id = str(data.get("id", "")).strip()
        if not UUID_REGEX.match(rule_id):
            messages.append(f"Sigma rule ID '{rule_id}' is not a valid canonical UUID.")

        # 3. Status enum
        status_val = str(data.get("status", "")).strip()
        valid_statuses = {s.value for s in SigmaStatus}
        if status_val not in valid_statuses:
            messages.append(f"Invalid Sigma status '{status_val}'. Must be one of: {sorted(valid_statuses)}.")

        # 4. Level enum (optional in RULE-1 subset unless authoritatively grounded)
        if "level" in data and data["level"] is not None:
            level_val = str(data.get("level", "")).strip()
            valid_levels = {lvl.value for lvl in SigmaLevel}
            if level_val not in valid_levels:
                messages.append(f"Invalid Sigma level '{level_val}'. Must be one of: {sorted(valid_levels)}.")

        # 5. Date format (optional in RULE-1 subset unless authoritatively present)
        if "date" in data and data["date"] is not None:
            date_val = str(data.get("date", "")).strip()
            if not DATE_REGEX.match(date_val):
                messages.append(f"Invalid Sigma date format '{date_val}'. Expected YYYY-MM-DD.")

        # 6. Logsource validation
        logsource = data.get("logsource")
        if not isinstance(logsource, dict) or not logsource:
            messages.append("Sigma logsource must be a non-empty dictionary.")
        else:
            identifying_keys = {"category", "product", "service", "definition"}
            if not any(k in logsource and bool(str(logsource[k]).strip()) for k in identifying_keys):
                messages.append(
                    f"Sigma logsource must define at least one identifying field ({sorted(identifying_keys)})."
                )

        # 7. Detection validation & Condition Syntax / Referential Preservation
        detection = data.get("detection")
        if not isinstance(detection, dict) or not detection:
            messages.append("Sigma detection block must be a non-empty dictionary.")
        else:
            condition = detection.get("condition")
            if not condition or not isinstance(condition, str) or not condition.strip():
                messages.append("Sigma detection block is missing non-empty 'condition' string.")

            selections = {k: v for k, v in detection.items() if k != "condition"}
            if not selections:
                messages.append("Sigma detection block contains no selection criteria.")
            else:
                for sel_name, sel_body in selections.items():
                    if not isinstance(sel_body, dict) or not sel_body:
                        messages.append(f"Selection '{sel_name}' must be a non-empty dictionary of field criteria.")
                    else:
                        for field_expr, val in sel_body.items():
                            parts = field_expr.split("|")
                            if len(parts) > 1:
                                mod = parts[1].strip()
                                valid_modifiers = {m.value for m in SigmaModifier}
                                if mod not in valid_modifiers:
                                    messages.append(
                                        f"Unsupported field modifier '{mod}' in expression '{field_expr}'. "
                                        f"Supported modifiers: {sorted(valid_modifiers)}."
                                    )

                # Condition Syntax and Referential Preservation
                if condition and isinstance(condition, str):
                    cond_str = condition.strip()

                    # Check parentheses balance
                    if cond_str.count("(") != cond_str.count(")"):
                        messages.append(f"Unbalanced parentheses in condition expression: '{cond_str}'.")

                    # Check for empty parentheses
                    if re.search(r"\(\s*\)", cond_str):
                        messages.append(f"Empty parentheses '()' in condition expression: '{cond_str}'.")

                    # Check for consecutive binary operators
                    if re.search(r"\b(and|or)\s+(and|or)\b", cond_str, re.IGNORECASE):
                        messages.append(f"Consecutive binary operators in condition expression: '{cond_str}'.")

                    # Check for leading binary operator
                    if re.search(r"^\s*(and|or)\b", cond_str, re.IGNORECASE):
                        messages.append(f"Condition expression cannot start with a binary operator: '{cond_str}'.")

                    # Check for trailing binary operator
                    if re.search(r"\b(and|or)\s*$", cond_str, re.IGNORECASE):
                        messages.append(f"Condition expression cannot end with a binary operator: '{cond_str}'.")

                    # Check for dangling NOT
                    if re.search(r"\bnot\s*(and|or)\b", cond_str, re.IGNORECASE) or re.search(r"\bnot\s*$", cond_str, re.IGNORECASE):
                        messages.append(f"Dangling 'not' operator in condition expression: '{cond_str}'.")

                    tokens = CONDITION_TOKEN_REGEX.findall(cond_str)
                    selection_names = set(selections.keys())

                    # Check unknown tokens
                    for tok in tokens:
                        tok_lower = tok.lower()
                        if tok_lower in KNOWN_CONDITION_KEYWORDS or tok.isdigit():
                            continue
                        if tok.endswith("*"):
                            prefix = tok[:-1]
                            if not any(sn.startswith(prefix) for sn in selection_names):
                                messages.append(
                                    f"Condition wildcard '{tok}' does not match any declared selection in {sorted(selection_names)}."
                                )
                        elif tok not in selection_names:
                            messages.append(
                                f"Condition expression references undeclared selection '{tok}'. "
                                f"Declared selections: {sorted(selection_names)}."
                            )

                    # Invariant: Every declared selection MUST be referenced in condition
                    for sn in selection_names:
                        referenced = False
                        for tok in tokens:
                            if tok == sn:
                                referenced = True
                                break
                            if tok.endswith("*") and sn.startswith(tok[:-1]):
                                referenced = True
                                break
                            if tok.lower() in ("them", "all", "1") and "of them" in cond_str.lower():
                                referenced = True
                                break
                        if not referenced:
                            messages.append(
                                f"Declared selection '{sn}' is not referenced in condition expression: '{cond_str}'."
                            )

        # 8. Tags validation
        tags = data.get("tags", [])
        if isinstance(tags, list):
            for t in tags:
                if not isinstance(t, str) or not SIGMA_TAG_REGEX.match(t.strip()):
                    messages.append(f"Invalid Sigma tag format '{t}'. Must match pattern '^attack\\.[a-z0-9_.]+$'.")

        return len(messages) == 0, messages

    def validate_semantic_invariants(
        self,
        spec: DetectionSpecification,
        rule: SigmaRule,
        manifest: SigmaCompilationManifest,
    ) -> Tuple[bool, List[str]]:
        """Validate thesis compiler invariants: no dropped predicates, no invented values, grounding coverage."""
        messages: List[str] = []

        # Invariant 1: Predicate count matches specification exactly
        expected_predicate_count = len(spec.selection_conditions) + len(spec.filters)
        actual_manifest_count = len(manifest.predicate_mappings)
        if expected_predicate_count != actual_manifest_count:
            messages.append(
                f"Predicate count invariant violated: specification defines {expected_predicate_count} criteria, "
                f"but compilation manifest records {actual_manifest_count} mappings."
            )

        # Invariant 2: No invented values — every compiled value is traceable to spec
        spec_values = set()
        for sel in spec.selection_conditions:
            if isinstance(sel.value, list):
                spec_values.update(str(x).strip().lower() for x in sel.value)
            else:
                spec_values.add(str(sel.value).strip().lower())
        for flt in spec.filters:
            if isinstance(flt.value, list):
                spec_values.update(str(x).strip().lower() for x in flt.value)
            else:
                spec_values.add(str(flt.value).strip().lower())

        for mapping in manifest.predicate_mappings:
            val = mapping.value
            if isinstance(val, list):
                mapping_vals = [str(x).strip().lower() for x in val]
            else:
                mapping_vals = [str(val).strip().lower()]

            for mv in mapping_vals:
                if mv not in spec_values:
                    messages.append(
                        f"Invented value detected in selection '{mapping.sigma_selection_id}': value '{mv}' "
                        f"is not grounded in source DetectionSpecification."
                    )

        # Invariant 3: Grounding coverage — every compiled predicate has >= 1 supporting evidence ID
        for mapping in manifest.predicate_mappings:
            if not mapping.evidence_ids:
                messages.append(
                    f"Ungrounded predicate in manifest: selection '{mapping.sigma_selection_id}' "
                    f"has empty evidence_ids list."
                )

        # Invariant 4: Limitations must NOT be mapped to falsepositives
        if rule.falsepositives:
            lim_set = {str(x).strip().lower() for x in spec.limitations if x and str(x).strip()}
            fp_set = {str(x).strip().lower() for x in rule.falsepositives if x and str(x).strip()}
            if fp_set and fp_set.issubset(lim_set):
                messages.append(
                    "Semantic error: generic detection limitations / false-negative blind spots from specification "
                    "were incorrectly mapped to benign falsepositives."
                )

        # Invariant 5: Identity consistency between spec and manifest
        if manifest.ticket_id != spec.ticket_id:
            messages.append(
                f"Ticket ID mismatch: manifest ticket_id '{manifest.ticket_id}' != spec ticket_id '{spec.ticket_id}'."
            )
        if manifest.evidence_bundle_id != spec.evidence_bundle_id:
            messages.append(
                f"Evidence bundle ID mismatch: manifest '{manifest.evidence_bundle_id}' != spec '{spec.evidence_bundle_id}'."
            )

        return len(messages) == 0, messages

    def validate_all(
        self,
        spec: DetectionSpecification,
        rule: SigmaRule,
        yaml_str: str,
        manifest: SigmaCompilationManifest,
    ) -> Tuple[bool, List[str]]:
        """Run complete validation suite covering serialization, structure, and semantic invariants."""
        all_messages: List[str] = []

        ser_ok, ser_msgs = self.validate_yaml_serialization(yaml_str)
        all_messages.extend(ser_msgs)

        struct_ok, struct_msgs = self.validate_sigma_structure(rule)
        all_messages.extend(struct_msgs)

        inv_ok, inv_msgs = self.validate_semantic_invariants(spec, rule, manifest)
        all_messages.extend(inv_msgs)

        return len(all_messages) == 0, all_messages
