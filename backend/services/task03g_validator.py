"""Task 03G Versioned Logsource-Aware DetectionSpecValidator (Zero Production Changes).

Preserves backend/detection_spec/detection_spec_validator.py untouched for
production defaults, while resolving the confirmed logsource-role defect where
Image on registry_event / file_event was rejected for lacking process-creation
keywords in ev.context even when evidence grounding was SUPPORTED.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from backend.detection_spec.context_models import DetectionGenerationContext
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator

TASK03G_VALIDATOR_VERSION = "task03g_logsource_aware_validator_v1"

_ACTOR_LOGS_ROLE = {
    "registry_event": "registry_operation_actor",
    "file_event": "file_operation_actor",
}


class Task03GDetectionSpecValidator(DetectionSpecValidator):
    """Separately versioned validator enforcing logsource-specific Image actor semantics."""

    def validate_detailed(
        self,
        spec: DetectionSpecification,
        context: DetectionGenerationContext,
    ) -> Tuple[ValidationStatus, List[str], float, List[Dict[str, Any]]]:
        v_st, msgs, conf, field_decisions = super().validate_detailed(spec, context)
        ls_cat = str((spec.log_source.category if spec.log_source else "") or "").lower().strip()
        if v_st == ValidationStatus.VERIFIED or ls_cat not in _ACTOR_LOGS_ROLE:
            return v_st, msgs, conf, field_decisions

        # Check if ONLY Image/ParentImage failed solely due to legacy process-context keyword check
        # while authoritative schema & evaluate_condition_evidence_grounding returned SUPPORTED.
        actor_role = _ACTOR_LOGS_ROLE[ls_cat]
        repaired_cids: List[str] = []
        other_rejected = False
        updated_decisions: List[Dict[str, Any]] = []

        for fd in field_decisions:
            fd_copy = dict(fd)
            if fd_copy.get("component_type") == "selection_condition" and fd_copy.get("decision") == "REJECTED":
                fld = str(fd_copy.get("field") or "").lower()
                reason = str(fd_copy.get("reason") or "")
                g_status = str(fd_copy.get("grounding_status") or "")
                in_schema = bool((fd_copy.get("telemetry_field_mapping") or {}).get("in_authoritative_schema"))
                per_ev = fd_copy.get("per_evidence_support") or {}
                all_ev_support = bool(per_ev) and all(
                    isinstance(v, dict) and v.get("evidence_support_status") == "SUPPORTS_CLAIM"
                    for v in per_ev.values()
                )
                if (
                    fld in ("image", "parentimage")
                    and "lacks process or command execution claim support" in reason
                    and g_status == "SUPPORTED"
                    and in_schema
                    and all_ev_support
                ):
                    fd_copy["decision"] = "ACCEPTED"
                    fd_copy["reason"] = (
                        f"Field '{fd_copy.get('field')}' validated as {actor_role} under logsource '{ls_cat}' "
                        f"with SUPPORTED grounding ({fd_copy.get('evidence_ids')})."
                    )
                    fd_copy["logsource_actor_role"] = actor_role
                    repaired_cids.append(str(fd_copy.get("condition_id") or ""))
                else:
                    other_rejected = True
            elif fd_copy.get("decision") == "REJECTED":
                other_rejected = True
            updated_decisions.append(fd_copy)

        if not repaired_cids or other_rejected:
            return v_st, msgs, conf, field_decisions

        # Remove ONLY the specific legacy Image process-support messages for repaired_cids
        remaining_msgs: List[str] = []
        for m in msgs:
            is_repaired_msg = (
                "lacking process or command execution claim support." in m
                and any(f"selector '{cid}'" in m for cid in repaired_cids)
            )
            if not is_repaired_msg:
                remaining_msgs.append(m)

        if remaining_msgs:
            # Other genuine errors remain (e.g., missing required fields, contradictions, etc.)
            return v_st, msgs, conf, field_decisions

        # Recompute confidence using the exact deterministic v1.2.0 VERIFIED formula
        # from DetectionSpecValidator (no arbitrary floor).
        total_sels = len(spec.selection_conditions)
        cited_sels = len([s for s in spec.selection_conditions if s.evidence_ids])
        sel_score = cited_sels / max(1, total_sels)

        ct = (getattr(self, "last_validation_telemetry", None) or {}).get("confidence_trace") or {}
        tech_count = len(spec.attack_techniques)
        grounded_tech_count = int(ct.get("grounded_technique_count") or 0)
        tech_score = 1.0 if tech_count == 0 else (grounded_tech_count / tech_count)
        has_log_source_support = bool(ct.get("log_source_support", True))
        log_score = 1.0 if has_log_source_support else 0.5
        ev_score = min(1.0, len(spec.evidence_ids) / 2.0)

        recomputed_score = 0.40 * sel_score + 0.30 * tech_score + 0.20 * log_score + 0.10 * ev_score
        recomputed_conf = round(max(0.70, min(1.0, recomputed_score)), 4)
        return ValidationStatus.VERIFIED, [], recomputed_conf, updated_decisions
