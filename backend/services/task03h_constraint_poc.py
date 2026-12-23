"""Isolated Experimental Proof of Concept: Constraint-Guided Selection Representation.

Derived solely from authorized generation evidence (GselV2GroundingBundle) and
existing C0 verification requirements. Does NOT access evaluation labels or
modify live production methodology.
"""

from __future__ import annotations

from typing import Any, Dict, List

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle

TASK03H_CONSTRAINT_POC_VERSION = "task03h_constraint_poc_v1"
_COMMAND_OR_TARGET_FIELDS = {"commandline", "targetobject", "targetfilename", "queryname", "destinationip"}


def build_explicit_constraint_representation(
    *,
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
) -> Dict[str, Any]:
    """Build observation-local compatibility & constraint view without substituting witnesses."""
    id_to_alias = alias_maps.get("candidate_id_to_alias") or {}
    by_obs: Dict[str, List[Dict[str, Any]]] = {}

    for h in gsel_bundle.behavioral_hypotheses:
        al = id_to_alias.get(h.candidate_id)
        if not al:
            continue
        by_obs.setdefault(h.observed_source_ref, []).append({
            "alias": al,
            "candidate_id": h.candidate_id,
            "field": h.field,
            "operator": h.operator,
            "value": h.value,
            "verification_requirements": list(h.verification_requirements or []),
        })

    observation_groups: List[Dict[str, Any]] = []
    registry_feasible_observations: List[str] = []

    for obs_id, items in sorted(by_obs.items()):
        has_image = any(it["field"].lower() == "image" for it in items)
        has_cmd_or_target = any(it["field"].lower() in _COMMAND_OR_TARGET_FIELDS for it in items)
        image_aliases = [it["alias"] for it in items if it["field"].lower() == "image"]
        cmd_target_aliases = [it["alias"] for it in items if it["field"].lower() in _COMMAND_OR_TARGET_FIELDS]

        candidate_compatibility: List[Dict[str, Any]] = []
        obs_has_valid_pair = False
        for it in items:
            reqs = it["verification_requirements"]
            unsatisfied: List[str] = []
            compatible_companions: List[str] = []
            if "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION" in reqs:
                if has_image:
                    compatible_companions.extend(a for a in image_aliases if a != it["alias"])
                else:
                    unsatisfied.append("MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION")
            if "MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE" in reqs:
                if has_cmd_or_target:
                    compatible_companions.extend(a for a in cmd_target_aliases if a != it["alias"])
                else:
                    unsatisfied.append("MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE")
            if not unsatisfied:
                obs_has_valid_pair = True
            candidate_compatibility.append({
                "alias": it["alias"],
                "field": it["field"],
                "operator": it["operator"],
                "value": it["value"],
                "mandatory_companion_roles": reqs,
                "available_compatible_companions": sorted(set(compatible_companions)),
                "unsatisfied_constraints": unsatisfied,
                "branch_feasible_in_observation": len(unsatisfied) == 0,
            })

        if obs_has_valid_pair:
            registry_feasible_observations.append(obs_id)

        observation_groups.append({
            "observation_id": obs_id,
            "candidate_aliases": [it["alias"] for it in items],
            "has_image_companion": has_image,
            "has_command_or_target_companion": has_cmd_or_target,
            "observation_branch_feasible": obs_has_valid_pair,
            "candidates": candidate_compatibility,
        })

    incompatible_cross_observation_note = (
        "Predicates from distinct observation_id groups cannot be conjoined in the same AND branch "
        "(CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED); each DNF branch must be observation-local."
    )

    return {
        "poc_version": TASK03H_CONSTRAINT_POC_VERSION,
        "registry_level_feasible": len(registry_feasible_observations) > 0,
        "feasible_observation_ids": registry_feasible_observations,
        "infeasible_observation_ids": [
            og["observation_id"] for og in observation_groups if not og["observation_branch_feasible"]
        ],
        "observation_groups": observation_groups,
        "cross_observation_rule": incompatible_cross_observation_note,
        "note": "Structural constraint feasibility only; does not establish semantic correctness.",
    }
