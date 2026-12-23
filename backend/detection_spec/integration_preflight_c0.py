"""AW09-WP02A.5-A5.5-C0 — Mandatory Integration Preflight & Verification Gate Closure.

Defines one versioned integration contract (`a55_c0_v1`) reconciling A5.4-R1
producer/consumer schemas, closing post-generation verification blockers (C0-F01),
enforcing fail-closed status checks (C0-F02), canonical evidence normalization
for M2/M3 comparability (C0-F04/C0-F05), and minimal context integration readiness
(C0-F06) without external LLM calls.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional

from backend.detection_spec.typed_predicate_grounding import PredicateValidationStatus
from backend.detection_spec.typed_predicate_grounding_r1 import TypedPredicateGroundingServiceR1
from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph

INTEGRATION_CONTRACT_VERSION = "a55_c0_v1"


def normalize_flat_results_canonical(
    flat_results: List[Any],
    evidence_catalog: Optional[Dict[str, Any]] = None,
) -> List[Any]:
    """Normalize RetrievalResult Enum-stringified fields and hydrate catalog provenance identically for M2 and M3."""
    normalized: List[Any] = []
    for r in flat_results or []:
        rc = copy.copy(r)
        raw_src = getattr(rc.source, "value", rc.source)
        src_str = str(raw_src or "")
        if src_str.startswith("EvidenceSource."):
            src_str = src_str.split(".", 1)[1].lower()
        rc.source = src_str

        raw_etype = getattr(rc.evidence_type, "value", rc.evidence_type)
        etype_str = str(raw_etype or "")
        if etype_str.startswith("EvidenceType."):
            etype_str = etype_str.split(".", 1)[1].lower()
        rc.evidence_type = etype_str

        meta = dict(getattr(rc, "metadata", None) or {})
        ev_id = str(getattr(rc, "evidence_id", "") or "")
        cat_rec = evidence_catalog.get(ev_id) if isinstance(evidence_catalog, dict) else None
        if cat_rec is not None:
            cat_d = dict(cat_rec) if isinstance(cat_rec, dict) else cat_rec.model_dump()
            for key in ("evidence_role", "source_record_id"):
                if not meta.get(key) and cat_d.get(key):
                    meta[key] = cat_d[key]
        rc.metadata = meta
        normalized.append(rc)
    return normalized


def require_verified_integration_status(verification_result: Optional[Dict[str, Any]]) -> bool:
    """Fail-closed gate (C0-F02): missing, unknown, or non-SUPPORTED status must never bypass rejection."""
    if not isinstance(verification_result, dict):
        return False
    status = verification_result.get("status")
    if not isinstance(status, str) or not status.strip():
        return False
    if status != PredicateValidationStatus.SUPPORTED.value:
        return False
    if verification_result.get("accepted") is not True:
        return False
    if verification_result.get("verified") is not True:
        return False
    return True


def build_context_integration_payload(grounding_result: Dict[str, Any]) -> Dict[str, Any]:
    """C0-F06: Minimal adapter projecting A5.4-R1 bundle into DetectionContextAssembler/GenerationContext slots."""
    bundle = (grounding_result or {}).get("pre_generation_grounding_bundle") or {}
    admitted = list(bundle.get("admitted_canonical_records") or [])
    pred_vals = list(bundle.get("verified_predicates") or grounding_result.get("predicate_validations") or [])
    kg_rels = list(bundle.get("kg_contributions") or bundle.get("validated_graph_relationships") or [])

    incident_observations = [r for r in admitted if r.get("evidence_role") == "observation"]
    source_backed_claims = [r for r in admitted if r.get("evidence_role") == "source_claim"]
    reference_guidance = [r for r in admitted if r.get("evidence_role") in ("reference_knowledge", "derived_evidence")]
    narrative_knowledge = list(bundle.get("narrative_support_items") or [])
    typed_partial_constraints = [
        pv for pv in pred_vals if pv.get("status") != PredicateValidationStatus.SUPPORTED.value
    ]
    evidence_ids_and_provenance = [
        {
            "evidence_id": r.get("evidence_id"),
            "source": r.get("source"),
            "source_record_id": r.get("source_record_id"),
            "evidence_role": r.get("evidence_role"),
            "epistemic_status": r.get("epistemic_status"),
            "origin": r.get("origin"),
        }
        for r in admitted
    ]
    unknowns_conflicts_and_abstentions = {
        "blocked_records": list((grounding_result.get("preflight") or {}).get("blocked_records") or []),
        "unsupported_and_abstention_records": list(grounding_result.get("unsupported_and_abstention_records") or []),
    }

    return {
        "contract_version": INTEGRATION_CONTRACT_VERSION,
        "ticket_id": bundle.get("ticket_id") or grounding_result.get("ticket_id"),
        "eligible_for_llm_proposal": bool(bundle.get("eligible_for_llm_proposal")),
        "serialized_to_llm": False,
        "incident_observations": incident_observations,
        "source_backed_claims": source_backed_claims,
        "reference_guidance": reference_guidance,
        "narrative_detection_knowledge": narrative_knowledge,
        "typed_partial_constraints": typed_partial_constraints,
        "verified_kg_relationships": kg_rels,
        "evidence_ids_and_provenance": evidence_ids_and_provenance,
        "unknowns_conflicts_and_abstentions": unknowns_conflicts_and_abstentions,
    }


class IntegrationPreflightServiceC0:
    """Versioned A5.5-C0 integration preflight and post-generation verification guard."""

    contract_version: str = INTEGRATION_CONTRACT_VERSION

    def __init__(self, grounding_service: Optional[TypedPredicateGroundingServiceR1] = None) -> None:
        self._grounding = grounding_service or TypedPredicateGroundingServiceR1()

    def ground_and_preflight(
        self,
        ticket: Any,
        fusion_result: Dict[str, Any],
        *,
        a52_r2_result: Optional[Dict[str, Any]] = None,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
        evidence_catalog: Optional[Dict[str, Any]] = None,
        enable_graph_arm: bool = True,
    ) -> Dict[str, Any]:
        res = self._grounding.ground_typed_detection_support(
            ticket,
            fusion_result,
            a52_r2_result=a52_r2_result,
            runtime_graph=runtime_graph,
            evidence_catalog=evidence_catalog,
            enable_graph_arm=enable_graph_arm,
        )
        res["contract_version"] = self.contract_version
        res["pre_generation_grounding_bundle"]["contract_version"] = self.contract_version
        return res

    def verify_proposed_detection_spec(
        self,
        ticket: Any,
        grounding_result: Dict[str, Any],
        proposed_spec: Any,
        *,
        require_incident_applicability: bool = True,
    ) -> Dict[str, Any]:
        return self._grounding.verify_proposed_detection_spec(
            ticket,
            grounding_result,
            proposed_spec,
            require_incident_applicability=require_incident_applicability,
        )

    def build_context_payload(self, grounding_result: Dict[str, Any]) -> Dict[str, Any]:
        return build_context_integration_payload(grounding_result)
