"""WP03 Experimental Grounded Predicate Selection & Deterministic Materialization.

Bridges the generation-verification contract mismatch by exposing admitted, validated
atomic predicates as a read-only selectable registry, constraining the LLM to select
predicate IDs + boolean condition + ATT&CK mappings, and deterministically materializing
exact DetectionSpecification objects for unmodified C0/Validator/Compiler/pySigma gates.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Set, Union

from pydantic import BaseModel, ConfigDict, Field

from backend.detection_spec.context_models import DetectionGenerationContext
from backend.detection_spec.detection_spec_models import (
    AttackTechniqueReference,
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.draft_revision import validate_spec
from backend.detection_spec.integration_preflight_c0 import IntegrationPreflightServiceC0
from backend.detection_spec.typed_predicate_grounding import LOGSOURCE_PLATFORM_MAP
from backend.detection_spec.typed_predicate_grounding_r1 import _validate_condition_expression
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter


def _stable_predicate_id(payload: Dict[str, Any]) -> str:
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return f"pred_{digest[:12]}"


class GroundedPredicateEntry(BaseModel):
    """Immutable registry entry backed by an admitted, validated atomic predicate."""
    model_config = ConfigDict(extra="forbid")

    predicate_id: str = Field(..., description="Stable deterministic identifier (pred_<12hex>).")
    log_source_category: str = Field(..., description="Grounded Sigma logsource category.")
    field: str = Field(..., description="Exact canonical telemetry field name.")
    operator: SelectionOperator = Field(..., description="Exact grounded operator.")
    value: Union[str, int, float, bool, List[Union[str, int, float, bool]]] = Field(
        ..., description="Exact typed predicate value."
    )
    supporting_evidence_ids: List[str] = Field(..., description="Admitted evidence IDs supporting this predicate.")
    source_span: str = Field(..., description="Exact matched span in source evidence.")
    epistemic_mode: str = Field(..., description="OBSERVED_INCIDENT vs REFERENCE_GUIDANCE.")
    grounding_status: str = Field(..., description="SUPPORTED vs REFERENCE_GUIDANCE_ONLY.")
    provenance: Dict[str, Any] = Field(default_factory=dict, description="Source provenance metadata.")


class GroundedPredicateRegistry(BaseModel):
    """Deterministic registry of grounded atomic predicates (separating base vs KG-only)."""
    model_config = ConfigDict(extra="forbid")

    registry_version: str = Field(default="grounded_predicate_registry_v1")
    registry_sha256: str = Field(default="", description="Deterministic SHA-256 of registry contents.")
    selectable_predicate_ids: List[str] = Field(default_factory=list, description="Admitted observed SUPPORTED predicate IDs.")
    observed_predicates: List[GroundedPredicateEntry] = Field(default_factory=list)
    reference_only_predicates: List[GroundedPredicateEntry] = Field(default_factory=list)
    kg_only_predicates: List[GroundedPredicateEntry] = Field(default_factory=list)
    rejected_non_admitted_evidence_ids: List[str] = Field(default_factory=list)

    def all_entries(self) -> List[GroundedPredicateEntry]:
        return list(self.observed_predicates) + list(self.reference_only_predicates) + list(self.kg_only_predicates)

    def by_id(self) -> Dict[str, GroundedPredicateEntry]:
        return {e.predicate_id: e for e in self.all_entries()}


def compute_registry_sha256(reg: GroundedPredicateRegistry) -> str:
    payload = {
        "registry_version": reg.registry_version,
        "selectable_predicate_ids": list(reg.selectable_predicate_ids),
        "observed_predicates": [e.model_dump(mode="json") for e in reg.observed_predicates],
        "reference_only_predicates": [e.model_dump(mode="json") for e in reg.reference_only_predicates],
        "kg_only_predicates": [e.model_dump(mode="json") for e in reg.kg_only_predicates],
        "rejected_non_admitted_evidence_ids": list(reg.rejected_non_admitted_evidence_ids),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


class LLMPredicateSelectionDraft(BaseModel):
    """Experimental LLM selection contract: selects registry predicate IDs instead of recreating field/op/value."""
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., description="Concise rule title.")
    detection_objective: str = Field(..., description="Threat behavior objective.")
    log_source_category: Optional[str] = Field(default=None, description="Chosen log source category.")
    log_source_product: Optional[str] = Field(default=None, description="Platform product (e.g., windows).")
    selected_predicate_ids: List[str] = Field(default_factory=list, description="Selected predicate_id values from registry.")
    condition: str = Field(default="selection", description="Boolean expression over selected_predicate_ids.")
    attack_techniques: List[AttackTechniqueReference] = Field(default_factory=list)
    rationale: str = Field(..., description="Detection rationale grounded in selected evidence.")
    model_confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    limitations: List[str] = Field(default_factory=list)
    abstain: bool = Field(default=False, description="True when admitted predicates are insufficient.")


def build_grounded_predicate_registry(
    grounding_result: Dict[str, Any],
    *,
    base_evidence_ids: Optional[Set[str]] = None,
    evidence_provenance_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
) -> GroundedPredicateRegistry:
    """Build deterministic registry strictly from admitted/validated atomic predicates in grounding_result."""
    bundle = (grounding_result or {}).get("pre_generation_grounding_bundle") or {}
    pred_vals = bundle.get("verified_predicates") or (grounding_result or {}).get("predicate_validations") or []
    admitted_by_id = {
        str(r.get("evidence_id") or ""): r
        for r in (bundle.get("admitted_canonical_records") or [])
        if r.get("evidence_id")
    }
    prov_map = evidence_provenance_by_id or {}

    observed: List[GroundedPredicateEntry] = []
    ref_only: List[GroundedPredicateEntry] = []
    kg_only: List[GroundedPredicateEntry] = []
    rejected_ev_ids: List[str] = []
    seen_ids: Set[str] = set()

    for pv in pred_vals:
        ev_id = str(pv.get("evidence_id") or "")
        if not ev_id or ev_id not in admitted_by_id:
            if ev_id and ev_id not in rejected_ev_ids:
                rejected_ev_ids.append(ev_id)
            continue
        admitted_rec = admitted_by_id[ev_id]
        for ap in pv.get("atomic_predicates") or []:
            st = str(ap.get("status") or "")
            if st not in ("SUPPORTED", "REFERENCE_GUIDANCE_ONLY"):
                continue
            ls = str(ap.get("logsource") or "").strip().lower()
            fld = str(ap.get("field") or "").strip()
            op_str = str(ap.get("operator") or "").strip().lower()
            val = ap.get("value")
            ep_mode = str(ap.get("epistemic_mode") or "")
            span = str(ap.get("source_span") or "")
            if not ls or not fld or not op_str:
                continue

            pid = _stable_predicate_id({
                "logsource": ls,
                "field": fld,
                "operator": op_str,
                "value": val,
                "evidence_ids": [ev_id],
                "epistemic_mode": ep_mode,
            })
            if pid in seen_ids:
                continue
            seen_ids.add(pid)

            prov = {
                "source": admitted_rec.get("source") or (prov_map.get(ev_id) or {}).get("source"),
                "source_record_id": admitted_rec.get("source_record_id") or (prov_map.get(ev_id) or {}).get("source_record_id"),
                "origin": admitted_rec.get("origin"),
                **({"details": prov_map[ev_id]} if ev_id in prov_map else {}),
            }
            entry = GroundedPredicateEntry(
                predicate_id=pid,
                log_source_category=ls,
                field=fld,
                operator=SelectionOperator(op_str),
                value=val,
                supporting_evidence_ids=[ev_id],
                source_span=span,
                epistemic_mode=ep_mode,
                grounding_status=st,
                provenance=prov,
            )
            if base_evidence_ids is not None and ev_id not in base_evidence_ids:
                kg_only.append(entry)
            elif ep_mode == "OBSERVED_INCIDENT" and st == "SUPPORTED":
                observed.append(entry)
            else:
                ref_only.append(entry)

    reg = GroundedPredicateRegistry(
        selectable_predicate_ids=[e.predicate_id for e in observed],
        observed_predicates=observed,
        reference_only_predicates=ref_only,
        kg_only_predicates=kg_only,
        rejected_non_admitted_evidence_ids=rejected_ev_ids,
    )
    reg.registry_sha256 = compute_registry_sha256(reg)
    return reg


def materialize_predicate_selection(
    *,
    selection_draft: Optional[LLMPredicateSelectionDraft],
    registry: GroundedPredicateRegistry,
    ticket: Any,
    context: DetectionGenerationContext,
    grounding_result: Dict[str, Any],
    evidence_bundle_id: str,
    require_incident_applicability: bool = True,
    logsource_resolution_policy: Optional[str] = None,
    c0_service: Optional[IntegrationPreflightServiceC0] = None,
    compiler: Optional[DeterministicSigmaCompiler] = None,
    pysigma_adapter: Optional[PySigmaAdapter] = None,
) -> Dict[str, Any]:
    """Deterministically materialize LLMPredicateSelectionDraft -> DetectionSpecification -> real C0/Validator/Compiler/pySigma."""
    if selection_draft is None:
        return {
            "status": "MISSING_OR_MALFORMED_DRAFT",
            "materialization_errors": ["MISSING_OR_MALFORMED_SELECTION_DRAFT"],
            "materialized_spec": None,
            "verification_result": None,
            "compiler_invoked": False,
            "sigma_compilation": None,
            "pysigma_validation": None,
        }

    if selection_draft.abstain or not selection_draft.selected_predicate_ids:
        return {
            "status": "MODEL_ABSTENTION",
            "materialization_errors": [],
            "materialized_spec": None,
            "verification_result": None,
            "compiler_invoked": False,
            "sigma_compilation": None,
            "pysigma_validation": None,
        }

    reg_map = registry.by_id()
    selectable_set = set(registry.selectable_predicate_ids)
    errors: List[str] = []
    if registry.registry_sha256 and registry.registry_sha256 != compute_registry_sha256(registry):
        errors.append("REGISTRY_INTEGRITY_MISMATCH")

    seen_selected: Set[str] = set()
    selected_entries: List[GroundedPredicateEntry] = []

    for pid in selection_draft.selected_predicate_ids:
        if pid in seen_selected:
            errors.append(f"DUPLICATE_PREDICATE_ID: {pid}")
            continue
        seen_selected.add(pid)
        if pid not in reg_map:
            errors.append(f"UNKNOWN_PREDICATE_ID: {pid}")
            continue
        ent = reg_map[pid]
        if require_incident_applicability and (
            pid not in selectable_set
            or ent.epistemic_mode != "OBSERVED_INCIDENT"
            or ent.grounding_status != "SUPPORTED"
        ):
            errors.append(f"INADMISSIBLE_NON_OBSERVED_PREDICATE: {pid} ({ent.epistemic_mode}/{ent.grounding_status})")
            continue
        selected_entries.append(ent)

    if errors:
        return {
            "status": "MATERIALIZATION_REJECTED",
            "materialization_errors": errors,
            "logsource_resolutions": [],
            "materialized_spec": None,
            "verification_result": None,
            "compiler_invoked": False,
            "sigma_compilation": None,
            "pysigma_validation": None,
        }

    chosen_cat = (selection_draft.log_source_category or "").strip().lower()
    chosen_prod = (selection_draft.log_source_product or "").strip().lower() or None
    logsource_resolutions: List[Dict[str, Any]] = []
    req_ls = {str(x).strip().lower() for x in ((context.detection_context or {}).get("required_log_sources") or []) if str(x).strip()}
    pred_cats = {ent.log_source_category for ent in selected_entries}

    if logsource_resolution_policy == "deterministic_v1":
        if not chosen_cat:
            if len(pred_cats) == 1:
                resolved_cat = next(iter(pred_cats))
                if req_ls and resolved_cat not in req_ls:
                    errors.append(f"UNSUPPORTED_RESOLVED_LOG_SOURCE_CATEGORY: {resolved_cat}")
                else:
                    chosen_cat = resolved_cat
                    logsource_resolutions.append({
                        "field": "log_source.category",
                        "before": selection_draft.log_source_category,
                        "after": chosen_cat,
                        "evidence_source": sorted({eid for ent in selected_entries for eid in ent.supporting_evidence_ids}),
                        "resolution_policy": "deterministic_v1",
                    })
            else:
                errors.append(f"AMBIGUOUS_MIXED_LOG_SOURCE_CATEGORIES: {sorted(pred_cats)}")
        else:
            if req_ls and chosen_cat not in req_ls:
                errors.append(f"UNSUPPORTED_LOG_SOURCE_CATEGORY: {chosen_cat}")
            for ent in selected_entries:
                if ent.log_source_category != chosen_cat:
                    errors.append(
                        f"INCOMPATIBLE_LOG_SOURCE_CATEGORY: {ent.predicate_id} requires '{ent.log_source_category}', got '{chosen_cat}'"
                    )

        if not errors and chosen_prod is None:
            t_plat = str((ticket.get("platform") if isinstance(ticket, dict) else getattr(ticket, "platform", "")) or "").strip().lower()
            ctx_plats = [str(p).strip().lower() for p in ((context.detection_context or {}).get("platforms") or []) if str(p).strip()]
            plat_candidates = ({t_plat} if t_plat else set()) | set(ctx_plats)
            allowed_plats = {p.lower() for p in LOGSOURCE_PLATFORM_MAP.get(chosen_cat, set())}
            if len(plat_candidates) == 1:
                cand_p = next(iter(plat_candidates))
                if not allowed_plats or cand_p in allowed_plats:
                    chosen_prod = cand_p
                    logsource_resolutions.append({
                        "field": "log_source.product",
                        "before": selection_draft.log_source_product,
                        "after": chosen_prod,
                        "evidence_source": "ticket.platform/detection_context.platforms",
                        "resolution_policy": "deterministic_v1",
                    })
    else:
        if not chosen_cat:
            errors.append("MISSING_LOG_SOURCE_CATEGORY")
        else:
            for ent in selected_entries:
                if ent.log_source_category != chosen_cat:
                    errors.append(
                        f"INCOMPATIBLE_LOG_SOURCE_CATEGORY: {ent.predicate_id} requires '{ent.log_source_category}', got '{chosen_cat}'"
                    )

    cond_ok, cond_err = _validate_condition_expression(
        selection_draft.condition,
        set(selection_draft.selected_predicate_ids),
    )
    if not cond_ok:
        errors.append(f"UNSUPPORTED_CONDITION_REFERENCE: {cond_err}")

    if errors:
        return {
            "status": "MATERIALIZATION_REJECTED",
            "materialization_errors": errors,
            "logsource_resolutions": logsource_resolutions,
            "materialized_spec": None,
            "verification_result": None,
            "compiler_invoked": False,
            "sigma_compilation": None,
            "pysigma_validation": None,
        }

    # Exact deterministic materialization (no auto-selection, no broadening, exact typed values)
    selections: List[DetectionSelection] = []
    ls_ev_ids: List[str] = []
    req_fields: List[str] = []
    for ent in selected_entries:
        selections.append(
            DetectionSelection(
                selection_id=ent.predicate_id,
                field=ent.field,
                operator=ent.operator,
                value=ent.value,
                evidence_ids=list(ent.supporting_evidence_ids),
                rationale=f"Materialized from grounded registry {ent.predicate_id}",
            )
        )
        if ent.field not in req_fields:
            req_fields.append(ent.field)
        for eid in ent.supporting_evidence_ids:
            if eid not in ls_ev_ids:
                ls_ev_ids.append(eid)

    top_ev_ids: List[str] = list(ls_ev_ids)
    for a in selection_draft.attack_techniques:
        for eid in a.evidence_ids:
            if eid not in top_ev_ids:
                top_ev_ids.append(eid)

    tid = str(ticket.get("ticket_id") if isinstance(ticket, dict) else getattr(ticket, "ticket_id", ""))
    spec = DetectionSpecification(
        ticket_id=tid,
        evidence_bundle_id=evidence_bundle_id,
        title=selection_draft.title,
        detection_objective=selection_draft.detection_objective,
        attack_techniques=list(selection_draft.attack_techniques),
        log_source=DetectionLogSource(
            category=chosen_cat,
            product=chosen_prod,
            source_evidence_ids=ls_ev_ids,
        ),
        required_fields=req_fields,
        selection_conditions=selections,
        filters=[],
        condition=selection_draft.condition,
        rationale=selection_draft.rationale,
        evidence_ids=top_ev_ids,
        model_confidence=selection_draft.model_confidence,
        limitations=list(selection_draft.limitations),
    )

    c0 = c0_service or IntegrationPreflightServiceC0()
    comp = compiler or DeterministicSigmaCompiler()
    pysig = pysigma_adapter or PySigmaAdapter()

    c0_res = c0.verify_proposed_detection_spec(
        ticket, grounding_result, spec, require_incident_applicability=require_incident_applicability
    )
    val_res = validate_spec(spec, context)

    eligible = (
        bool(c0_res.get("accepted"))
        and (not require_incident_applicability or bool(c0_res.get("incident_applicable")))
        and val_res.get("status") == ValidationStatus.VERIFIED.value
    )
    sigma_dict: Optional[Dict[str, Any]] = None
    pysig_dict: Optional[Dict[str, Any]] = None
    final_status = "VERIFICATION_REJECTED"

    if eligible:
        spec.validation_status = ValidationStatus.VERIFIED
        spec.validation_messages = list(val_res.get("messages") or [])
        spec.validated_confidence = val_res.get("validated_confidence")
        comp_res = comp.compile(spec, context)
        sigma_dict = comp_res.model_dump() if hasattr(comp_res, "model_dump") else dict(comp_res)
        yaml_text = getattr(comp_res, "yaml_rule", None) or getattr(comp_res, "sigma_yaml", None)
        if comp_res.status == SigmaCompilationStatus.COMPILED and yaml_text:
            pysig_res = pysig.analyze_yaml(yaml_text)
            parse_st = str(getattr(pysig_res.pysigma_parse_status, "value", pysig_res.pysigma_parse_status)).upper()
            cond_st = str(getattr(pysig_res.condition_validation_status, "value", pysig_res.condition_validation_status)).upper()
            core_st = str(getattr(pysig_res.core_validator_status, "value", pysig_res.core_validator_status)).upper()
            passed = (
                len(pysig_res.errors) == 0
                and parse_st in ("PASS", "PASSED", "VALID")
                and cond_st in ("PASS", "PASSED", "VALID")
                and core_st in ("PASS", "PASSED", "VALID")
            )
            pysig_dict = {
                "passed": passed,
                "pysigma_parse_status": parse_st,
                "condition_validation_status": cond_st,
                "core_validator_status": core_st,
                "errors": [str(e) for e in pysig_res.errors],
                "warnings": [str(w) for w in pysig_res.warnings],
            }
            final_status = "VERIFIED_AND_COMPILED" if passed else "SIGMA_VALIDATION_FAILED"
        else:
            final_status = "COMPILATION_FAILED"

    return {
        "status": final_status,
        "materialization_errors": [],
        "logsource_resolutions": logsource_resolutions,
        "materialized_spec": spec.model_dump(),
        "verification_result": {
            "c0_accepted": bool(c0_res.get("accepted")),
            "c0_status": c0_res.get("status"),
            "c0_violations": list(c0_res.get("violations") or []),
            "incident_applicable": bool(c0_res.get("incident_applicable", False)),
            "spec_validator_status": val_res.get("status"),
            "spec_validator_messages": list(val_res.get("messages") or []),
            "pysigma_validation": pysig_dict,
        },
        "compiler_invoked": eligible,
        "sigma_compilation": sigma_dict,
        "pysigma_validation": pysig_dict,
    }
