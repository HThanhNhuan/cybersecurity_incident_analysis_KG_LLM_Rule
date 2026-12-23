"""Task 03F Targeted Evidence Utility Recovery & 6-Level Offline Acceptance (Zero LLM Calls).

Implements:
  - WP-B: Generalizable evidence-utility-aware flat reranking (bounded internal pool_k=36 -> top_k)
  - WP-C: Constraint-aware LLM selection interface payload exposing canonical candidates & requirements
  - WP-D: 6-level feasibility & deterministic downstream compilation eligibility witnesses
  - WP-E: Complete graph provenance & M2_A vs M3 vs M2_B support accounting
"""

from __future__ import annotations

import json
import re
from itertools import combinations
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    BehavioralHypothesisCandidate,
    GselV2GroundingBundle,
    materialize_gsel_v2_candidates,
)
from backend.detection_spec.task01_semantic_refinement import canonicalize_verified_dnf_spec
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2
from backend.services.task03e_recovery import (
    build_canonical_candidate_registry,
    extract_task03e_tokens,
    reconcile_task03e_claims,
    verify_task03e_c0,
)
from backend.tickets.st1_v2 import St1V2TicketOutput

TASK03F_VERSION = "task03f_recovery_v1"
DEFAULT_INTERNAL_POOL_K = 36


def _extract_observation_utility_markers(st1_out: St1V2TicketOutput) -> Tuple[List[str], List[str]]:
    """Derive label-free executable stems and behavioral markers purely from normalized observations."""
    exe_stems: List[str] = []
    beh_markers: List[str] = []
    for obs in st1_out.structured_observations:
        nf = obs.normalized_fields or {}
        img = str(nf.get("Image") or "")
        if img:
            base = img.replace("/", "\\").split("\\")[-1]
            stem = base[:-4] if base.lower().endswith(".exe") else base
            if len(stem) >= 4 and stem.lower() not in exe_stems:
                exe_stems.append(stem.lower())
        for fld in ("CommandLine", "TargetObject", "TargetFilename"):
            val = str(nf.get(fld) or "")
            if not val:
                continue
            for tok in extract_task03e_tokens(val, observed_commandline=val if fld == "CommandLine" else ""):
                tl = tok.lower()
                if tl not in beh_markers and tl not in exe_stems:
                    beh_markers.append(tl)
    return exe_stems, beh_markers


def retrieve_flat_utility_reranked_task03f(
    *,
    retriever: SharedDetectionRetrieverV2,
    query_text: str,
    st1_out: St1V2TicketOutput,
    top_k: int = 12,
    pool_k: int = DEFAULT_INTERNAL_POOL_K,
    require_real_dense: bool = True,
) -> Dict[str, Any]:
    """WP-B: Rerank bounded internal flat pool using semantic rank + observation-evidence utility."""
    effective_pool = max(pool_k, top_k)
    pool_recs = retriever.retrieve_flat_m2_hybrid(query_text, top_k=effective_pool, require_real_dense=require_real_dense)
    exe_stems, beh_markers = _extract_observation_utility_markers(st1_out)

    scored: List[Tuple[float, int, Dict[str, Any]]] = []
    for orig_idx, rec in enumerate(pool_recs):
        txt = str(rec.get("canonical_text") or "").lower()
        orig_rank = int(rec.get("rank") or (orig_idx + 1))
        sem_score = 1.0 / (orig_rank + 5.0)
        exe_hits = sum(1 for st in exe_stems if re.search(rf"\b{re.escape(st)}(?:\.exe)?\b", txt))
        beh_hits = sum(1 for m in beh_markers if m in txt)
        utility_bonus = 0.08 * min(3, exe_hits) + 0.06 * min(4, beh_hits)
        total = sem_score + utility_bonus
        rec_copy = dict(rec)
        rec_copy["pre_rerank_rank"] = orig_rank
        rec_copy["utility_exe_hits"] = exe_hits
        rec_copy["utility_beh_hits"] = beh_hits
        rec_copy["utility_rerank_score"] = round(total, 6)
        scored.append((total, orig_rank, rec_copy))

    scored.sort(key=lambda x: (-x[0], x[1]))
    retained: List[Dict[str, Any]] = []
    for new_rank, (_, _, rec_item) in enumerate(scored[:top_k], start=1):
        rec_item["rank"] = new_rank
        retained.append(rec_item)

    return {
        "pool_k": effective_pool,
        "top_k": top_k,
        "retained": retained,
        "pool_records": [x[2] for x in scored],
        "exe_stems": exe_stems,
        "beh_markers": beh_markers,
    }


def _companion_fields_for_req(req: str) -> List[str]:
    if req == "MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE":
        return ["CommandLine", "TargetObject", "TargetFilename", "QueryName", "DestinationIp"]
    if req == "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION":
        return ["Image"]
    return []


def build_task03f_selection_payload(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    canonical_registry: Dict[str, Any],
    feasibility_summary: Dict[str, Any],
) -> Dict[str, Any]:
    """WP-C: Constraint-aware LLM selection payload exposing canonical candidates & mandatory constraints."""
    canon_sorted = sorted(
        canonical_registry["canonical_candidates"],
        key=lambda c: (c["observed_source_ref"], c["field"], c["operator"], c["value"], c["canonical_candidate_id"]),
    )
    cand_alias_to_id: Dict[str, str] = {}
    cand_id_to_alias: Dict[str, str] = {}
    candidate_registry_out: List[Dict[str, Any]] = []

    for i, c in enumerate(canon_sorted, start=1):
        alias = f"C{i:02d}"
        rep_id = c["representative_candidate_id"]
        cand_alias_to_id[alias] = rep_id
        cand_id_to_alias[rep_id] = alias
        comp_fields = sorted({f for req in c["verification_requirements"] for f in _companion_fields_for_req(req)})
        candidate_registry_out.append({
            "alias": alias,
            "canonical_candidate_id": c["canonical_candidate_id"],
            "observation_id": c["observed_source_ref"],
            "logsource_category": c["logsource_category"],
            "field": c["field"],
            "operator": c["operator"],
            "value": c["value"],
            "support_strengths": c["support_strengths"],
            "supporting_reference_count": len(c["supporting_reference_ids"]),
            "has_graph_support": c["has_graph_support"],
            "verification_requirements": c["verification_requirements"],
            "required_companion_fields_in_same_observation": comp_fields,
        })

    graph_refs = [r for r in fus["reference_guidance"] if r.get("retrieval_origin") == "GRAPH_DISCOVERED"]
    graph_alias_to_item = {
        f"G{i:02d}": {"evidence_id": r["evidence_id"], "record_kind": r["record_kind"]}
        for i, r in enumerate(graph_refs, start=1)
    }

    payload = {
        "interface_version": TASK03F_VERSION,
        "ticket": {
            "case_id": ticket.get("case_id"),
            "title": ticket.get("title"),
            "description": ticket.get("description"),
            "platform": ticket.get("platform"),
            "logsource_category": ticket.get("logsource_category"),
        },
        "selection_constraints": {
            "same_observation_conjunction_required": True,
            "empty_registry_requires_abstention": True,
            "preflight_feasibility_class": feasibility_summary["feasibility_class"],
            "structural_feasible": feasibility_summary["structural_feasible"],
            "grounding_feasible": feasibility_summary["grounding_feasible"],
            "objective_compatible": feasibility_summary["objective_compatible"],
        },
        "observed_facts": [
            {
                "observation_id": o.get("evidence_id"),
                "platform": o.get("platform"),
                "logsource_category": o.get("logsource_category"),
                "normalized_fields": o.get("normalized_fields"),
            }
            for o in fus["observed_facts"]
        ],
        "reference_guidance": [
            {
                "rank": r.get("rank"),
                "record_kind": r.get("record_kind"),
                "retrieval_origin": r.get("retrieval_origin"),
                "supporting_span": str(r.get("canonical_text") or "")[:260],
            }
            for r in fus["reference_guidance"]
        ],
        "graph_evidence": [
            {
                "alias": alias,
                "record_kind": item["record_kind"],
                "node_id": item["evidence_id"],
            }
            for alias, item in graph_alias_to_item.items()
        ],
        "candidate_registry": candidate_registry_out,
    }

    return {
        "payload": payload,
        "alias_maps": {
            "candidate_alias_to_id": cand_alias_to_id,
            "candidate_id_to_alias": cand_id_to_alias,
            "graph_alias_to_item": graph_alias_to_item,
        },
    }


def evaluate_task03f_six_level_feasibility(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
    run_downstream_check: bool = True,
) -> Dict[str, Any]:
    """WP-D: Evaluate all 6 feasibility levels + export deterministic witnesses (NOT LLM generation)."""
    ls_cat = str(ticket.get("logsource_category") or "")
    hyps = gsel_bundle.behavioral_hypotheses
    if ls_cat == "dns_query" and not hyps:
        return {
            "feasibility_class": "UNSUPPORTED_SEMANTICS",
            "structural_feasible": False,
            "grounding_feasible": False,
            "objective_compatible": False,
            "complete_c0_feasible": False,
            "objective_sufficient": False,
            "downstream_compilation_eligible": False,
            "search_complete": True,
            "witness": None,
            "blocker": "DNS statistical/DGA or host-listener semantics unsupported in static predicate grammar",
        }
    if not hyps:
        return {
            "feasibility_class": "EMPTY_REGISTRY",
            "structural_feasible": False,
            "grounding_feasible": False,
            "objective_compatible": False,
            "complete_c0_feasible": False,
            "objective_sufficient": False,
            "downstream_compilation_eligible": False,
            "search_complete": True,
            "witness": None,
            "blocker": "EMPTY_CANDIDATE_REGISTRY",
        }

    by_id = {h.candidate_id: h for h in hyps}
    reps = [by_id[c["representative_candidate_id"]] for c in canonical_registry["canonical_candidates"]]
    canon_by_rep = {c["representative_candidate_id"]: c for c in canonical_registry["canonical_candidates"]}
    by_obs: Dict[str, List[BehavioralHypothesisCandidate]] = {}
    for h in reps:
        by_obs.setdefault(h.observed_source_ref, []).append(h)

    structural_ok = False
    grounding_ok = False
    objective_ok = False
    c0_ok = False
    obj_suff_ok = False
    downstream_ok = False
    witness: Optional[Dict[str, Any]] = None
    last_blocker = ""

    for obs_id, obs_reps in by_obs.items():
        for r in (1, 2, 3):
            if len(obs_reps) < r:
                continue
            for comb in combinations(obs_reps, r):
                cids = [h.candidate_id for h in comb]
                mat = materialize_gsel_v2_candidates(
                    ticket_id=ticket["case_id"],
                    evidence_bundle_id=f"feas3f_{ticket['case_id']}",
                    title=ticket["title"],
                    detection_objective=ticket["description"],
                    logsource_category=ls_cat,
                    selected_candidate_ids=cids,
                    condition=" and ".join(cids),
                    gsel_bundle=gsel_bundle,
                )
                if mat["status"] != "MATERIALIZED" or not mat.get("spec_dict"):
                    continue
                spec_dict = mat["spec_dict"]
                c0 = verify_task03e_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
                if c0.get("branch_support"):
                    structural_ok = True
                    grounding_ok = True
                if c0.get("objective_compatibility_status") == "GROUNDED_LEXICAL_OVERLAP":
                    objective_ok = True
                if not c0.get("c0_accepted"):
                    if c0.get("c0_violations"):
                        last_blocker = str(c0["c0_violations"][0].get("code") or "")
                    continue

                c0_ok = True
                fields_present = {h.field.lower() for h in comb}
                has_exe = "image" in fields_present
                has_beh = bool(fields_present & {"commandline", "targetobject", "targetfilename"})
                obj_suff = has_exe and has_beh
                if obj_suff:
                    obj_suff_ok = True

                ds_status = "NOT_RUN"
                pysig_status = "NOT_RUN"
                if run_downstream_check and not downstream_ok:
                    allowed_fields = sorted(ALLOWED_LOGSOURCE_FIELDS.get(ls_cat, set()))
                    ev_items: List[ContextEvidenceItem] = []
                    for obs in fus["observed_facts"]:
                        nf = obs.get("normalized_fields") or {}
                        ev_items.append(
                            ContextEvidenceItem(
                                evidence_id=obs["evidence_id"],
                                evidence_role="observation",
                                evidence_type="observation",
                                source="structured_telemetry",
                                normalized_value=str(nf.get("CommandLine") or nf.get("QueryName") or nf.get("Image") or ""),
                                raw_value=json.dumps(nf, ensure_ascii=False)[:480],
                                context=f"logsource={obs.get('logsource_category')}",
                            )
                        )
                    for ref in fus["reference_guidance"]:
                        ev_items.append(
                            ContextEvidenceItem(
                                evidence_id=ref["evidence_id"],
                                evidence_role="reference_knowledge",
                                evidence_type=ref["record_kind"],
                                source=ref.get("source") or "shared_catalog_v2",
                                normalized_value=str(ref.get("canonical_text") or "")[:480],
                                raw_value=str(ref.get("canonical_text") or "")[:480],
                                context=f"origin={ref.get('retrieval_origin')}",
                                candidate_origin="GRAPH_DISCOVERED" if ref.get("retrieval_origin") == "GRAPH_DISCOVERED" else "FLAT",
                            )
                        )
                    val_ctx = DetectionGenerationContext(
                        ticket=ContextTicketSummary(ticket_id=ticket["case_id"], title=ticket["title"], description=ticket["description"], source="alert_replay"),
                        evidence_bundle_summary={"evidence_bundle_id": f"feas3f-{ticket['case_id']}"},
                        evidence_items=ev_items,
                        detection_context={
                            "required_log_sources": [ls_cat],
                            "platforms": [ticket.get("platform", "windows")],
                            "required_fields": allowed_fields,
                            "category_allowed_fields": {ls_cat: allowed_fields},
                        },
                    )
                    canon_res = canonicalize_verified_dnf_spec(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle, validator_context=val_ctx)
                    final_spec = canon_res.get("canonical_spec_dict")
                    if canon_res.get("equivalence_verified") and canon_res.get("revalidated") and final_spec:
                        spec_obj = DetectionSpecification.model_validate(final_spec)
                        v_st, val_msgs, val_conf, _ = DetectionSpecValidator().validate_detailed(spec_obj, val_ctx)
                        spec_obj.validation_status = v_st
                        spec_obj.validation_messages = val_msgs
                        spec_obj.validated_confidence = val_conf
                        if v_st == ValidationStatus.VERIFIED:
                            comp = DeterministicSigmaCompiler().compile(spec_obj, val_ctx)
                            ds_status = str(comp.status.value)
                            if comp.status == SigmaCompilationStatus.COMPILED and comp.yaml_rule:
                                ps = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
                                pysig_status = "VALID" if len(ps.errors) == 0 else "INVALID"
                                if pysig_status == "VALID":
                                    downstream_ok = True
                        else:
                            ds_status = str(v_st.value)

                witness = {
                    "witness_type": "DETERMINISTIC_FEASIBILITY_WITNESS_NOT_LLM",
                    "observation_witness": obs_id,
                    "candidate_ids": cids,
                    "canonical_candidate_ids": [canon_by_rep[cid]["canonical_candidate_id"] for cid in cids],
                    "predicates": [f"{h.field}:{h.operator}:{h.value}" for h in comb],
                    "reference_witnesses": [canon_by_rep[cid]["supporting_reference_ids"] for cid in cids],
                    "has_graph_support": any(canon_by_rep[cid]["has_graph_support"] for cid in cids),
                    "c0_result": c0,
                    "objective_sufficient": obj_suff,
                    "downstream_compilation_status": ds_status,
                    "pysigma_status": pysig_status,
                }
                if downstream_ok:
                    break
            if downstream_ok:
                break
        if downstream_ok:
            break

    if c0_ok:
        fclass = "FEASIBLE_FOR_SELECTION"
    elif not structural_ok:
        fclass = "STRUCTURALLY_INFEASIBLE"
    elif not grounding_ok:
        fclass = "GROUNDING_INFEASIBLE"
    elif not objective_ok:
        fclass = "OBJECTIVE_COMPATIBILITY_PENDING"
    else:
        fclass = "GROUNDING_INFEASIBLE"

    return {
        "feasibility_class": fclass,
        "structural_feasible": structural_ok,
        "grounding_feasible": grounding_ok,
        "objective_compatible": objective_ok,
        "complete_c0_feasible": c0_ok,
        "objective_sufficient": obj_suff_ok,
        "downstream_compilation_eligible": downstream_ok,
        "search_complete": all(len(v) <= 20 for v in by_obs.values()),
        "witness": witness,
        "blocker": None if c0_ok else (last_blocker or fclass),
    }
