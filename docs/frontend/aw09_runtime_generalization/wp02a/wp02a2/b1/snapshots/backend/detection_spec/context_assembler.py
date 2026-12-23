"""Context Assembler for Bounded Grounded Detection Engineering (Phase LLM-1)."""

from copy import deepcopy
from datetime import datetime, timezone
import json
import re
from typing import Any, Dict, List, Optional, Set

from backend.fusion.fusion_models import EvidenceBundle, FusedEvidenceItem
from backend.tickets.enrichment.enrichment_models import EnrichedSecurityTicket
from backend.tickets.ticket_models import ObservableRole
from backend.detection_spec.context_models import (
    ContextAttackReference,
    ContextEvidenceItem,
    ContextGraphPathItem,
    ContextSecurityIndicator,
    ContextSourceContext,
    ContextTicketSummary,
    DetectionContextBudget,
    DetectionGenerationContext,
)


FORBIDDEN_EVALUATION_KEYS: Set[str] = {
    "target_evidence_ids",
    "expected_attack_ids",
    "expected_target_entities",
    "expected_analytics",
    "expected_log_sources",
    "ground_truth_label",
    "evaluation_label_store",
    "evaluation_store",
    "benchmark_labels",
}


def _scan_for_forbidden_keys(data: Any, path: str = "") -> None:
    """Recursively scan arbitrary data structures for forbidden evaluation keys."""
    if isinstance(data, dict):
        for k, v in data.items():
            current_path = f"{path}.{k}" if path else str(k)
            if k in FORBIDDEN_EVALUATION_KEYS:
                raise ValueError(f"Forbidden evaluation key '{k}' detected at '{current_path}'.")
            _scan_for_forbidden_keys(v, current_path)
    elif isinstance(data, (list, tuple, set)):
        for idx, item in enumerate(data):
            _scan_for_forbidden_keys(item, f"{path}[{idx}]")


class DetectionContextAssembler:
    """Assembles safe, bounded, and tamper-evident generation contexts for LLM detection engineering."""

    @classmethod
    def audit_forbidden_evaluation_metadata(cls, ticket: EnrichedSecurityTicket, bundle: EvidenceBundle, **kwargs: Any) -> None:
        """Enforce strict anti-leakage boundary: fail closed on any evaluation artifact or forbidden key."""
        # 1. Check for EvaluationLabelStore by type name or argument
        for arg_name, arg_val in [("ticket", ticket), ("bundle", bundle)] + list(kwargs.items()):
            if "EvaluationLabelStore" in type(arg_val).__name__:
                raise TypeError(f"EvaluationLabelStore is strictly forbidden in DetectionContextAssembler (passed in '{arg_name}').")

        # 2. Check bundle provenance summary for benchmark ground truth flag
        if hasattr(bundle, "provenance_summary") and bundle.provenance_summary:
            if bundle.provenance_summary.benchmark_ground_truth_present:
                raise ValueError("benchmark_ground_truth_present is True in EvidenceBundle; cannot assemble runtime LLM context.")

        # 3. Recursively scan ticket, bundle, and kwargs for forbidden evaluation keys
        _scan_for_forbidden_keys(kwargs, "kwargs")
        _scan_for_forbidden_keys(ticket.model_dump(), "ticket")
        _scan_for_forbidden_keys(bundle.model_dump(), "bundle")

    @classmethod
    def assemble(
        cls,
        ticket: EnrichedSecurityTicket,
        bundle: EvidenceBundle,
        budget: Optional[DetectionContextBudget] = None,
        **kwargs: Any,
    ) -> DetectionGenerationContext:
        """Deterministically assemble a bounded DetectionGenerationContext from an enriched ticket and evidence bundle."""
        # 1. Enforce strict anti-leakage audit
        cls.audit_forbidden_evaluation_metadata(ticket, bundle, **kwargs)

        active_budget = budget or DetectionContextBudget()

        # 2. Partition ticket observables using ST-2.3 semantic role semantics
        security_indicators: List[ContextSecurityIndicator] = []
        source_context: List[ContextSourceContext] = []
        attack_references: List[ContextAttackReference] = []

        for obs in ticket.observables:
            role_val = obs.role.value if hasattr(obs.role, "value") else str(obs.role)
            if obs.role == ObservableRole.SOURCE_CONTEXT:
                source_context.append(
                    ContextSourceContext(
                        type=obs.type,
                        value=obs.normalized_value,
                        raw_value=obs.raw_value,
                        role="SOURCE_CONTEXT",
                    )
                )
            elif obs.role == ObservableRole.ATTACK_REFERENCE or obs.type == "attack_technique_id":
                attack_references.append(
                    ContextAttackReference(
                        attack_id=obs.normalized_value,
                        raw_value=obs.raw_value,
                    )
                )
            else:
                scope_val = None
                if obs.network_scope:
                    scope_val = obs.network_scope.value if hasattr(obs.network_scope, "value") else str(obs.network_scope)
                security_indicators.append(
                    ContextSecurityIndicator(
                        type=obs.type,
                        value=obs.normalized_value,
                        raw_value=obs.raw_value,
                        role=role_val,
                        confidence=obs.confidence,
                        network_scope=scope_val,
                    )
                )

        raw_title = ticket.title or ""
        raw_desc = ticket.description or ""
        orig_title_chars = len(raw_title)
        orig_desc_chars = len(raw_desc)
        title_truncated = orig_title_chars > active_budget.max_ticket_title_chars
        desc_truncated = orig_desc_chars > active_budget.max_ticket_description_chars
        bounded_title = raw_title[:active_budget.max_ticket_title_chars]
        bounded_desc = raw_desc[:active_budget.max_ticket_description_chars]

        total_sec_inds = len(security_indicators)
        total_src_ctx = len(source_context)
        total_atk_refs = len(attack_references)
        total_raw_observables = len(ticket.observables)

        bounded_sec_inds = security_indicators[:active_budget.max_security_indicators]
        bounded_src_ctx = source_context[:active_budget.max_source_context_items]
        bounded_atk_refs = attack_references[:active_budget.max_attack_references]

        # Multi-partition deterministic reduction to satisfy max_total_observables
        total_bounded_obs = len(bounded_sec_inds) + len(bounded_src_ctx) + len(bounded_atk_refs)
        if total_bounded_obs > active_budget.max_total_observables:
            excess = total_bounded_obs - active_budget.max_total_observables
            # Step 1: Prune from source_context (informational reporting metadata)
            prune_src = min(len(bounded_src_ctx), excess)
            if prune_src > 0:
                bounded_src_ctx = bounded_src_ctx[:-prune_src] if prune_src < len(bounded_src_ctx) else []
                excess -= prune_src
            # Step 2: Prune from attack_references (taxonomy references)
            if excess > 0:
                prune_atk = min(len(bounded_atk_refs), excess)
                if prune_atk > 0:
                    bounded_atk_refs = bounded_atk_refs[:-prune_atk] if prune_atk < len(bounded_atk_refs) else []
                    excess -= prune_atk
            # Step 3: Prune from security_indicators (actionable IOCs)
            if excess > 0:
                prune_sec = min(len(bounded_sec_inds), excess)
                if prune_sec > 0:
                    bounded_sec_inds = bounded_sec_inds[:-prune_sec] if prune_sec < len(bounded_sec_inds) else []
                    excess -= prune_sec

        final_obs_count = len(bounded_sec_inds) + len(bounded_src_ctx) + len(bounded_atk_refs)
        total_obs_truncated_count = max(0, total_raw_observables - final_obs_count)

        ticket_summary = ContextTicketSummary(
            ticket_id=ticket.ticket_id,
            title=bounded_title,
            description=bounded_desc,
            severity=ticket.severity.value if hasattr(ticket.severity, "value") else str(ticket.severity),
            source=ticket.ingestion_source,
            security_indicators=bounded_sec_inds,
            source_context=bounded_src_ctx,
            attack_references=bounded_atk_refs,
        )

        # 3. Process and filter supporting evidence from EvidenceBundle
        # Exclude any benchmark ground-truth records
        context_evidence_items: List[ContextEvidenceItem] = []
        excluded_evidence_items: List[Dict[str, Any]] = []
        raw_chars_trunc_count = 0
        ctx_chars_trunc_count = 0
        raw_truncated_eids = set()
        ctx_truncated_eids = set()

        for ev in bundle.supporting_evidence:
            if ev.evidence_role and "benchmark_ground_truth" in ev.evidence_role.lower():
                excluded_evidence_items.append({
                    "evidence_id": ev.evidence_id,
                    "candidate_origin": ev.candidate_origin.value if hasattr(ev.candidate_origin, "value") else str(ev.candidate_origin),
                    "reason_code": "BENCHMARK_GROUND_TRUTH_FILTERED",
                })
                continue

            # DigitalSide multi-representation mapping
            source_fam = "digitalside" if "digitalside" in ev.source.lower() else ev.source
            corr_group = None
            rep_count = 1
            multi_rep = False

            if source_fam == "digitalside":
                corr_group = f"digitalside:{ev.normalized_value or ev.raw_value}"
                multi_rep = True

            prov_summary = {
                "source": ev.source,
                "candidate_origin": ev.candidate_origin.value if hasattr(ev.candidate_origin, "value") else str(ev.candidate_origin),
            }
            if ev.retrieval_method:
                prov_summary["retrieval_method"] = ev.retrieval_method
            if ev.graph_relations:
                prov_summary["graph_relations"] = list(ev.graph_relations)

            raw_snippet = ev.raw_value
            if raw_snippet and len(raw_snippet) > active_budget.max_evidence_raw_chars:
                raw_snippet = raw_snippet[:active_budget.max_evidence_raw_chars]
                raw_chars_trunc_count += 1
                raw_truncated_eids.add(ev.evidence_id)

            ctx_snippet = ev.context
            if ctx_snippet and len(ctx_snippet) > active_budget.max_evidence_context_chars:
                ctx_snippet = ctx_snippet[:active_budget.max_evidence_context_chars]
                ctx_chars_trunc_count += 1
                ctx_truncated_eids.add(ev.evidence_id)

            context_evidence_items.append(
                ContextEvidenceItem(
                    evidence_id=ev.evidence_id,
                    evidence_role=ev.evidence_role,
                    evidence_type=ev.evidence_type,
                    source=ev.source,
                    normalized_value=ev.normalized_value,
                    raw_value=raw_snippet,
                    context=ctx_snippet,
                    source_family=source_fam,
                    correlation_group_id=corr_group,
                    representation_count=rep_count,
                    multi_representation_possible=multi_rep,
                    candidate_origin=ev.candidate_origin.value if hasattr(ev.candidate_origin, "value") else str(ev.candidate_origin),
                    final_score=round(ev.final_fusion_score, 4) if ev.final_fusion_score is not None else None,
                    graph_hops=getattr(ev, "graph_hops", None),
                    graph_relevance_score=round(ev.graph_relevance_score, 4) if getattr(ev, "graph_relevance_score", None) else None,
                    provenance_summary=prov_summary,
                )
            )

        # Deterministic preservation: sort by final_score descending (preserve highest-ranked items)
        total_evidence = len(context_evidence_items)
        context_evidence_items.sort(
            key=lambda item: item.final_score if item.final_score is not None else 0.0,
            reverse=True,
        )
        bounded_evidence_items = context_evidence_items[:active_budget.max_evidence_items]
        for ev_dropped in context_evidence_items[active_budget.max_evidence_items :]:
            excluded_evidence_items.append({
                "evidence_id": ev_dropped.evidence_id,
                "candidate_origin": ev_dropped.candidate_origin,
                "reason_code": "MAX_EVIDENCE_ITEMS_CAP",
            })

        # 4. Grounded ATT&CK techniques & canonical entities (STIX authority enforced)
        grounded_attacks_context: List[Dict[str, Any]] = []
        for atk in ticket.grounded_attacks:
            grounded_attacks_context.append({
                "attack_id": atk.attack_id,
                "technique_name": atk.technique_name,
                "is_subtechnique": atk.is_subtechnique,
                "parent_technique_id": atk.parent_technique_id,
                "tactics": list(atk.tactics),
                "platforms": list(atk.platforms),
                "revoked": atk.revoked,
                "deprecated": atk.deprecated,
            })

        grounded_entities_context: List[Dict[str, Any]] = []
        for ent in ticket.grounded_entities:
            grounded_entities_context.append({
                "canonical_entity_id": ent.canonical_entity_id,
                "entity_type": ent.entity_type,
                "canonical_value": ent.canonical_value,
                "display_name": ent.display_name,
                "match_strength": ent.match_strength,
                "supporting_evidence_ids": list(ent.entity_resolution_supporting_evidence_ids),
            })

        total_grounded_atks = len(grounded_attacks_context)
        total_grounded_ents = len(grounded_entities_context)
        bounded_grounded_atks = grounded_attacks_context[:active_budget.max_grounded_attacks]
        bounded_grounded_ents = grounded_entities_context[:active_budget.max_grounded_entities]

        # 5. Extract detection context from bundle
        det_ctx = bundle.detection_context.model_dump() if hasattr(bundle, "detection_context") else {}
        # Clean any accidental evaluation fields
        for k in list(det_ctx.keys()):
            if k in FORBIDDEN_EVALUATION_KEYS:
                det_ctx.pop(k, None)

        # 5b. Connected, runtime-safe Graph Context selection & budget enforcement (B0-F07)
        excluded_graph_items: List[Dict[str, Any]] = []
        raw_graph_items = list(getattr(bundle, "graph_context", []) or [])
        total_graph_items = len(raw_graph_items)

        def _active_anchor_nodes(
            ev_items: List[ContextEvidenceItem],
            atk_items: List[Dict[str, Any]],
            ent_items: List[Dict[str, Any]],
        ) -> Set[str]:
            anchors: Set[str] = {f"evidence:{e.evidence_id}" for e in ev_items if e.evidence_id}
            for atk in atk_items:
                aid = str(atk.get("attack_id") or "").upper().strip()
                if aid:
                    anchors.add(f"canonical_entity:attack_technique:{aid}")
                    anchors.add(f"entity:attack_technique:{aid}")
                    anchors.add(f"technique:{aid}")
            for dt_aid in det_ctx.get("attack_techniques", []):
                aid = str(dt_aid).upper().strip()
                if aid:
                    anchors.add(f"canonical_entity:attack_technique:{aid}")
                    anchors.add(f"entity:attack_technique:{aid}")
                    anchors.add(f"technique:{aid}")
            for ent in ent_items:
                cid = str(ent.get("canonical_entity_id") or "").strip()
                if cid:
                    anchors.add(cid if cid.startswith("entity:") or cid.startswith("canonical_entity:") else f"entity:{cid}")
                    anchors.add(f"canonical_entity:{cid}")
            return anchors

        def _filter_connected_graph_edges(
            raw_edges: List[Any],
            anchors: Set[str],
            record_drops: bool = True,
        ) -> List[tuple]:
            valid_candidates: List[tuple] = []
            for g in raw_edges:
                scope_val = str(getattr(g, "graph_scope", "") or "").upper()
                src_nid = str(getattr(g, "source_node_id", "") or "")
                tgt_nid = str(getattr(g, "target_node_id", "") or "")
                rel_val = str(getattr(g, "relation_type", "") or "")
                tier_val = str(getattr(g, "confidence_tier", "DETERMINISTIC") or "DETERMINISTIC")
                g_hop = int(getattr(g, "hop", 1) or 1)
                g_conf = float(getattr(g, "confidence", 1.0) or 1.0)
                g_prov = getattr(g, "provenance", {}) or {}
                origin_val = getattr(g, "context_origin", None)
                origin_str = origin_val.value if hasattr(origin_val, "value") else (str(origin_val) if origin_val else None)

                if scope_val == "EVALUATION_ONLY":
                    raise ValueError(f"EVALUATION_ONLY graph_context item forbidden in context assembly: {src_nid} -> {tgt_nid}")
                if src_nid.startswith("scenario:") or tgt_nid.startswith("scenario:"):
                    raise ValueError(f"Scenario node forbidden in runtime graph_context: {src_nid} -> {tgt_nid}")
                if g_prov.get("path_verified") is False:
                    if record_drops:
                        excluded_graph_items.append({
                            "source_node_id": src_nid,
                            "relation_type": rel_val,
                            "target_node_id": tgt_nid,
                            "reason_code": "DISCONNECTED_OR_INCOMPLETE_PATH",
                        })
                    continue
                valid_candidates.append((g_hop, g_conf, origin_str, ContextGraphPathItem(
                    source_node_id=src_nid,
                    relation_type=rel_val,
                    target_node_id=tgt_nid,
                    hop=max(1, g_hop),
                    confidence_tier=tier_val,
                    context_origin=origin_str,
                )))

            # Expand reachability over valid edges anchored to retained evidence/techniques/entities
            reachable: Set[str] = set(anchors)
            changed = True
            while changed:
                changed = False
                for _, _, _, item in valid_candidates:
                    if item.source_node_id in reachable and item.target_node_id not in reachable:
                        reachable.add(item.target_node_id)
                        changed = True
                    elif item.target_node_id in reachable and item.source_node_id not in reachable:
                        reachable.add(item.source_node_id)
                        changed = True

            connected: List[tuple] = []
            for tup in valid_candidates:
                item = tup[3]
                if item.source_node_id in reachable or item.target_node_id in reachable:
                    connected.append(tup)
                elif record_drops:
                    excluded_graph_items.append({
                        "source_node_id": item.source_node_id,
                        "relation_type": item.relation_type,
                        "target_node_id": item.target_node_id,
                        "reason_code": "DISCONNECTED_GRAPH_EDGE",
                    })
            return connected

        init_anchors = _active_anchor_nodes(bounded_evidence_items, bounded_grounded_atks, bounded_grounded_ents)
        connected_tuples = _filter_connected_graph_edges(raw_graph_items, init_anchors, record_drops=True)
        ev_anchor_nodes = {f"evidence:{e.evidence_id}" for e in bounded_evidence_items}
        connected_tuples.sort(
            key=lambda t: (
                0 if (t[3].source_node_id in ev_anchor_nodes or t[3].target_node_id in ev_anchor_nodes) else 1,
                t[0],
                -t[1],
                t[3].source_node_id,
                t[3].relation_type,
                t[3].target_node_id,
            )
        )

        bounded_graph_context: List[ContextGraphPathItem] = []
        for idx, (_, _, _, g_item) in enumerate(connected_tuples):
            if idx >= active_budget.max_graph_context_items:
                excluded_graph_items.append({
                    "source_node_id": g_item.source_node_id,
                    "relation_type": g_item.relation_type,
                    "target_node_id": g_item.target_node_id,
                    "reason_code": "MAX_GRAPH_CONTEXT_ITEMS_CAP",
                })
                continue
            cand_list = bounded_graph_context + [g_item]
            cand_dicts = [
                {
                    "confidence_tier": it.confidence_tier,
                    "hop": it.hop,
                    "relation_type": it.relation_type,
                    "source_node_id": it.source_node_id,
                    "target_node_id": it.target_node_id,
                }
                for it in cand_list
            ]
            if len(json.dumps(cand_dicts, indent=2, sort_keys=True)) > active_budget.max_graph_context_chars:
                excluded_graph_items.append({
                    "source_node_id": g_item.source_node_id,
                    "relation_type": g_item.relation_type,
                    "target_node_id": g_item.target_node_id,
                    "reason_code": "MAX_GRAPH_CONTEXT_CHARS_CAP",
                })
                continue
            bounded_graph_context.append(g_item)

        # 6. Bundle summary (volatile generated_at omitted to preserve canonical prompt/hash determinism)
        bundle_summary = {
            "bundle_id": bundle.bundle_id,
            "supporting_evidence_count": len(bounded_evidence_items),
            "candidate_origins": bundle.get_candidate_origins() if hasattr(bundle, "get_candidate_origins") else {},
        }

        # 7. Generation constraints
        generation_constraints = [
            "Cite ONLY evidence IDs that exist in 'evidence_items'.",
            "Assert log sources supported by 'detection_context' or declared ticket context.",
            "Do NOT invent new MITRE ATT&CK technique IDs not present in 'grounded_attacks' or 'detection_context'.",
            "Do NOT treat 'source_context' observables (e.g. reporting URLs or blog domains) as malicious detection criteria.",
            "Every selection condition must cite at least one valid evidence_id.",
            "Filters are optional; if no evidence supports an exclusion filter, return an empty filters list.",
            "Output must strictly adhere to the LLMDetectionSpecificationDraft JSON schema.",
        ]

        # 8. Truncation Diagnostics (exact legacy schema footprint inside model_dump_json)
        truncation_diagnostics = {
            "ticket_title_truncated": title_truncated,
            "ticket_description_truncated": desc_truncated,
            "security_indicators_truncated_count": max(0, total_sec_inds - len(bounded_sec_inds)),
            "source_context_truncated_count": max(0, total_src_ctx - len(bounded_src_ctx)),
            "attack_references_truncated_count": max(0, total_atk_refs - len(bounded_atk_refs)),
            "total_observables_truncated_count": total_obs_truncated_count,
            "grounded_attacks_truncated_count": max(0, total_grounded_atks - active_budget.max_grounded_attacks),
            "grounded_entities_truncated_count": max(0, total_grounded_ents - active_budget.max_grounded_entities),
            "evidence_items_truncated_count": max(0, total_evidence - active_budget.max_evidence_items),
            "evidence_raw_chars_truncated_count": raw_chars_trunc_count,
            "evidence_context_chars_truncated_count": ctx_chars_trunc_count,
            "final_context_chars_truncated": False,
            "final_context_chars": 0,
        }

        # 9. Context provenance
        context_provenance = {
            "assembled_at": datetime.now(timezone.utc).isoformat(),
            "assembler_version": "1.2",
            "ticket_id": ticket.ticket_id,
            "evidence_bundle_id": bundle.bundle_id,
            "total_context_evidence_items": len(bounded_evidence_items),
            "anti_leakage_audit_passed": True,
            "context_truncation_diagnostics": truncation_diagnostics,
        }

        context = DetectionGenerationContext(
            ticket=ticket_summary,
            grounded_attacks=bounded_grounded_atks,
            grounded_entities=bounded_grounded_ents,
            evidence_bundle_summary=bundle_summary,
            evidence_items=bounded_evidence_items,
            detection_context=det_ctx,
            generation_constraints=generation_constraints,
            context_provenance=context_provenance,
            context_truncation_diagnostics=truncation_diagnostics,
        )
        context.graph_context = bounded_graph_context
        context.excluded_evidence_items = excluded_evidence_items
        context.excluded_graph_items = excluded_graph_items
        context.context_budget = active_budget.model_dump()

        # 10. True Final Serialized Character Budget Enforcement & Fail-Closed Invariant (B0-F07)
        was_char_pruned = False

        def _current_max_serialized_len() -> int:
            proj_s = cls.sanitize_prompt_projection_json(context)
            return max(len(context.model_dump_json()), len(proj_s))

        def _run_pruning_pass():
            nonlocal was_char_pruned
            # 0. remove lowest-priority graph context edges first
            while _current_max_serialized_len() > active_budget.max_context_chars and len(context.graph_context) > 0:
                popped_g = context.graph_context.pop()
                excluded_graph_items.append({
                    "source_node_id": popped_g.source_node_id,
                    "relation_type": popped_g.relation_type,
                    "target_node_id": popped_g.target_node_id,
                    "reason_code": "CHAR_BUDGET_PRUNED",
                })
                was_char_pruned = True
            # 1. remove lowest-priority evidence items
            while _current_max_serialized_len() > active_budget.max_context_chars and len(context.evidence_items) > 0:
                popped_ev = context.evidence_items.pop()
                excluded_evidence_items.append({
                    "evidence_id": popped_ev.evidence_id,
                    "candidate_origin": popped_ev.candidate_origin,
                    "reason_code": "CHAR_BUDGET_PRUNED",
                })
                was_char_pruned = True
            # Prune any graph_context edges that became disconnected after evidence pruning
            if context.graph_context:
                rem_anchors = _active_anchor_nodes(
                    context.evidence_items, context.grounded_attacks, context.grounded_entities
                )
                reachable_after: Set[str] = set(rem_anchors)
                changed = True
                while changed:
                    changed = False
                    for g_it in context.graph_context:
                        if g_it.source_node_id in reachable_after and g_it.target_node_id not in reachable_after:
                            reachable_after.add(g_it.target_node_id)
                            changed = True
                        elif g_it.target_node_id in reachable_after and g_it.source_node_id not in reachable_after:
                            reachable_after.add(g_it.source_node_id)
                            changed = True
                kept_g: List[ContextGraphPathItem] = []
                for g_it in context.graph_context:
                    if g_it.source_node_id in reachable_after or g_it.target_node_id in reachable_after:
                        kept_g.append(g_it)
                    else:
                        excluded_graph_items.append({
                            "source_node_id": g_it.source_node_id,
                            "relation_type": g_it.relation_type,
                            "target_node_id": g_it.target_node_id,
                            "reason_code": "DISCONNECTED_GRAPH_EDGE",
                        })
                        was_char_pruned = True
                context.graph_context = kept_g
            # 2. remove grounded entities
            while _current_max_serialized_len() > active_budget.max_context_chars and len(context.grounded_entities) > 0:
                context.grounded_entities.pop()
                was_char_pruned = True
            # 3. remove source_context
            while _current_max_serialized_len() > active_budget.max_context_chars and len(context.ticket.source_context) > 0:
                context.ticket.source_context.pop()
                was_char_pruned = True
            # 4. remove attack references
            while _current_max_serialized_len() > active_budget.max_context_chars and len(context.ticket.attack_references) > 0:
                context.ticket.attack_references.pop()
                was_char_pruned = True
            # 5. remove security indicators
            while _current_max_serialized_len() > active_budget.max_context_chars and len(context.ticket.security_indicators) > 0:
                context.ticket.security_indicators.pop()
                was_char_pruned = True
            # 6. remove grounded attacks
            while _current_max_serialized_len() > active_budget.max_context_chars and len(context.grounded_attacks) > 0:
                context.grounded_attacks.pop()
                was_char_pruned = True
            # 7. remove generation constraints
            while _current_max_serialized_len() > active_budget.max_context_chars and len(context.generation_constraints) > 0:
                context.generation_constraints.pop()
                was_char_pruned = True
            # 8. shrink ticket description
            while _current_max_serialized_len() > active_budget.max_context_chars and len(context.ticket.description) > 0:
                context.ticket.description = context.ticket.description[: len(context.ticket.description) // 2]
                was_char_pruned = True

        def _update_diagnostics_and_provenance():
            # Update evidence counts in bundle summary & provenance
            context.evidence_bundle_summary["supporting_evidence_count"] = len(context.evidence_items)
            context.context_provenance["total_context_evidence_items"] = len(context.evidence_items)

            recomputed_retained_obs = (
                len(context.ticket.security_indicators)
                + len(context.ticket.source_context)
                + len(context.ticket.attack_references)
            )
            proj_str = cls.sanitize_prompt_projection_json(context)
            proj_bytes = len(proj_str.encode("utf-8"))

            # Recompute all diagnostics from actual retained objects
            recomputed_diag = {
                "ticket_title_truncated": title_truncated,
                "ticket_description_truncated": len(context.ticket.description) < orig_desc_chars,
                "security_indicators_truncated_count": max(0, total_sec_inds - len(context.ticket.security_indicators)),
                "source_context_truncated_count": max(0, total_src_ctx - len(context.ticket.source_context)),
                "attack_references_truncated_count": max(0, total_atk_refs - len(context.ticket.attack_references)),
                "total_observables_truncated_count": max(0, total_raw_observables - recomputed_retained_obs),
                "grounded_attacks_truncated_count": max(0, total_grounded_atks - len(context.grounded_attacks)),
                "grounded_entities_truncated_count": max(0, total_grounded_ents - len(context.grounded_entities)),
                "evidence_items_truncated_count": max(0, total_evidence - len(context.evidence_items)),
                "evidence_raw_chars_truncated_count": sum(1 for item in context.evidence_items if item.evidence_id in raw_truncated_eids),
                "evidence_context_chars_truncated_count": sum(1 for item in context.evidence_items if item.evidence_id in ctx_truncated_eids),
                "final_context_chars_truncated": was_char_pruned,
                "final_context_chars": 0,
            }
            context.prompt_projection_metrics = {
                "total_context_graph_items": len(context.graph_context),
                "graph_context_truncated_count": max(0, total_graph_items - len(context.graph_context)),
                "prompt_projection_chars": len(proj_str),
                "prompt_projection_utf8_bytes": proj_bytes,
                "estimated_tokens_char_div_4": max(1, (proj_bytes + 3) // 4),
            }
            context.excluded_evidence_items = list(excluded_evidence_items)
            context.excluded_graph_items = list(excluded_graph_items)

            for _ in range(5):
                cur_len = len(context.model_dump_json())
                recomputed_diag["final_context_chars"] = cur_len
                context.context_truncation_diagnostics = dict(recomputed_diag)
                context.context_provenance["context_truncation_diagnostics"] = dict(recomputed_diag)

        # Pruning and diagnostic convergence loop
        for _ in range(3):
            if _current_max_serialized_len() > active_budget.max_context_chars:
                _run_pruning_pass()
            _update_diagnostics_and_provenance()
            if _current_max_serialized_len() <= active_budget.max_context_chars:
                break

        # Enforce absolute final serialized-size invariant (fail closed if schema-impossible)
        final_len = _current_max_serialized_len()
        if final_len > active_budget.max_context_chars:
            raise ValueError(
                f"Unable to satisfy max_context_chars={active_budget.max_context_chars}; "
                f"minimum valid serialized DetectionGenerationContext requires {final_len} characters."
            )

        return context

    @classmethod
    def build_prompt_projection(cls, context: DetectionGenerationContext) -> Dict[str, Any]:
        """Project ONLY prompt-facing fields cleanly separated from research telemetry (B0-F04).

        Excludes operational arm labels, candidate_origin, scores, timestamps, run IDs,
        lineage counters, and truncation/exclusion diagnostics.
        """
        prompt_ev_items: List[Dict[str, Any]] = []
        for ev in context.evidence_items:
            prompt_ev_items.append({
                "correlation_group_id": ev.correlation_group_id,
                "evidence_id": ev.evidence_id,
                "evidence_role": ev.evidence_role,
                "evidence_type": ev.evidence_type,
                "multi_representation_possible": ev.multi_representation_possible,
                "normalized_value": ev.normalized_value,
                "raw_value": ev.raw_value,
                "context": ev.context,
                "representation_count": ev.representation_count,
                "source": ev.source,
                "source_family": ev.source_family,
            })

        prompt_graph_items: List[Dict[str, Any]] = []
        for g in getattr(context, "graph_context", []) or []:
            prompt_graph_items.append({
                "confidence_tier": g.confidence_tier,
                "hop": g.hop,
                "relation_type": g.relation_type,
                "source_node_id": g.source_node_id,
                "target_node_id": g.target_node_id,
            })

        det_ctx = dict(context.detection_context or {})
        for k in list(det_ctx.keys()):
            if k in FORBIDDEN_EVALUATION_KEYS:
                det_ctx.pop(k, None)

        return {
            "detection_context": det_ctx,
            "evidence_items": prompt_ev_items,
            "generation_constraints": list(context.generation_constraints or []),
            "graph_context": prompt_graph_items,
            "grounded_attacks": list(context.grounded_attacks or []),
            "grounded_entities": list(context.grounded_entities or []),
            "ticket": context.ticket.model_dump(),
        }

    @classmethod
    def sanitize_prompt_projection_json(cls, context: DetectionGenerationContext) -> str:
        """Serialize prompt-facing projection deterministically with delimiter escaping."""
        proj = cls.build_prompt_projection(context)
        context_json = json.dumps(proj, indent=2, sort_keys=True, ensure_ascii=False)
        safe_context_json = re.sub(
            r"</\s*untrusted_security_data\s*>",
            "&lt;/UNTRUSTED_SECURITY_DATA&gt;",
            context_json,
            flags=re.IGNORECASE,
        )
        safe_context_json = re.sub(
            r"<\s*untrusted_security_data\s*>",
            "&lt;UNTRUSTED_SECURITY_DATA&gt;",
            safe_context_json,
            flags=re.IGNORECASE,
        )
        return safe_context_json

