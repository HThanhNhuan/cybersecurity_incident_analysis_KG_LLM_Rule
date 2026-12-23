"""Context Assembler for Bounded Grounded Detection Engineering (Phase LLM-1)."""

from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from backend.fusion.fusion_models import EvidenceBundle, FusedEvidenceItem
from backend.tickets.enrichment.enrichment_models import EnrichedSecurityTicket
from backend.tickets.ticket_models import ObservableRole
from backend.detection_spec.context_models import (
    ContextAttackReference,
    ContextEvidenceItem,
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
        raw_chars_trunc_count = 0
        ctx_chars_trunc_count = 0
        raw_truncated_eids = set()
        ctx_truncated_eids = set()

        for ev in bundle.supporting_evidence:
            if ev.evidence_role and "benchmark_ground_truth" in ev.evidence_role.lower():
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

        # 8. Truncation Diagnostics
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
            "assembler_version": "1.1",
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

        # 10. True Final Serialized Character Budget Enforcement & Fail-Closed Invariant
        was_char_pruned = False

        def _run_pruning_pass():
            nonlocal was_char_pruned
            # 1. remove lowest-priority evidence items
            while len(context.model_dump_json()) > active_budget.max_context_chars and len(context.evidence_items) > 0:
                context.evidence_items.pop()
                was_char_pruned = True
            # 2. remove grounded entities
            while len(context.model_dump_json()) > active_budget.max_context_chars and len(context.grounded_entities) > 0:
                context.grounded_entities.pop()
                was_char_pruned = True
            # 3. remove source_context
            while len(context.model_dump_json()) > active_budget.max_context_chars and len(context.ticket.source_context) > 0:
                context.ticket.source_context.pop()
                was_char_pruned = True
            # 4. remove attack references
            while len(context.model_dump_json()) > active_budget.max_context_chars and len(context.ticket.attack_references) > 0:
                context.ticket.attack_references.pop()
                was_char_pruned = True
            # 5. remove security indicators
            while len(context.model_dump_json()) > active_budget.max_context_chars and len(context.ticket.security_indicators) > 0:
                context.ticket.security_indicators.pop()
                was_char_pruned = True
            # 6. remove grounded attacks
            while len(context.model_dump_json()) > active_budget.max_context_chars and len(context.grounded_attacks) > 0:
                context.grounded_attacks.pop()
                was_char_pruned = True
            # 7. remove generation constraints
            while len(context.model_dump_json()) > active_budget.max_context_chars and len(context.generation_constraints) > 0:
                context.generation_constraints.pop()
                was_char_pruned = True
            # 8. shrink ticket description
            while len(context.model_dump_json()) > active_budget.max_context_chars and len(context.ticket.description) > 0:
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

            for _ in range(5):
                cur_len = len(context.model_dump_json())
                recomputed_diag["final_context_chars"] = cur_len
                context.context_truncation_diagnostics = dict(recomputed_diag)
                context.context_provenance["context_truncation_diagnostics"] = dict(recomputed_diag)

        # Pruning and diagnostic convergence loop
        for _ in range(3):
            if len(context.model_dump_json()) > active_budget.max_context_chars:
                _run_pruning_pass()
            _update_diagnostics_and_provenance()
            if len(context.model_dump_json()) <= active_budget.max_context_chars:
                break

        # Enforce absolute final serialized-size invariant (fail closed if schema-impossible)
        final_serialized = context.model_dump_json()
        final_len = len(final_serialized)
        if final_len > active_budget.max_context_chars:
            raise ValueError(
                f"Unable to satisfy max_context_chars={active_budget.max_context_chars}; "
                f"minimum valid serialized DetectionGenerationContext requires {final_len} characters."
            )

        return context

