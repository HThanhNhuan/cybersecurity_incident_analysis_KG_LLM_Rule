"""AW09-WP02A.5-A5.5 — Integrated Offline Pipeline Orchestrator (C1–C5).

Connects existing validated components without external LLM dispatches or
credential accesses:
- C1/C2: EvidenceBundle + DetectionContextAssembler -> DetectionGenerationContext
- C3: DetectionPromptBuilder -> offline prompt serialization & leakage audit
- C4: IntegrationPreflightServiceC0 + DetectionSpecValidator
- C5: DeterministicSigmaCompiler + SigmaSchemaValidatorAdapter + PySigmaAdapter
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.detection_spec.context_assembler import DetectionContextAssembler
from backend.detection_spec.context_models import DetectionContextBudget, DetectionGenerationContext
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.integration_preflight_c0 import (
    INTEGRATION_CONTRACT_VERSION,
    IntegrationPreflightServiceC0,
    build_context_integration_payload,
)
from backend.detection_spec.prompt_builder import (
    DEFAULT_PROMPT_VERSION,
    DetectionPromptBuilder,
    FORBIDDEN_REPAIR_LEAKAGE_KEYS,
    resolve_prompt_version,
)
from backend.detection_spec.typed_predicate_grounding import ATTACK_ID_RE, PredicateValidationStatus
from backend.fusion.fusion_models import (
    CandidateOrigin,
    DetectionContext,
    EvidenceBundle,
    FusedEvidenceItem,
    GraphContextItem,
    GraphContextOrigin,
    ProvenanceSummary,
    TicketSummary,
)
from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.rule_validation.schema_validator_adapter import SigmaSchemaValidatorAdapter
from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService

INTEGRATED_PIPELINE_VERSION = "a55_integrated_v1"
FIXED_BUNDLE_TIMESTAMP = "2026-01-01T00:00:00Z"


def _sha256_json(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _estimate_tokens(text: str) -> Tuple[int, str]:
    try:
        import tiktoken  # type: ignore

        enc = tiktoken.get_encoding("cl100k_base")
        return len(enc.encode(text)), "tiktoken:cl100k_base"
    except Exception:
        return max(1, (len(text) + 3) // 4) if text else 0, "heuristic:chars_div_4"


def _audit_text_for_leakage(text: str) -> List[str]:
    lowered = (text or "").lower()
    return sorted(k for k in FORBIDDEN_REPAIR_LEAKAGE_KEYS if k.lower() in lowered)


class IntegratedOfflinePipelineA55:
    """Bounded, deterministic offline integration orchestrator for C1–C5."""

    pipeline_version: str = INTEGRATED_PIPELINE_VERSION

    def __init__(
        self,
        *,
        c0_service: Optional[IntegrationPreflightServiceC0] = None,
        enrichment_service: Optional[TicketEnrichmentService] = None,
        compiler: Optional[DeterministicSigmaCompiler] = None,
        schema_validator: Optional[SigmaSchemaValidatorAdapter] = None,
        pysigma_adapter: Optional[PySigmaAdapter] = None,
    ) -> None:
        self.c0 = c0_service or IntegrationPreflightServiceC0()
        self.enrichment_service = enrichment_service or TicketEnrichmentService()
        self.compiler = compiler or DeterministicSigmaCompiler()
        self.schema_validator = schema_validator or SigmaSchemaValidatorAdapter()
        self.pysigma_adapter = pysigma_adapter or PySigmaAdapter()

    def build_evidence_bundle(
        self,
        ticket: Any,
        grounding_result: Dict[str, Any],
        fusion_result: Dict[str, Any],
        *,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
        enable_graph_arm: bool = False,
    ) -> EvidenceBundle:
        """C2: Construct a real provenance-preserving EvidenceBundle from A5.3-R2 + A5.5-C0 outputs."""
        bundle_data = grounding_result["pre_generation_grounding_bundle"]
        admitted = list(bundle_data.get("admitted_canonical_records") or [])
        tid = str(bundle_data.get("ticket_id") or grounding_result.get("ticket_id") or getattr(ticket, "ticket_id", ""))
        title = str(getattr(ticket, "title", "") or "")
        desc = str(getattr(ticket, "description", "") or getattr(ticket, "raw_text", "") or "")

        fused_items: List[FusedEvidenceItem] = []
        src_counts: Dict[str, int] = {}
        role_counts: Dict[str, int] = {}
        all_sources: List[str] = []
        all_rec_ids: List[str] = []

        for idx, rec in enumerate(admitted, start=1):
            ev_id = str(rec["evidence_id"])
            src = str(rec.get("source") or "unknown")
            role = str(rec.get("evidence_role") or "reference_knowledge").lower()
            # Normalize 'derived_evidence' -> 'derived' canonical role
            if role == "derived_evidence":
                role = "derived"
            etype = str(rec.get("evidence_type") or "reference")
            if etype.startswith("EvidenceType."):
                etype = etype.split(".", 1)[1].lower()
            origin_raw = str(rec.get("origin") or "FLAT_ONLY")
            if not enable_graph_arm:
                cand_origin = CandidateOrigin.FLAT
            elif origin_raw == "KG_ONLY":
                cand_origin = CandidateOrigin.GRAPH_DISCOVERED
            elif origin_raw == "DUAL_ORIGIN" and rec.get("verified_graph_support"):
                cand_origin = CandidateOrigin.DUAL
            else:
                cand_origin = CandidateOrigin.FLAT

            vpath = rec.get("verified_path") if (enable_graph_arm and rec.get("verified_graph_support")) else None
            text = str(rec.get("canonical_text") or rec.get("raw_value") or "")
            fused_items.append(
                FusedEvidenceItem(
                    evidence_id=ev_id,
                    source=src,
                    source_record_id=rec.get("source_record_id"),
                    evidence_type=etype,
                    evidence_role=role,
                    raw_value=text,
                    normalized_value=text,
                    context=str(rec.get("context") or ""),
                    retrieval_rank=rec.get("original_flat_rank") or idx,
                    retrieval_method="hybrid_rrf",
                    retrieval_score=float(rec.get("common_relevance") or 0.0),
                    graph_relevance_score=float(rec.get("relational_support") or 0.0),
                    graph_hops=int(vpath.get("hop_count")) if isinstance(vpath, dict) and vpath.get("hop_count") else None,
                    graph_path=list(vpath.get("edge_ids") or []) if isinstance(vpath, dict) else [],
                    graph_relations=list(vpath.get("relation_types") or []) if isinstance(vpath, dict) else [],
                    source_reliability_score=float(rec.get("source_quality") or 1.0),
                    ticket_match_score=float(rec.get("common_relevance") or 0.0),
                    final_fusion_score=float(rec.get("utility") or 0.0),
                    candidate_origin=cand_origin,
                    provenance={"source": src, "source_record_id": rec.get("source_record_id"), "epistemic_status": rec.get("epistemic_status")},
                )
            )
            src_counts[src] = src_counts.get(src, 0) + 1
            role_counts[role] = role_counts.get(role, 0) + 1
            if src not in all_sources:
                all_sources.append(src)
            if rec.get("source_record_id") and str(rec["source_record_id"]) not in all_rec_ids:
                all_rec_ids.append(str(rec["source_record_id"]))

        # A1.3: Map verified KG relational paths into GraphContextItem using ACTUAL edge metadata (never fabricate!)
        graph_items: List[GraphContextItem] = []
        rel_counts: Dict[str, int] = {}
        scopes_used: List[str] = []
        tiers_used: List[str] = []
        if enable_graph_arm and runtime_graph is not None:
            seen_edges: set = set()
            for kc in bundle_data.get("kg_contributions") or []:
                ev_id = str(kc["evidence_id"])
                rec = next((r for r in admitted if r["evidence_id"] == ev_id), None)
                vpath = (rec or {}).get("verified_path") or {}
                edge_ids = list(vpath.get("edge_ids") or kc.get("actual_path") or [])
                dirs = list(vpath.get("traversal_directions") or [])
                for hop_idx, eid in enumerate(edge_ids, start=1):
                    edge = runtime_graph.edges.get(eid)
                    if edge is None or not edge.provenance or not edge.provenance.source_record_id or not edge.provenance.source_record_hash:
                        continue
                    src_id = edge.source_id
                    tgt_id = edge.target_id
                    rel_type = edge.relation_type.value
                    key = (eid, src_id, rel_type, tgt_id, hop_idx)
                    if key in seen_edges:
                        continue
                    seen_edges.add(key)
                    actual_scope = str(getattr(edge.graph_scope, "value", edge.graph_scope)).upper()
                    actual_tier = str(getattr(edge.confidence_tier, "value", edge.confidence_tier)).upper()
                    actual_conf = float(edge.confidence)
                    src_node = runtime_graph.get_node(src_id)
                    tgt_node = runtime_graph.get_node(tgt_id)
                    src_label = f"{src_id} ({getattr(src_node, 'label', None) or getattr(src_node, 'name', '')})" if src_node else src_id
                    tgt_label = f"{tgt_id} ({getattr(tgt_node, 'label', None) or getattr(tgt_node, 'name', '')})" if tgt_node else tgt_id
                    t_dir = dirs[hop_idx - 1] if hop_idx - 1 < len(dirs) else None
                    graph_items.append(
                        GraphContextItem(
                            source_node_id=src_id,
                            relation_type=rel_type,
                            target_node_id=tgt_id,
                            hop=hop_idx,
                            graph_scope=actual_scope,
                            confidence_tier=actual_tier,
                            confidence=actual_conf,
                            provenance={
                                "edge_id": eid,
                                "evidence_id": ev_id,
                                "traversal_direction": t_dir,
                                "source_label": src_label,
                                "target_label": tgt_label,
                                "source_record_id": edge.provenance.source_record_id,
                                "source_record_hash": edge.provenance.source_record_hash,
                            },
                            context_origin=GraphContextOrigin.METHOD_D_TRAVERSAL,
                        )
                    )
                    rel_counts[rel_type] = rel_counts.get(rel_type, 0) + 1
                    if actual_scope not in scopes_used:
                        scopes_used.append(actual_scope)
                    if actual_tier not in tiers_used:
                        tiers_used.append(actual_tier)

        # Extract grounded ATT&CK IDs, logsources, fields from typed_support_records
        atk_ids: List[str] = []
        req_ls: List[str] = []
        req_fields: List[str] = []
        for sr in grounding_result.get("typed_support_records") or []:
            ct = sr.get("component_type")
            val = str(sr.get("canonical_value") or "").strip()
            st = sr.get("grounding_status")
            if ct == "ATTACK_TECHNIQUE" and ATTACK_ID_RE.match(val) and val.upper() not in atk_ids:
                atk_ids.append(val.upper())
            elif ct == "LOGSOURCE" and st in (PredicateValidationStatus.SUPPORTED.value, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value) and val not in req_ls:
                req_ls.append(val)
        for ck in grounding_result.get("canonical_support_keys") or []:
            if isinstance(ck, (list, tuple)) and len(ck) >= 3 and ck[0] == "DETECTION_FIELD" and ck[2] in (PredicateValidationStatus.SUPPORTED.value, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value):
                fld_name = str(ck[1]).split(":", 1)[1] if ":" in str(ck[1]) else str(ck[1])
                if fld_name not in req_fields:
                    req_fields.append(fld_name)
        for pv in grounding_result.get("predicate_validations") or []:
            for ap in pv.get("atomic_predicates") or []:
                if ap.get("status") in (PredicateValidationStatus.SUPPORTED.value, PredicateValidationStatus.REFERENCE_GUIDANCE_ONLY.value):
                    fld_name = str(ap.get("field") or "").strip()
                    if fld_name and fld_name not in req_fields:
                        req_fields.append(fld_name)

        det_ctx = DetectionContext(
            attack_techniques=atk_ids,
            required_log_sources=req_ls,
            required_fields=req_fields,
            supporting_evidence_ids=[r["evidence_id"] for r in admitted],
        )
        prov_sum = ProvenanceSummary(
            evidence_sources=all_sources,
            source_record_ids=all_rec_ids,
            evidence_count_by_source=src_counts,
            evidence_count_by_role=role_counts,
            graph_relation_count=rel_counts,
            graph_scopes_used=scopes_used,
            confidence_tiers_used=tiers_used,
            benchmark_ground_truth_present=False,
        )
        bundle_id = _sha256_json({"ticket_id": tid, "ev_ids": [r["evidence_id"] for r in admitted], "arm": enable_graph_arm})[:32]
        return EvidenceBundle(
            bundle_id=bundle_id,
            ticket_id=tid,
            generated_at=FIXED_BUNDLE_TIMESTAMP,
            ticket_summary=TicketSummary(ticket_id=tid, title=title, description=desc, source="offline_a55"),
            attack_techniques=atk_ids,
            supporting_evidence=fused_items,
            graph_context=graph_items,
            detection_context=det_ctx,
            provenance_summary=prov_sum,
            fusion_metadata={"contract_version": INTEGRATION_CONTRACT_VERSION, "enable_graph_arm": enable_graph_arm},
        )

    def assemble_real_context(
        self,
        ticket: Any,
        grounding_result: Dict[str, Any],
        fusion_result: Dict[str, Any],
        *,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
        enable_graph_arm: bool = False,
        budget: Optional[DetectionContextBudget] = None,
    ) -> Dict[str, Any]:
        """C2: Assemble real DetectionGenerationContext via DetectionContextAssembler.assemble."""
        t0 = time.perf_counter()
        if ticket.__class__.__name__ == "EnrichedSecurityTicket":
            enriched = ticket
        elif ticket.__class__.__name__ == "NormalizedSecurityTicket":
            enriched = self.enrichment_service.enrich(ticket)
        else:
            from backend.tickets.ticket_models import IngestionProvenance, NormalizedSecurityTicket, TicketQualityReport
            t_id = str(getattr(ticket, "ticket_id", "") if not isinstance(ticket, dict) else ticket.get("ticket_id", ""))
            t_title = str((getattr(ticket, "title", "") if not isinstance(ticket, dict) else ticket.get("title", "")) or "")
            t_desc = str((getattr(ticket, "description", "") if not isinstance(ticket, dict) else ticket.get("description", "")) or (getattr(ticket, "raw_text", "") if not isinstance(ticket, dict) else ticket.get("raw_text", "")) or "")
            norm_t = NormalizedSecurityTicket(
                ticket_id=t_id,
                title=t_title,
                description=t_desc,
                source=str((getattr(ticket, "source", None) if not isinstance(ticket, dict) else ticket.get("source")) or "offline_a55"),
                quality=TicketQualityReport(
                    status="PASS",
                    quality_score=1.0,
                    completeness_score=1.0,
                    observable_validity_score=1.0,
                    content_signal_score=1.0,
                    provenance_completeness=1.0,
                    quality_gate_passed=True,
                ),
                ingestion_provenance=IngestionProvenance(
                    ingestion_channel="offline_a55",
                    ingestion_source="offline_a55",
                    source_record_id=t_id,
                    raw_content_hash=hashlib.sha256(f"{t_title}\n{t_desc}".encode("utf-8")).hexdigest(),
                ),
            )
            enriched = self.enrichment_service.enrich(norm_t)
        eb = self.build_evidence_bundle(enriched, grounding_result, fusion_result, runtime_graph=runtime_graph, enable_graph_arm=enable_graph_arm)
        active_budget = budget or DetectionContextBudget()
        ctx = DetectionContextAssembler.assemble(enriched, eb, budget=active_budget)

        # Attach structured C2 epistemic payload (resolving derived vs derived_evidence role)
        c0_payload = build_context_integration_payload(grounding_result)
        admitted_ids = {r["evidence_id"] for r in (grounding_result["pre_generation_grounding_bundle"].get("admitted_canonical_records") or [])}
        included_ids = {item.evidence_id for item in ctx.evidence_items}
        excluded_map = {e.get("evidence_id"): e.get("reason") for e in ctx.excluded_evidence_items if e.get("evidence_id")}
        blocked_map = {b.get("evidence_id"): b.get("reason") for b in (grounding_result.get("preflight") or {}).get("blocked_records") or []}

        item_lifecycle: List[Dict[str, Any]] = []
        for rec in fusion_result.get("selected_records") or []:
            ev_id = str(rec.get("evidence_id") or "")
            admitted = ev_id in admitted_ids
            in_ctx = ev_id in included_ids
            excl_reason = blocked_map.get(ev_id) or excluded_map.get(ev_id)
            item_lifecycle.append({
                "evidence_id": ev_id,
                "selected_upstream": True,
                "admitted_by_preflight": admitted,
                "included_in_context": in_ctx,
                "excluded_or_truncated": not in_ctx,
                "exclusion_reason": excl_reason,
                "context_slot": "evidence_items" if in_ctx else None,
            })

        projection = DetectionContextAssembler.build_prompt_projection(ctx)
        ctx_sha = _sha256_json(projection)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return {
            "pipeline_version": self.pipeline_version,
            "ticket_id": enriched.ticket_id,
            "enable_graph_arm": enable_graph_arm,
            "evidence_bundle": eb,
            "context": ctx,
            "prompt_projection": projection,
            "context_sha256": ctx_sha,
            "epistemic_breakdown": c0_payload,
            "item_lifecycle": item_lifecycle,
            "included_evidence_ids": [i.evidence_id for i in ctx.evidence_items],
            "included_graph_paths": [g.model_dump() for g in ctx.graph_context],
            "context_assembly_latency_ms": latency_ms,
        }

    def serialize_prompt_offline(
        self,
        context_result: Dict[str, Any],
        *,
        prompt_version: Optional[str] = None,
    ) -> Dict[str, Any]:
        """C3: Invoke real DetectionPromptBuilder.build_prompt offline with dispatched_to_llm=False."""
        t0 = time.perf_counter()
        ctx: DetectionGenerationContext = context_result["context"]
        resolved_ver = resolve_prompt_version(prompt_version or DEFAULT_PROMPT_VERSION)
        sys_prompt, user_prompt = DetectionPromptBuilder.build_prompt(ctx, prompt_version=resolved_ver)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        full_text = f"{sys_prompt}\n{user_prompt}"
        tok_count, tok_id = _estimate_tokens(full_text)
        leak_sys = _audit_text_for_leakage(sys_prompt)
        leak_usr = _audit_text_for_leakage(user_prompt)

        prompt_sha = hashlib.sha256(full_text.encode("utf-8")).hexdigest()

        # A1.4: Exact structured prompt inclusion measurement from sanitized prompt projection
        safe_proj_json = DetectionContextAssembler.sanitize_prompt_projection_json(ctx)
        proj_dict = json.loads(safe_proj_json)
        proj_ev_by_id = {str(item.get("evidence_id")): item for item in (proj_dict.get("evidence_items") or []) if item.get("evidence_id")}
        included_ev_ids: List[str] = []
        evidence_inclusion_details: List[Dict[str, Any]] = []
        eb_raw_by_id = {
            e.evidence_id: str(e.raw_value or "")
            for e in context_result["evidence_bundle"].supporting_evidence
        }
        for item in ctx.evidence_items:
            eid = item.evidence_id
            p_item = proj_ev_by_id.get(eid)
            in_prompt = bool(p_item is not None and eid in user_prompt)
            if in_prompt:
                included_ev_ids.append(eid)
            full_raw = eb_raw_by_id.get(eid, str(item.raw_value or ""))
            ser_raw = str((p_item or {}).get("raw_value") or "")
            evidence_inclusion_details.append({
                "evidence_id": eid,
                "evidence_id_in_prompt": in_prompt,
                "evidence_content_included": in_prompt and bool(ser_raw) and (ser_raw in user_prompt),
                "full_content_included": in_prompt and bool(ser_raw) and (ser_raw == full_raw) and (ser_raw in user_prompt),
                "partial_content_included": bool(p_item is not None and 0 < len(ser_raw) < len(full_raw)),
                "included_in_prompt": in_prompt,
                "content_truncated": bool(p_item is not None and len(ser_raw) < len(full_raw)),
            })

        proj_graph_tuples = {
            (str(g.get("source_node_id") or ""), str(g.get("relation_type") or ""), str(g.get("target_node_id") or ""), int(g.get("hop") or 1))
            for g in (proj_dict.get("graph_context") or [])
        }
        graph_paths_in_prompt: List[Dict[str, Any]] = []
        for g in ctx.graph_context:
            gtup = (g.source_node_id, g.relation_type, g.target_node_id, g.hop)
            if gtup in proj_graph_tuples and g.source_node_id in user_prompt and g.target_node_id in user_prompt and g.relation_type in user_prompt:
                g_d = g.model_dump()
                g_d["edge_id_serialized_in_prompt"] = False  # ContextGraphPathItem omits edge_id/provenance from prompt JSON
                graph_paths_in_prompt.append(g_d)

        return {
            "pipeline_version": self.pipeline_version,
            "ticket_id": context_result["ticket_id"],
            "enable_graph_arm": context_result["enable_graph_arm"],
            "prompt_template_version": resolved_ver,
            "context_sha256": context_result["context_sha256"],
            "prompt_sha256": prompt_sha,
            "system_prompt": sys_prompt,
            "user_prompt": user_prompt,
            "system_chars": len(sys_prompt),
            "user_chars": len(user_prompt),
            "total_chars": len(full_text),
            "total_bytes": len(full_text.encode("utf-8")),
            "token_count": tok_count,
            "tokenizer_identity": tok_id,
            "included_evidence_ids": included_ev_ids,
            "evidence_inclusion_details": evidence_inclusion_details,
            "included_graph_path_records": graph_paths_in_prompt,
            "excluded_or_truncated_items": list(ctx.excluded_evidence_items) + list(ctx.excluded_graph_items),
            "leakage_audit_findings": sorted(set(leak_sys + leak_usr)),
            "lifecycle": {
                "included_in_context": len(context_result["included_evidence_ids"]) > 0,
                "included_in_serialized_prompt": len(included_ev_ids) > 0,
                "dispatched_to_llm": False,
                "cited_in_generated_output": False,
                "verified_rule_contribution": False,
            },
            "prompt_serialization_latency_ms": latency_ms,
        }

    def verify_and_compile_controlled_proposal(
        self,
        ticket: Any,
        grounding_result: Dict[str, Any],
        context_result: Dict[str, Any],
        proposed_spec: DetectionSpecification,
    ) -> Dict[str, Any]:
        """A1.1 + C4 + C5: Gate compilation strictly on actual C0 + DetectionSpecValidator + identity binding."""
        from backend.detection_spec.integration_preflight_c0 import require_verified_integration_status

        raw_proposal_snapshot = proposed_spec.model_dump()
        ctx: DetectionGenerationContext = context_result["context"]
        expected_tid = str(context_result.get("ticket_id") or "")
        expected_bid = str(context_result["evidence_bundle"].bundle_id)
        identity_ok = (
            str(proposed_spec.ticket_id) == expected_tid
            and str(proposed_spec.evidence_bundle_id) == expected_bid
        )

        c0_ver = self.c0.verify_proposed_detection_spec(ticket, grounding_result, proposed_spec, require_incident_applicability=True)
        val_status, val_msgs, val_conf, _ = DetectionSpecValidator().validate_detailed(proposed_spec, ctx)
        actual_validator_ok = (val_status == ValidationStatus.VERIFIED)
        c0_ok = require_verified_integration_status(c0_ver)

        # A1.1: Never trust self-declared proposed_spec.validation_status; require actual validator + C0 + identity!
        gate_passed = bool(identity_ok and c0_ok and actual_validator_ok)
        compiled_dict: Optional[Dict[str, Any]] = None
        if gate_passed:
            verified_spec = proposed_spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED})
            comp_res = self.compiler.compile(verified_spec, context=ctx)
            schema_status, schema_issues = (
                self.schema_validator.validate(comp_res.rule.model_dump(by_alias=True, exclude_none=True))
                if comp_res.rule is not None
                else ("NOT_EVALUATED", [])
            )
            pysigma_res = (
                self.pysigma_adapter.analyze_yaml(comp_res.yaml_rule)
                if comp_res.yaml_rule
                else None
            )
            compiled_dict = {
                "compilation_status": str(getattr(comp_res.status, "value", comp_res.status)),
                "spec_hash": comp_res.spec_hash,
                "rule_hash": comp_res.rule_hash,
                "yaml_content": comp_res.yaml_rule,
                "issues": [i.model_dump() for i in comp_res.issues],
                "schema_validation_status": str(getattr(schema_status, "value", schema_status)),
                "schema_issues": [i.model_dump() for i in schema_issues],
                "pysigma_available": self.pysigma_adapter.is_available,
                "pysigma_parse_status": str(getattr(pysigma_res.pysigma_parse_status, "value", pysigma_res.pysigma_parse_status)) if pysigma_res else "NOT_EVALUATED",
                "replay_status": "NOT_EVALUATED",
            }

        return {
            "raw_proposal_snapshot": raw_proposal_snapshot,
            "identity_binding_ok": identity_ok,
            "gate_passed": gate_passed,
            "compiler_invoked": gate_passed,
            "c0_verification": c0_ver,
            "spec_validator": {
                "status": str(getattr(val_status, "value", val_status)),
                "messages": val_msgs,
                "validated_confidence": val_conf,
            },
            "sigma_compilation": compiled_dict,
        }
