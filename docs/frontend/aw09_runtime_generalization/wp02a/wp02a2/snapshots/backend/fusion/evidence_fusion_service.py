"""Evidence Fusion Service for Phase EF-1: Provenance-Aware Evidence Bundle Generation.

Transforms heterogeneous evidence from Security Ticket retrieval and Knowledge Graph
reasoning into a single, provenance-preserving, deduplicated, and ranked EvidenceBundle.

Key Architectural Guarantees:
1. Strict Runtime/Evaluation Isolation:
   - Never accepts EvaluationLabelStore (raises TypeError).
   - Fails closed on GraphScope.EVALUATION_ONLY edges or BENCHMARK_GROUND_TRUTH roles.
   - Strictly ignores/forbids target_evidence_ids, expected_attack_ids, expected_target_entities.
2. Evidence Deduplication:
   - Primary key: evidence_id.
   - Dual-channel items (retrieval + graph) marked as CandidateOrigin.DUAL with combined provenance.
3. Transparent Explainability:
   - Bounded [0.0, 1.0] score components with full ScoreTrace.
4. Grounded Detection Context:
   - Only derives ATT&CK techniques, tactics, and analytics with physical graph or reference grounding.
   - Zero hallucination: log sources remain empty if ungrounded.
5. Deterministic Serialization:
   - UUIDv5 bundle IDs and stable canonical JSON output.

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase EF-1)
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.fusion.bundle_serializer import BundleSerializer
from backend.fusion.fusion_config import EvidenceFusionConfig
from backend.fusion.fusion_models import (
    CandidateOrigin,
    DetectionContext,
    EvidenceBundle,
    FusedEvidenceItem,
    GraphContextItem,
    GraphContextOrigin,
    ProvenanceSummary,
    ScoreTrace,
    TicketSummary,
)
from backend.fusion.score_normalizer import ScoreNormalizer, TECHNIQUE_ID_REGEX
from backend.graph.graph_schema import (
    EdgeConfidenceTier,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
)
from backend.graph.knowledge_graph_builder import (
    EvaluationLabelStore,
    RuntimeKnowledgeGraph,
)
from backend.models.retrieval_result import RetrievalResult


class EvidenceFusionService:
    """Core orchestration service for EvidenceBundle synthesis."""

    def __init__(
        self,
        config: Optional[EvidenceFusionConfig] = None,
        normalizer: Optional[ScoreNormalizer] = None,
    ) -> None:
        """Initialize service with configuration and score normalizer."""
        self.config = config or EvidenceFusionConfig()
        self.normalizer = normalizer or ScoreNormalizer(config=self.config)
        self.serializer = BundleSerializer()

    def fuse(
        self,
        ticket: Any,
        method_d_candidates: Optional[Union[List[Dict[str, Any]], List[str], Any]] = None,
        flat_results: Optional[List[RetrievalResult]] = None,
        discovered_evidence_ids: Optional[List[str]] = None,
        path_explanations: Optional[List[str]] = None,
        traversed_edges: Optional[List[KGEdge]] = None,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
        evidence_catalog: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> EvidenceBundle:
        """Execute deterministic evidence fusion and return a validated EvidenceBundle.

        Args:
            ticket: SecurityTicket object, dict, or ticket identifier.
            method_d_candidates: Ranked candidates from frozen Method D.
            flat_results: List of RetrievalResult items from flat hybrid retrieval.
            discovered_evidence_ids: Evidence IDs discovered via graph traversal.
            path_explanations: Text explanations of graph paths.
            traversed_edges: List of runtime-safe KGEdge objects traversed.
            runtime_graph: Optional RuntimeKnowledgeGraph for entity and topology grounding.
            evidence_catalog: Optional catalog mapping evidence_id -> UnifiedEvidenceRecord.
            **kwargs: Extra parameters (checked for forbidden evaluation leakage).
        """
        # =================================================================
        # 1. STRICT RUNTIME / EVALUATION ISOLATION (Fail-Closed Security)
        # =================================================================
        # Guard A: Reject EvaluationLabelStore in any argument
        for arg_name, arg_val in [
            ("runtime_graph", runtime_graph),
            ("evidence_catalog", evidence_catalog),
            ("ticket", ticket),
        ]:
            if isinstance(arg_val, EvaluationLabelStore):
                raise TypeError(
                    f"EvaluationLabelStore is strictly forbidden in EvidenceFusionService (passed in '{arg_name}')."
                )

        for kw_k, kw_v in kwargs.items():
            if isinstance(kw_v, EvaluationLabelStore):
                raise TypeError(
                    f"EvaluationLabelStore is strictly forbidden in EvidenceFusionService (passed in '{kw_k}')."
                )

        # Guard B: Reject benchmark evaluation ground-truth inputs in kwargs or ticket (fail-closed on key presence)
        forbidden_keys = {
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
        for k in forbidden_keys:
            if k in kwargs:
                raise ValueError(
                    f"Evaluation ground-truth parameter '{k}' is strictly prohibited in runtime EvidenceFusionService."
                )

        # Inspect ticket for forbidden keys (fail-closed on key presence regardless of value)
        if isinstance(ticket, dict):
            for k in forbidden_keys:
                if k in ticket:
                    raise ValueError(
                        f"Evaluation ground-truth key '{k}' found inside ticket dictionary. Runtime tickets must not contain evaluation fields."
                    )
            meta = ticket.get("metadata")
            if isinstance(meta, dict):
                for k in forbidden_keys:
                    if k in meta:
                        raise ValueError(
                            f"Evaluation ground-truth key '{k}' found inside ticket metadata. Runtime tickets must not contain evaluation fields."
                        )
        else:
            for k in forbidden_keys:
                if hasattr(ticket, k):
                    raise ValueError(
                        f"Evaluation ground-truth attribute '{k}' found on ticket object. Runtime tickets must not contain evaluation fields."
                    )
            meta = getattr(ticket, "metadata", None)
            if isinstance(meta, dict):
                for k in forbidden_keys:
                    if k in meta:
                        raise ValueError(
                            f"Evaluation ground-truth key '{k}' found inside ticket metadata. Runtime tickets must not contain evaluation fields."
                        )

        # =================================================================
        # 2. NORMALIZE TICKET INPUT
        # =================================================================
        ticket_id, title, description, observables, tags, severity, ingestion_source = (
            self._extract_ticket_fields(ticket)
        )
        ticket_text = f"{title} {description}".strip()

        ticket_summary = TicketSummary(
            ticket_id=ticket_id,
            title=title,
            description=description,
            observables=observables,
            tags=tags,
            severity=severity,
            source=ingestion_source,
        )

        # =================================================================
        # 3. BUILD INTERMEDIATE CANDIDATE POOL (DEDUPLICATION)
        # =================================================================
        # We build a dictionary of candidate records keyed by evidence_id
        pool: Dict[str, Dict[str, Any]] = {}

        # 3a. Ingest flat retrieval results
        flat_map: Dict[str, RetrievalResult] = {}
        if flat_results:
            for rank_idx, r in enumerate(flat_results, 1):
                eid = str(r.evidence_id).strip()
                if not eid:
                    continue
                flat_map[eid] = r
                orig_rank = r.rank if (r.rank is not None and r.rank >= 1) else rank_idx
                if eid not in pool:
                    pool[eid] = {
                        "evidence_id": eid,
                        "source": r.source,
                        "source_record_id": getattr(r, "source_record_id", None),
                        "evidence_type": r.evidence_type,
                        "evidence_role": getattr(r, "evidence_role", None),
                        "raw_value": r.raw_value,
                        "normalized_value": r.normalized_value,
                        "context": r.context,
                        "retrieval_rank": orig_rank,
                        "retrieval_method": r.retrieval_method,
                        "retrieval_score": r.fused_score if r.fused_score is not None else r.raw_score,
                        "graph_relevance_score": 0.0,
                        "graph_hops": None,
                        "graph_path": [],
                        "graph_relations": [],
                        "candidate_origin": CandidateOrigin.FLAT,
                        "provenance": dict(r.provenance or {}),
                        "quality_flags": list(r.quality_flags or []),
                        "supporting_entity_ids": list(r.canonical_entity_ids or []),
                        "supporting_technique_ids": [],
                    }

        # 3b. Ingest Method D candidate records if provided
        if method_d_candidates:
            # We do NOT mutate input list in-place
            for item in method_d_candidates:
                if isinstance(item, dict):
                    eid = item.get("evidence_id")
                    if not eid:
                        continue
                    is_graph = bool(item.get("graph_discovered", False))
                    g_score = item.get("graph_relevance_score")
                    f_score = item.get("flat_score")
                    orig_rank = item.get("original_flat_rank")
                    g_path = item.get("graph_path")
                    g_hops = item.get("graph_hops")
                    g_rels = item.get("graph_relation_types") or []

                    if eid in pool:
                        # Existing item -> mark as DUAL
                        pool[eid]["candidate_origin"] = CandidateOrigin.DUAL
                        if g_score is not None:
                            pool[eid]["graph_relevance_score"] = float(g_score)
                        if g_path and g_path not in pool[eid]["graph_path"]:
                            pool[eid]["graph_path"].append(g_path)
                        if g_hops is not None:
                            pool[eid]["graph_hops"] = g_hops
                        if g_rels:
                            for rel in g_rels:
                                if rel not in pool[eid]["graph_relations"]:
                                    pool[eid]["graph_relations"].append(rel)
                    else:
                        origin = CandidateOrigin.GRAPH_DISCOVERED if is_graph else CandidateOrigin.FLAT
                        if orig_rank is not None and is_graph:
                            origin = CandidateOrigin.DUAL

                        pool[eid] = {
                            "evidence_id": eid,
                            "source": item.get("source", "unknown"),
                            "source_record_id": None,
                            "evidence_type": "evidence",
                            "evidence_role": None,
                            "raw_value": "",
                            "normalized_value": None,
                            "context": None,
                            "retrieval_rank": orig_rank,
                            "retrieval_method": "method_d",
                            "retrieval_score": f_score if f_score is not None else 0.0,
                            "graph_relevance_score": float(g_score) if g_score is not None else 0.0,
                            "graph_hops": g_hops,
                            "graph_path": [g_path] if g_path else [],
                            "graph_relations": list(g_rels),
                            "candidate_origin": origin,
                            "provenance": {},
                            "quality_flags": [],
                            "supporting_entity_ids": [],
                            "supporting_technique_ids": [],
                        }
                elif isinstance(item, str):
                    eid = item.strip()
                    if eid and eid not in pool:
                        pool[eid] = {
                            "evidence_id": eid,
                            "source": "unknown",
                            "source_record_id": None,
                            "evidence_type": "evidence",
                            "evidence_role": None,
                            "raw_value": "",
                            "normalized_value": None,
                            "context": None,
                            "retrieval_rank": None,
                            "retrieval_method": "method_d",
                            "retrieval_score": 0.0,
                            "graph_relevance_score": 0.0,
                            "graph_hops": None,
                            "graph_path": [],
                            "graph_relations": [],
                            "candidate_origin": CandidateOrigin.FLAT,
                            "provenance": {},
                            "quality_flags": [],
                            "supporting_entity_ids": [],
                            "supporting_technique_ids": [],
                        }

        # 3c. Ingest graph-discovered evidence items
        ev_path_map: Dict[str, str] = {}
        if path_explanations and discovered_evidence_ids:
            for p in path_explanations:
                for deid in discovered_evidence_ids:
                    if deid in p:
                        ev_path_map[deid] = p

        if discovered_evidence_ids:
            for deid in discovered_evidence_ids:
                p_str = ev_path_map.get(deid)
                arrows = p_str.count("->") + p_str.count("<-") if p_str else 2
                hops = max(1, arrows // 2)

                if deid in pool:
                    # Item seen via flat and graph -> DUAL
                    pool[deid]["candidate_origin"] = CandidateOrigin.DUAL
                    if p_str and p_str not in pool[deid]["graph_path"]:
                        pool[deid]["graph_path"].append(p_str)
                    if pool[deid]["graph_hops"] is None or hops < pool[deid]["graph_hops"]:
                        pool[deid]["graph_hops"] = hops
                else:
                    pool[deid] = {
                        "evidence_id": deid,
                        "source": "graph_expanded",
                        "source_record_id": None,
                        "evidence_type": "evidence",
                        "evidence_role": None,
                        "raw_value": "",
                        "normalized_value": None,
                        "context": None,
                        "retrieval_rank": None,
                        "retrieval_method": None,
                        "retrieval_score": 0.0,
                        "graph_relevance_score": 0.0,
                        "graph_hops": hops,
                        "graph_path": [p_str] if p_str else [],
                        "graph_relations": [],
                        "candidate_origin": CandidateOrigin.GRAPH_DISCOVERED,
                        "provenance": {},
                        "quality_flags": [],
                        "supporting_entity_ids": [],
                        "supporting_technique_ids": [],
                    }

        # =================================================================
        # 4. ENRICH FROM CATALOG & RUNTIME GRAPH
        # =================================================================
        for eid, entry in pool.items():
            ev_node: Optional[EvidenceNode] = None
            if runtime_graph is not None:
                ev_node = runtime_graph.evidence_by_id.get(eid)

            if ev_node is not None:
                if not entry["raw_value"]:
                    entry["raw_value"] = ev_node.raw_value
                if not entry["normalized_value"]:
                    entry["normalized_value"] = ev_node.normalized_value
                if not entry["context"]:
                    entry["context"] = ev_node.context
                if entry["source"] in ("unknown", "graph_expanded"):
                    entry["source"] = ev_node.source
                if not entry["evidence_role"]:
                    entry["evidence_role"] = ev_node.evidence_role
                if entry["evidence_type"] == "evidence":
                    entry["evidence_type"] = ev_node.evidence_type
                if not entry["source_record_id"]:
                    entry["source_record_id"] = ev_node.source_record_id
                if not entry["provenance"]:
                    entry["provenance"] = dict(ev_node.provenance or {})
                if not entry["quality_flags"]:
                    entry["quality_flags"] = list(ev_node.quality_flags or [])

            elif evidence_catalog is not None and eid in evidence_catalog:
                rec = evidence_catalog[eid]
                if not entry["raw_value"]:
                    entry["raw_value"] = getattr(rec, "raw_value", "")
                if not entry["normalized_value"]:
                    entry["normalized_value"] = getattr(rec, "normalized_value", None)
                if not entry["context"]:
                    entry["context"] = getattr(rec, "context", None)
                if entry["source"] in ("unknown", "graph_expanded"):
                    entry["source"] = getattr(rec, "source", "unknown")
                if not entry["evidence_role"]:
                    entry["evidence_role"] = getattr(rec, "evidence_role", None)
                if entry["evidence_type"] == "evidence":
                    entry["evidence_type"] = getattr(rec, "evidence_type", "evidence")
                if not entry["source_record_id"]:
                    entry["source_record_id"] = getattr(rec, "source_record_id", None)
                if not entry["provenance"]:
                    entry["provenance"] = dict(getattr(rec, "provenance", {}) or {})
                if not entry["quality_flags"]:
                    entry["quality_flags"] = list(getattr(rec, "quality_flags", []) or [])

        # Anti-Leakage Guard on Evidence Role:
        # Strictly exclude any benchmark ground-truth labels from runtime supporting evidence
        clean_pool: Dict[str, Dict[str, Any]] = {}
        for eid, entry in pool.items():
            if (
                entry.get("evidence_role") == "benchmark_ground_truth"
                or "benchmark_ground_truth_label" in entry.get("quality_flags", [])
            ):
                # Quarantined: Benchmark ground-truth labels must never be used as runtime support
                continue
            clean_pool[eid] = entry
        pool = clean_pool

        # =================================================================
        # 5. DETERMINISTIC SCORING & FUSED EVIDENCE CANDIDATES
        # =================================================================
        fused_items: List[FusedEvidenceItem] = []

        for eid, entry in pool.items():
            ev_text = f"{entry.get('raw_value', '')} {entry.get('context', '')} {entry.get('normalized_value', '')}".strip()

            final_score, trace = self.normalizer.compute_fusion_score(
                raw_retrieval_score=entry.get("retrieval_score"),
                retrieval_rank=entry.get("retrieval_rank"),
                retrieval_method=entry.get("retrieval_method"),
                raw_graph_score=entry.get("graph_relevance_score"),
                graph_hops=entry.get("graph_hops"),
                source=entry.get("source", "unknown"),
                evidence_role=entry.get("evidence_role"),
                ticket_text=ticket_text,
                observables=observables,
                evidence_text=ev_text,
                evidence_canonical_entities=entry.get("supporting_entity_ids"),
                evidence_techniques=entry.get("supporting_technique_ids"),
            )

            item = FusedEvidenceItem(
                evidence_id=eid,
                source=entry.get("source", "unknown"),
                source_record_id=entry.get("source_record_id"),
                evidence_type=entry.get("evidence_type", "evidence"),
                evidence_role=entry.get("evidence_role"),
                raw_value=entry.get("raw_value", ""),
                normalized_value=entry.get("normalized_value"),
                context=entry.get("context"),
                retrieval_rank=entry.get("retrieval_rank"),
                retrieval_method=entry.get("retrieval_method"),
                retrieval_score=entry.get("retrieval_score", 0.0),
                graph_relevance_score=entry.get("graph_relevance_score", 0.0),
                graph_hops=entry.get("graph_hops"),
                graph_path=entry.get("graph_path", []),
                graph_relations=entry.get("graph_relations", []),
                source_reliability_score=trace["source_reliability_score"],
                ticket_match_score=trace["ticket_match_score"],
                final_fusion_score=final_score,
                candidate_origin=entry.get("candidate_origin", CandidateOrigin.FLAT),
                provenance=entry.get("provenance", {}),
                quality_flags=entry.get("quality_flags", []),
                supporting_entity_ids=sorted(entry.get("supporting_entity_ids", [])),
                supporting_technique_ids=sorted(entry.get("supporting_technique_ids", [])),
                score_trace=trace,
            )
            fused_items.append(item)

        # =================================================================
        # 6. DETERMINISTIC SORTING & TRUNCATION TO BUNDLE BUDGET
        # =================================================================
        # Sort by: final_fusion_score DESC, retrieval_rank ASC (None -> 999), evidence_id ASC
        def sort_key(item: FusedEvidenceItem) -> Tuple[float, int, str]:
            r_rank = item.retrieval_rank if item.retrieval_rank is not None else 999
            return (-item.final_fusion_score, r_rank, item.evidence_id)

        fused_items.sort(key=sort_key)

        # Truncate strictly according to bundle budget
        supporting_evidence = fused_items[: self.config.max_supporting_evidence]
        selected_evidence_ids: Set[str] = {item.evidence_id for item in supporting_evidence}

        # =================================================================
        # 7. GRAPH CONTEXT EXTRACTION (TRAVERSED VS LOCAL SUPPORTING)
        # =================================================================
        graph_context_items: List[GraphContextItem] = []
        seen_edges: Set[Tuple[str, str, str]] = set()

        # Ingest explicitly passed traversed_edges (Method D actual traversal)
        if traversed_edges:
            for order_idx, edge in enumerate(traversed_edges, 1):
                scope_str = edge.graph_scope.value if isinstance(edge.graph_scope, GraphScope) else str(edge.graph_scope)
                if scope_str.upper() == "EVALUATION_ONLY":
                    raise ValueError(
                        f"Graph edge '{edge.edge_id}' has GraphScope.EVALUATION_ONLY. Fusing fails closed."
                    )

                tier_str = edge.confidence_tier.value if isinstance(edge.confidence_tier, EdgeConfidenceTier) else str(edge.confidence_tier)
                rel_str = edge.relation_type.value if isinstance(edge.relation_type, RelationType) else str(edge.relation_type)
                src_id = getattr(edge, "source_id", getattr(edge, "source_node_id", ""))
                tgt_id = getattr(edge, "target_id", getattr(edge, "target_node_id", ""))
                edge_key = (src_id, rel_str, tgt_id)
                if edge_key not in seen_edges:
                    seen_edges.add(edge_key)
                    graph_context_items.append(
                        GraphContextItem(
                            source_node_id=src_id,
                            relation_type=rel_str,
                            target_node_id=tgt_id,
                            hop=1,
                            graph_scope=scope_str,
                            confidence_tier=tier_str,
                            confidence=edge.confidence,
                            provenance=edge.provenance.to_dict() if hasattr(edge.provenance, "to_dict") else dict(edge.provenance or {}),
                            path_order=order_idx,
                            context_origin=GraphContextOrigin.METHOD_D_TRAVERSAL,
                        )
                    )

        # If runtime_graph is present, harvest local supporting graph context ONLY for selected supporting evidence
        if runtime_graph is not None:
            for item in supporting_evidence:
                ev_node = runtime_graph.evidence_by_id.get(item.evidence_id)
                if ev_node is None:
                    continue
                node_id = ev_node.node_id
                for outgoing_edge in runtime_graph.get_outgoing(node_id):
                    assert outgoing_edge.graph_scope != GraphScope.EVALUATION_ONLY
                    scope_str = outgoing_edge.graph_scope.value if isinstance(outgoing_edge.graph_scope, GraphScope) else str(outgoing_edge.graph_scope)
                    if scope_str.upper() == "EVALUATION_ONLY":
                        raise ValueError(f"Evaluation-only edge found in runtime graph: {outgoing_edge.edge_id}")

                    rel_str = outgoing_edge.relation_type.value if isinstance(outgoing_edge.relation_type, RelationType) else str(outgoing_edge.relation_type)
                    tier_str = outgoing_edge.confidence_tier.value if isinstance(outgoing_edge.confidence_tier, EdgeConfidenceTier) else str(outgoing_edge.confidence_tier)
                    out_src = getattr(outgoing_edge, "source_id", getattr(outgoing_edge, "source_node_id", ""))
                    out_tgt = getattr(outgoing_edge, "target_id", getattr(outgoing_edge, "target_node_id", ""))
                    edge_key = (out_src, rel_str, out_tgt)
                    if edge_key not in seen_edges and len(graph_context_items) < self.config.max_graph_context_edges:
                        seen_edges.add(edge_key)
                        graph_context_items.append(
                            GraphContextItem(
                                source_node_id=out_src,
                                relation_type=rel_str,
                                target_node_id=out_tgt,
                                hop=1,
                                graph_scope=scope_str,
                                confidence_tier=tier_str,
                                confidence=outgoing_edge.confidence,
                                provenance=outgoing_edge.provenance.to_dict() if hasattr(outgoing_edge.provenance, "to_dict") else dict(outgoing_edge.provenance or {}),
                                path_order=len(graph_context_items) + 1,
                                context_origin=GraphContextOrigin.LOCAL_SUPPORTING_CONTEXT,
                            )
                        )

        # Sort graph context deterministically
        graph_context_items.sort(
            key=lambda it: (it.hop, it.source_node_id, it.relation_type, it.target_node_id)
        )

        # =================================================================
        # 8. GROUNDED DETECTION CONTEXT DERIVATION (SELECTED EVIDENCE ONLY)
        # =================================================================
        attack_technique_support: Dict[str, List[str]] = {}
        attack_technique_names: Dict[str, str] = {}
        attack_tactic_support: Dict[str, List[str]] = {}
        detection_strategy_support: Dict[str, List[str]] = {}
        analytic_support: Dict[str, List[str]] = {}
        log_source_support: Dict[str, List[str]] = {}
        grounded_platforms: Set[str] = set()

        for item in supporting_evidence:
            eid = item.evidence_id
            ev_text = f"{item.raw_value} {item.context or ''} {item.normalized_value or ''}"

            # Direct regex match for MITRE ATT&CK technique IDs
            if item.source == "mitre_attack" or "T" in ev_text:
                for m in TECHNIQUE_ID_REGEX.findall(ev_text):
                    t_id = m.upper()
                    attack_technique_support.setdefault(t_id, []).append(eid)

            # Techniques already attached to item
            for t in item.supporting_technique_ids:
                t_clean = t.strip().upper()
                if TECHNIQUE_ID_REGEX.match(t_clean):
                    attack_technique_support.setdefault(t_clean, []).append(eid)

            # Graph-grounded links from runtime_graph for this selected evidence item
            if runtime_graph is not None:
                ev_node = runtime_graph.evidence_by_id.get(eid)
                if ev_node is not None:
                    for edge in runtime_graph.get_outgoing(ev_node.node_id):
                        tgt_id = getattr(edge, "target_id", getattr(edge, "target_node_id", ""))
                        target_node = runtime_graph.get_node(tgt_id)
                        if target_node is None:
                            continue

                        if target_node.node_type == NodeType.CANONICAL_ENTITY:
                            entity_type = getattr(target_node, "entity_type", "")
                            if entity_type == "attack_technique":
                                tech_id, tech_name = self._extract_attack_technique_id_and_name(target_node)
                                if tech_id:
                                    attack_technique_support.setdefault(tech_id, []).append(eid)
                                    if tech_name:
                                        attack_technique_names[tech_id] = tech_name
                                    if tech_id not in item.supporting_technique_ids:
                                        item.supporting_technique_ids.append(tech_id)

                                    # Outgoing from technique entity (tactics, analytics, subtechniques)
                                    for tech_edge in runtime_graph.get_outgoing(target_node.node_id):
                                        tech_tgt = getattr(tech_edge, "target_id", getattr(tech_edge, "target_node_id", ""))
                                        if tech_edge.relation_type == RelationType.BELONGS_TO:
                                            tactic_node = runtime_graph.get_node(tech_tgt)
                                            if tactic_node:
                                                tac_name = getattr(tactic_node, "name", tactic_node.node_id)
                                                attack_tactic_support.setdefault(tac_name, []).append(eid)
                                        elif tech_edge.relation_type == RelationType.HAS_ANALYTIC:
                                            an_node = runtime_graph.get_node(tech_tgt)
                                            if an_node:
                                                an_name = getattr(an_node, "name", an_node.node_id)
                                                analytic_support.setdefault(an_name, []).append(eid)
                                                for ls in getattr(an_node, "log_sources", []):
                                                    log_source_support.setdefault(ls, []).append(eid)

                        elif target_node.node_type == NodeType.ANALYTIC:
                            an_name = getattr(target_node, "name", target_node.node_id)
                            analytic_support.setdefault(an_name, []).append(eid)
                            for ls in getattr(target_node, "log_sources", []):
                                log_source_support.setdefault(ls, []).append(eid)

                        elif target_node.node_type == NodeType.DETECTION_STRATEGY:
                            strat_name = getattr(target_node, "name", target_node.node_id)
                            detection_strategy_support.setdefault(strat_name, []).append(eid)

                        elif target_node.node_type == NodeType.TELEMETRY_SOURCE:
                            ls_name = getattr(target_node, "name", target_node.node_id)
                            log_source_support.setdefault(ls_name, []).append(eid)

        # Deduplicate and sort support lists
        for mapping in [
            attack_technique_support,
            attack_tactic_support,
            detection_strategy_support,
            analytic_support,
            log_source_support,
        ]:
            for k in list(mapping.keys()):
                mapping[k] = sorted(list(set(mapping[k])))

        # =================================================================
        # 9. SUPPORT CONSISTENCY VALIDATION (PROVENANCE INTEGRITY GUARD)
        # =================================================================
        unsupported_items_removed = 0

        # Validate ATT&CK techniques: must have support in selected_evidence_ids
        for tech_id in list(attack_technique_support.keys()):
            active_supp = [s_id for s_id in attack_technique_support[tech_id] if s_id in selected_evidence_ids]
            if not active_supp:
                del attack_technique_support[tech_id]
                attack_technique_names.pop(tech_id, None)
                unsupported_items_removed += 1
            else:
                attack_technique_support[tech_id] = active_supp

        # Validate tactics
        for tac in list(attack_tactic_support.keys()):
            active_supp = [s_id for s_id in attack_tactic_support[tac] if s_id in selected_evidence_ids]
            if not active_supp:
                del attack_tactic_support[tac]
                unsupported_items_removed += 1
            else:
                attack_tactic_support[tac] = active_supp

        # Validate strategies
        for strat in list(detection_strategy_support.keys()):
            active_supp = [s_id for s_id in detection_strategy_support[strat] if s_id in selected_evidence_ids]
            if not active_supp:
                del detection_strategy_support[strat]
                unsupported_items_removed += 1
            else:
                detection_strategy_support[strat] = active_supp

        # Validate analytics
        for an in list(analytic_support.keys()):
            active_supp = [s_id for s_id in analytic_support[an] if s_id in selected_evidence_ids]
            if not active_supp:
                del analytic_support[an]
                unsupported_items_removed += 1
            else:
                analytic_support[an] = active_supp

        # Validate log sources
        for ls in list(log_source_support.keys()):
            active_supp = [s_id for s_id in log_source_support[ls] if s_id in selected_evidence_ids]
            if not active_supp:
                del log_source_support[ls]
                unsupported_items_removed += 1
            else:
                log_source_support[ls] = active_supp

        # Extract observable types from ticket
        obs_types: Set[str] = set()
        for obs in observables:
            if isinstance(obs, dict) and "type" in obs:
                obs_types.add(str(obs["type"]).lower())
            elif isinstance(obs, (tuple, list)) and len(obs) >= 2:
                obs_types.add(str(obs[0]).lower())

        # Construct final DetectionContext
        detection_context = DetectionContext(
            attack_techniques=sorted(attack_technique_support.keys()),
            attack_technique_names=attack_technique_names,
            attack_tactics=sorted(attack_tactic_support.keys()),
            detection_strategies=sorted(detection_strategy_support.keys()),
            analytics=sorted(analytic_support.keys()),
            required_log_sources=sorted(log_source_support.keys()),
            required_fields=[],  # Kept empty in EF-1 / EF-1.1 (no speculative field hallucination)
            observable_types=sorted(obs_types),
            platforms=sorted(grounded_platforms),
            supporting_evidence_ids=[item.evidence_id for item in supporting_evidence],
            attack_technique_support=attack_technique_support,
            attack_tactic_support=attack_tactic_support,
            detection_strategy_support=detection_strategy_support,
            analytic_support=analytic_support,
            log_source_support=log_source_support,
        )

        # =================================================================
        # 10. PROVENANCE SUMMARY & ANTI-LEAKAGE AUDIT
        # =================================================================
        sources_seen: Set[str] = set()
        records_seen: Set[str] = set()
        revisions_seen: Set[str] = set()
        count_by_source: Dict[str, int] = {}
        count_by_role: Dict[str, int] = {}

        for item in supporting_evidence:
            sources_seen.add(item.source)
            count_by_source[item.source] = count_by_source.get(item.source, 0) + 1
            if item.source_record_id:
                records_seen.add(item.source_record_id)
            if item.evidence_role:
                count_by_role[item.evidence_role] = count_by_role.get(item.evidence_role, 0) + 1
            prov = item.provenance or {}
            rev = prov.get("source_revision") or prov.get("file_hash") or prov.get("commit")
            if rev:
                revisions_seen.add(str(rev))

        graph_rel_counts: Dict[str, int] = {}
        scopes_used: Set[str] = set()
        tiers_used: Set[str] = set()

        for g_item in graph_context_items:
            graph_rel_counts[g_item.relation_type] = graph_rel_counts.get(g_item.relation_type, 0) + 1
            scopes_used.add(g_item.graph_scope)
            tiers_used.add(g_item.confidence_tier)

        provenance_summary = ProvenanceSummary(
            evidence_sources=sorted(sources_seen),
            source_record_ids=sorted(records_seen),
            source_revisions=sorted(revisions_seen),
            evidence_count_by_source=count_by_source,
            evidence_count_by_role=count_by_role,
            graph_relation_count=graph_rel_counts,
            graph_scopes_used=sorted(scopes_used),
            confidence_tiers_used=sorted(tiers_used),
            benchmark_ground_truth_present=False,  # Enforced runtime assertion
        )

        # =================================================================
        # 11. BUNDLE ID & AGGREGATE BUNDLE CREATION
        # =================================================================
        config_hash = self.config.compute_config_hash()
        evidence_ids = [item.evidence_id for item in supporting_evidence]
        bundle_id = self.serializer.generate_bundle_id(
            ticket_id=ticket_id,
            evidence_ids=evidence_ids,
            config_hash=config_hash,
        )

        top_attack_techniques = list(detection_context.attack_techniques)

        fusion_metadata = {
            "config_hash": config_hash,
            "schema_version": self.config.schema_version,
            "fusion_weights": {
                "w_retrieval": self.config.w_retrieval,
                "w_graph": self.config.w_graph,
                "w_source": self.config.w_source,
                "w_ticket": self.config.w_ticket,
            },
            "evidence_budget": self.config.max_supporting_evidence,
            "candidates_pooled": len(pool),
            "candidates_selected": len(supporting_evidence),
            "origin_counts": {
                "FLAT": sum(1 for it in supporting_evidence if it.candidate_origin == CandidateOrigin.FLAT),
                "GRAPH_DISCOVERED": sum(1 for it in supporting_evidence if it.candidate_origin == CandidateOrigin.GRAPH_DISCOVERED),
                "DUAL": sum(1 for it in supporting_evidence if it.candidate_origin == CandidateOrigin.DUAL),
            },
            "graph_context_breakdown": {
                "METHOD_D_TRAVERSAL": sum(1 for it in graph_context_items if it.context_origin == GraphContextOrigin.METHOD_D_TRAVERSAL),
                "LOCAL_SUPPORTING_CONTEXT": sum(1 for it in graph_context_items if it.context_origin == GraphContextOrigin.LOCAL_SUPPORTING_CONTEXT),
            },
            "unsupported_context_items_removed": unsupported_items_removed,
            "context_support_validation_passed": True,
        }

        generated_at = datetime.now(timezone.utc).isoformat()

        bundle = EvidenceBundle(
            bundle_id=bundle_id,
            ticket_id=ticket_id,
            generated_at=generated_at,
            schema_version=self.config.schema_version,
            ticket_summary=ticket_summary,
            observables=observables,
            attack_techniques=top_attack_techniques,
            supporting_evidence=supporting_evidence,
            graph_context=graph_context_items,
            detection_context=detection_context,
            provenance_summary=provenance_summary,
            fusion_metadata=fusion_metadata,
        )

        return bundle

    def _extract_ticket_fields(
        self,
        ticket: Any,
    ) -> Tuple[str, str, str, List[Dict[str, Any]], List[str], Optional[str], Optional[str]]:
        """Normalize heterogeneous ticket input into standard tuple of fields."""
        if isinstance(ticket, dict):
            tid = str(ticket.get("ticket_id") or ticket.get("query_id") or "TICKET-GENERIC-001")
            title = str(ticket.get("title") or "")
            desc = str(ticket.get("description") or ticket.get("query_text") or "")
            tags = list(ticket.get("tags") or [])
            sev = ticket.get("severity")
            source = ticket.get("source") or ticket.get("ingestion_source")

            raw_obs = ticket.get("observables") or []
            norm_obs: List[Dict[str, Any]] = []
            for obs in raw_obs:
                if isinstance(obs, dict):
                    norm_obs.append(obs)
                elif isinstance(obs, (tuple, list)) and len(obs) >= 2:
                    norm_obs.append({"type": str(obs[0]), "value": str(obs[1])})
                elif isinstance(obs, str):
                    norm_obs.append({"type": "indicator", "value": obs})

            return tid, title, desc, norm_obs, tags, sev, source

        # Handle SecurityTicket model
        if hasattr(ticket, "ticket_id"):
            tid = str(ticket.ticket_id)
            source = getattr(ticket, "ingestion_source", "security_ticket")
            sev = getattr(ticket, "severity", None)
            if hasattr(sev, "value"):
                sev = sev.value
            elif sev is not None:
                sev = str(sev)

            title = ""
            desc = ""
            if hasattr(ticket, "recommendation") and ticket.recommendation:
                desc = str(ticket.recommendation)

            # Telemetry context
            telem = getattr(ticket, "telemetry", None)
            if telem is not None:
                title = getattr(telem, "page_title", "") or ""
                p_ctx = getattr(telem, "page_context", "") or ""
                if p_ctx:
                    desc = f"{desc} {p_ctx}".strip()

            # Observables / IOCs
            norm_obs = []
            iocs = getattr(ticket, "iocs", []) or []
            tags: List[str] = []
            for ioc in iocs:
                val = getattr(ioc, "value", "")
                i_type = getattr(ioc, "type", "other")
                if hasattr(i_type, "value"):
                    i_type = i_type.value
                i_tags = getattr(ioc, "tags", []) or []
                tags.extend(i_tags)
                norm_obs.append({"type": str(i_type), "value": str(val), "tags": list(i_tags)})

            return tid, title, desc, norm_obs, list(set(tags)), sev, source

        # Primitive string fallback
        tid = str(ticket)
        return tid, "", "", [], [], None, None

    @staticmethod
    def _extract_attack_technique_id_and_name(node: Any) -> Tuple[Optional[str], Optional[str]]:
        """Extract strictly formatted ATT&CK technique ID (e.g. T1548, T1548.001) and canonical name."""
        tech_id: Optional[str] = None
        tech_name: Optional[str] = getattr(node, "canonical_value", None) or getattr(node, "name", None)

        # Strategy 1: Check node_id suffix
        node_id = getattr(node, "node_id", "")
        if node_id.startswith("entity:attack_technique:"):
            candidate = node_id.split("entity:attack_technique:")[-1].strip().upper()
            if TECHNIQUE_ID_REGEX.match(candidate):
                tech_id = candidate

        # Strategy 2: Check authoritative_refs metadata
        if not tech_id and hasattr(node, "metadata") and isinstance(node.metadata, dict):
            refs = node.metadata.get("authoritative_refs", [])
            for ref in refs:
                if isinstance(ref, dict) and ref.get("type") in ("mitre_external_id", "external_id"):
                    candidate = str(ref.get("value", "")).strip().upper()
                    if TECHNIQUE_ID_REGEX.match(candidate):
                        tech_id = candidate
                        break

        # Strategy 3: Regex match on node.name or node_id
        if not tech_id:
            m = TECHNIQUE_ID_REGEX.search(getattr(node, "name", "") or node_id)
            if m:
                tech_id = m.group(0).upper()

        return tech_id, tech_name
