"""AW09-WP02A.5-A5.3 — Quality-Gated KG-Aware Evidence Fusion.

Offline, deterministic, quality-gated evidence fusion consuming flat hybrid
retrieval results and A5.2-R2 behavioral linking + KG V2 traversal outputs.

Reuses existing contracts:
- EvidenceFusionConfig / ScoreNormalizer (backend.fusion)
- GraphCandidateScorer / RELATION_PRIORS (backend.graph.adaptive)
- is_prohibited_runtime_evidence (backend.services.hybrid_retrieval_service)
- EvaluationLabelStore / RuntimeKnowledgeGraph (backend.graph.knowledge_graph_builder)
- _scan_forbidden_keys_recursive (backend.tickets.enrichment.behavioral_entity_linker)
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.fusion.fusion_config import EvidenceFusionConfig
from backend.fusion.score_normalizer import ScoreNormalizer, tokenize_text
from backend.graph.adaptive.graph_candidate_scorer import GraphCandidateScorer, RELATION_PRIORS
from backend.graph.graph_schema import EvidenceNode
from backend.graph.knowledge_graph_builder import EvaluationLabelStore, RuntimeKnowledgeGraph
from backend.models.retrieval_result import RetrievalResult
from backend.services.hybrid_retrieval_service import is_prohibited_runtime_evidence
from backend.tickets.enrichment.behavioral_entity_linker import _scan_forbidden_keys_recursive


DETECTION_RELEVANT_TYPES: Set[str] = {
    "detection", "analytic", "strategy", "detection_strategy", "attack_mapping",
    "telemetry", "sigma_rule", "reference_knowledge", "source_claim", "observation",
    "derived", "technique", "mitigation",
}


@dataclass
class QualityGatedFusionConfig:
    """Explicit, deterministic A5.3 fusion and quality-gate configuration."""

    max_supporting_evidence: int = 10
    max_context_tokens: int = 2000
    flat_top_k_boundary: int = 10
    min_kg_ticket_match: float = 0.15
    min_kg_quality_score: float = 0.30
    redundancy_jaccard_threshold: float = 0.85
    chars_per_token_estimate: int = 4
    fusion_config: EvidenceFusionConfig = field(default_factory=EvidenceFusionConfig)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "max_supporting_evidence": self.max_supporting_evidence,
            "max_context_tokens": self.max_context_tokens,
            "flat_top_k_boundary": self.flat_top_k_boundary,
            "min_kg_ticket_match": self.min_kg_ticket_match,
            "min_kg_quality_score": self.min_kg_quality_score,
            "redundancy_jaccard_threshold": self.redundancy_jaccard_threshold,
            "chars_per_token_estimate": self.chars_per_token_estimate,
            "fusion_config_hash": self.fusion_config.compute_config_hash(),
            "weights": {
                "w_retrieval": self.fusion_config.w_retrieval,
                "w_graph": self.fusion_config.w_graph,
                "w_source": self.fusion_config.w_source,
                "w_ticket": self.fusion_config.w_ticket,
            },
        }


def _estimate_tokens(text: str, chars_per_token: int = 4) -> int:
    cleaned = (text or "").strip()
    if not cleaned:
        return 0
    return max(1, (len(cleaned) + chars_per_token - 1) // chars_per_token)


def _extract_ticket_text(ticket: Any) -> Tuple[str, str, Dict[str, Any]]:
    if isinstance(ticket, dict):
        tid = str(ticket.get("ticket_id") or "unknown")
        title = str(ticket.get("title") or "")
        body = str(ticket.get("description") or ticket.get("raw_text") or "")
    else:
        tid = str(getattr(ticket, "ticket_id", None) or "unknown")
        title = str(getattr(ticket, "title", None) or "")
        body = str(getattr(ticket, "description", None) or getattr(ticket, "raw_text", None) or "")
    fps = {
        "title_sha256": hashlib.sha256(title.encode("utf-8")).hexdigest(),
        "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
    return tid, f"{title} {body}".strip(), fps


def _resolve_evidence_record(
    ev_id: str,
    *,
    runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
    evidence_catalog: Optional[Dict[str, Any]] = None,
    flat_item: Optional[RetrievalResult] = None,
) -> Optional[Dict[str, Any]]:
    """Resolve evidence metadata from catalog, runtime_graph, or flat_item without inventing fields."""
    if evidence_catalog and ev_id in evidence_catalog:
        rec = evidence_catalog[ev_id]
        if isinstance(rec, dict):
            return dict(rec)
        if hasattr(rec, "model_dump"):
            return rec.model_dump()

    if runtime_graph is not None:
        ev_node = runtime_graph.evidence_by_id.get(ev_id) or runtime_graph.get_node(f"evidence:{ev_id}")
        if isinstance(ev_node, EvidenceNode):
            return {
                "evidence_id": ev_node.evidence_id,
                "source": ev_node.source,
                "source_record_id": ev_node.source_record_id,
                "evidence_role": ev_node.evidence_role,
                "evidence_type": ev_node.evidence_type,
                "raw_value": str(ev_node.raw_value or ""),
                "normalized_value": str(ev_node.normalized_value or ""),
                "context": str(ev_node.context or ""),
                "quality_flags": list(ev_node.quality_flags or []),
                "provenance": dict(ev_node.provenance) if ev_node.provenance else None,
                "metadata": dict(ev_node.metadata or {}),
            }

    if flat_item is not None:
        return {
            "evidence_id": flat_item.evidence_id,
            "source": flat_item.source,
            "source_record_id": (flat_item.metadata or {}).get("source_record_id") if isinstance(flat_item.metadata, dict) else None,
            "evidence_role": (flat_item.metadata or {}).get("evidence_role", "observation") if isinstance(flat_item.metadata, dict) else "observation",
            "evidence_type": flat_item.evidence_type,
            "raw_value": flat_item.raw_value,
            "normalized_value": flat_item.normalized_value,
            "context": flat_item.context or "",
            "quality_flags": [],
            "provenance": dict(flat_item.provenance) if flat_item.provenance else None,
            "metadata": dict(flat_item.metadata or {}),
        }
    return None


class QualityGatedKGFusionService:
    """Deterministic A5.3 quality-gated, novelty-aware, budget-bounded evidence fusion."""

    def __init__(
        self,
        config: Optional[QualityGatedFusionConfig] = None,
        graph_scorer: Optional[GraphCandidateScorer] = None,
    ) -> None:
        self.config = config or QualityGatedFusionConfig()
        self.normalizer = ScoreNormalizer(config=self.config.fusion_config)
        self.graph_scorer = graph_scorer or GraphCandidateScorer()

    @staticmethod
    def _enforce_runtime_isolation(
        ticket: Any,
        a52_r2_result: Optional[Dict[str, Any]],
        runtime_graph: Optional[RuntimeKnowledgeGraph],
        evidence_catalog: Optional[Dict[str, Any]],
        kwargs: Dict[str, Any],
    ) -> None:
        for name, obj in [
            ("ticket", ticket),
            ("a52_r2_result", a52_r2_result),
            ("runtime_graph", runtime_graph),
            ("evidence_catalog", evidence_catalog),
        ]:
            if isinstance(obj, EvaluationLabelStore):
                raise TypeError(f"EvaluationLabelStore is strictly forbidden in A5.3 fusion ({name}).")
        for k, v in kwargs.items():
            if isinstance(v, EvaluationLabelStore):
                raise TypeError(f"EvaluationLabelStore is strictly forbidden in A5.3 fusion ({k}).")

        raw_ticket = ticket if isinstance(ticket, dict) else (ticket.model_dump() if hasattr(ticket, "model_dump") else {})
        _scan_forbidden_keys_recursive(raw_ticket)
        if isinstance(a52_r2_result, dict):
            _scan_forbidden_keys_recursive(a52_r2_result)
        if kwargs:
            _scan_forbidden_keys_recursive(kwargs)

    def _validate_a52_r2_consumer_gate(
        self,
        a52_r2_result: Optional[Dict[str, Any]],
        *,
        runtime_graph: Optional[RuntimeKnowledgeGraph],
        evidence_catalog: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Checkpoint B1: Validate seeds, actual paths, zero-hop semantics, and provenance sufficiency."""
        if not a52_r2_result:
            return {
                "eligible_start_nodes": set(),
                "rejected_start_nodes": [],
                "observable_keyed_decisions": {},
                "kg_candidates_by_ev": {},
                "rejected_kg_records": [],
                "zero_hop_direct_ids": set(),
                "missing_or_incomplete_info": ["NO_A52_R2_INPUT_PROVIDED"],
            }

        sr = a52_r2_result.get("seed_resolution") or {}
        eligible_beh = set(sr.get("eligible_behavioral_seeds") or []) & set(sr.get("resolved_behavioral_seeds") or [])
        eligible_obs = set(sr.get("eligible_observable_seeds") or []) & set(sr.get("resolved_observable_seeds") or [])
        allowed_starts = eligible_beh | eligible_obs
        actual_starts = list(sr.get("actual_traversal_start_nodes") or [])

        # B1.1: Preserve typed/role-keyed observable decisions without overwriting collisions
        obs_keyed: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        conflicted_values: Set[str] = set()
        for cand in a52_r2_result.get("all_candidates") or []:
            if cand.get("candidate_generation_channel") == "EXISTING_GROUNDED_IOC_ENTITY":
                span_txt = str(((cand.get("observation_span") or {}).get("text")) or "").strip().lower()
                ctx = cand.get("contextual_acceptance") or {}
                role = str(ctx.get("role") or "INDICATOR").upper()
                otype = str(ctx.get("observable_type") or "unknown").lower()
                dec = str(cand.get("acceptance_decision") or "")
                obs_keyed[(span_txt, otype, role)] = cand
                if dec in ("CONFLICTING_OBSERVATION_ABSTAINED", "NEGATED_OR_HYPOTHETICAL") or role in ("SOURCE_CONTEXT", "ATTACK_REFERENCE"):
                    if span_txt:
                        conflicted_values.add(span_txt)

        # Check explicit observable_decisions map as well
        for k, dinfo in (a52_r2_result.get("observable_decisions") or {}).items():
            otype = str(dinfo.get("type") or "unknown").lower()
            role = str(dinfo.get("role") or "INDICATOR").upper()
            obs_keyed[(k.lower(), otype, role)] = dinfo
            if not dinfo.get("eligible_as_seed", False):
                conflicted_values.add(k.lower())

        eligible_starts: Set[str] = set()
        rejected_starts: List[Dict[str, Any]] = []
        for s_nid in actual_starts:
            if s_nid in allowed_starts:
                eligible_starts.add(s_nid)
            else:
                rejected_starts.append({"seed_node_id": s_nid, "reason": "NON_ELIGIBLE_SEED"})

        # Check rejected observable seeds didn't sneak in
        for rej_obs in sr.get("rejected_observable_seeds") or []:
            ev_nid = rej_obs.get("evidence_node_id")
            if ev_nid and ev_nid in eligible_starts:
                eligible_starts.discard(ev_nid)
                rejected_starts.append({"seed_node_id": ev_nid, "reason": "NON_ELIGIBLE_SEED"})

        disc_ev_set = set(a52_r2_result.get("discovered_evidence_ids") or [])
        traversed_edge_map = {e["edge_id"]: e for e in (a52_r2_result.get("traversed_edges") or []) if e.get("edge_id")}

        kg_candidates_by_ev: Dict[str, Dict[str, Any]] = {}
        rejected_kg_records: List[Dict[str, Any]] = []
        zero_hop_direct_ids: Set[str] = set()
        missing_info: List[str] = []

        # Include incomplete/unverified records reported by A5.2-R2 directly as rejected
        for inc in a52_r2_result.get("incomplete_or_unverified_evidence_lineage") or []:
            ev_id = str(inc.get("evidence_id") or "")
            if ev_id:
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE",
                    "detail": inc.get("reason") or "INCOMPLETE_OR_UNVERIFIED_LINEAGE",
                    "lineage_status": inc.get("lineage_status", "INCOMPLETE"),
                })

        for path_rec in a52_r2_result.get("actual_evidence_paths") or []:
            ev_id = str(path_rec.get("evidence_id") or "")
            if not ev_id:
                continue

            # B1.2: Actual path integrity checks
            start_nid = path_rec.get("originating_seed_id")
            if start_nid not in eligible_starts:
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "NON_ELIGIBLE_SEED",
                    "detail": f"Start node '{start_nid}' is not an eligible actual start seed.",
                    "lineage_status": "UNVERIFIED",
                })
                continue

            if ev_id not in disc_ev_set:
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE",
                    "detail": "Evidence ID missing from actual discovered_evidence_ids.",
                    "lineage_status": "UNVERIFIED",
                })
                continue

            if path_rec.get("lineage_status") != "VERIFIED_ACTUAL_PATH":
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE",
                    "detail": f"Lineage status is {path_rec.get('lineage_status')!r}.",
                    "lineage_status": path_rec.get("lineage_status", "INCOMPLETE"),
                })
                continue

            edge_ids = list(path_rec.get("edge_ids") or [])
            hop_count = int(path_rec.get("hop_count", len(edge_ids)))
            if hop_count != len(edge_ids):
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE",
                    "detail": "hop_count does not match edge_ids length.",
                    "lineage_status": "INCOMPLETE",
                })
                continue

            if any(eid not in traversed_edge_map for eid in edge_ids):
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE",
                    "detail": "Path contains edge not present in actual traversed_edges.",
                    "lineage_status": "UNVERIFIED",
                })
                continue

            if any(str(sc).lower() == "evaluation_only" for sc in (path_rec.get("graph_scopes") or [])):
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "PROHIBITED_RUNTIME_EVIDENCE",
                    "detail": "Path contains evaluation_only graph scope.",
                    "lineage_status": "UNVERIFIED",
                })
                continue

            # B1.3: Runtime safety & provenance sufficiency
            ev_rec = _resolve_evidence_record(ev_id, runtime_graph=runtime_graph, evidence_catalog=evidence_catalog)
            if ev_rec is None:
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "INSUFFICIENT_SOURCE_PROVENANCE",
                    "detail": "Evidence record missing from runtime graph and catalog.",
                    "lineage_status": "INCOMPLETE",
                })
                missing_info.append(f"missing_evidence_record:{ev_id}")
                continue

            if is_prohibited_runtime_evidence(ev_rec, strict_role_and_provenance=False):
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "PROHIBITED_RUNTIME_EVIDENCE",
                    "detail": "Evidence failed runtime safety role/scope/flag check.",
                    "lineage_status": "UNVERIFIED",
                })
                continue

            # Check provenance sufficiency (never silently convert missing provenance to verified)
            has_ev_prov = bool(
                ev_rec.get("source")
                and (ev_rec.get("source_record_id") or ev_rec.get("provenance"))
            )
            src_ids = list(path_rec.get("source_record_ids") or [])
            src_hashes = list(path_rec.get("source_record_hashes") or [])
            has_edge_prov = (
                hop_count == 0
                or (
                    len(src_ids) == hop_count
                    and len(src_hashes) == hop_count
                    and all(bool(x) for x in src_ids)
                    and all(bool(h) for h in src_hashes)
                )
            )
            if not (has_ev_prov and has_edge_prov):
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "INSUFFICIENT_SOURCE_PROVENANCE",
                    "detail": f"Missing authoritative source or edge provenance (ev_prov={has_ev_prov}, edge_prov={has_edge_prov}).",
                    "lineage_status": "INCOMPLETE",
                })
                continue

            content_text = f"{ev_rec.get('raw_value', '')} {ev_rec.get('normalized_value', '')} {ev_rec.get('context', '')}".strip()
            if len(content_text) < 3:
                rejected_kg_records.append({
                    "evidence_id": ev_id,
                    "exclusion_reason": "INSUFFICIENT_SOURCE_PROVENANCE",
                    "detail": "Evidence content is empty or below minimum validity length.",
                    "lineage_status": "INCOMPLETE",
                })
                continue

            # B1.4: Zero-hop direct observable seed semantics
            is_zero_hop = (hop_count == 0)
            if is_zero_hop:
                zero_hop_direct_ids.add(ev_id)

            kg_candidates_by_ev[ev_id] = {
                "evidence_id": ev_id,
                "evidence_record": ev_rec,
                "path_record": path_rec,
                "is_zero_hop_direct": is_zero_hop,
                "kg_exclusive_contribution_eligible": not is_zero_hop,
                "originating_seed_id": start_nid,
                "originating_channel": path_rec.get("originating_channel"),
                "hop_count": hop_count,
                "relation_types": list(path_rec.get("relation_types") or []),
                "provenance_verified": True,
            }

        return {
            "eligible_start_nodes": eligible_starts,
            "rejected_start_nodes": rejected_starts,
            "observable_keyed_decisions": {f"{k[0]}|{k[1]}|{k[2]}": v for k, v in obs_keyed.items()},
            "kg_candidates_by_ev": kg_candidates_by_ev,
            "rejected_kg_records": rejected_kg_records,
            "zero_hop_direct_ids": zero_hop_direct_ids,
            "missing_or_incomplete_info": missing_info,
        }

    def fuse(
        self,
        ticket: Any,
        *,
        flat_results: Optional[List[RetrievalResult]] = None,
        a52_r2_result: Optional[Dict[str, Any]] = None,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
        evidence_catalog: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Execute quality-gated, novelty-aware, budget-bounded fusion (Checkpoints B1-B5)."""
        self._enforce_runtime_isolation(ticket, a52_r2_result, runtime_graph, evidence_catalog, kwargs)
        ticket_id, query_text, ticket_fps = _extract_ticket_text(ticket)
        flat_list = list(flat_results or [])
        top_k_n = self.config.flat_top_k_boundary

        # B1: Consumer eligibility gate on A5.2-R2
        gate = self._validate_a52_r2_consumer_gate(
            a52_r2_result, runtime_graph=runtime_graph, evidence_catalog=evidence_catalog
        )
        kg_by_ev: Dict[str, Dict[str, Any]] = gate["kg_candidates_by_ev"]
        rejected_kg_map: Dict[str, Dict[str, Any]] = {r["evidence_id"]: r for r in gate["rejected_kg_records"]}

        # B2: Candidate union & origin attribution
        flat_by_ev: Dict[str, Tuple[int, RetrievalResult]] = {}
        for rank_idx, fr in enumerate(flat_list, 1):
            if fr.evidence_id not in flat_by_ev:
                flat_by_ev[fr.evidence_id] = (rank_idx, fr)

        all_ev_ids = sorted(set(flat_by_ev.keys()) | set(kg_by_ev.keys()) | set(rejected_kg_map.keys()))

        union_records: List[Dict[str, Any]] = []
        origin_counts = {"FLAT_ONLY": 0, "KG_ONLY": 0, "DUAL_ORIGIN": 0}
        for ev_id in all_ev_ids:
            in_flat = ev_id in flat_by_ev
            in_kg_valid = ev_id in kg_by_ev
            in_kg_rej = ev_id in rejected_kg_map

            flat_rank = flat_by_ev[ev_id][0] if in_flat else None
            flat_item = flat_by_ev[ev_id][1] if in_flat else None
            in_flat_top_k = (flat_rank is not None and flat_rank <= top_k_n)

            if in_flat and (in_kg_valid or in_kg_rej):
                origin = "DUAL_ORIGIN"
            elif in_flat:
                origin = "FLAT_ONLY"
            else:
                origin = "KG_ONLY"
            origin_counts[origin] += 1

            # Check prohibited flat evidence too
            if in_flat and flat_item is not None:
                ev_rec = _resolve_evidence_record(ev_id, runtime_graph=runtime_graph, evidence_catalog=evidence_catalog, flat_item=flat_item)
                if ev_rec and is_prohibited_runtime_evidence(ev_rec, strict_role_and_provenance=False):
                    union_records.append({
                        "evidence_id": ev_id,
                        "origin": origin,
                        "in_flat_candidate_pool": in_flat,
                        "in_flat_top_k": in_flat_top_k,
                        "original_flat_rank": flat_rank,
                        "eligible": False,
                        "decision_reason": "PROHIBITED_RUNTIME_EVIDENCE",
                        "score": 0.0,
                        "token_cost": 0,
                    })
                    continue
            else:
                ev_rec = kg_by_ev[ev_id]["evidence_record"] if in_kg_valid else None

            if not in_flat and in_kg_rej and not in_kg_valid:
                rej = rejected_kg_map[ev_id]
                union_records.append({
                    "evidence_id": ev_id,
                    "origin": origin,
                    "in_flat_candidate_pool": False,
                    "in_flat_top_k": False,
                    "original_flat_rank": None,
                    "eligible": False,
                    "decision_reason": rej["exclusion_reason"],
                    "exclusion_detail": rej["detail"],
                    "lineage_status": rej.get("lineage_status"),
                    "score": 0.0,
                    "token_cost": 0,
                })
                continue

            assert ev_rec is not None
            ev_text = f"{ev_rec.get('raw_value', '')} {ev_rec.get('normalized_value', '')} {ev_rec.get('context', '')}".strip()
            tok_cost = _estimate_tokens(ev_text, self.config.chars_per_token_estimate)

            # B3: Quality-gated scoring (reuse ScoreNormalizer + GraphCandidateScorer)
            s_graph = 0.0
            q_sim = 0.0
            kg_info = kg_by_ev.get(ev_id)
            if kg_info is not None:
                rels = kg_info["relation_types"]
                rel_prior = min([RELATION_PRIORS.get(r, 0.70) for r in rels]) if rels else 0.70
                q_tokens = set(tokenize_text(query_text))
                q_sim = self.graph_scorer.compute_query_similarity(q_tokens, ev_text)
                hop_pen = 0.15 * max(0, kg_info["hop_count"] - 1)
                seed_rel = 1.0 if not kg_info["is_zero_hop_direct"] else 0.5
                s_graph = max(0.0, min(1.0, 0.40 * q_sim + 0.35 * seed_rel + 0.25 * rel_prior - hop_pen))

            ticket_obs = list(getattr(ticket, "observables", []) or []) if not isinstance(ticket, dict) else list(ticket.get("observables", []) or [])
            final_score, score_trace = self.normalizer.compute_fusion_score(
                raw_retrieval_score=float(flat_item.fused_score or 0.0) if (in_flat and flat_item) else None,
                retrieval_rank=flat_rank,
                retrieval_method=flat_item.retrieval_method if (in_flat and flat_item) else None,
                raw_graph_score=s_graph if kg_info is not None else None,
                graph_hops=kg_info["hop_count"] if kg_info is not None else None,
                source=str(ev_rec.get("source") or "default"),
                evidence_role=ev_rec.get("evidence_role"),
                ticket_text=query_text,
                observables=ticket_obs,
                evidence_text=ev_text,
            )
            s_tkt = float(score_trace.get("ticket_match_score", 0.0))

            # Quality gate for KG_ONLY candidates
            ev_type_low = str(ev_rec.get("evidence_type") or "").lower()
            ev_role_low = str(ev_rec.get("evidence_role") or "").lower()
            detection_relevant = (ev_type_low in DETECTION_RELEVANT_TYPES) or (ev_role_low in DETECTION_RELEVANT_TYPES)

            if origin == "KG_ONLY":
                if not detection_relevant or (s_tkt < self.config.min_kg_ticket_match and q_sim < 0.10) or final_score < self.config.min_kg_quality_score:
                    union_records.append({
                        "evidence_id": ev_id,
                        "origin": origin,
                        "in_flat_candidate_pool": False,
                        "in_flat_top_k": False,
                        "original_flat_rank": None,
                        "eligible": False,
                        "decision_reason": "BELOW_RELEVANCE_THRESHOLD",
                        "exclusion_detail": f"ticket_match={s_tkt:.3f}, q_sim={q_sim:.3f}, final_score={final_score:.3f}, detection_relevant={detection_relevant}",
                        "score": round(final_score, 4),
                        "score_trace": score_trace,
                        "token_cost": tok_cost,
                        "is_zero_hop_direct": kg_info["is_zero_hop_direct"] if kg_info else False,
                        "kg_exclusive_contribution_eligible": False,
                    })
                    continue

            union_records.append({
                "evidence_id": ev_id,
                "origin": origin,
                "source": ev_rec.get("source"),
                "evidence_type": ev_rec.get("evidence_type"),
                "evidence_role": ev_rec.get("evidence_role"),
                "in_flat_candidate_pool": in_flat,
                "in_flat_top_k": in_flat_top_k,
                "original_flat_rank": flat_rank,
                "flat_score": round(float(flat_item.fused_score or flat_item.raw_score or 0.0), 4) if flat_item else None,
                "is_zero_hop_direct": kg_info["is_zero_hop_direct"] if kg_info else False,
                "kg_exclusive_contribution_eligible": (origin == "KG_ONLY" and kg_info is not None and kg_info["kg_exclusive_contribution_eligible"]),
                "path_record": kg_info["path_record"] if kg_info else None,
                "eligible": True,
                "decision_reason": None,
                "score": round(final_score, 4),
                "score_trace": score_trace,
                "ev_text": ev_text,
                "ev_tokens": set(tokenize_text(ev_text)),
                "content_hash": hashlib.sha256(ev_text.lower().encode("utf-8")).hexdigest(),
                "token_cost": tok_cost,
            })

        # B4: Deterministic ranking, deduplication, novelty check, and budget selection
        eligible_pool = [r for r in union_records if r["eligible"]]
        eligible_pool.sort(key=lambda r: (-r["score"], r["original_flat_rank"] or 9999, r["evidence_id"]))

        selected_records: List[Dict[str, Any]] = []
        excluded_records: List[Dict[str, Any]] = [r for r in union_records if not r["eligible"]]
        seen_hashes: Set[str] = set()
        selected_token_sets: List[Tuple[str, Set[str]]] = []
        tokens_used = 0

        for cand in eligible_pool:
            chash = cand["content_hash"]
            if chash in seen_hashes:
                cand["eligible"] = False
                cand["decision_reason"] = "DUPLICATE_EVIDENCE"
                excluded_records.append(cand)
                continue

            # Novelty / redundancy check (preserve independent sources if different source catalog)
            ctoks = cand["ev_tokens"]
            is_redundant = False
            for src_prev, prev_toks in selected_token_sets:
                if ctoks and prev_toks and src_prev == cand.get("source"):
                    jacc = len(ctoks & prev_toks) / float(len(ctoks | prev_toks))
                    if jacc >= self.config.redundancy_jaccard_threshold:
                        is_redundant = True
                        break
            if is_redundant:
                cand["eligible"] = False
                cand["decision_reason"] = "REDUNDANT_INFORMATION"
                excluded_records.append(cand)
                continue

            if len(selected_records) >= self.config.max_supporting_evidence or (tokens_used + cand["token_cost"]) > self.config.max_context_tokens:
                cand["eligible"] = False
                cand["decision_reason"] = "BELOW_FUSION_BUDGET_CUTOFF"
                excluded_records.append(cand)
                continue

            seen_hashes.add(chash)
            selected_token_sets.append((str(cand.get("source") or ""), ctoks))
            tokens_used += cand["token_cost"]

            if cand["origin"] == "DUAL_ORIGIN":
                cand["decision_reason"] = "SELECTED_DUAL_ORIGIN_EVIDENCE"
            elif cand["origin"] == "KG_ONLY":
                cand["decision_reason"] = "SELECTED_RELEVANT_KG_EVIDENCE"
            else:
                cand["decision_reason"] = "SELECTED_RELEVANT_FLAT_EVIDENCE"
            cand["lifecycle_stage"] = "SELECTED"
            selected_records.append(cand)

        # Strip internal token sets before serialization
        for rec in selected_records + excluded_records:
            rec.pop("ev_tokens", None)
            rec.pop("ev_text", None)

        selected_ids = [r["evidence_id"] for r in selected_records]
        excluded_ids = [r["evidence_id"] for r in excluded_records]
        reasons_map = {r["evidence_id"]: r["decision_reason"] for r in (selected_records + excluded_records)}

        # B5: Explicit lifecycle & stage lineage flags (never overclaim INCLUDED/SERIALIZED/CITED/VERIFIED)
        return {
            "source_ticket_identity": {"ticket_id": ticket_id},
            "source_text_fingerprints": ticket_fps,
            "kg_projection": a52_r2_result.get("kg_projection", "kg_v2_runtime") if a52_r2_result else "none",
            "retrieval_and_fusion_config": self.config.to_dict(),
            "flat_candidates": [{"evidence_id": fr.evidence_id, "rank": idx, "score": fr.fused_score or fr.raw_score} for idx, fr in enumerate(flat_list, 1)],
            "kg_candidates": list(kg_by_ev.values()),
            "origin_attribution": origin_counts,
            "consumer_eligibility_gate": {
                "eligible_start_nodes": sorted(gate["eligible_start_nodes"]),
                "rejected_start_nodes": gate["rejected_start_nodes"],
                "zero_hop_direct_ids": sorted(gate["zero_hop_direct_ids"]),
                "rejected_kg_records": gate["rejected_kg_records"],
            },
            "selected_evidence_ids": selected_ids,
            "excluded_evidence_ids": excluded_ids,
            "selected_records": selected_records,
            "excluded_records": excluded_records,
            "selection_and_exclusion_reasons": reasons_map,
            "budget_consumption": {
                "evidence_count_used": len(selected_records),
                "max_supporting_evidence": self.config.max_supporting_evidence,
                "estimated_tokens_used": tokens_used,
                "max_context_tokens": self.config.max_context_tokens,
                "token_estimation_rule": f"ceil(len(cleaned_text) / {self.config.chars_per_token_estimate})",
            },
            "duplicate_and_redundancy_info": {
                "duplicate_excluded_ids": [r["evidence_id"] for r in excluded_records if r["decision_reason"] == "DUPLICATE_EVIDENCE"],
                "redundant_excluded_ids": [r["evidence_id"] for r in excluded_records if r["decision_reason"] == "REDUNDANT_INFORMATION"],
            },
            "missing_or_incomplete_info": gate["missing_or_incomplete_info"],
            "hypothesis_semantics": {
                "accepted_technique_link": "DETERMINISTIC_RETRIEVAL_HYPOTHESIS_NOT_EXECUTION_PROOF",
                "observed_ioc_identity": "OBSERVED_IOC_IDENTITY_NOT_MALICIOUS_PROOF",
                "relevance_score": "DETERMINISTIC_HEURISTIC_RELEVANCE_NOT_PROBABILITY",
                "stix_identity": "STIX_TAXONOMY_IDENTITY_NOT_INCIDENT_VERIFICATION",
            },
            "evidence_lifecycle": {
                "discovered_count": len(all_ev_ids),
                "selected_count": len(selected_records),
                "included_in_context": False,
                "serialized_to_llm": False,
                "cited_in_output": False,
                "verified_contribution": False,
            },
            "stage_lineage_flags": {
                "flat_evidence_discovered": len(flat_list) > 0,
                "kg_evidence_discovered": len(kg_by_ev) > 0,
                "evidence_selected_by_fusion": len(selected_records) > 0,
                "kg_exclusive_evidence_selected": any(r["origin"] == "KG_ONLY" and r.get("kg_exclusive_contribution_eligible") for r in selected_records),
                "evidence_included_in_context": False,
                "evidence_serialized_to_llm": False,
                "evidence_cited_and_verified": False,
            },
        }
