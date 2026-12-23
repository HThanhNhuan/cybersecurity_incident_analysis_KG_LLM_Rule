"""AW09-WP02A.5-A5.3-R1 — Origin-Fair, Detection-Oriented Complementary Evidence Fusion.

Versioned A5.3-R1 extension addressing structural score asymmetry (0.40R),
strict actual-graph consumer integrity (C1), origin-independent common relevance (C2),
grounded relational relevance (C3), detection knowledge units (C4), and
complementary marginal-utility selection (C5) for M2 (flat) vs M3 (KG-assisted).
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.fusion.fusion_config import DEFAULT_SOURCE_RELIABILITY_POLICY
from backend.graph.adaptive.graph_candidate_scorer import RELATION_PRIORS
from backend.graph.graph_schema import EvidenceNode, GraphScope, KGEdge
from backend.graph.knowledge_graph_builder import EvaluationLabelStore, RuntimeKnowledgeGraph
from backend.models.retrieval_result import RetrievalResult
from backend.services.hybrid_retrieval_service import is_prohibited_runtime_evidence
from backend.tickets.enrichment.behavioral_entity_linker import _scan_forbidden_keys_recursive

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.\-]*[a-z0-9]|[a-z0-9]{2,}", re.IGNORECASE)
ATTACK_ID_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
FIELD_HINT_RE = re.compile(
    r"\b(CommandLine|ParentImage|Image|TargetFilename|TargetObject|QueryName|GrantedAccess|DestinationIp|SourceIp|ScriptBlockText|EventID)\b"
)
LOGSOURCE_HINT_RE = re.compile(
    r"\b(process_creation|file_event|registry_event|dns_query|network_connection|process_access|powershell|sysmon|security)\b",
    re.IGNORECASE,
)

STOPWORDS: Set[str] = {
    "the", "and", "for", "with", "from", "that", "this", "into", "over", "via",
    "using", "used", "use", "may", "can", "are", "was", "were", "been", "have",
    "has", "had", "such", "their", "they", "them", "when", "where", "which",
    "while", "also", "other", "some", "more", "most", "into", "onto", "upon",
}

DETECTION_RELEVANT_TYPES: Set[str] = {
    "detection", "analytic", "strategy", "detection_strategy", "attack_mapping",
    "telemetry", "sigma_rule", "reference_knowledge", "source_claim", "observation",
    "derived", "technique", "mitigation",
}


@dataclass
class ComplementaryFusionConfig:
    """Explicit configuration for A5.3-R1 common relevance & utility selection."""

    version: str = "a53_r1_complementary_v1"
    enable_graph_contribution: bool = True  # False => M2 (flat-only), True => M3 (KG-assisted)
    max_supporting_evidence: int = 10
    max_context_tokens: int = 2000
    flat_top_k_boundary: int = 10
    chars_per_token_estimate: int = 4

    # Utility weights (identical across origins)
    w_relevance: float = 0.45
    w_relational: float = 0.20
    w_knowledge: float = 0.20
    w_source: float = 0.15
    w_redundancy: float = 0.25

    min_common_relevance: float = 0.12
    min_utility_threshold: float = 0.18
    exact_match_anchor_protection: bool = True
    source_reliability_policy: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_SOURCE_RELIABILITY_POLICY))

    def compute_config_hash(self) -> str:
        payload = (
            f"{self.version}|{self.enable_graph_contribution}|{self.max_supporting_evidence}|"
            f"{self.max_context_tokens}|{self.w_relevance}|{self.w_relational}|"
            f"{self.w_knowledge}|{self.w_source}|{self.w_redundancy}|{self.min_common_relevance}|{self.min_utility_threshold}"
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "enable_graph_contribution": self.enable_graph_contribution,
            "max_supporting_evidence": self.max_supporting_evidence,
            "max_context_tokens": self.max_context_tokens,
            "flat_top_k_boundary": self.flat_top_k_boundary,
            "weights": {
                "w_relevance": self.w_relevance,
                "w_relational": self.w_relational,
                "w_knowledge": self.w_knowledge,
                "w_source": self.w_source,
                "w_redundancy": self.w_redundancy,
            },
            "min_common_relevance": self.min_common_relevance,
            "min_utility_threshold": self.min_utility_threshold,
            "exact_match_anchor_protection": self.exact_match_anchor_protection,
            "config_hash": self.compute_config_hash(),
        }


def tokenize_preserving_identifiers(text: str) -> List[str]:
    """Tokenize preserving internal dots/dashes/underscores while stripping sentence punctuation (C2)."""
    if not text:
        return []
    out: List[str] = []
    for tok in TOKEN_RE.findall(text.lower()):
        cleaned = tok.strip("._-")
        if len(cleaned) >= 2 and cleaned not in STOPWORDS:
            out.append(cleaned)
    return out


def _estimate_tokens(text: str, chars_per_token: int = 4) -> int:
    cleaned = (text or "").strip()
    return max(1, (len(cleaned) + chars_per_token - 1) // chars_per_token) if cleaned else 0


def _extract_ticket_info(ticket: Any) -> Tuple[str, str, str, str, Dict[str, str], List[Dict[str, str]]]:
    if isinstance(ticket, dict):
        tid = str(ticket.get("ticket_id") or "unknown")
        title = str(ticket.get("title") or "")
        body = str(ticket.get("description") or ticket.get("raw_text") or ticket.get("raw_content") or "")
        raw_obs = list(ticket.get("observables") or [])
    else:
        tid = str(getattr(ticket, "ticket_id", None) or "unknown")
        title = str(getattr(ticket, "title", None) or "")
        body = str(getattr(ticket, "description", None) or getattr(ticket, "raw_text", None) or getattr(ticket, "raw_content", None) or "")
        raw_obs = list(getattr(ticket, "observables", []) or [])

    fps = {
        "title_sha256": hashlib.sha256(title.encode("utf-8")).hexdigest(),
        "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }

    actionable_obs: List[Dict[str, str]] = []
    for obs in raw_obs:
        is_d = isinstance(obs, dict)
        role_raw = (obs.get("role") if is_d else getattr(obs, "role", "INDICATOR")) or "INDICATOR"
        role = str(getattr(role_raw, "value", role_raw)).upper()
        otype = str((obs.get("type") if is_d else getattr(obs, "type", "other")) or "other").lower()
        val = str(
            (obs.get("normalized_value") if is_d else getattr(obs, "normalized_value", None))
            or (obs.get("raw_value") if is_d else getattr(obs, "raw_value", None))
            or (obs.get("value") if is_d else getattr(obs, "value", None))
            or ""
        ).strip()
        if not val or role in ("SOURCE_CONTEXT", "ATTACK_REFERENCE"):
            continue
        actionable_obs.append({"type": otype, "value": val, "role": role})

    return tid, title, body, f"{title} {body}".strip(), fps, actionable_obs


def _boundary_match(needle: str, haystack: str) -> bool:
    if not needle or not haystack:
        return False
    pat = re.compile(rf"(?<![A-Za-z0-9_.\-]){re.escape(needle)}(?![A-Za-z0-9_.\-])", re.IGNORECASE)
    return bool(pat.search(haystack))


def _gather_consistent_evidence_record(
    ev_id: str,
    *,
    runtime_graph: Optional[RuntimeKnowledgeGraph],
    evidence_catalog: Optional[Dict[str, Any]],
    flat_item: Optional[RetrievalResult],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Cross-check evidence metadata across catalog, graph, and flat sources without silent overwrites (C1.3)."""
    sources: List[Dict[str, Any]] = []
    if evidence_catalog and ev_id in evidence_catalog:
        rec = evidence_catalog[ev_id]
        sources.append(dict(rec) if isinstance(rec, dict) else rec.model_dump())

    if runtime_graph is not None:
        ev_node = runtime_graph.evidence_by_id.get(ev_id) or runtime_graph.get_node(f"evidence:{ev_id}")
        if isinstance(ev_node, EvidenceNode):
            sources.append({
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
            })

    if flat_item is not None:
        meta = dict(flat_item.metadata or {}) if isinstance(flat_item.metadata, dict) else {}
        sources.append({
            "evidence_id": flat_item.evidence_id,
            "source": flat_item.source,
            "source_record_id": meta.get("source_record_id"),
            "evidence_role": meta.get("evidence_role"),  # Never default missing role to 'observation' (C1.3)
            "evidence_type": flat_item.evidence_type,
            "raw_value": flat_item.raw_value,
            "normalized_value": flat_item.normalized_value,
            "context": flat_item.context or "",
            "quality_flags": list(flat_item.quality_flags or []),
            "provenance": dict(flat_item.provenance) if flat_item.provenance else None,
            "metadata": meta,
        })

    if not sources:
        return None, "MISSING_EVIDENCE_RECORD"

    # Reject if ANY source indicates prohibited runtime evidence or conflicting safety roles
    roles_seen = {str(s.get("evidence_role")).strip().lower() for s in sources if s.get("evidence_role") is not None}
    for s in sources:
        if is_prohibited_runtime_evidence(s, strict_role_and_provenance=False):
            return None, "PROHIBITED_RUNTIME_EVIDENCE"
    if len(roles_seen) > 1 and ("benchmark_ground_truth" in roles_seen or "evaluation_only" in roles_seen):
        return None, "PROHIBITED_RUNTIME_EVIDENCE"

    merged = dict(sources[0])
    for s in sources[1:]:
        for k in ("source", "source_record_id", "evidence_role", "evidence_type", "raw_value", "normalized_value", "context", "provenance"):
            if not merged.get(k) and s.get(k):
                merged[k] = s[k]
    return merged, None


def _extract_knowledge_units(
    ev_id: str,
    ev_rec: Dict[str, Any],
    *,
    path_rec: Optional[Dict[str, Any]],
    enable_graph_units: bool,
) -> List[Dict[str, Any]]:
    """Extract source-grounded detection knowledge units without fabricating metadata (C4)."""
    units: List[Dict[str, Any]] = []
    ev_text = f"{ev_rec.get('raw_value', '')} {ev_rec.get('normalized_value', '')} {ev_rec.get('context', '')}".strip()
    src = str(ev_rec.get("source") or "UNKNOWN")
    prov = {"source": src, "source_record_id": ev_rec.get("source_record_id")}
    ev_role = str(ev_rec.get("evidence_role") or "").lower()
    ev_type = str(ev_rec.get("evidence_type") or "").lower()
    g_status = "GROUNDED_REFERENCE" if ev_role == "reference_knowledge" else "GROUNDED_INCIDENT"

    def _add_unit(utype: str, val: str, *, gpath: Optional[List[str]] = None) -> None:
        uid = hashlib.sha256(f"{utype}|{val.strip().lower()}".encode("utf-8")).hexdigest()[:16]
        units.append({
            "unit_id": f"ku:{utype.lower()}:{uid}",
            "unit_type": utype,
            "grounded_value": val.strip(),
            "supporting_evidence_ids": [ev_id],
            "source_provenance": prov,
            "actual_graph_path": gpath,
            "grounding_status": g_status,
        })

    for tech in sorted({m.upper() for m in ATTACK_ID_RE.findall(ev_text)}):
        _add_unit("ATTACK_TECHNIQUE_REFERENCE", tech)

    for fld in sorted(set(FIELD_HINT_RE.findall(ev_text))):
        _add_unit("FIELD_GUIDANCE", fld)

    for ls in sorted({m.lower() for m in LOGSOURCE_HINT_RE.findall(ev_text)}):
        _add_unit("LOGSOURCE_CATEGORY", ls)

    if ev_type in ("analytic", "sigma_rule", "detection", "detection_strategy") or "detect" in ev_text.lower():
        utype = "DETECTION_STRATEGY" if "strategy" in ev_type else ("ANALYTIC" if "analytic" in ev_type else "INCIDENT_OBSERVATION")
        _add_unit(utype, ev_text[:180])

    if enable_graph_units and path_rec is not None and path_rec.get("hop_count", 0) >= 1:
        rels = path_rec.get("relation_types") or []
        seed_id = path_rec.get("originating_seed_id") or ""
        if rels and seed_id:
            _add_unit("RELEVANT_RELATIONSHIP", f"{seed_id}->{'->'.join(rels)}->{ev_id}", gpath=path_rec.get("edge_ids"))

    return units


class ComplementaryKGFusionService:
    """Origin-fair, detection-oriented complementary evidence fusion (A5.3-R1)."""

    def __init__(self, config: Optional[ComplementaryFusionConfig] = None) -> None:
        self.config = config or ComplementaryFusionConfig()

    def _validate_consumer_integrity(
        self,
        ticket_id: str,
        ticket_fps: Dict[str, str],
        a52_r2_result: Optional[Dict[str, Any]],
        *,
        runtime_graph: Optional[RuntimeKnowledgeGraph],
    ) -> Dict[str, Any]:
        """Checkpoint C1: Strict verification against actual RuntimeKnowledgeGraph objects and A5.2-R2 seeds."""
        if not a52_r2_result or not self.config.enable_graph_contribution:
            return {
                "eligible_start_nodes": set(),
                "verified_kg_by_ev": {},
                "rejected_kg_by_ev": {},
                "zero_hop_direct_ids": set(),
                "fingerprint_verified": True if not a52_r2_result else None,
            }

        # C1.1: Ticket identity & fingerprint verification
        r2_tid = a52_r2_result.get("source_ticket_id")
        if r2_tid is not None and r2_tid != ticket_id:
            raise ValueError(f"TICKET_ID_MISMATCH: fusion={ticket_id!r}, a52_r2={r2_tid!r}")
        r2_fps = a52_r2_result.get("source_text_fingerprints") or {}
        if r2_fps.get("title_sha256") and r2_fps["title_sha256"] != ticket_fps["title_sha256"]:
            raise ValueError("TICKET_FINGERPRINT_MISMATCH: title_sha256 mismatch.")
        if r2_fps.get("body_sha256") and r2_fps["body_sha256"] != ticket_fps["body_sha256"]:
            raise ValueError("TICKET_FINGERPRINT_MISMATCH: body_sha256 mismatch.")

        sr = a52_r2_result.get("seed_resolution") or {}
        eligible_beh = set(sr.get("eligible_behavioral_seeds") or []) & set(sr.get("resolved_behavioral_seeds") or [])
        eligible_obs = set(sr.get("eligible_observable_seeds") or []) & set(sr.get("resolved_observable_seeds") or [])
        allowed_starts = eligible_beh | eligible_obs

        # C1.2: Enforce conflicted_values across all channels
        conflicted_vals: Set[str] = set()
        for k, dinfo in (a52_r2_result.get("observable_decisions") or {}).items():
            if not dinfo.get("eligible_as_seed", False):
                conflicted_vals.add(k.lower())
        for cand in a52_r2_result.get("all_candidates") or []:
            dec = str(cand.get("acceptance_decision") or "")
            if dec in ("CONFLICTING_OBSERVATION_ABSTAINED", "NEGATED_OR_HYPOTHETICAL"):
                sp_txt = str(((cand.get("observation_span") or {}).get("text")) or "").strip().lower()
                if sp_txt:
                    conflicted_vals.add(sp_txt)

        eligible_starts: Set[str] = set()
        for s_nid in (sr.get("actual_traversal_start_nodes") or []):
            if s_nid not in allowed_starts:
                continue
            if runtime_graph is not None and runtime_graph.get_node(s_nid) is None:
                continue
            eligible_starts.add(s_nid)

        disc_ev_set = set(a52_r2_result.get("discovered_evidence_ids") or [])
        traversed_edge_map = {e["edge_id"]: e for e in (a52_r2_result.get("traversed_edges") or []) if e.get("edge_id")}

        verified_kg_by_ev: Dict[str, Dict[str, Any]] = {}
        rejected_kg_by_ev: Dict[str, Dict[str, Any]] = {}
        zero_hop_direct_ids: Set[str] = set()

        for inc in a52_r2_result.get("incomplete_or_unverified_evidence_lineage") or []:
            eid = str(inc.get("evidence_id") or "")
            if eid:
                rejected_kg_by_ev[eid] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": inc.get("reason", "INCOMPLETE")}

        for path_rec in a52_r2_result.get("actual_evidence_paths") or []:
            ev_id = str(path_rec.get("evidence_id") or "")
            if not ev_id:
                continue

            start_nid = path_rec.get("originating_seed_id")
            if start_nid not in eligible_starts:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "NON_ELIGIBLE_SEED", "detail": f"Unauthorized or missing seed '{start_nid}'."}
                continue

            if ev_id not in disc_ev_set or path_rec.get("lineage_status") != "VERIFIED_ACTUAL_PATH":
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "Not in discovered_evidence_ids or not VERIFIED_ACTUAL_PATH."}
                continue

            # Must verify against actual RuntimeKnowledgeGraph objects (C1.1)
            if runtime_graph is None:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "RuntimeKnowledgeGraph unavailable for actual path verification."}
                continue

            ev_nid = f"evidence:{ev_id}"
            ev_node = runtime_graph.evidence_by_id.get(ev_id) or runtime_graph.get_node(ev_nid)
            if not isinstance(ev_node, EvidenceNode):
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "Terminal EvidenceNode missing from RuntimeKnowledgeGraph."}
                continue

            edge_ids = list(path_rec.get("edge_ids") or [])
            hop_count = int(path_rec.get("hop_count", len(edge_ids)))
            dirs = list(path_rec.get("traversal_directions") or [])
            rels = list(path_rec.get("relation_types") or [])
            if hop_count != len(edge_ids) or len(dirs) != hop_count or len(rels) != hop_count:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "Inconsistent hop_count/edge_ids/directions/relations."}
                continue

            if hop_count == 0:
                if ev_nid != start_nid:
                    rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "Zero-hop path start != evidence node."}
                    continue
                if ev_node.normalized_value and str(ev_node.normalized_value).strip().lower() in conflicted_vals:
                    rejected_kg_by_ev[ev_id] = {"exclusion_reason": "NON_ELIGIBLE_SEED", "detail": "Observable value conflicted/abstained."}
                    continue
                zero_hop_direct_ids.add(ev_id)
                verified_kg_by_ev[ev_id] = {
                    "path_record": path_rec,
                    "edges": [],
                    "is_zero_hop_direct": True,
                    "kg_exclusive_contribution_eligible": False,
                }
                continue

            curr = start_nid
            verified_edges: List[KGEdge] = []
            path_ok = True
            fail_detail = ""
            for idx, eid in enumerate(edge_ids):
                if eid not in traversed_edge_map:
                    path_ok, fail_detail = False, f"Edge '{eid}' not in traversed_edges."
                    break
                kg_edge = runtime_graph.edges.get(eid)
                if kg_edge is None:
                    path_ok, fail_detail = False, f"Edge '{eid}' missing from RuntimeKnowledgeGraph."
                    break
                if kg_edge.graph_scope == GraphScope.EVALUATION_ONLY or not kg_edge.is_traversable:
                    path_ok, fail_detail = False, f"Edge '{eid}' has prohibited scope or is non-traversable."
                    break
                if kg_edge.relation_type.value != rels[idx]:
                    path_ok, fail_detail = False, f"Relation mismatch on '{eid}': {kg_edge.relation_type.value} != {rels[idx]}."
                    break
                if dirs[idx] == "FORWARD" and kg_edge.source_id == curr:
                    curr = kg_edge.target_id
                elif dirs[idx] == "REVERSE" and kg_edge.target_id == curr:
                    curr = kg_edge.source_id
                else:
                    path_ok, fail_detail = False, f"Endpoint/direction connectivity broken at edge '{eid}'."
                    break
                # Verify edge provenance
                if not kg_edge.provenance or not kg_edge.provenance.source_record_id or not kg_edge.provenance.source_record_hash:
                    path_ok, fail_detail = False, f"Missing authoritative edge provenance on '{eid}'."
                    break
                verified_edges.append(kg_edge)

            if not path_ok or curr != ev_nid:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": fail_detail or "Path did not terminate at EvidenceNode."}
                continue

            verified_kg_by_ev[ev_id] = {
                "path_record": path_rec,
                "edges": verified_edges,
                "is_zero_hop_direct": False,
                "kg_exclusive_contribution_eligible": True,
            }

        # Mark discovered IDs absent from path records as INCOMPLETE (C1.4)
        for ev_id in disc_ev_set:
            if ev_id not in verified_kg_by_ev and ev_id not in rejected_kg_by_ev:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "Discovered evidence ID absent from actual_evidence_paths."}

        return {
            "eligible_start_nodes": eligible_starts,
            "verified_kg_by_ev": verified_kg_by_ev,
            "rejected_kg_by_ev": rejected_kg_by_ev,
            "zero_hop_direct_ids": zero_hop_direct_ids,
            "fingerprint_verified": True,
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
        """Run C1-C5 origin-fair complementary evidence fusion."""
        for name, obj in [("ticket", ticket), ("a52_r2_result", a52_r2_result), ("runtime_graph", runtime_graph), ("evidence_catalog", evidence_catalog)]:
            if isinstance(obj, EvaluationLabelStore):
                raise TypeError(f"EvaluationLabelStore forbidden in ComplementaryKGFusionService ({name}).")
        for k, v in kwargs.items():
            if isinstance(v, EvaluationLabelStore):
                raise TypeError(f"EvaluationLabelStore forbidden ({k}).")
        _scan_forbidden_keys_recursive(ticket if isinstance(ticket, dict) else (ticket.model_dump() if hasattr(ticket, "model_dump") else {}))
        if isinstance(a52_r2_result, dict):
            _scan_forbidden_keys_recursive(a52_r2_result)
        if kwargs:
            _scan_forbidden_keys_recursive(kwargs)

        ticket_id, title, body, query_text, ticket_fps, actionable_obs = _extract_ticket_info(ticket)
        flat_list = list(flat_results or [])
        flat_by_ev: Dict[str, Tuple[int, RetrievalResult]] = {}
        for idx, fr in enumerate(flat_list, 1):
            if fr.evidence_id not in flat_by_ev:
                flat_by_ev[fr.evidence_id] = (idx, fr)

        c1 = self._validate_consumer_integrity(ticket_id, ticket_fps, a52_r2_result, runtime_graph=runtime_graph)
        verified_kg = c1["verified_kg_by_ev"]
        rejected_kg = c1["rejected_kg_by_ev"]
        raw_kg_disc = set((a52_r2_result or {}).get("discovered_evidence_ids") or [])

        all_ev_ids = sorted(set(flat_by_ev.keys()) | set(verified_kg.keys()) | set(rejected_kg.keys()))

        # Build union & compute IDF over candidate union for origin-independent common relevance (C2)
        resolved_recs: Dict[str, Optional[Dict[str, Any]]] = {}
        safety_errors: Dict[str, str] = {}
        ev_texts: Dict[str, str] = {}
        ev_tokens_map: Dict[str, List[str]] = {}
        df: Counter = Counter()

        for ev_id in all_ev_ids:
            fr = flat_by_ev[ev_id][1] if ev_id in flat_by_ev else None
            rec, err = _gather_consistent_evidence_record(ev_id, runtime_graph=runtime_graph, evidence_catalog=evidence_catalog, flat_item=fr)
            resolved_recs[ev_id] = rec
            if err:
                safety_errors[ev_id] = err
                continue
            assert rec is not None
            txt = f"{rec.get('raw_value', '')} {rec.get('normalized_value', '')} {rec.get('context', '')}".strip()
            ev_texts[ev_id] = txt
            toks = tokenize_preserving_identifiers(txt)
            ev_tokens_map[ev_id] = toks
            for t in set(toks):
                df[t] += 1

        q_tokens = set(tokenize_preserving_identifiers(query_text))
        q_attack_ids = {m.upper() for m in ATTACK_ID_RE.findall(query_text)}
        n_docs = max(1, len(ev_tokens_map))
        idf = {t: math.log((n_docs + 1.0) / (cnt + 1.0)) + 1.0 for t, cnt in df.items()}
        q_norm = math.sqrt(sum(idf.get(t, 1.0) ** 2 for t in q_tokens)) or 1.0

        pool_candidates: List[Dict[str, Any]] = []
        excluded_records: List[Dict[str, Any]] = []
        origin_counts = {"FLAT_ONLY": 0, "KG_ONLY": 0, "DUAL_ORIGIN": 0}

        for ev_id in all_ev_ids:
            in_flat = ev_id in flat_by_ev
            in_kg_ver = ev_id in verified_kg
            in_kg_rej = ev_id in rejected_kg
            flat_rank = flat_by_ev[ev_id][0] if in_flat else None
            flat_item = flat_by_ev[ev_id][1] if in_flat else None

            if in_flat and (in_kg_ver or in_kg_rej or ev_id in raw_kg_disc):
                origin = "DUAL_ORIGIN"
            elif in_flat:
                origin = "FLAT_ONLY"
            else:
                origin = "KG_ONLY"
            origin_counts[origin] += 1

            # Handle safety / missing / invalid KG-only records
            if ev_id in safety_errors:
                excluded_records.append({"evidence_id": ev_id, "origin": origin, "decision_reason": safety_errors[ev_id], "utility": 0.0, "token_cost": 0})
                continue
            if not in_flat and in_kg_rej and not in_kg_ver:
                excluded_records.append({"evidence_id": ev_id, "origin": origin, "decision_reason": rejected_kg[ev_id]["exclusion_reason"], "detail": rejected_kg[ev_id]["detail"], "utility": 0.0, "token_cost": 0})
                continue

            rec = resolved_recs[ev_id]
            assert rec is not None
            ev_text = ev_texts[ev_id]
            if len(ev_text) < 3 or not rec.get("source") or not (rec.get("source_record_id") or rec.get("provenance")):
                if origin == "KG_ONLY":
                    excluded_records.append({"evidence_id": ev_id, "origin": origin, "decision_reason": "INSUFFICIENT_SOURCE_PROVENANCE", "utility": 0.0, "token_cost": 0})
                    continue

            # C2: Origin-independent common relevance
            dtoks = Counter(ev_tokens_map.get(ev_id) or [])
            overlap = q_tokens & set(dtoks.keys())
            d_norm = math.sqrt(sum((min(3, dtoks[t]) * idf.get(t, 1.0)) ** 2 for t in dtoks)) or 1.0
            dot = sum(idf.get(t, 1.0) * (min(3, dtoks[t]) * idf.get(t, 1.0)) for t in overlap)
            lex_sim = min(1.0, dot / (q_norm * d_norm)) if overlap else 0.0

            obs_hit = any(_boundary_match(o["value"], ev_text) for o in actionable_obs)
            ev_atk_ids = {m.upper() for m in ATTACK_ID_RE.findall(ev_text)}
            atk_hit = bool(q_attack_ids & ev_atk_ids)

            common_rel = min(1.0, max(
                lex_sim,
                0.90 if obs_hit else 0.0,
                0.80 if atk_hit else 0.0,
            ))

            # C3: Grounded relational relevance (only for verified non-zero-hop paths when graph enabled)
            rel_support = 0.0
            kg_info = verified_kg.get(ev_id) if (self.config.enable_graph_contribution and in_kg_ver) else None
            if kg_info and not kg_info["is_zero_hop_direct"]:
                pr = kg_info["path_record"]
                edges: List[KGEdge] = kg_info["edges"]
                ch = pr.get("originating_channel")
                seed_sup = 0.85 if ch == "BEHAVIORAL_SEED" else (0.70 if ch == "OBSERVABLE_SEED" else 0.50)
                path_conf = min(e.confidence for e in edges)
                rel_use = min(RELATION_PRIORS.get(r, 0.70) for r in pr.get("relation_types", []))
                hop_decay = 1.0 / (1.0 + 0.25 * max(0, pr["hop_count"] - 1))
                rel_support = round(min(1.0, seed_sup * path_conf * rel_use * hop_decay), 4)

            rel_via: List[str] = []
            if lex_sim >= self.config.min_common_relevance:
                rel_via.append("DIRECT_CONTENT_RELEVANCE")
            if obs_hit:
                rel_via.append("EXACT_OBSERVABLE_SUPPORT")
            if atk_hit:
                rel_via.append("EXPLICIT_ATTACK_REF_MATCH")
            if rel_support > 0.0:
                rel_via.append("VERIFIED_RELATIONAL_RELEVANCE")

            # Source quality
            src_key = str(rec.get("source") or "default").lower()
            role_key = str(rec.get("evidence_role") or "").lower()
            src_qual = self.config.source_reliability_policy.get(
                f"{src_key}:{role_key}",
                self.config.source_reliability_policy.get(src_key, self.config.source_reliability_policy.get("default", 0.50)),
            )

            # C4: Grounded knowledge units
            kunits = _extract_knowledge_units(
                ev_id, rec, path_rec=kg_info["path_record"] if kg_info else None,
                enable_graph_units=self.config.enable_graph_contribution,
            )

            # Relevance gate (applies to ALL origins uniformly!)
            if common_rel < self.config.min_common_relevance and rel_support < 0.40:
                excluded_records.append({
                    "evidence_id": ev_id,
                    "origin": origin,
                    "common_relevance": round(common_rel, 4),
                    "relational_support": rel_support,
                    "decision_reason": "BELOW_RELEVANCE_THRESHOLD",
                    "utility": 0.0,
                    "token_cost": _estimate_tokens(ev_text, self.config.chars_per_token_estimate),
                })
                continue

            is_exact_anchor = bool(
                self.config.exact_match_anchor_protection
                and flat_item is not None
                and (flat_item.retrieval_method == "exact_match" or obs_hit)
            )

            pool_candidates.append({
                "evidence_id": ev_id,
                "origin": origin,
                "source": rec.get("source"),
                "evidence_type": rec.get("evidence_type"),
                "evidence_role": rec.get("evidence_role"),
                "in_flat_candidate_pool": in_flat,
                "in_flat_top_k": (flat_rank is not None and flat_rank <= self.config.flat_top_k_boundary),
                "original_flat_rank": flat_rank,
                "flat_score": round(float(flat_item.fused_score or flat_item.raw_score or 0.0), 4) if flat_item else None,
                "is_zero_hop_direct": kg_info["is_zero_hop_direct"] if kg_info else False,
                "effective_graph_support": bool(kg_info and not kg_info["is_zero_hop_direct"]),
                "kg_exclusive_contribution_eligible": bool(origin == "KG_ONLY" and kg_info and kg_info["kg_exclusive_contribution_eligible"]),
                "common_relevance": round(common_rel, 4),
                "relational_support": rel_support,
                "relevance_established_via": rel_via,
                "source_quality": round(src_qual, 4),
                "knowledge_units": kunits,
                "is_exact_anchor": is_exact_anchor,
                "tokens_set": set(ev_tokens_map.get(ev_id) or []),
                "content_hash": hashlib.sha256(ev_text.lower().encode("utf-8")).hexdigest(),
                "token_cost": _estimate_tokens(ev_text, self.config.chars_per_token_estimate),
            })

        # C5: Greedy marginal-utility selection under count & token budgets
        selected_records: List[Dict[str, Any]] = []
        selected_unit_ids: Set[str] = set()
        seen_hashes: Set[str] = set()
        selected_toks_by_src: List[Tuple[str, Set[str]]] = []
        tokens_used = 0
        remaining = list(pool_candidates)

        while remaining:
            # Score every remaining candidate's marginal utility given current selected set
            best_idx = -1
            best_key = (-1e9, -1, 9999, "")
            best_util = 0.0
            best_kn = 0.0
            best_red = 0.0
            best_new_units: List[str] = []

            for idx, cand in enumerate(remaining):
                c_units = {u["unit_id"] for u in cand["knowledge_units"]}
                new_units = sorted(c_units - selected_unit_ids)
                marg_kn = min(1.0, 0.35 * len(new_units)) if c_units else 0.0

                # Redundancy: exact hash OR high overlap within same source without new knowledge units
                max_jacc = 0.0
                for prev_src, prev_toks in selected_toks_by_src:
                    if cand["tokens_set"] and prev_toks and prev_src == cand.get("source"):
                        jacc = len(cand["tokens_set"] & prev_toks) / float(len(cand["tokens_set"] | prev_toks))
                        if jacc > max_jacc:
                            max_jacc = jacc
                red_pen = max_jacc if (max_jacc >= 0.75 and not new_units) else 0.0

                anchor_boost = 0.15 if cand["is_exact_anchor"] else 0.0
                util = (
                    self.config.w_relevance * cand["common_relevance"]
                    + self.config.w_relational * cand["relational_support"]
                    + self.config.w_knowledge * marg_kn
                    + self.config.w_source * cand["source_quality"]
                    - self.config.w_redundancy * red_pen
                    + anchor_boost
                )
                util = round(max(0.0, min(1.0, util)), 4)
                key = (util, 1 if cand["is_exact_anchor"] else 0, -(cand["original_flat_rank"] or 9999), "")
                # Deterministic tie-break: utility DESC, anchor DESC, original_flat_rank ASC, evidence_id ASC
                cmp_key = (util, 1 if cand["is_exact_anchor"] else 0, -(cand["original_flat_rank"] or 9999))
                if best_idx == -1 or cmp_key > best_key[:3] or (cmp_key == best_key[:3] and cand["evidence_id"] < remaining[best_idx]["evidence_id"]):
                    best_idx = idx
                    best_key = (util, 1 if cand["is_exact_anchor"] else 0, -(cand["original_flat_rank"] or 9999), cand["evidence_id"])
                    best_util = util
                    best_kn = round(marg_kn, 4)
                    best_red = round(red_pen, 4)
                    best_new_units = new_units

            cand = remaining.pop(best_idx)
            if cand["content_hash"] in seen_hashes:
                cand["decision_reason"] = "DUPLICATE_EVIDENCE"
                cand["utility"] = best_util
                excluded_records.append(cand)
                continue
            if best_red >= 0.85 and not best_new_units:
                cand["decision_reason"] = "REDUNDANT_INFORMATION"
                cand["utility"] = best_util
                excluded_records.append(cand)
                continue
            if best_util < self.config.min_utility_threshold and not cand["is_exact_anchor"]:
                cand["decision_reason"] = "BELOW_RELEVANCE_THRESHOLD"
                cand["utility"] = best_util
                excluded_records.append(cand)
                continue
            if len(selected_records) >= self.config.max_supporting_evidence or (tokens_used + cand["token_cost"]) > self.config.max_context_tokens:
                cand["decision_reason"] = "BELOW_FUSION_BUDGET_CUTOFF"
                cand["utility"] = best_util
                excluded_records.append(cand)
                continue

            seen_hashes.add(cand["content_hash"])
            selected_unit_ids.update(best_new_units)
            selected_toks_by_src.append((str(cand.get("source") or ""), cand["tokens_set"]))
            tokens_used += cand["token_cost"]

            cand["utility"] = best_util
            cand["marginal_knowledge_value"] = best_kn
            cand["redundancy_penalty"] = best_red
            cand["new_knowledge_unit_ids"] = best_new_units
            cand["decision_reason"] = (
                "SELECTED_DUAL_ORIGIN_EVIDENCE"
                if cand["origin"] == "DUAL_ORIGIN"
                else ("SELECTED_RELEVANT_KG_EVIDENCE" if cand["origin"] == "KG_ONLY" else "SELECTED_RELEVANT_FLAT_EVIDENCE")
            )
            cand["lifecycle_stage"] = "SELECTED"
            selected_records.append(cand)

        for r in selected_records + excluded_records:
            r.pop("tokens_set", None)

        selected_ids = [r["evidence_id"] for r in selected_records]
        excluded_ids = [r["evidence_id"] for r in excluded_records]
        reasons_map = {r["evidence_id"]: r["decision_reason"] for r in (selected_records + excluded_records)}

        # Collect grounded units from selected records
        selected_units: List[Dict[str, Any]] = []
        for r in selected_records:
            selected_units.extend(r.get("knowledge_units") or [])

        return {
            "source_ticket_identity": {"ticket_id": ticket_id},
            "source_text_fingerprints": ticket_fps,
            "kg_projection": a52_r2_result.get("kg_projection", "kg_v2_runtime") if (a52_r2_result and self.config.enable_graph_contribution) else "disabled",
            "config": self.config.to_dict(),
            "origin_attribution": origin_counts,
            "discovery_summary": {
                "raw_flat_discovered_ids": [fr.evidence_id for fr in flat_list],
                "raw_kg_discovered_ids": sorted(raw_kg_disc),
                "direct_observable_lookup_ids": sorted(c1["zero_hop_direct_ids"]),
                "eligible_kg_discovered_ids": sorted(verified_kg.keys()),
                "effective_graph_support_ids": sorted([eid for eid, v in verified_kg.items() if not v["is_zero_hop_direct"]]),
            },
            "selected_evidence_ids": selected_ids,
            "excluded_evidence_ids": excluded_ids,
            "selected_records": selected_records,
            "excluded_records": excluded_records,
            "selection_and_exclusion_reasons": reasons_map,
            "grounded_knowledge_units": selected_units,
            "grounded_knowledge_unit_ids": sorted(selected_unit_ids),
            "budget_consumption": {
                "evidence_count_used": len(selected_records),
                "max_supporting_evidence": self.config.max_supporting_evidence,
                "estimated_evidence_text_tokens": tokens_used,
                "max_context_tokens": self.config.max_context_tokens,
                "actual_serialized_context_tokens": None,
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
                "kg_evidence_discovered": len(verified_kg) > 0,
                "evidence_selected_by_fusion": len(selected_records) > 0,
                "kg_exclusive_evidence_selected": any(r["origin"] == "KG_ONLY" and r.get("kg_exclusive_contribution_eligible") for r in selected_records),
                "evidence_included_in_context": False,
                "evidence_serialized_to_llm": False,
                "evidence_cited_and_verified": False,
            },
        }
