"""AW09-WP02A.5-A5.3-R2 — Semantic Qualification & Final Acceptance Complementary Fusion.

Preserves A5.3-R1 (complementary_kg_fusion.py) as versioned baseline while resolving:
- R2-F01: Semantic qualification states (MENTION_ONLY, SOURCE_GROUNDED_REFERENCE,
          DETECTION_RELEVANT_KNOWLEDGE, INCOMPLETE_OR_UNVERIFIED, CONTRADICTED_OR_UNSUPPORTED).
- R2-F02: Canonical knowledge identity, support merging, and relational vs knowledge separation.
- R2-F03: Detection-oriented relational relevance gate under default config.
- R2-F04: Strict ticket/projection binding, full-channel conflict checks, edge provenance equality,
          and cross-channel evidence consistency.
- R2-F05: Shared fixed runtime-safe IDF reference across M2/M3 + sentence-end boundary IOC matching.
- R2-F06: Full config hash, preserved missing raw scores/ranks, and A5.4 adapter readiness.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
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
LOGSOURCE_CATEGORY_RE = re.compile(
    r"\b(process_creation|file_event|registry_event|dns_query|network_connection|process_access)\b",
    re.IGNORECASE,
)
PRODUCT_LOGSOURCE_RE = re.compile(r"\b(sysmon|scriptblock\s+logging|powershell\s+logsource|windows\s+security)\b", re.IGNORECASE)
NEGATION_OR_UNAVAIL_RE = re.compile(
    r"\b(?:no|not|never|without|unavailable|missing|disabled|does not recommend|do not recommend|not recommended|ruled out|false positive)\b",
    re.IGNORECASE,
)
SECURITY_DETECTION_CUE_RE = re.compile(
    r"\b(?:detect\w*|alert\w*|monitor\w*|sigma|analytic|mitre|att&ck|sysmon|powershell|registry|process|commandline|scriptblock|eventid|encodedcommand|mimikatz|lsass|rundll32|schtasks|dns|network|malware|payload|adversar\w*|t\d{4}(?:\.\d{3})?)\b",
    re.IGNORECASE,
)

STOPWORDS: Set[str] = {
    "the", "and", "for", "with", "from", "that", "this", "into", "over", "via",
    "using", "used", "use", "may", "can", "are", "was", "were", "been", "have",
    "has", "had", "such", "their", "they", "them", "when", "where", "which",
    "while", "also", "other", "some", "more", "most", "onto", "upon",
}

DETECTION_RELEVANT_TYPES: Set[str] = {
    "detection", "analytic", "strategy", "detection_strategy", "attack_mapping",
    "telemetry", "sigma_rule", "reference_knowledge", "source_claim", "observation",
    "derived", "technique", "mitigation",
}


class QualificationStatus(str, Enum):
    MENTION_ONLY = "MENTION_ONLY"
    SOURCE_GROUNDED_REFERENCE = "SOURCE_GROUNDED_REFERENCE"
    DETECTION_RELEVANT_KNOWLEDGE = "DETECTION_RELEVANT_KNOWLEDGE"
    INCOMPLETE_OR_UNVERIFIED = "INCOMPLETE_OR_UNVERIFIED"
    CONTRADICTED_OR_UNSUPPORTED = "CONTRADICTED_OR_UNSUPPORTED"


@dataclass
class SharedIDFReference:
    """Fixed, runtime-safe IDF reference shared identically by M2 and M3 (R2-F05)."""

    corpus_id: str
    corpus_sha256: str
    doc_count: int
    idf: Dict[str, float]

    @classmethod
    def from_runtime_catalog(cls, catalog_path: Path) -> "SharedIDFReference":
        raw_bytes = catalog_path.read_bytes()
        c_sha = hashlib.sha256(raw_bytes).hexdigest()
        data = json.loads(raw_bytes.decode("utf-8"))
        records = data.get("records", data) if isinstance(data, dict) else data
        df: Counter = Counter()
        safe_count = 0
        for rec in records:
            if is_prohibited_runtime_evidence(rec, strict_role_and_provenance=True):
                continue
            safe_count += 1
            txt = f"{rec.get('raw_value', '')} {rec.get('normalized_value', '')} {rec.get('context', '')}".strip()
            for tok in set(tokenize_preserving_identifiers(txt)):
                df[tok] += 1
        n = max(1, safe_count)
        idf_map = {t: math.log((n + 1.0) / (cnt + 1.0)) + 1.0 for t, cnt in df.items()}
        return cls(corpus_id=str(catalog_path.name), corpus_sha256=c_sha, doc_count=safe_count, idf=idf_map)

    @classmethod
    def fixed_uniform(cls) -> "SharedIDFReference":
        return cls(corpus_id="fixed_uniform_idf_v1", corpus_sha256="0" * 64, doc_count=0, idf={})

    def weight(self, token: str) -> float:
        if not self.idf:
            return 1.0
        default_w = math.log((max(1, self.doc_count) + 1.0) / 1.0) + 1.0
        return self.idf.get(token, default_w)


@dataclass
class ComplementaryFusionConfigR2:
    """Explicit configuration for A5.3-R2 fusion; all execution-affecting fields included in hash."""

    version: str = "a53_r2_complementary_v1"
    enable_graph_contribution: bool = True
    max_supporting_evidence: int = 10
    max_context_tokens: int = 2000
    flat_top_k_boundary: int = 10
    chars_per_token_estimate: int = 4

    w_relevance: float = 0.45
    w_relational: float = 0.20
    w_knowledge: float = 0.20
    w_source: float = 0.15
    w_redundancy: float = 0.25

    min_common_relevance: float = 0.12
    min_relational_support_override: float = 0.40
    min_relation_prior_for_override: float = 0.70
    min_utility_threshold: float = 0.18
    exact_match_anchor_protection: bool = True
    anchor_preference_boost: float = 0.15
    source_reliability_policy: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_SOURCE_RELIABILITY_POLICY))

    def __post_init__(self) -> None:
        if self.max_supporting_evidence <= 0 or self.max_context_tokens <= 0 or self.chars_per_token_estimate <= 0:
            raise ValueError("Budget and token estimation parameters must be positive.")
        if not (0.0 <= self.min_common_relevance <= 1.0 and 0.0 <= self.min_utility_threshold <= 1.0):
            raise ValueError("Relevance and utility thresholds must lie in [0.0, 1.0].")

    def compute_config_hash(self) -> str:
        canonical = json.dumps(self.to_dict(include_hash=False), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self, include_hash: bool = True) -> Dict[str, Any]:
        d = {
            "version": self.version,
            "enable_graph_contribution": self.enable_graph_contribution,
            "max_supporting_evidence": self.max_supporting_evidence,
            "max_context_tokens": self.max_context_tokens,
            "flat_top_k_boundary": self.flat_top_k_boundary,
            "chars_per_token_estimate": self.chars_per_token_estimate,
            "weights": {
                "w_relevance": self.w_relevance,
                "w_relational": self.w_relational,
                "w_knowledge": self.w_knowledge,
                "w_source": self.w_source,
                "w_redundancy": self.w_redundancy,
            },
            "min_common_relevance": self.min_common_relevance,
            "min_relational_support_override": self.min_relational_support_override,
            "min_relation_prior_for_override": self.min_relation_prior_for_override,
            "min_utility_threshold": self.min_utility_threshold,
            "exact_match_anchor_protection": self.exact_match_anchor_protection,
            "anchor_preference_boost": self.anchor_preference_boost,
            "source_reliability_policy": self.source_reliability_policy,
        }
        if include_hash:
            d["config_hash"] = self.compute_config_hash()
        return d


def tokenize_preserving_identifiers(text: str) -> List[str]:
    if not text:
        return []
    out: List[str] = []
    for tok in TOKEN_RE.findall(text.lower()):
        cleaned = tok.strip("._-")
        if len(cleaned) >= 2 and cleaned not in STOPWORDS:
            out.append(cleaned)
    return out


def _boundary_match(needle: str, haystack: str) -> bool:
    """Boundary-aware IOC matching allowing sentence-ending dots (e.g. '10.0.0.1.') while blocking '10.0.0.10' (R2-F05)."""
    if not needle or not haystack:
        return False
    pat = re.compile(rf"(?<![A-Za-z0-9_.\-]){re.escape(needle)}(?!(?:[A-Za-z0-9_\-]|\.[A-Za-z0-9_\-]))", re.IGNORECASE)
    return bool(pat.search(haystack))


def _estimate_tokens(text: str, chars_per_token: int = 4) -> int:
    cleaned = (text or "").strip()
    return max(1, (len(cleaned) + chars_per_token - 1) // chars_per_token) if cleaned else 0


def _split_clauses(text: str) -> List[str]:
    return [c.strip() for c in re.split(r"[\r\n]+|(?<=[!?;])\s+|\.(?=\s+|$)", text or "") if c.strip()]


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


def _gather_consistent_evidence_record_r2(
    ev_id: str,
    *,
    runtime_graph: Optional[RuntimeKnowledgeGraph],
    evidence_catalog: Optional[Dict[str, Any]],
    flat_item: Optional[RetrievalResult],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Cross-check evidence records across catalog, graph, and flat channels without silent overwrites (R2-F04)."""
    sources: List[Dict[str, Any]] = []
    if evidence_catalog and ev_id in evidence_catalog:
        rec = evidence_catalog[ev_id]
        rec_d = dict(rec) if isinstance(rec, dict) else rec.model_dump()
        _scan_forbidden_keys_recursive(rec_d)
        sources.append(rec_d)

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
        _scan_forbidden_keys_recursive(meta)
        prov = dict(flat_item.provenance) if flat_item.provenance else None
        if prov:
            _scan_forbidden_keys_recursive(prov)
        sources.append({
            "evidence_id": flat_item.evidence_id,
            "source": flat_item.source,
            "source_record_id": meta.get("source_record_id"),
            "evidence_role": meta.get("evidence_role"),
            "evidence_type": flat_item.evidence_type,
            "raw_value": flat_item.raw_value,
            "normalized_value": flat_item.normalized_value,
            "context": flat_item.context or "",
            "quality_flags": list(flat_item.quality_flags or []),
            "provenance": prov,
            "metadata": meta,
        })

    if not sources:
        return None, "MISSING_EVIDENCE_RECORD"

    for s in sources:
        if is_prohibited_runtime_evidence(s, strict_role_and_provenance=False):
            return None, "PROHIBITED_RUNTIME_EVIDENCE"

    # Cross-check conflicting identity/role fields across non-empty sources
    for field_name in ("source", "source_record_id", "evidence_role"):
        vals = {str(s.get(field_name)).strip() for s in sources if s.get(field_name) is not None and str(s.get(field_name)).strip()}
        if len(vals) > 1:
            return None, "CONTRADICTORY_EVIDENCE_METADATA"

    merged = dict(sources[0])
    for s in sources[1:]:
        for k in ("source", "source_record_id", "evidence_role", "evidence_type", "raw_value", "normalized_value", "context", "provenance"):
            if not merged.get(k) and s.get(k):
                merged[k] = s[k]
    return merged, None


def _extract_knowledge_units_r2(
    ev_id: str,
    ev_rec: Dict[str, Any],
    *,
    path_rec: Optional[Dict[str, Any]],
    enable_graph_units: bool,
) -> List[Dict[str, Any]]:
    """Semantically qualify detection knowledge units (R2-F01 & R2-F02)."""
    units: List[Dict[str, Any]] = []
    ev_text = f"{ev_rec.get('raw_value', '')} {ev_rec.get('normalized_value', '')} {ev_rec.get('context', '')}".strip()
    clauses = _split_clauses(ev_text)
    src = str(ev_rec.get("source") or "UNKNOWN")
    src_rec_id = ev_rec.get("source_record_id")
    prov = {"source": src, "source_record_id": src_rec_id}
    ev_role = str(ev_rec.get("evidence_role") or "").strip().lower()
    ev_type = str(ev_rec.get("evidence_type") or "").strip().lower()
    meta = ev_rec.get("metadata") if isinstance(ev_rec.get("metadata"), dict) else {}

    has_valid_role_and_prov = bool(ev_role and src != "UNKNOWN" and (src_rec_id or ev_rec.get("provenance")))
    g_status = (
        "GROUNDED_REFERENCE"
        if ev_role == "reference_knowledge"
        else ("GROUNDED_INCIDENT" if ev_role in ("observation", "source_claim", "derived") else "UNKNOWN_ROLE")
    )

    # Identify structured logsource context if available
    structured_ls = str(meta.get("logsource_category") or meta.get("log_source") or "").strip().lower()
    if not structured_ls:
        ls_hits = [m.lower() for m in LOGSOURCE_CATEGORY_RE.findall(ev_text)]
        if ls_hits and not any(NEGATION_OR_UNAVAIL_RE.search(cl) and LOGSOURCE_CATEGORY_RE.search(cl) for cl in clauses):
            structured_ls = ls_hits[0]
    schema_ctx = structured_ls or "unknown_schema"

    def _add_unit(utype: str, canon_key: str, val: str, qstatus: QualificationStatus, *, is_rel: bool = False, gpath: Optional[List[str]] = None) -> None:
        uid = hashlib.sha256(f"{utype}|{canon_key.lower()}".encode("utf-8")).hexdigest()[:16]
        eligible = (qstatus == QualificationStatus.DETECTION_RELEVANT_KNOWLEDGE and not is_rel and has_valid_role_and_prov)
        units.append({
            "unit_id": f"ku:{utype.lower()}:{uid}",
            "unit_type": utype,
            "canonical_key": canon_key,
            "grounded_value": val.strip(),
            "supporting_evidence_ids": [ev_id],
            "source_provenance_list": [prov],
            "actual_graph_path": gpath,
            "grounding_status": g_status,
            "qualification_status": qstatus.value if has_valid_role_and_prov else QualificationStatus.INCOMPLETE_OR_UNVERIFIED.value,
            "is_relational_unit": is_rel,
            "knowledge_utility_eligible": eligible,
        })

    # 1. ATT&CK technique references
    for cl in clauses:
        neg_cl = bool(NEGATION_OR_UNAVAIL_RE.search(cl))
        for tech in sorted({m.upper() for m in ATTACK_ID_RE.findall(cl)}):
            qs = QualificationStatus.CONTRADICTED_OR_UNSUPPORTED if neg_cl else QualificationStatus.SOURCE_GROUNDED_REFERENCE
            _add_unit("ATTACK_TECHNIQUE_REFERENCE", tech, tech, qs)

    # 2. Field guidance (requires non-negated clause & detection/telemetry context)
    for cl in clauses:
        neg_cl = bool(NEGATION_OR_UNAVAIL_RE.search(cl))
        for fld in sorted(set(FIELD_HINT_RE.findall(cl))):
            if neg_cl:
                _add_unit("FIELD_GUIDANCE", f"{schema_ctx}:{fld}", fld, QualificationStatus.CONTRADICTED_OR_UNSUPPORTED)
            elif SECURITY_DETECTION_CUE_RE.search(cl):
                _add_unit("FIELD_GUIDANCE", f"{schema_ctx}:{fld}", f"{schema_ctx}:{fld}", QualificationStatus.DETECTION_RELEVANT_KNOWLEDGE)
            else:
                _add_unit("FIELD_GUIDANCE", f"{schema_ctx}:{fld}", fld, QualificationStatus.MENTION_ONLY)

    # 3. Logsource category (distinguish software mention like 'PowerShell is installed' from actual logsource)
    for cl in clauses:
        neg_cl = bool(NEGATION_OR_UNAVAIL_RE.search(cl))
        for ls in sorted({m.lower() for m in LOGSOURCE_CATEGORY_RE.findall(cl)}):
            qs = QualificationStatus.CONTRADICTED_OR_UNSUPPORTED if neg_cl else QualificationStatus.DETECTION_RELEVANT_KNOWLEDGE
            _add_unit("LOGSOURCE_CATEGORY", ls, ls, qs)
        for pls in sorted({m.lower() for m in PRODUCT_LOGSOURCE_RE.findall(cl)}):
            qs = QualificationStatus.CONTRADICTED_OR_UNSUPPORTED if neg_cl else QualificationStatus.DETECTION_RELEVANT_KNOWLEDGE
            _add_unit("LOGSOURCE_CATEGORY", pls, pls, qs)

    # 4. Analytic / Strategy units (only qualify when actual security/detection content is present, not 'printer manual')
    if ev_type in ("analytic", "sigma_rule", "detection", "detection_strategy"):
        utype = "DETECTION_STRATEGY" if "strategy" in ev_type else ("ANALYTIC" if "analytic" in ev_type else "INCIDENT_OBSERVATION")
        canon = str(src_rec_id or ev_text[:120].lower())
        if not SECURITY_DETECTION_CUE_RE.search(ev_text):
            _add_unit(utype, canon, ev_text[:180], QualificationStatus.CONTRADICTED_OR_UNSUPPORTED)
        elif NEGATION_OR_UNAVAIL_RE.search(ev_text) and not re.search(r"\bdetect\w*\b", ev_text, re.IGNORECASE):
            _add_unit(utype, canon, ev_text[:180], QualificationStatus.CONTRADICTED_OR_UNSUPPORTED)
        else:
            _add_unit(utype, canon, ev_text[:180], QualificationStatus.DETECTION_RELEVANT_KNOWLEDGE)

    # 5. Relational unit (tracked separately from detection knowledge novelty, R2-F02)
    if enable_graph_units and path_rec is not None and path_rec.get("hop_count", 0) >= 1:
        rels = path_rec.get("relation_types") or []
        seed_id = path_rec.get("originating_seed_id") or ""
        if rels and seed_id:
            rval = f"{seed_id}->{'->'.join(rels)}->{ev_id}"
            _add_unit("RELEVANT_RELATIONSHIP", rval, rval, QualificationStatus.SOURCE_GROUNDED_REFERENCE, is_rel=True, gpath=path_rec.get("edge_ids"))

    return units


class ComplementaryKGFusionServiceR2:
    """A5.3-R2 Origin-fair, semantically qualified, shared-IDF complementary fusion."""

    def __init__(
        self,
        config: Optional[ComplementaryFusionConfigR2] = None,
        idf_reference: Optional[SharedIDFReference] = None,
    ) -> None:
        self.config = config or ComplementaryFusionConfigR2()
        self.idf_reference = idf_reference or SharedIDFReference.fixed_uniform()

    def _validate_consumer_integrity_r2(
        self,
        ticket_id: str,
        ticket_fps: Dict[str, str],
        a52_r2_result: Optional[Dict[str, Any]],
        *,
        runtime_graph: Optional[RuntimeKnowledgeGraph],
    ) -> Dict[str, Any]:
        """R2-F04: Strict ticket/projection binding, full-channel conflict check, and authoritative edge provenance."""
        if not a52_r2_result or not self.config.enable_graph_contribution:
            return {
                "eligible_start_nodes": set(),
                "verified_kg_by_ev": {},
                "rejected_kg_by_ev": {},
                "zero_hop_direct_ids": set(),
                "fingerprint_verified": True if not a52_r2_result else None,
            }

        r2_tid = a52_r2_result.get("source_ticket_id")
        if not r2_tid or r2_tid != ticket_id:
            raise ValueError(f"TICKET_ID_MISMATCH: fusion={ticket_id!r}, a52_r2={r2_tid!r}")

        r2_fps = a52_r2_result.get("source_text_fingerprints")
        if not isinstance(r2_fps, dict) or not r2_fps.get("title_sha256") or not r2_fps.get("body_sha256"):
            raise ValueError("MISSING_TICKET_FINGERPRINTS: A5.2-R2 result missing required title_sha256/body_sha256.")
        if r2_fps["title_sha256"] != ticket_fps["title_sha256"] or r2_fps["body_sha256"] != ticket_fps["body_sha256"]:
            raise ValueError("TICKET_FINGERPRINT_MISMATCH: source_text_fingerprints mismatch.")

        if runtime_graph is not None and isinstance(runtime_graph.stats, dict) and runtime_graph.stats.get("kg_projection"):
            if a52_r2_result.get("kg_projection") and a52_r2_result["kg_projection"] != runtime_graph.stats["kg_projection"]:
                raise ValueError("KG_PROJECTION_MISMATCH: contradictory graph projection identity.")

        sr = a52_r2_result.get("seed_resolution") or {}
        eligible_beh = set(sr.get("eligible_behavioral_seeds") or []) & set(sr.get("resolved_behavioral_seeds") or [])
        eligible_obs = set(sr.get("eligible_observable_seeds") or []) & set(sr.get("resolved_observable_seeds") or [])
        allowed_starts = eligible_beh | eligible_obs

        conflicted_nodes = set(a52_r2_result.get("conflicted_abstained_node_ids") or [])
        conflicted_vals: Set[str] = set()
        for k, dinfo in (a52_r2_result.get("observable_decisions") or {}).items():
            if not dinfo.get("eligible_as_seed", False):
                conflicted_vals.add(k.lower())
        for cand in a52_r2_result.get("all_candidates") or []:
            dec = str(cand.get("acceptance_decision") or "")
            if dec in ("CONFLICTING_OBSERVATION_ABSTAINED", "NEGATED_OR_HYPOTHETICAL"):
                if cand.get("canonical_graph_node_id"):
                    conflicted_nodes.add(cand["canonical_graph_node_id"])
                sp_txt = str(((cand.get("observation_span") or {}).get("text")) or "").strip().lower()
                if sp_txt:
                    conflicted_vals.add(sp_txt)

        eligible_starts: Set[str] = set()
        for s_nid in (sr.get("actual_traversal_start_nodes") or []):
            if s_nid not in allowed_starts or s_nid in conflicted_nodes:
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
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "NON_ELIGIBLE_SEED", "detail": f"Unauthorized, conflicted, or missing seed '{start_nid}'."}
                continue

            if ev_id not in disc_ev_set or path_rec.get("lineage_status") != "VERIFIED_ACTUAL_PATH":
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "Not in discovered_evidence_ids or not VERIFIED_ACTUAL_PATH."}
                continue

            if runtime_graph is None:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "RuntimeKnowledgeGraph unavailable."}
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
            p_rec_ids = list(path_rec.get("source_record_ids") or [])
            p_rec_hashes = list(path_rec.get("source_record_hashes") or [])
            if hop_count != len(edge_ids) or len(dirs) != hop_count or len(rels) != hop_count:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "Inconsistent hop_count/edge_ids/directions/relations."}
                continue

            if hop_count == 0:
                if ev_nid != start_nid or (ev_node.normalized_value and str(ev_node.normalized_value).strip().lower() in conflicted_vals):
                    rejected_kg_by_ev[ev_id] = {"exclusion_reason": "NON_ELIGIBLE_SEED", "detail": "Zero-hop seed invalid or conflicted."}
                    continue
                zero_hop_direct_ids.add(ev_id)
                verified_kg_by_ev[ev_id] = {"path_record": path_rec, "edges": [], "is_zero_hop_direct": True, "kg_exclusive_contribution_eligible": False}
                continue

            if len(p_rec_ids) != hop_count or len(p_rec_hashes) != hop_count:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "Missing path source_record_ids/source_record_hashes."}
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
                if kg_edge is None or kg_edge.graph_scope == GraphScope.EVALUATION_ONLY or not kg_edge.is_traversable:
                    path_ok, fail_detail = False, f"Edge '{eid}' missing, non-traversable, or EVALUATION_ONLY."
                    break
                if kg_edge.relation_type.value != rels[idx]:
                    path_ok, fail_detail = False, f"Relation mismatch on '{eid}'."
                    break
                if dirs[idx] == "FORWARD" and kg_edge.source_id == curr:
                    curr = kg_edge.target_id
                elif dirs[idx] == "REVERSE" and kg_edge.target_id == curr:
                    curr = kg_edge.source_id
                else:
                    path_ok, fail_detail = False, f"Endpoint/direction connectivity broken at '{eid}'."
                    break
                if (
                    not kg_edge.provenance
                    or not kg_edge.provenance.source_record_id
                    or not kg_edge.provenance.source_record_hash
                    or kg_edge.provenance.source_record_id != p_rec_ids[idx]
                    or kg_edge.provenance.source_record_hash != p_rec_hashes[idx]
                ):
                    path_ok, fail_detail = False, f"Authoritative edge provenance mismatch on '{eid}'."
                    break
                verified_edges.append(kg_edge)

            if not path_ok or curr != ev_nid:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": fail_detail or "Path failed termination check."}
                continue

            verified_kg_by_ev[ev_id] = {"path_record": path_rec, "edges": verified_edges, "is_zero_hop_direct": False, "kg_exclusive_contribution_eligible": True}

        for ev_id in disc_ev_set:
            if ev_id not in verified_kg_by_ev and ev_id not in rejected_kg_by_ev:
                rejected_kg_by_ev[ev_id] = {"exclusion_reason": "INCOMPLETE_ACTUAL_PATH_LINEAGE", "detail": "Discovered ID absent from actual_evidence_paths."}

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
        for name, obj in [("ticket", ticket), ("a52_r2_result", a52_r2_result), ("runtime_graph", runtime_graph), ("evidence_catalog", evidence_catalog)]:
            if isinstance(obj, EvaluationLabelStore):
                raise TypeError(f"EvaluationLabelStore forbidden in ComplementaryKGFusionServiceR2 ({name}).")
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

        c1 = self._validate_consumer_integrity_r2(ticket_id, ticket_fps, a52_r2_result, runtime_graph=runtime_graph)
        verified_kg = c1["verified_kg_by_ev"]
        rejected_kg = c1["rejected_kg_by_ev"]
        raw_kg_disc = set((a52_r2_result or {}).get("discovered_evidence_ids") or [])

        all_ev_ids = sorted(set(flat_by_ev.keys()) | set(verified_kg.keys()) | set(rejected_kg.keys()))
        q_tokens = set(tokenize_preserving_identifiers(query_text))
        q_attack_ids = {m.upper() for m in ATTACK_ID_RE.findall(query_text)}
        q_norm = math.sqrt(sum(self.idf_reference.weight(t) ** 2 for t in q_tokens)) or 1.0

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

            rec, err = _gather_consistent_evidence_record_r2(
                ev_id, runtime_graph=runtime_graph, evidence_catalog=evidence_catalog, flat_item=flat_item
            )
            if err:
                excluded_records.append({"evidence_id": ev_id, "origin": origin, "decision_reason": err, "utility": None, "token_cost": 0})
                continue
            if not in_flat and in_kg_rej and not in_kg_ver:
                excluded_records.append({"evidence_id": ev_id, "origin": origin, "decision_reason": rejected_kg[ev_id]["exclusion_reason"], "detail": rejected_kg[ev_id]["detail"], "utility": None, "token_cost": 0})
                continue

            assert rec is not None
            ev_text = f"{rec.get('raw_value', '')} {rec.get('normalized_value', '')} {rec.get('context', '')}".strip()
            if len(ev_text) < 3 or not rec.get("source") or not (rec.get("source_record_id") or rec.get("provenance")):
                if origin == "KG_ONLY":
                    excluded_records.append({"evidence_id": ev_id, "origin": origin, "decision_reason": "INSUFFICIENT_SOURCE_PROVENANCE", "utility": None, "token_cost": 0})
                    continue

            # R2-F05: Shared fixed IDF common relevance (identical across M2 and M3!)
            dtoks = Counter(tokenize_preserving_identifiers(ev_text))
            overlap = q_tokens & set(dtoks.keys())
            d_norm = math.sqrt(sum((min(3, dtoks[t]) * self.idf_reference.weight(t)) ** 2 for t in dtoks)) or 1.0
            dot = sum(self.idf_reference.weight(t) * (min(3, dtoks[t]) * self.idf_reference.weight(t)) for t in overlap)
            lex_sim = min(1.0, dot / (q_norm * d_norm)) if overlap else 0.0

            obs_hit = any(_boundary_match(o["value"], ev_text) for o in actionable_obs)
            ev_atk_ids = {m.upper() for m in ATTACK_ID_RE.findall(ev_text)}
            atk_hit = bool(q_attack_ids & ev_atk_ids)
            common_rel = round(min(1.0, max(lex_sim, 0.90 if obs_hit else 0.0, 0.80 if atk_hit else 0.0)), 4)

            # R2-F01: Semantic qualification of knowledge units
            kg_info = verified_kg.get(ev_id) if (self.config.enable_graph_contribution and in_kg_ver) else None
            kunits = _extract_knowledge_units_r2(
                ev_id, rec, path_rec=kg_info["path_record"] if kg_info else None,
                enable_graph_units=self.config.enable_graph_contribution,
            )
            qualified_units = [u for u in kunits if u["knowledge_utility_eligible"]]

            # R2-F03: Detection-oriented relational support (requires detection semantics + relation usefulness >= 0.70)
            rel_support = 0.0
            rel_override_eligible = False
            if kg_info and not kg_info["is_zero_hop_direct"]:
                pr = kg_info["path_record"]
                edges: List[KGEdge] = kg_info["edges"]
                ch = pr.get("originating_channel")
                seed_sup = 0.85 if ch == "BEHAVIORAL_SEED" else (0.70 if ch == "OBSERVABLE_SEED" else 0.50)
                path_conf = min(e.confidence for e in edges)
                rel_use = min(RELATION_PRIORS.get(r, 0.70) for r in pr.get("relation_types", []))
                hop_decay = 1.0 / (1.0 + 0.25 * max(0, pr["hop_count"] - 1))
                rel_support = round(min(1.0, seed_sup * path_conf * rel_use * hop_decay), 4)
                has_det_sem = bool(SECURITY_DETECTION_CUE_RE.search(ev_text))
                rel_override_eligible = bool(
                    rel_support >= self.config.min_relational_support_override
                    and rel_use >= self.config.min_relation_prior_for_override
                    and has_det_sem
                    and len(qualified_units) > 0
                )

            if common_rel < self.config.min_common_relevance and not rel_override_eligible:
                excluded_records.append({
                    "evidence_id": ev_id,
                    "origin": origin,
                    "common_relevance": common_rel,
                    "relational_support": rel_support,
                    "decision_reason": "BELOW_RELEVANCE_THRESHOLD",
                    "utility": 0.0,
                    "token_cost": _estimate_tokens(ev_text, self.config.chars_per_token_estimate),
                })
                continue

            src_key = str(rec.get("source") or "default").lower()
            role_key = str(rec.get("evidence_role") or "").lower()
            src_qual = self.config.source_reliability_policy.get(
                f"{src_key}:{role_key}",
                self.config.source_reliability_policy.get(src_key, self.config.source_reliability_policy.get("default", 0.50)),
            )

            is_exact_anchor = bool(
                self.config.exact_match_anchor_protection
                and flat_item is not None
                and (flat_item.retrieval_method == "exact_match" or obs_hit)
            )
            raw_flat_score = (
                round(float(flat_item.fused_score if flat_item.fused_score is not None else flat_item.raw_score), 4)
                if (flat_item is not None and (flat_item.fused_score is not None or flat_item.raw_score is not None))
                else None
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
                "raw_flat_score": raw_flat_score,
                "is_zero_hop_direct": kg_info["is_zero_hop_direct"] if kg_info else False,
                "effective_graph_support": bool(kg_info and not kg_info["is_zero_hop_direct"]),
                "kg_exclusive_contribution_eligible": bool(origin == "KG_ONLY" and kg_info and kg_info["kg_exclusive_contribution_eligible"]),
                "common_relevance": common_rel,
                "relational_support": rel_support,
                "source_quality": round(src_qual, 4),
                "knowledge_units": kunits,
                "qualified_unit_ids": [u["unit_id"] for u in qualified_units],
                "is_exact_anchor": is_exact_anchor,
                "tokens_set": set(dtoks.keys()),
                "content_hash": hashlib.sha256(ev_text.lower().encode("utf-8")).hexdigest(),
                "token_cost": _estimate_tokens(ev_text, self.config.chars_per_token_estimate),
            })

        # Greedy marginal-utility selection (only qualified detection-relevant units contribute knowledge utility!)
        selected_records: List[Dict[str, Any]] = []
        selected_qual_unit_ids: Set[str] = set()
        seen_hashes: Set[str] = set()
        selected_toks_by_src: List[Tuple[str, Set[str]]] = []
        tokens_used = 0
        remaining = list(pool_candidates)

        while remaining:
            best_idx = -1
            best_key = (-1e9, -1, -9999, "")
            best_util = 0.0
            best_kn = 0.0
            best_red = 0.0
            best_new_units: List[str] = []

            for idx, cand in enumerate(remaining):
                c_units = set(cand["qualified_unit_ids"])
                new_units = sorted(c_units - selected_qual_unit_ids)
                marg_kn = min(1.0, 0.35 * len(new_units)) if c_units else 0.0

                max_jacc = 0.0
                for prev_src, prev_toks in selected_toks_by_src:
                    if cand["tokens_set"] and prev_toks and prev_src == cand.get("source"):
                        jacc = len(cand["tokens_set"] & prev_toks) / float(len(cand["tokens_set"] | prev_toks))
                        if jacc > max_jacc:
                            max_jacc = jacc
                red_pen = max_jacc if (max_jacc >= 0.75 and not new_units) else 0.0

                anchor_boost = self.config.anchor_preference_boost if cand["is_exact_anchor"] else 0.0
                util = (
                    self.config.w_relevance * cand["common_relevance"]
                    + self.config.w_relational * cand["relational_support"]
                    + self.config.w_knowledge * marg_kn
                    + self.config.w_source * cand["source_quality"]
                    - self.config.w_redundancy * red_pen
                    + anchor_boost
                )
                util = round(max(0.0, min(1.0, util)), 4)
                cmp_key = (util, 1 if cand["is_exact_anchor"] else 0, -(cand["original_flat_rank"] or 9999))
                if best_idx == -1 or cmp_key > best_key[:3] or (cmp_key == best_key[:3] and cand["evidence_id"] < remaining[best_idx]["evidence_id"]):
                    best_idx = idx
                    best_key = (*cmp_key, cand["evidence_id"])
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
            selected_qual_unit_ids.update(best_new_units)
            selected_toks_by_src.append((str(cand.get("source") or ""), cand["tokens_set"]))
            tokens_used += cand["token_cost"]

            cand["utility"] = best_util
            cand["marginal_knowledge_value"] = best_kn
            cand["redundancy_penalty"] = best_red
            cand["new_qualified_unit_ids"] = best_new_units
            cand["decision_reason"] = (
                "SELECTED_DUAL_ORIGIN_EVIDENCE"
                if cand["origin"] == "DUAL_ORIGIN"
                else ("SELECTED_RELEVANT_KG_EVIDENCE" if cand["origin"] == "KG_ONLY" else "SELECTED_RELEVANT_FLAT_EVIDENCE")
            )
            cand["lifecycle_stage"] = "SELECTED"
            selected_records.append(cand)

        for r in selected_records + excluded_records:
            r.pop("tokens_set", None)

        # Merge support records for equivalent units across selected evidence (R2-F02)
        merged_units: Dict[str, Dict[str, Any]] = {}
        for r in selected_records:
            for u in r.get("knowledge_units") or []:
                uid = u["unit_id"]
                if uid not in merged_units:
                    merged_units[uid] = dict(u)
                else:
                    for eid in u["supporting_evidence_ids"]:
                        if eid not in merged_units[uid]["supporting_evidence_ids"]:
                            merged_units[uid]["supporting_evidence_ids"].append(eid)
                    for pv in u["source_provenance_list"]:
                        if pv not in merged_units[uid]["source_provenance_list"]:
                            merged_units[uid]["source_provenance_list"].append(pv)

        selected_ids = [r["evidence_id"] for r in selected_records]
        excluded_ids = [r["evidence_id"] for r in excluded_records]
        reasons_map = {r["evidence_id"]: r["decision_reason"] for r in (selected_records + excluded_records)}

        return {
            "source_ticket_identity": {"ticket_id": ticket_id},
            "source_text_fingerprints": ticket_fps,
            "kg_projection": a52_r2_result.get("kg_projection", "kg_v2_runtime") if (a52_r2_result and self.config.enable_graph_contribution) else "disabled",
            "shared_idf_reference": {"corpus_id": self.idf_reference.corpus_id, "corpus_sha256": self.idf_reference.corpus_sha256, "doc_count": self.idf_reference.doc_count},
            "config": self.config.to_dict(),
            "origin_attribution": origin_counts,
            "discovery_summary": {
                "raw_flat_discovered_ids": [fr.evidence_id for fr in flat_list],
                "raw_kg_discovered_ids": sorted(raw_kg_disc),
                "direct_observable_lookup_ids": sorted(c1["zero_hop_direct_ids"]),
                "eligible_kg_discovered_ids": sorted(verified_kg.keys()),
                "rejected_kg_discovered_ids": sorted(rejected_kg.keys()),
            },
            "selected_evidence_ids": selected_ids,
            "excluded_evidence_ids": excluded_ids,
            "selected_records": selected_records,
            "excluded_records": excluded_records,
            "selection_and_exclusion_reasons": reasons_map,
            "merged_knowledge_units": list(merged_units.values()),
            "qualified_detection_unit_ids": sorted(selected_qual_unit_ids),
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
