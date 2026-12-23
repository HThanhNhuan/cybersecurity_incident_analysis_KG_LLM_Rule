"""AW09-WP02A.5-A5.2-R2 — Grounded Behavioral Entity Linking & KG V2 Seed Generation.

Explicitly versioned offline component (never alters default KG V1 runtime).
- R2-F01: Sentence boundaries after numeric IDs + accurate raw_text vs description provenance.
- R2-F02: Conservative action-object contextual guard + telemetry=UNKNOWN without metadata.
- R2-F03: Unified observable & behavioral seed eligibility gate (closes enriched.grounded_evidence bypass).
- R2-F04: Actual traversal evidence path reconciliation against ExpansionResult.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, deque
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader
from backend.graph.graph_schema import CanonicalEntityNode, KGEdge
from backend.graph.knowledge_graph_builder import EvaluationLabelStore, RuntimeKnowledgeGraph
from backend.graph.loaders.mitre_stix_loader import DEFAULT_STIX_PATH, _compute_record_hash, _extract_mitre_external_id
from backend.tickets.enrichment.ticket_enrichment_service import FORBIDDEN_EVALUATION_KEYS, TicketEnrichmentService
from backend.tickets.ticket_models import NormalizedSecurityTicket

LINKER_VERSION = "a52_r2_behavioral_linker_v1"

ATTACK_ID_RE = re.compile(r"\b(TA\d{4}|T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_\-\.]{1,}")

GENERIC_PLATFORM_TERMS: Set[str] = {
    "windows", "linux", "macos", "network", "network devices", "cloud", "saas", "iaas",
    "containers", "pre", "office suite", "identity provider", "android", "ios", "esxi",
    "host", "server", "system", "endpoint", "computer", "device", "laptop", "workstation",
    "user", "traffic", "connection", "process", "file", "registry", "dns", "activity",
    "event", "alert", "ticket", "incident", "suspicious", "malicious", "security",
    "detected", "observed",
}

ACTION_CONTEXT_RE = re.compile(
    r"\b(?:execut\w*|ran|run|running|launch\w*|invok\w*|spawn\w*|modif\w*|creat\w*|inject\w*|dump\w*|"
    r"exfiltrat\w*|connect\w*|beacon\w*|establish\w*|encod\w*|decod\w*|download\w*|encrypt\w*|delet\w*|"
    r"tamper\w*|persist\w*|regist\w*|schedul\w*|harvest\w*|compress\w*|stag\w*|obfuscat\w*|exploit\w*|"
    r"access\w*|attempt\w*|trigger\w*|communicat\w*|transfer\w*|writ\w*|dropp\w*)\b",
    re.IGNORECASE,
)

BENIGN_ACTION_OBJECT_RE = re.compile(
    r"\b(?:execut\w*|ran|run|running|perform\w*|conduct\w*|launch\w*)\s+"
    r"(?:a|an|the)?\s*(?:search|query|lookup|scan|check|review|investigation|audit|test|read|training|exercise)\b",
    re.IGNORECASE,
)

INVENTORY_OR_NON_EXEC_RE = re.compile(
    r"\b(?:installed|inventory|version|patch|available|listed|documented|documentation|docs|manual|guide|"
    r"reference|article|whitepaper|blog|policy|baseline|catalog|approved|asset list|"
    r"search(?:ing|ed)?|query(?:ing|ied)?|lookup|look up|research(?:ing|ed)?|"
    r"investigat\w*|review(?:ing|ed)?|read(?:ing)?|stud(?:y|ying|ied)|training|awareness)\b",
    re.IGNORECASE,
)

NEGATION_PATTERNS = (
    re.compile(
        r"\b(?:not|no|never|neither|nor|without|didn't|did not|was not|were not|"
        r"no evidence of|ruled out|false positive|benign|correction:|retracted)\b",
        re.IGNORECASE,
    ),
)

HYPOTHETICAL_PATTERNS = (
    re.compile(
        r"\b(?:if|would|could|might|hypothetically|suppose|example|for instance|"
        r"training|simulation|tabletop|tutorial|how to|in theory)\b",
        re.IGNORECASE,
    ),
)

PLATFORM_CUES: Dict[str, str] = {
    "windows": "Windows",
    "linux": "Linux",
    "macos": "macOS",
    "android": "Android",
    "ios": "iOS",
    "esxi": "ESXi",
}

STOPWORDS: Set[str] = {
    "the", "and", "for", "with", "from", "that", "this", "into", "over", "via",
    "using", "used", "use", "may", "can", "are", "was", "were", "been", "have",
    "has", "had", "such", "their", "they", "them", "when", "where", "which",
    "while", "also", "other", "some", "more", "most", "adversary", "adversaries",
    "attacker", "attackers", "threat", "actor", "actors", "technique", "techniques",
}


class CandidateChannel(str, Enum):
    EXPLICIT_ATTACK_ID = "EXPLICIT_ATTACK_ID"
    EXACT_NAME_OR_ALIAS = "EXACT_NAME_OR_ALIAS"
    CONTEXT_AWARE_BEHAVIORAL = "CONTEXT_AWARE_BEHAVIORAL"
    EXISTING_GROUNDED_IOC_ENTITY = "EXISTING_GROUNDED_IOC_ENTITY"


class CandidateOutcome(str, Enum):
    ACCEPTED_GROUNDED_LINK = "ACCEPTED_GROUNDED_LINK"
    AMBIGUOUS_CANDIDATE = "AMBIGUOUS_CANDIDATE"
    INSUFFICIENT_BEHAVIORAL_SUPPORT = "INSUFFICIENT_BEHAVIORAL_SUPPORT"
    NEGATED_OR_HYPOTHETICAL = "NEGATED_OR_HYPOTHETICAL"
    INACTIVE_OR_INVALID_IDENTITY = "INACTIVE_OR_INVALID_IDENTITY"
    CONFLICTING_OBSERVATION_ABSTAINED = "CONFLICTING_OBSERVATION_ABSTAINED"
    NO_CANDIDATE = "NO_CANDIDATE"


@dataclass
class BehavioralLinkCandidate:
    source_ticket_id: str
    observation_span: Dict[str, Any]
    canonical_graph_node_id: Optional[str]
    authoritative_external_id: Optional[str]
    candidate_generation_channel: str
    supporting_source_record_ids: List[str]
    source_provenance: Dict[str, Any]
    matching_rationale: str
    relevance_score: float
    contextual_acceptance: Dict[str, Any]
    acceptance_decision: str
    acceptance_reason: str
    score_semantics: str = "DETERMINISTIC_HEURISTIC_RELEVANCE_NOT_PROBABILITY"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _tokenize_behavioral(text: str) -> List[str]:
    return [
        t for t in TOKEN_RE.findall(text.lower())
        if len(t) >= 3 and t not in STOPWORDS and t not in GENERIC_PLATFORM_TERMS
    ]


def _split_source_spans(text: str, *, source_field: str) -> List[Dict[str, Any]]:
    """Split a single source field into spans preserving internal dots and exact offsets (R2-F01)."""
    if not text or not text.strip():
        return []
    spans: List[Dict[str, Any]] = []
    # Split on newlines, !/? followed by whitespace, or '.' followed by whitespace/end (internal dots in IPs/domains/exes/T-IDs/versions are followed by non-whitespace)
    boundary_re = re.compile(r"(?:\r?\n+|(?<=[!?])\s+|\.(?=\s+|$))")
    last = 0
    for m in boundary_re.finditer(text):
        seg = text[last:m.start()]
        if seg.strip():
            lead = len(seg) - len(seg.lstrip())
            trail = len(seg) - len(seg.rstrip())
            s_idx = last + lead
            e_idx = m.start() - trail
            spans.append({
                "source_field": source_field,
                "start": s_idx,
                "end": e_idx,
                "text": text[s_idx:e_idx],
            })
        last = m.end()
    tail = text[last:]
    if tail.strip():
        lead = len(tail) - len(tail.lstrip())
        trail = len(tail) - len(tail.rstrip())
        s_idx = last + lead
        e_idx = len(text) - trail
        spans.append({
            "source_field": source_field,
            "start": s_idx,
            "end": e_idx,
            "text": text[s_idx:e_idx],
        })
    return spans


def _scan_forbidden_keys_recursive(obj: Any, path: str = "root") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in FORBIDDEN_EVALUATION_KEYS:
                raise ValueError(f"Prohibited evaluation key '{k}' detected at '{path}.{k}'.")
            _scan_forbidden_keys_recursive(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_forbidden_keys_recursive(item, f"{path}[{idx}]")


class BehavioralEntityLinker:
    """Offline grounded behavioral entity linker over isolated KG V2 runtime."""

    def __init__(
        self,
        *,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
        stix_path: Optional[Path] = None,
        repo_root: Optional[Path] = None,
        accept_threshold: float = 0.24,
        ambiguity_margin: float = 0.04,
    ) -> None:
        self.repo_root = Path(repo_root).resolve() if repo_root else Path(__file__).resolve().parents[3]
        self.runtime_graph = runtime_graph or RuntimeGraphLoader.load_v2_runtime_graph(repo_root=self.repo_root)
        self.stix_path = Path(stix_path) if stix_path else DEFAULT_STIX_PATH
        self.accept_threshold = accept_threshold
        self.ambiguity_margin = ambiguity_margin

        self._active_attack_nodes: Dict[str, CanonicalEntityNode] = {}
        self._name_alias_index: Dict[str, List[CanonicalEntityNode]] = {}
        self._revoked_or_deprecated_ids: Set[str] = set()
        self._active_stix_meta: Dict[str, Dict[str, Any]] = {}  # upper external_id -> authoritative STIX record meta
        self._doc_tokens: Dict[str, Counter] = {}
        self._idf: Dict[str, float] = {}

        self._build_indexes()

    def _build_indexes(self) -> None:
        if self.stix_path.exists():
            stix_doc = json.loads(self.stix_path.read_text(encoding="utf-8"))
            for obj in stix_doc.get("objects", []):
                oid = obj.get("id")
                if not oid:
                    continue
                ext_id = _extract_mitre_external_id(obj)
                if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
                    if ext_id:
                        self._revoked_or_deprecated_ids.add(ext_id.upper())
                    continue
                if ext_id and obj.get("type") in ("attack-pattern", "x-mitre-tactic"):
                    self._active_stix_meta[ext_id.upper()] = {
                        "stix_id": oid,
                        "external_id": ext_id.upper(),
                        "type": obj.get("type"),
                        "name": obj.get("name"),
                        "description": str(obj.get("description") or ""),
                        "platforms": [p for p in (obj.get("x_mitre_platforms") or []) if isinstance(p, str)],
                        "source_file": self.stix_path.name,
                        "source_record_hash": _compute_record_hash(obj),
                    }

        df: Counter = Counter()
        for node in self.runtime_graph.nodes.values():
            if not isinstance(node, CanonicalEntityNode):
                continue
            etype = str(getattr(node, "entity_type", "")).lower()
            meta = getattr(node, "metadata", None) or {}
            ext_id = str(meta.get("external_id") or "").strip().upper()
            if etype in ("attack_technique", "attack_tactic"):
                if not ext_id and ":" in node.canonical_entity_id:
                    ext_id = node.canonical_entity_id.split(":", 1)[1].strip().upper()
                # F03: Reconcile against active STIX index (reject if revoked/absent in active STIX)
                if ext_id and ext_id not in self._revoked_or_deprecated_ids and ext_id in self._active_stix_meta:
                    self._active_attack_nodes[ext_id] = node

            if etype in ("attack_technique", "threat_actor", "malware", "tool", "campaign"):
                for label in [node.canonical_value, node.name] + list(node.aliases or []):
                    norm = str(label or "").strip().lower()
                    if norm and norm not in GENERIC_PLATFORM_TERMS and len(norm) >= 3:
                        self._name_alias_index.setdefault(norm, []).append(node)

            if etype == "attack_technique" and ext_id in self._active_stix_meta:
                desc = self._active_stix_meta[ext_id]["description"]
                strat_names = [
                    str(getattr(self.runtime_graph.get_node(e.source_id), "name", ""))
                    for e in self.runtime_graph.get_incoming(node.node_id)
                    if e.relation_type.value == "DETECTS" and self.runtime_graph.get_node(e.source_id) is not None
                ]
                full_text = f"{node.canonical_value} {node.canonical_value} {' '.join(strat_names)} {desc[:600]}"
                toks = Counter(_tokenize_behavioral(full_text))
                if toks:
                    self._doc_tokens[node.node_id] = toks
                    for t in toks:
                        df[t] += 1

        n_docs = max(1, len(self._doc_tokens))
        self._idf = {t: math.log((n_docs + 1.0) / (cnt + 1.0)) + 1.0 for t, cnt in df.items()}

    def _validate_ticket_safety(self, ticket: Any) -> None:
        if isinstance(ticket, EvaluationLabelStore):
            raise TypeError("EvaluationLabelStore is strictly forbidden in BehavioralEntityLinker.")
        raw_dict = ticket if isinstance(ticket, dict) else (ticket.model_dump() if hasattr(ticket, "model_dump") else {})
        _scan_forbidden_keys_recursive(raw_dict)

    def _build_attack_provenance(self, node: CanonicalEntityNode, ext_id: str, tier: str) -> Tuple[List[str], Dict[str, Any]]:
        stix_info = self._active_stix_meta[ext_id]
        return [stix_info["stix_id"]], {
            "provenance_tier": tier,
            "canonical_identity_provenance": {
                "node_id": node.node_id,
                "canonical_source": node.source,
                "resolution_strength": node.resolution_strength,
            },
            "authoritative_stix_provenance": {
                "source_file": stix_info["source_file"],
                "source_record_id": stix_info["stix_id"],
                "source_record_hash": stix_info["source_record_hash"],
                "external_id": stix_info["external_id"],
            },
        }

    def _evaluate_context(
        self,
        stext: str,
        *,
        ext_id: Optional[str] = None,
        ticket: Optional[Any] = None,
        entity_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        cleaned_for_action = BENIGN_ACTION_OBJECT_RE.sub(" ", stext)
        has_action = bool(ACTION_CONTEXT_RE.search(cleaned_for_action))
        is_inventory = bool(INVENTORY_OR_NON_EXEC_RE.search(stext))
        is_negated = any(p.search(stext) for p in NEGATION_PATTERNS)
        is_hypothetical = any(p.search(stext) for p in HYPOTHETICAL_PATTERNS)
        beh_tokens = _tokenize_behavioral(stext)

        # Conservative action-object target check: require >=2 behavioral tokens or explicit technical entity + action
        has_target = len(beh_tokens) >= 2
        if entity_name and is_inventory:
            has_action = False

        observed_platforms = [pname for cue, pname in PLATFORM_CUES.items() if re.search(rf"\b{re.escape(cue)}\b", stext, re.IGNORECASE)]
        platform_compat: Any = "UNKNOWN"
        if ext_id and ext_id in self._active_stix_meta:
            tech_plats = self._active_stix_meta[ext_id].get("platforms") or []
            if observed_platforms and tech_plats:
                platform_compat = any(p in tech_plats for p in observed_platforms)

        # R2-F02: Do not infer telemetry compatibility from narrative keywords; only evaluate explicit ticket telemetry metadata
        telemetry_compat: Any = "UNKNOWN"
        norm_meta = getattr(ticket, "normalization_metadata", None) if ticket is not None else None
        if isinstance(norm_meta, dict):
            explicit_tel = norm_meta.get("telemetry_compatibility")
            if isinstance(explicit_tel, bool):
                telemetry_compat = explicit_tel

        return {
            "observed_action": has_action,
            "is_inventory_or_non_exec": is_inventory,
            "relevant_object_or_target": has_target,
            "platform_compatibility": platform_compat,
            "telemetry_compatibility": telemetry_compat,
            "negated": is_negated,
            "hypothetical": is_hypothetical,
        }

    def link_ticket(
        self,
        ticket: NormalizedSecurityTicket,
        *,
        enriched_ticket: Optional[Any] = None,
    ) -> Dict[str, Any]:
        self._validate_ticket_safety(ticket)
        ticket_id = ticket.ticket_id

        if enriched_ticket is not None:
            enr_tid = getattr(enriched_ticket, "ticket_id", None)
            if enr_tid is not None and enr_tid != ticket_id:
                raise ValueError(f"ENRICHED_TICKET_ID_MISMATCH: ticket={ticket_id!r}, enriched={enr_tid!r}.")
            enr_dict = enriched_ticket if isinstance(enriched_ticket, dict) else (
                enriched_ticket.model_dump() if hasattr(enriched_ticket, "model_dump") else {}
            )
            _scan_forbidden_keys_recursive(enr_dict)

        title_text = getattr(ticket, "title", "") or ""
        if getattr(ticket, "description", None):
            body_field = "description"
            body_text = str(getattr(ticket, "description"))
        elif getattr(ticket, "raw_text", None):
            body_field = "raw_text"
            body_text = str(getattr(ticket, "raw_text"))
        elif getattr(ticket, "raw_content", None):
            body_field = "raw_content"
            body_text = str(getattr(ticket, "raw_content"))
        else:
            body_field = "description"
            body_text = ""

        spans = _split_source_spans(title_text, source_field="title") + _split_source_spans(body_text, source_field=body_field)
        candidates: List[BehavioralLinkCandidate] = []
        observable_decisions: Dict[str, Dict[str, Any]] = {}

        def _match_obs_in_span(obs_val: str, span_text: str) -> Optional[Tuple[int, int]]:
            if not obs_val:
                return None
            pat = re.compile(rf"(?<![A-Za-z0-9_.\-]){re.escape(obs_val)}(?![A-Za-z0-9_.\-])", re.IGNORECASE)
            m = pat.search(span_text)
            return (m.start(), m.end()) if m else None

        # Channel 4: Unified Observable & Grounded IOC Eligibility Gate (R2-F03)
        obs_records: List[Dict[str, Any]] = []
        for obs in getattr(ticket, "observables", []) or []:
            is_d = isinstance(obs, dict)
            norm_v = str((obs.get("normalized_value") if is_d else getattr(obs, "normalized_value", None)) or "").strip()
            raw_v = str((obs.get("value") if is_d else getattr(obs, "raw_value", None)) or norm_v).strip()
            otype = str((obs.get("type") if is_d else getattr(obs, "type", "other")) or "other").lower()
            role_raw = (obs.get("role") if is_d else getattr(obs, "role", "INDICATOR")) or "INDICATOR"
            role = str(getattr(role_raw, "value", role_raw)).upper()
            val = norm_v or raw_v
            if val:
                obs_records.append({"value": val, "raw_value": raw_v, "type": otype, "role": role})

        ent_by_val: Dict[str, List[Any]] = {}
        if enriched_ticket is not None:
            for ent in getattr(enriched_ticket, "grounded_entities", []) or []:
                ov = str(getattr(ent, "observable_value", "") or "").strip().lower()
                if ov:
                    ent_by_val.setdefault(ov, []).append(ent)

        for rec in obs_records:
            val = rec["value"]
            raw_v = rec["raw_value"]
            otype = rec["type"]
            role = rec["role"]
            vkey = val.lower()
            linked_ents = ent_by_val.get(vkey, [])
            nid = None
            rec_ids: List[str] = []
            if linked_ents:
                cid = getattr(linked_ents[0], "canonical_id", None) or getattr(linked_ents[0], "canonical_entity_id", None)
                if cid:
                    cand_nid = f"entity:{cid}" if not str(cid).startswith("entity:") else str(cid)
                    if self.runtime_graph.get_node(cand_nid) is not None:
                        nid = cand_nid
                    rec_ids = [str(cid)]

            if role == "SOURCE_CONTEXT":
                dec, rsn = CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value, "NON_INDICATOR_SOURCE_CONTEXT"
                observable_decisions[vkey] = {"observable_value": val, "type": otype, "role": role, "eligible_as_seed": False, "decision": dec, "reason": rsn}
                candidates.append(BehavioralLinkCandidate(
                    source_ticket_id=ticket_id,
                    observation_span={"source_field": None, "start": None, "end": None, "text": None},
                    canonical_graph_node_id=nid,
                    authoritative_external_id=None,
                    candidate_generation_channel=CandidateChannel.EXISTING_GROUNDED_IOC_ENTITY.value,
                    supporting_source_record_ids=rec_ids,
                    source_provenance={"provenance_tier": "SOURCE_CONTEXT_ONLY", "source": "ticket.observables"},
                    matching_rationale=f"Observable '{val}' has role SOURCE_CONTEXT; excluded from indicator seed promotion.",
                    relevance_score=0.0,
                    contextual_acceptance={"role": role},
                    acceptance_decision=dec,
                    acceptance_reason=rsn,
                ))
                continue

            if role == "ATTACK_REFERENCE" or otype == "attack_technique_id":
                dec, rsn = CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value, "EXPLICIT_ATTACK_REFERENCE_NOT_OBSERVABLE_SEED"
                observable_decisions[vkey] = {"observable_value": val, "type": otype, "role": role, "eligible_as_seed": False, "decision": dec, "reason": rsn}
                candidates.append(BehavioralLinkCandidate(
                    source_ticket_id=ticket_id,
                    observation_span={"source_field": None, "start": None, "end": None, "text": None},
                    canonical_graph_node_id=nid,
                    authoritative_external_id=val.upper() if ATTACK_ID_RE.match(val) else None,
                    candidate_generation_channel=CandidateChannel.EXISTING_GROUNDED_IOC_ENTITY.value,
                    supporting_source_record_ids=rec_ids,
                    source_provenance={"provenance_tier": "EXPLICIT_ATTACK_REFERENCE", "source": "ticket.observables"},
                    matching_rationale=f"Reference observable '{val}' preserved as reference only; not promoted as technical observable seed.",
                    relevance_score=0.0,
                    contextual_acceptance={"role": role},
                    acceptance_decision=dec,
                    acceptance_reason=rsn,
                ))
                continue

            # Evaluate ALL matching spans (preserving repeated occurrences & conflicts, R2-F03)
            matched_spans: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
            for sp in spans:
                mspan = _match_obs_in_span(val, sp["text"]) or (_match_obs_in_span(raw_v, sp["text"]) if raw_v != val else None)
                if mspan is not None:
                    src_str = title_text if sp["source_field"] == "title" else body_text
                    abs_s = sp["start"] + mspan[0]
                    abs_e = sp["start"] + mspan[1]
                    matched_spans.append((
                        {"source_field": sp["source_field"], "start": abs_s, "end": abs_e, "text": src_str[abs_s:abs_e]},
                        self._evaluate_context(sp["text"], ticket=ticket),
                    ))

            if not matched_spans:
                dec, rsn = CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value, "IOC_NOT_GROUNDED_IN_TICKET_SPANS"
                observable_decisions[vkey] = {"observable_value": val, "type": otype, "role": role, "eligible_as_seed": False, "decision": dec, "reason": rsn}
                candidates.append(BehavioralLinkCandidate(
                    source_ticket_id=ticket_id,
                    observation_span={"source_field": None, "start": None, "end": None, "text": None},
                    canonical_graph_node_id=nid,
                    authoritative_external_id=None,
                    candidate_generation_channel=CandidateChannel.EXISTING_GROUNDED_IOC_ENTITY.value,
                    supporting_source_record_ids=rec_ids,
                    source_provenance={"provenance_tier": "UNVERIFIED_IOC_SPAN", "source": "ticket.observables"},
                    matching_rationale=f"Observable '{val}' ({otype}) not matched with type-appropriate boundary in any ticket span.",
                    relevance_score=0.0,
                    contextual_acceptance={"ioc_span_grounded": False},
                    acceptance_decision=dec,
                    acceptance_reason=rsn,
                ))
                continue

            has_pos = any((not c["negated"] and not c["hypothetical"] and not c["is_inventory_or_non_exec"]) for _, c in matched_spans)
            has_neg_or_hyp = any((c["negated"] or c["hypothetical"]) for _, c in matched_spans)
            first_span, first_ctx = matched_spans[0]
            if has_pos and has_neg_or_hyp:
                dec, rsn = CandidateOutcome.CONFLICTING_OBSERVATION_ABSTAINED.value, "CONFLICTING_REPEATED_OBSERVABLE_OCCURRENCES"
                eligible = False
            elif has_neg_or_hyp and not has_pos:
                dec, rsn = CandidateOutcome.NEGATED_OR_HYPOTHETICAL.value, "OBSERVABLE_IN_NEGATED_OR_HYPOTHETICAL_CONTEXT"
                eligible = False
            elif not has_pos:
                dec, rsn = CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value, "OBSERVABLE_IN_NON_EXECUTION_OR_DOCUMENTATION_CONTEXT"
                eligible = False
            else:
                dec, rsn = CandidateOutcome.ACCEPTED_GROUNDED_LINK.value, "OBSERVABLE_GROUNDED_AND_CONTEXT_VERIFIED"
                eligible = True

            observable_decisions[vkey] = {
                "observable_value": val,
                "type": otype,
                "role": role,
                "occurrence_count": len(matched_spans),
                "eligible_as_seed": eligible,
                "decision": dec,
                "reason": rsn,
            }
            candidates.append(BehavioralLinkCandidate(
                source_ticket_id=ticket_id,
                observation_span=first_span,
                canonical_graph_node_id=nid,
                authoritative_external_id=None,
                candidate_generation_channel=CandidateChannel.EXISTING_GROUNDED_IOC_ENTITY.value,
                supporting_source_record_ids=rec_ids,
                source_provenance={"provenance_tier": "OBSERVED_IOC_IDENTITY" if eligible else "REJECTED_IOC_IDENTITY", "source": "ticket.observables"},
                matching_rationale=f"Observable '{val}' ({otype}) evaluated across {len(matched_spans)} span occurrence(s).",
                relevance_score=1.0 if eligible else 0.0,
                contextual_acceptance={**first_ctx, "ioc_span_grounded": True, "occurrence_count": len(matched_spans)},
                acceptance_decision=dec,
                acceptance_reason=rsn,
            ))

        # Span-level evaluation for Channels 1, 2, 3 (no cross-span deduplication hiding contradictions!)
        for sp in spans:
            stext = sp["text"]
            ctx_base = self._evaluate_context(stext, ticket=ticket)
            is_neg_or_hyp = ctx_base["negated"] or ctx_base["hypothetical"]

            # Channel 1: Explicit ATT&CK IDs
            explicit_ids = [m.group(1).upper() for m in ATTACK_ID_RE.finditer(stext)]
            for ext_id in explicit_ids:
                if ext_id in self._revoked_or_deprecated_ids or ext_id not in self._active_attack_nodes or ext_id not in self._active_stix_meta:
                    candidates.append(
                        BehavioralLinkCandidate(
                            source_ticket_id=ticket_id,
                            observation_span=sp,
                            canonical_graph_node_id=None,
                            authoritative_external_id=ext_id,
                            candidate_generation_channel=CandidateChannel.EXPLICIT_ATTACK_ID.value,
                            supporting_source_record_ids=[],
                            source_provenance={"provenance_tier": "INFERRED_ATTACK_HYPOTHESIS", "source": "enterprise-attack.json"},
                            matching_rationale=f"ATT&CK ID '{ext_id}' is revoked, deprecated, or absent in active KG V2.",
                            relevance_score=0.0,
                            contextual_acceptance=ctx_base,
                            acceptance_decision=CandidateOutcome.INACTIVE_OR_INVALID_IDENTITY.value,
                            acceptance_reason=f"ATT&CK ID '{ext_id}' failed active STIX verification.",
                        )
                    )
                    continue

                node = self._active_attack_nodes[ext_id]
                ctx = self._evaluate_context(stext, ext_id=ext_id, ticket=ticket)
                if is_neg_or_hyp:
                    rec_ids, prov = self._build_attack_provenance(node, ext_id, "EXPLICIT_ATTACK_REFERENCE")
                    candidates.append(
                        BehavioralLinkCandidate(
                            source_ticket_id=ticket_id,
                            observation_span=sp,
                            canonical_graph_node_id=node.node_id,
                            authoritative_external_id=ext_id,
                            candidate_generation_channel=CandidateChannel.EXPLICIT_ATTACK_ID.value,
                            supporting_source_record_ids=rec_ids,
                            source_provenance=prov,
                            matching_rationale=f"Explicit ATT&CK ID '{ext_id}' appears in negated or hypothetical context.",
                            relevance_score=0.0,
                            contextual_acceptance=ctx,
                            acceptance_decision=CandidateOutcome.NEGATED_OR_HYPOTHETICAL.value,
                            acceptance_reason="Span contains negation or hypothetical/instructional language.",
                        )
                    )
                elif (
                    ctx["is_inventory_or_non_exec"]
                    or not ctx["observed_action"]
                    or not ctx["relevant_object_or_target"]
                    or ctx["platform_compatibility"] is False
                    or ctx["telemetry_compatibility"] is False
                ):
                    rec_ids, prov = self._build_attack_provenance(node, ext_id, "EXPLICIT_ATTACK_REFERENCE")
                    candidates.append(
                        BehavioralLinkCandidate(
                            source_ticket_id=ticket_id,
                            observation_span=sp,
                            canonical_graph_node_id=node.node_id,
                            authoritative_external_id=ext_id,
                            candidate_generation_channel=CandidateChannel.EXPLICIT_ATTACK_ID.value,
                            supporting_source_record_ids=rec_ids,
                            source_provenance=prov,
                            matching_rationale=f"Explicit ATT&CK reference '{ext_id}' preserved as reference only (insufficient observed behavioral context).",
                            relevance_score=0.5,
                            contextual_acceptance=ctx,
                            acceptance_decision=CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value,
                            acceptance_reason="Explicit ATT&CK reference preserved as reference; observed behavioral context required for seed promotion.",
                        )
                    )
                else:
                    rec_ids, prov = self._build_attack_provenance(node, ext_id, "EXPLICIT_ATTACK_REFERENCE_WITH_OBSERVED_ACTION")
                    candidates.append(
                        BehavioralLinkCandidate(
                            source_ticket_id=ticket_id,
                            observation_span=sp,
                            canonical_graph_node_id=node.node_id,
                            authoritative_external_id=ext_id,
                            candidate_generation_channel=CandidateChannel.EXPLICIT_ATTACK_ID.value,
                            supporting_source_record_ids=rec_ids,
                            source_provenance=prov,
                            matching_rationale=f"Active ATT&CK reference '{ext_id}' with observed action context verified against STIX and KG V2.",
                            relevance_score=1.0,
                            contextual_acceptance=ctx,
                            acceptance_decision=CandidateOutcome.ACCEPTED_GROUNDED_LINK.value,
                            acceptance_reason="Active STIX external_id match with observed behavioral action context.",
                        )
                    )
            if explicit_ids:
                continue

            # Channel 2: Exact canonical name / legitimate alias (F02: mention != execution)
            stext_low = stext.lower()
            exact_hits: List[CanonicalEntityNode] = []
            for alias_key, matched_nodes in self._name_alias_index.items():
                if len(alias_key) >= 5 and re.search(rf"\b{re.escape(alias_key)}\b", stext_low):
                    for mn in matched_nodes:
                        if mn not in exact_hits:
                            exact_hits.append(mn)

            if exact_hits:
                for mn in exact_hits[:3]:
                    ext = str((mn.metadata or {}).get("external_id") or "").upper() or None
                    if not ext and mn.entity_type == "attack_technique" and ":" in mn.canonical_entity_id:
                        ext = mn.canonical_entity_id.split(":", 1)[1].upper()
                    if mn.entity_type == "attack_technique" and (not ext or ext not in self._active_stix_meta):
                        candidates.append(
                            BehavioralLinkCandidate(
                                source_ticket_id=ticket_id,
                                observation_span=sp,
                                canonical_graph_node_id=mn.node_id,
                                authoritative_external_id=ext,
                                candidate_generation_channel=CandidateChannel.EXACT_NAME_OR_ALIAS.value,
                                supporting_source_record_ids=[],
                                source_provenance={"provenance_tier": "INFERRED_ATTACK_HYPOTHESIS", "source": mn.source},
                                matching_rationale="Technique mention lacks active STIX authoritative verification.",
                                relevance_score=0.0,
                                contextual_acceptance=ctx_base,
                                acceptance_decision=CandidateOutcome.INACTIVE_OR_INVALID_IDENTITY.value,
                                acceptance_reason="Technique missing from active STIX index.",
                            )
                        )
                        continue

                    ctx = self._evaluate_context(stext, ext_id=ext if mn.entity_type == "attack_technique" else None, ticket=ticket, entity_name=mn.canonical_value)
                    if mn.entity_type == "attack_technique":
                        rec_ids, prov = self._build_attack_provenance(mn, ext, "INFERRED_ATTACK_HYPOTHESIS")  # type: ignore[arg-type]
                    else:
                        rec_ids = [mn.canonical_entity_id]
                        prov = {
                            "provenance_tier": "OBSERVED_ENTITY_IDENTITY",
                            "canonical_identity_provenance": {"node_id": mn.node_id, "canonical_source": mn.source, "resolution_strength": mn.resolution_strength},
                        }

                    if is_neg_or_hyp:
                        dec = CandidateOutcome.NEGATED_OR_HYPOTHETICAL.value
                        rsn = "Entity mention appears in negated or hypothetical context."
                    elif ctx["is_inventory_or_non_exec"] or not ctx["observed_action"] or not ctx["relevant_object_or_target"]:
                        dec = CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value
                        rsn = "Entity mention only (inventory/documentation/search or missing observed action-target context)."
                    elif ctx["platform_compatibility"] is False or ctx["telemetry_compatibility"] is False:
                        dec = CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value
                        rsn = "Explicit ticket platform or telemetry incompatible with technique STIX context."
                    elif len(exact_hits) > 1:
                        dec = CandidateOutcome.AMBIGUOUS_CANDIDATE.value
                        rsn = f"Multiple exact canonical matches ({len(exact_hits)}); not promoted to seed."
                    else:
                        dec = CandidateOutcome.ACCEPTED_GROUNDED_LINK.value
                        rsn = f"Observed action context supports '{mn.canonical_value}'."

                    candidates.append(
                        BehavioralLinkCandidate(
                            source_ticket_id=ticket_id,
                            observation_span=sp,
                            canonical_graph_node_id=mn.node_id,
                            authoritative_external_id=ext,
                            candidate_generation_channel=CandidateChannel.EXACT_NAME_OR_ALIAS.value,
                            supporting_source_record_ids=rec_ids,
                            source_provenance=prov,
                            matching_rationale=f"Exact canonical mention '{mn.canonical_value}' with action={ctx['observed_action']}, inventory={ctx['is_inventory_or_non_exec']}.",
                            relevance_score=0.90 if dec == CandidateOutcome.ACCEPTED_GROUNDED_LINK.value else 0.40,
                            contextual_acceptance=ctx,
                            acceptance_decision=dec,
                            acceptance_reason=rsn,
                        )
                    )
                continue

            # Channel 3: Context-aware behavioral matching (F04)
            if is_neg_or_hyp:
                candidates.append(
                    BehavioralLinkCandidate(
                        source_ticket_id=ticket_id,
                        observation_span=sp,
                        canonical_graph_node_id=None,
                        authoritative_external_id=None,
                        candidate_generation_channel=CandidateChannel.CONTEXT_AWARE_BEHAVIORAL.value,
                        supporting_source_record_ids=[],
                        source_provenance={"provenance_tier": "INFERRED_ATTACK_HYPOTHESIS", "source": "enterprise-attack.json"},
                        matching_rationale="Negated or hypothetical behavioral span abstained.",
                        relevance_score=0.0,
                        contextual_acceptance=ctx_base,
                        acceptance_decision=CandidateOutcome.NEGATED_OR_HYPOTHETICAL.value,
                        acceptance_reason="Span contains negation or hypothetical/instructional language.",
                    )
                )
                continue

            q_toks = _tokenize_behavioral(stext)
            if len(q_toks) < 2:
                candidates.append(
                    BehavioralLinkCandidate(
                        source_ticket_id=ticket_id,
                        observation_span=sp,
                        canonical_graph_node_id=None,
                        authoritative_external_id=None,
                        candidate_generation_channel=CandidateChannel.CONTEXT_AWARE_BEHAVIORAL.value,
                        supporting_source_record_ids=[],
                        source_provenance={"provenance_tier": "INFERRED_ATTACK_HYPOTHESIS", "source": "enterprise-attack.json"},
                        matching_rationale="Fewer than 2 non-generic behavioral tokens in observation span.",
                        relevance_score=0.0,
                        contextual_acceptance=ctx_base,
                        acceptance_decision=CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value,
                        acceptance_reason="Only generic platform/environment terms or insufficient behavioral tokens.",
                    )
                )
                continue

            q_set = set(q_toks)
            q_norm = math.sqrt(sum(self._idf.get(t, 1.0) ** 2 for t in q_set)) or 1.0
            scored: List[Tuple[float, CanonicalEntityNode, List[str]]] = []
            for node in self._active_attack_nodes.values():
                dtoks = self._doc_tokens.get(node.node_id)
                if not dtoks:
                    continue
                overlap = sorted(q_set & set(dtoks.keys()))
                if len(overlap) < 2:
                    continue
                d_norm = math.sqrt(sum((min(3, dtoks[t]) * self._idf.get(t, 1.0)) ** 2 for t in dtoks)) or 1.0
                dot = sum(self._idf.get(t, 1.0) * (min(3, dtoks[t]) * self._idf.get(t, 1.0)) for t in overlap)
                sim = dot / (q_norm * d_norm)
                if sim > 0.05:
                    scored.append((round(sim, 4), node, overlap))

            scored.sort(key=lambda x: (-x[0], x[1].node_id))
            if not scored:
                candidates.append(
                    BehavioralLinkCandidate(
                        source_ticket_id=ticket_id,
                        observation_span=sp,
                        canonical_graph_node_id=None,
                        authoritative_external_id=None,
                        candidate_generation_channel=CandidateChannel.CONTEXT_AWARE_BEHAVIORAL.value,
                        supporting_source_record_ids=[],
                        source_provenance={"provenance_tier": "INFERRED_ATTACK_HYPOTHESIS", "source": "enterprise-attack.json"},
                        matching_rationale="No active KG V2 ATT&CK concept reached minimum behavioral overlap (>=2 tokens).",
                        relevance_score=0.0,
                        contextual_acceptance=ctx_base,
                        acceptance_decision=CandidateOutcome.NO_CANDIDATE.value,
                        acceptance_reason="No matching behavioral concept in KG V2.",
                    )
                )
                continue

            top_score, top_node, top_overlap = scored[0]
            second_score = scored[1][0] if len(scored) > 1 else 0.0
            ext_id = str((top_node.metadata or {}).get("external_id") or "").upper()
            if not ext_id and ":" in top_node.canonical_entity_id:
                ext_id = top_node.canonical_entity_id.split(":", 1)[1].upper()
            rec_ids, prov = self._build_attack_provenance(top_node, ext_id, "INFERRED_ATTACK_HYPOTHESIS")
            ctx = self._evaluate_context(stext, ext_id=ext_id, ticket=ticket)

            if top_score < self.accept_threshold:
                candidates.append(
                    BehavioralLinkCandidate(
                        source_ticket_id=ticket_id,
                        observation_span=sp,
                        canonical_graph_node_id=top_node.node_id,
                        authoritative_external_id=ext_id,
                        candidate_generation_channel=CandidateChannel.CONTEXT_AWARE_BEHAVIORAL.value,
                        supporting_source_record_ids=rec_ids,
                        source_provenance=prov,
                        matching_rationale=f"Top candidate '{top_node.canonical_value}' overlap={top_overlap}, score={top_score} < {self.accept_threshold}.",
                        relevance_score=top_score,
                        contextual_acceptance=ctx,
                        acceptance_decision=CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value,
                        acceptance_reason=f"Lexical score {top_score} below threshold {self.accept_threshold}.",
                    )
                )
            elif len(scored) > 1 and (top_score - second_score) < self.ambiguity_margin:
                for sc, nd, ov in scored[:2]:
                    nd_ext = str((nd.metadata or {}).get("external_id") or "").upper() or nd.canonical_entity_id.split(":", 1)[1].upper()
                    nd_recs, nd_prov = self._build_attack_provenance(nd, nd_ext, "INFERRED_ATTACK_HYPOTHESIS")
                    candidates.append(
                        BehavioralLinkCandidate(
                            source_ticket_id=ticket_id,
                            observation_span=sp,
                            canonical_graph_node_id=nd.node_id,
                            authoritative_external_id=nd_ext,
                            candidate_generation_channel=CandidateChannel.CONTEXT_AWARE_BEHAVIORAL.value,
                            supporting_source_record_ids=nd_recs,
                            source_provenance=nd_prov,
                            matching_rationale=f"Ambiguous tie ({top_score} vs {second_score}, margin < {self.ambiguity_margin}); overlap={ov}.",
                            relevance_score=sc,
                            contextual_acceptance=self._evaluate_context(stext, ext_id=nd_ext, ticket=ticket),
                            acceptance_decision=CandidateOutcome.AMBIGUOUS_CANDIDATE.value,
                            acceptance_reason="Competing behavioral candidates within ambiguity margin; not promoted to seed.",
                        )
                    )
            elif ctx["is_inventory_or_non_exec"] or not ctx["observed_action"] or not ctx["relevant_object_or_target"] or ctx["platform_compatibility"] is False or ctx["telemetry_compatibility"] is False:
                candidates.append(
                    BehavioralLinkCandidate(
                        source_ticket_id=ticket_id,
                        observation_span=sp,
                        canonical_graph_node_id=top_node.node_id,
                        authoritative_external_id=ext_id,
                        candidate_generation_channel=CandidateChannel.CONTEXT_AWARE_BEHAVIORAL.value,
                        supporting_source_record_ids=rec_ids,
                        source_provenance=prov,
                        matching_rationale=f"High lexical score ({top_score}) rejected by contextual acceptance check: {ctx}.",
                        relevance_score=top_score,
                        contextual_acceptance=ctx,
                        acceptance_decision=CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value,
                        acceptance_reason="Contextual acceptance check failed (missing observed action, inventory text, or platform mismatch).",
                    )
                )
            else:
                candidates.append(
                    BehavioralLinkCandidate(
                        source_ticket_id=ticket_id,
                        observation_span=sp,
                        canonical_graph_node_id=top_node.node_id,
                        authoritative_external_id=ext_id,
                        candidate_generation_channel=CandidateChannel.CONTEXT_AWARE_BEHAVIORAL.value,
                        supporting_source_record_ids=rec_ids,
                        source_provenance=prov,
                        matching_rationale=f"Context-aware match '{top_node.canonical_value}' tokens={top_overlap} (score={top_score}, margin={round(top_score - second_score, 4)}).",
                        relevance_score=top_score,
                        contextual_acceptance=ctx,
                        acceptance_decision=CandidateOutcome.ACCEPTED_GROUNDED_LINK.value,
                        acceptance_reason="Behavioral overlap and contextual acceptance checks passed.",
                    )
                )

        # F05: Cross-span conflict resolution — if any node has both positive & negated/conflicting decisions, abstain on it!
        decisions_by_node: Dict[str, Set[str]] = {}
        for c in candidates:
            if c.canonical_graph_node_id:
                decisions_by_node.setdefault(c.canonical_graph_node_id, set()).add(c.acceptance_decision)

        conflicted_nodes = {
            nid for nid, decs in decisions_by_node.items()
            if CandidateOutcome.ACCEPTED_GROUNDED_LINK.value in decs and CandidateOutcome.NEGATED_OR_HYPOTHETICAL.value in decs
        }
        for c in candidates:
            if c.canonical_graph_node_id in conflicted_nodes and c.acceptance_decision == CandidateOutcome.ACCEPTED_GROUNDED_LINK.value:
                c.acceptance_decision = CandidateOutcome.CONFLICTING_OBSERVATION_ABSTAINED.value
                c.acceptance_reason = "Cross-span contradiction: positive link contradicted by negated/hypothetical span on same identity."

        accepted = [c for c in candidates if c.acceptance_decision == CandidateOutcome.ACCEPTED_GROUNDED_LINK.value]
        rejected = [c for c in candidates if c.acceptance_decision != CandidateOutcome.ACCEPTED_GROUNDED_LINK.value]
        seed_node_ids = sorted({c.canonical_graph_node_id for c in accepted if c.canonical_graph_node_id})

        return {
            "linker_version": LINKER_VERSION,
            "source_ticket_id": ticket_id,
            "source_text_fingerprints": {
                "title_sha256": hashlib.sha256(title_text.encode("utf-8")).hexdigest(),
                "body_source_field": body_field,
                "body_sha256": hashlib.sha256(body_text.encode("utf-8")).hexdigest(),
            },
            "extracted_observations": spans,
            "all_candidates": [c.to_dict() for c in candidates],
            "accepted_links": [c.to_dict() for c in accepted],
            "rejected_links": [c.to_dict() for c in rejected],
            "observable_decisions": observable_decisions,
            "conflicted_abstained_node_ids": sorted(conflicted_nodes),
            "accepted_seed_node_ids": seed_node_ids,
        }


def _reconcile_actual_evidence_paths(
    exp: Any,
    *,
    beh_seed_set: Set[str],
    obs_seed_set: Set[str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Reconcile actual ExpansionResult paths strictly against actual seeds, edges, and discovered evidence (R2-F04)."""
    actual_start_set = {n.node_id for n in exp.seed_nodes}
    actual_edge_map: Dict[str, KGEdge] = {e.edge_id: e for e in exp.traversed_edges}
    actual_discovered_ev_set = set(exp.discovered_evidence_ids)
    ev_path_meta = (exp.expansion_stats or {}).get("evidence_path_metadata") or {}

    verified_paths: List[Dict[str, Any]] = []
    incomplete_or_unverified: List[Dict[str, Any]] = []

    for ev_id in exp.discovered_evidence_ids:
        ev_node_id = f"evidence:{ev_id}"
        meta = ev_path_meta.get(ev_id)
        if meta is None:
            incomplete_or_unverified.append({
                "evidence_id": ev_id,
                "evidence_node_id": ev_node_id,
                "lineage_status": "INCOMPLETE",
                "reason": "MISSING_EXPANSION_PATH_METADATA",
                "contribution_eligible": False,
            })
            continue

        hop = int(meta.get("hop", 0))
        edge_ids = list(meta.get("edge_ids") or [])

        # Observable seed directly in actual_start_set (hop 0)
        if hop == 0 and ev_node_id in actual_start_set and not edge_ids:
            ch = "OBSERVABLE_SEED" if ev_node_id in obs_seed_set else "BEHAVIORAL_SEED"
            verified_paths.append({
                "evidence_id": ev_id,
                "evidence_node_id": ev_node_id,
                "originating_seed_id": ev_node_id,
                "originating_channel": ch,
                "node_ids": [ev_node_id],
                "edge_ids": [],
                "relation_types": [],
                "traversal_directions": [],
                "hop_count": 0,
                "graph_scopes": [],
                "source_record_ids": [],
                "source_record_hashes": [],
                "lineage_status": "VERIFIED_ACTUAL_PATH",
                "contribution_eligible": True,
            })
            continue

        if not edge_ids or len(edge_ids) != hop:
            incomplete_or_unverified.append({
                "evidence_id": ev_id,
                "evidence_node_id": ev_node_id,
                "lineage_status": "INCOMPLETE",
                "reason": "EDGE_COUNT_HOP_MISMATCH",
                "contribution_eligible": False,
            })
            continue

        missing_edges = [eid for eid in edge_ids if eid not in actual_edge_map]
        if missing_edges:
            incomplete_or_unverified.append({
                "evidence_id": ev_id,
                "evidence_node_id": ev_node_id,
                "lineage_status": "UNVERIFIED",
                "reason": f"EDGE_NOT_IN_ACTUAL_TRAVERSED_EDGES:{missing_edges}",
                "contribution_eligible": False,
            })
            continue

        edges = [actual_edge_map[eid] for eid in edge_ids]
        if any(e.graph_scope.value == "evaluation_only" or not e.is_traversable for e in edges):
            incomplete_or_unverified.append({
                "evidence_id": ev_id,
                "evidence_node_id": ev_node_id,
                "lineage_status": "UNVERIFIED",
                "reason": "PROHIBITED_OR_NON_TRAVERSABLE_EDGE_IN_PATH",
                "contribution_eligible": False,
            })
            continue

        # Determine valid start node in actual_start_set and walk edges in exact order
        e0 = edges[0]
        candidate_starts: List[Tuple[str, str, str]] = []
        if e0.source_id in actual_start_set:
            candidate_starts.append((e0.source_id, "FORWARD", e0.target_id))
        if e0.target_id in actual_start_set:
            candidate_starts.append((e0.target_id, "REVERSE", e0.source_id))

        reconciled: Optional[Dict[str, Any]] = None
        for start_nid, first_dir, next_nid in candidate_starts:
            node_seq = [start_nid, next_nid]
            dirs = [first_dir]
            curr = next_nid
            ok = True
            for ei in edges[1:]:
                if curr == ei.source_id:
                    dirs.append("FORWARD")
                    curr = ei.target_id
                    node_seq.append(curr)
                elif curr == ei.target_id:
                    dirs.append("REVERSE")
                    curr = ei.source_id
                    node_seq.append(curr)
                else:
                    ok = False
                    break
            if ok and curr == ev_node_id and ev_id in actual_discovered_ev_set:
                ch = (
                    "BEHAVIORAL_SEED"
                    if start_nid in beh_seed_set
                    else ("OBSERVABLE_SEED" if start_nid in obs_seed_set else "UNKNOWN_SEED")
                )
                reconciled = {
                    "evidence_id": ev_id,
                    "evidence_node_id": ev_node_id,
                    "originating_seed_id": start_nid,
                    "originating_channel": ch,
                    "node_ids": node_seq,
                    "edge_ids": [e.edge_id for e in edges],
                    "relation_types": [e.relation_type.value for e in edges],
                    "traversal_directions": dirs,
                    "hop_count": len(edges),
                    "graph_scopes": [e.graph_scope.value for e in edges],
                    "source_record_ids": [e.provenance.source_record_id if e.provenance else None for e in edges],
                    "source_record_hashes": [e.provenance.source_record_hash if e.provenance else None for e in edges],
                    "lineage_status": "VERIFIED_ACTUAL_PATH",
                    "contribution_eligible": ch in ("BEHAVIORAL_SEED", "OBSERVABLE_SEED"),
                }
                break

        if reconciled is not None:
            verified_paths.append(reconciled)
        else:
            incomplete_or_unverified.append({
                "evidence_id": ev_id,
                "evidence_node_id": ev_node_id,
                "lineage_status": "UNVERIFIED",
                "reason": "PATH_CONNECTIVITY_OR_START_SEED_RECONCILIATION_FAILED",
                "contribution_eligible": False,
            })

    return verified_paths, incomplete_or_unverified


def run_behavioral_linking_and_v2_traversal(
    ticket: NormalizedSecurityTicket,
    *,
    repo_root: Optional[Path] = None,
    linker: Optional[BehavioralEntityLinker] = None,
    enrichment_service: Optional[TicketEnrichmentService] = None,
    graph_service: Optional[Any] = None,
) -> Dict[str, Any]:
    """Offline A5.2 execution path: enrichment + unified linker gate -> isolated KG V2 bounded traversal."""
    root = Path(repo_root).resolve() if repo_root else Path(__file__).resolve().parents[3]
    if graph_service is None:
        svc_v2 = RuntimeGraphLoader.load_v2_graph_service(repo_root=root)
    else:
        svc_v2 = graph_service
    g2 = svc_v2.graph

    active_linker = linker or BehavioralEntityLinker(runtime_graph=g2, repo_root=root)
    enricher = enrichment_service or TicketEnrichmentService()
    enriched = enricher.enrich(ticket)

    link_res = active_linker.link_ticket(ticket, enriched_ticket=enriched)

    # Behavioral seeds from accepted links
    req_beh_seeds = list(link_res["accepted_seed_node_ids"])
    eligible_beh_seeds = list(req_beh_seeds)
    rejected_beh_seeds = sorted({
        c["canonical_graph_node_id"]
        for c in link_res["rejected_links"]
        if c.get("canonical_graph_node_id") and c["canonical_graph_node_id"] not in eligible_beh_seeds
    })

    # R2-F03: Unified observable seed eligibility gate (never bypass via enriched.grounded_evidence)
    obs_decisions = link_res.get("observable_decisions") or {}
    req_obs_seeds: List[str] = []
    eligible_obs_seeds: List[str] = []
    rejected_obs_seeds: List[Dict[str, Any]] = []
    seen_ev_nodes: Set[str] = set()

    for ev in (enriched.grounded_evidence or []):
        ev_id = getattr(ev, "evidence_id", None)
        if not ev_id:
            continue
        ev_nid = f"evidence:{ev_id}"
        obs_val = str(getattr(ev, "observable_value", "") or "").strip()
        dec_info = obs_decisions.get(obs_val.lower())
        if ev_nid not in seen_ev_nodes:
            seen_ev_nodes.add(ev_nid)
            req_obs_seeds.append(ev_nid)
        if dec_info and dec_info.get("eligible_as_seed") is True:
            if ev_nid not in eligible_obs_seeds:
                eligible_obs_seeds.append(ev_nid)
        else:
            rejected_obs_seeds.append({
                "evidence_id": ev_id,
                "evidence_node_id": ev_nid,
                "observable_value": obs_val,
                "decision": dec_info.get("decision") if dec_info else CandidateOutcome.INSUFFICIENT_BEHAVIORAL_SUPPORT.value,
                "reason": dec_info.get("reason") if dec_info else "OBSERVABLE_NOT_IN_TICKET_OR_UNVERIFIED",
            })

    req_obs_seeds.sort()
    eligible_obs_seeds.sort()

    res_beh_seeds = [s for s in eligible_beh_seeds if s in g2.nodes]
    miss_beh_seeds = [s for s in eligible_beh_seeds if s not in g2.nodes]
    res_obs_seeds = [s for s in eligible_obs_seeds if s in g2.nodes]
    miss_obs_seeds = [s for s in eligible_obs_seeds if s not in g2.nodes]

    all_resolved_seeds = res_beh_seeds + res_obs_seeds
    if all_resolved_seeds:
        exp = svc_v2.expand(
            seed_node_ids=res_beh_seeds or None,
            seed_evidence_ids=[s.split("evidence:", 1)[1] for s in res_obs_seeds] or None,
        )
        actual_start_nodes = [n.node_id for n in exp.seed_nodes]
        traversed_nodes = [n.node_id for n in exp.expanded_nodes]
        traversed_edges = [
            {
                "edge_id": e.edge_id,
                "source_id": e.source_id,
                "relation_type": e.relation_type.value,
                "target_id": e.target_id,
                "graph_scope": e.graph_scope.value,
                "source_record_id": e.provenance.source_record_id if e.provenance else None,
                "source_record_hash": e.provenance.source_record_hash if e.provenance else None,
            }
            for e in exp.traversed_edges
        ]
        discovered_ev_ids = list(exp.discovered_evidence_ids)
        paths = list(exp.path_explanations)
        actual_ev_paths, incomplete_ev_lineage = _reconcile_actual_evidence_paths(
            exp, beh_seed_set=set(res_beh_seeds), obs_seed_set=set(res_obs_seeds)
        )
        beh_ev_paths = [p for p in actual_ev_paths if p["originating_channel"] == "BEHAVIORAL_SEED"]
        obs_ev_paths = [p for p in actual_ev_paths if p["originating_channel"] == "OBSERVABLE_SEED"]
        empty_reason = None if (traversed_edges or actual_ev_paths) else "SEEDS_HAD_NO_TRAVERSABLE_V2_EDGES"
    else:
        actual_start_nodes = []
        traversed_nodes = []
        traversed_edges = []
        discovered_ev_ids = []
        paths = []
        actual_ev_paths = []
        incomplete_ev_lineage = []
        beh_ev_paths = []
        obs_ev_paths = []
        empty_reason = (
            "ALL_ELIGIBLE_SEEDS_MISSING_FROM_KG_V2"
            if (eligible_beh_seeds or eligible_obs_seeds)
            else "NO_ACCEPTED_BEHAVIORAL_OR_OBSERVABLE_SEEDS"
        )

    return {
        "linker_version": LINKER_VERSION,
        "kg_projection": "kg_v2_runtime",
        "source_ticket_id": ticket.ticket_id,
        "source_text_fingerprints": link_res["source_text_fingerprints"],
        "extracted_observations": link_res["extracted_observations"],
        "all_candidates": link_res["all_candidates"],
        "accepted_links": link_res["accepted_links"],
        "rejected_links": link_res["rejected_links"],
        "observable_decisions": obs_decisions,
        "conflicted_abstained_node_ids": link_res["conflicted_abstained_node_ids"],
        "accepted_seed_node_ids": link_res["accepted_seed_node_ids"],
        "actual_graph_seed_ids": actual_start_nodes,
        "seed_resolution": {
            "requested_behavioral_seeds": req_beh_seeds,
            "eligible_behavioral_seeds": eligible_beh_seeds,
            "rejected_behavioral_seeds": rejected_beh_seeds,
            "requested_observable_seeds": req_obs_seeds,
            "eligible_observable_seeds": eligible_obs_seeds,
            "rejected_observable_seeds": rejected_obs_seeds,
            "resolved_behavioral_seeds": res_beh_seeds,
            "missing_behavioral_seeds": miss_beh_seeds,
            "resolved_observable_seeds": res_obs_seeds,
            "missing_observable_seeds": miss_obs_seeds,
            "actual_traversal_start_nodes": actual_start_nodes,
        },
        "traversed_node_ids": traversed_nodes,
        "traversed_edges": traversed_edges,
        "path_explanations": paths,
        "discovered_evidence_ids": discovered_ev_ids,
        "actual_evidence_paths": actual_ev_paths,
        "incomplete_or_unverified_evidence_lineage": incomplete_ev_lineage,
        "behavioral_seed_evidence_paths": beh_ev_paths,
        "observable_seed_evidence_paths": obs_ev_paths,
        "empty_or_failed_traversal_reason": empty_reason,
        "stage_lineage_flags": {
            "behavioral_link_accepted": len(link_res["accepted_links"]) > 0,
            "kg_seed_generated": len(all_resolved_seeds) > 0,
            "graph_path_traversed": len(traversed_edges) > 0,
            "evidence_discovered": len(discovered_ev_ids) > 0,
            "evidence_selected_by_fusion": False,
            "evidence_serialized_to_llm": False,
            "evidence_cited_and_verified": False,
        },
    }
