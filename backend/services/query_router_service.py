"""Query-Aware Routing Service.

Dynamically classifies incoming security tickets and search queries into structural
query classes to assign adaptive retrieval weights (Exact, BM25, Dense).

Invariants:
- Strictly independent of query_id or ticket_id.
- Strictly independent of ground-truth evaluation labels.
- Deterministic and rule-grounded based solely on ticket observable structure.

Query Classes:
A. IOC_HEAVY:
   Ticket contains structured network or file IOCs (IPv4, domain, hash, URL, CVE).
   Policy: Authoritative exact match priority, BM25 high weight (1.0), Dense low weight (0.1).
B. ATTACK_ENTITY:
   Ticket contains MITRE ATT&CK technique/tactic IDs or threat actor/software entity references
   without primary raw network IOCs.
   Policy: Exact match priority, BM25 medium-high (0.8), Dense moderate (0.35).
C. NARRATIVE_SEMANTIC:
   Ticket contains primarily natural language narrative / security advisory context
   without explicit structured IOCs or ATT&CK taxonomy codes.
   Policy: Balanced lexical and semantic fusion (BM25 0.5, Dense 0.5).
D. MIXED:
   Ticket contains both structured IOCs and significant narrative text / multiple indicator types.
   Policy: Exact priority, BM25 high (0.8), Dense low-moderate (0.2).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from backend.models.security_ticket import SecurityTicket


class QueryClass(str, Enum):
    IOC_HEAVY = "ioc_heavy"
    ATTACK_ENTITY = "attack_entity"
    NARRATIVE_SEMANTIC = "narrative_semantic"
    MIXED = "mixed"


@dataclass(frozen=True)
class QueryRoutingDecision:
    query_class: QueryClass
    w_bm25: float
    w_dense: float
    exact_boost: float
    detected_ioc_count: int
    detected_attack_id_count: int
    detected_entity_count: int
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query_class": self.query_class.value,
            "w_bm25": self.w_bm25,
            "w_dense": self.w_dense,
            "exact_boost": self.exact_boost,
            "detected_ioc_count": self.detected_ioc_count,
            "detected_attack_id_count": self.detected_attack_id_count,
            "detected_entity_count": self.detected_entity_count,
            "rationale": self.rationale,
        }


class QueryRouterService:
    """Classifies queries and assigns adaptive fusion weights."""

    # Default weights per query class: (w_bm25, w_dense, exact_boost)
    ROUTING_PROFILES: Dict[QueryClass, Tuple[float, float, float]] = {
        QueryClass.IOC_HEAVY: (1.0, 0.05, 1.0),
        QueryClass.ATTACK_ENTITY: (1.0, 0.1, 1.0),
        QueryClass.NARRATIVE_SEMANTIC: (0.5, 0.5, 1.0),
        QueryClass.MIXED: (0.9, 0.15, 1.0),
    }

    # Known ATT&CK ID regexes (T1059, T1059.001, TA0002, S0002, G0020, C0015)
    ATTACK_ID_PATTERN = re.compile(r"\b(?:T\d{4}(?:\.\d{3})?|TA\d{4}|S\d{4}|G\d{4}|C\d{4})\b", re.IGNORECASE)

    # Known threat entity keywords (mimikatz, cobalt strike, apt28, sandman, etc.)
    KNOWN_ENTITY_KEYWORDS = {
        "mimikatz", "cobalt", "strike", "apt28", "fancy", "bear", "lazarus", "sandworm",
        "turla", "carbanak", "emotet", "qakbot", "trickbot", "icedid", "redline",
    }

    @classmethod
    def classify_ticket(cls, ticket: SecurityTicket) -> QueryRoutingDecision:
        """Classify a SecurityTicket based on its structured components."""
        iocs: List[Tuple[str, str]] = []
        if ticket.telemetry.domain:
            iocs.append(("domain", ticket.telemetry.domain))
        if ticket.telemetry.url:
            iocs.append(("url", ticket.telemetry.url))
        for item in ticket.iocs:
            iocs.append((str(item.type).lower(), item.value))

        attack_ids: List[str] = [m.technique_id for m in ticket.mitre_mapping if m.technique_id]

        text_parts = [
            ticket.telemetry.page_title or "",
            ticket.telemetry.page_context or "",
            ticket.recommendation or "",
        ]
        query_text = " ".join(text_parts)

        return cls.classify_query_components(
            query_text=query_text,
            iocs=iocs,
            attack_ids=attack_ids,
        )

    @classmethod
    def classify_query_components(
        cls,
        query_text: str,
        iocs: Optional[List[Tuple[str, str]]] = None,
        attack_ids: Optional[List[str]] = None,
        canonical_ids: Optional[List[str]] = None,
        named_entities: Optional[List[Tuple[str, str]]] = None,
    ) -> QueryRoutingDecision:
        """Classify query components independently of ticket container or query ID."""
        iocs = iocs or []
        attack_ids = attack_ids or []
        canonical_ids = canonical_ids or []
        named_entities = named_entities or []

        # Detect any additional ATT&CK IDs present in query text
        text_attack_matches = set(cls.ATTACK_ID_PATTERN.findall(query_text.upper()))
        all_attack_ids = set(a.upper() for a in attack_ids).union(text_attack_matches)

        # Distinguish canonical IOC IDs from named threat actor/software entities
        canonical_ioc_ids = [c for c in canonical_ids if c.startswith(("ipv4:", "domain:", "sha256:", "md5:", "sha1:", "url:", "cve:"))]
        canonical_threat_entity_ids = [c for c in canonical_ids if not c.startswith(("ipv4:", "domain:", "sha256:", "md5:", "sha1:", "url:", "cve:"))]

        # Detect threat entity tokens in query text
        q_tokens = set(re.findall(r"[a-zA-Z0-9_\-]+", query_text.lower()))
        matched_named_entities = q_tokens.intersection(cls.KNOWN_ENTITY_KEYWORDS)
        total_entity_indicators = len(matched_named_entities) + len(canonical_threat_entity_ids) + len(named_entities)

        num_iocs = len(iocs) + len(canonical_ioc_ids)
        num_attacks = len(all_attack_ids)

        # Decision Logic:
        # 1. Mixed: both explicit network/file IOCs and ATT&CK/entity references
        if num_iocs > 0 and (num_attacks > 0 or total_entity_indicators > 0):
            q_class = QueryClass.MIXED
            w_b, w_d, boost = cls.ROUTING_PROFILES[q_class]
            rationale = (
                f"Detected {num_iocs} structured IOC(s) alongside {num_attacks} ATT&CK ID(s) "
                f"or entity reference(s). Classified as MIXED (w_bm25={w_b}, w_dense={w_d})."
            )
        # 2. IOC-Heavy: structured network/file IOCs present without taxonomy codes
        elif num_iocs > 0:
            q_class = QueryClass.IOC_HEAVY
            w_b, w_d, boost = cls.ROUTING_PROFILES[q_class]
            rationale = (
                f"Detected {num_iocs} structured IOC(s) without taxonomy codes. "
                f"Classified as IOC_HEAVY to protect literal tokens from dense dilution (w_bm25={w_b}, w_dense={w_d})."
            )
        # 3. ATT&CK / Named Entity: taxonomy identifiers or known threat tools/actors
        elif num_attacks > 0 or total_entity_indicators > 0:
            q_class = QueryClass.ATTACK_ENTITY
            w_b, w_d, boost = cls.ROUTING_PROFILES[q_class]
            rationale = (
                f"Detected {num_attacks} ATT&CK ID(s) and/or {total_entity_indicators} entity reference(s). "
                f"Classified as ATTACK_ENTITY prioritizing lexical/exact matching over semantic generalities (w_bm25={w_b}, w_dense={w_d})."
            )
        # 4. Narrative / Semantic: natural language alert or scenario without indicators
        else:
            q_class = QueryClass.NARRATIVE_SEMANTIC
            w_b, w_d, boost = cls.ROUTING_PROFILES[q_class]
            rationale = (
                "No structured IOCs or taxonomy identifiers detected. "
                f"Classified as NARRATIVE_SEMANTIC using balanced lexical/semantic fusion (w_bm25={w_b}, w_dense={w_d})."
            )

        return QueryRoutingDecision(
            query_class=q_class,
            w_bm25=w_b,
            w_dense=w_d,
            exact_boost=boost,
            detected_ioc_count=num_iocs,
            detected_attack_id_count=num_attacks,
            detected_entity_count=total_entity_indicators,
            rationale=rationale,
        )

    @classmethod
    def route_query(
        cls,
        query_text: str,
        iocs: Optional[List[Tuple[str, str]]] = None,
        attack_ids: Optional[List[str]] = None,
        canonical_ids: Optional[List[str]] = None,
        named_entities: Optional[List[Tuple[str, str]]] = None,
    ) -> QueryRoutingDecision:
        """Convenience alias for classify_query_components."""
        return cls.classify_query_components(
            query_text=query_text,
            iocs=iocs,
            attack_ids=attack_ids,
            canonical_ids=canonical_ids,
            named_entities=named_entities,
        )
