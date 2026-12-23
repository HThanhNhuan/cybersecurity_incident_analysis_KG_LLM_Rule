"""Score Normalization and Multi-Factor Fusion Engine for Phase EF-1.

Transforms heterogeneous, incomparable retrieval and graph signals into bounded
[0.0, 1.0] components, and computes an explainable deterministic fusion score.

Components:
- S_retrieval: Normalized retrieval score (rank-decayed or exact match)
- S_graph: Normalized graph relevance score (zero if no graph path)
- S_source: Policy-defined source catalog reliability
- S_ticket: Deterministic lexical, observable, and technique alignment with query ticket

Constraints:
- All component scores map strictly to [0.0, 1.0].
- Final score is bounded within [0.0, 1.0].
- Every component is recorded in a transparent `ScoreTrace`.

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase EF-1)
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.fusion.fusion_config import EvidenceFusionConfig


TECHNIQUE_ID_REGEX = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

COMMON_STOPWORDS: Set[str] = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and",
    "any", "are", "aren't", "as", "at", "be", "because", "been", "before", "being",
    "below", "between", "both", "but", "by", "can't", "cannot", "could", "couldn't",
    "did", "didn't", "do", "does", "doesn't", "doing", "don't", "down", "during",
    "each", "few", "for", "from", "further", "had", "hadn't", "has", "hasn't",
    "have", "haven't", "having", "he", "he'd", "he'll", "he's", "her", "here",
    "here's", "hers", "herself", "him", "himself", "his", "how", "how's", "i",
    "i'd", "i'll", "i'm", "i've", "if", "in", "into", "is", "isn't", "it", "it's",
    "its", "itself", "let's", "me", "more", "most", "mustn't", "my", "myself",
    "no", "nor", "not", "of", "off", "on", "once", "only", "or", "other", "ought",
    "our", "ours", "ourselves", "out", "over", "own", "same", "shan't", "she",
    "she'd", "she'll", "she's", "should", "shouldn't", "so", "some", "such",
    "than", "that", "that's", "the", "their", "theirs", "them", "themselves",
    "then", "there", "there's", "these", "they", "they'd", "they'll", "they're",
    "they've", "this", "those", "through", "to", "too", "under", "until", "up",
    "very", "was", "wasn't", "we", "we'd", "we'll", "we're", "we've", "were",
    "weren't", "what", "what's", "when", "when's", "where", "where's", "which",
    "while", "who", "who's", "whom", "why", "why's", "with", "won't", "would",
    "wouldn't", "you", "you'd", "you'll", "you're", "you've", "your", "yours",
    "yourself", "yourselves"
}


def tokenize_text(text: str) -> List[str]:
    """Tokenize text into lowercase alphanumeric words, filtering out short tokens and stopwords."""
    if not text:
        return []
    words = re.findall(r"[a-zA-Z0-9_\-\.]+", text.lower())
    tokens = [w for w in words if len(w) >= 3 and w not in COMMON_STOPWORDS]
    return tokens


class ScoreNormalizer:
    """Computes normalized score components and the explainable final fusion score."""

    def __init__(self, config: Optional[EvidenceFusionConfig] = None) -> None:
        """Initialize normalizer with fusion configuration."""
        self.config = config or EvidenceFusionConfig()

    def normalize_retrieval_score(
        self,
        raw_score: Optional[float] = None,
        rank: Optional[int] = None,
        retrieval_method: Optional[str] = None,
    ) -> float:
        """Normalize retrieval score into [0.0, 1.0].

        Policy:
        - If retrieval_method == 'exact_match' or raw_score >= 1.0: returns 1.0.
        - If rank is provided (1-based): S_rank = 1.0 / (1.0 + rank_decay * (rank - 1)).
        - If rank is None and raw_score is provided: clamp to [0.0, 1.0].
        - If neither is provided: returns 0.0.
        """
        if retrieval_method == "exact_match":
            return self.config.exact_match_retrieval_boost

        if raw_score is not None and raw_score >= 1.0:
            return 1.0

        if rank is not None and rank >= 1:
            decay = 1.0 / (1.0 + self.config.rank_decay_factor * max(0, rank - 1))
            return max(0.0, min(1.0, decay))

        if raw_score is not None:
            return max(0.0, min(1.0, float(raw_score)))

        return 0.0

    def normalize_graph_score(
        self,
        graph_score: Optional[float] = None,
        hops: Optional[int] = None,
    ) -> float:
        """Normalize graph relevance score into [0.0, 1.0].

        Policy:
        - If graph_score is None: returns 0.0 (no graph expansion path).
        - If graph_score is provided: clamped strictly to [0.0, 1.0].
        """
        if graph_score is None:
            return 0.0
        return max(0.0, min(1.0, float(graph_score)))

    def source_reliability_score(
        self,
        source: str,
        evidence_role: Optional[str] = None,
    ) -> float:
        """Derive policy-defined source catalog reliability score in [0.0, 1.0].

        Policy:
        - Checks composite key: '{source}:{evidence_role}'.
        - Fallback to source catalog key: '{source}'.
        - Fallback to 'default' policy value (0.50).
        """
        policy = self.config.source_reliability_policy
        if evidence_role:
            role_key = f"{source}:{evidence_role}"
            if role_key in policy:
                return policy[role_key]

        if source in policy:
            return policy[source]

        return policy.get("default", 0.50)

    def ticket_match_score(
        self,
        ticket_text: str,
        observables: List[Any],
        evidence_text: str,
        evidence_canonical_entities: Optional[List[str]] = None,
        evidence_techniques: Optional[List[str]] = None,
    ) -> float:
        """Compute deterministic ticket-to-evidence relevance signal in [0.0, 1.0].

        Combines:
        1. Observable exact match: If an IoC/observable from ticket appears in evidence text.
        2. ATT&CK technique exact match: If a technique ID in ticket matches evidence.
        3. Token overlap: Lexical containment of ticket keywords in evidence text.
        """
        if not evidence_text:
            return 0.0

        ev_lower = evidence_text.lower()
        signals: List[float] = [0.0]

        # 1. Observable Exact Match
        obs_values: List[str] = []
        for obs in observables:
            if isinstance(obs, dict):
                val = obs.get("value")
                if val:
                    obs_values.append(str(val).strip().lower())
            elif isinstance(obs, (tuple, list)) and len(obs) >= 2:
                obs_values.append(str(obs[1]).strip().lower())
            elif isinstance(obs, str):
                obs_values.append(obs.strip().lower())

        for obs_val in obs_values:
            if obs_val and len(obs_val) >= 3 and obs_val in ev_lower:
                signals.append(self.config.exact_observable_match_score)
                break

        # 2. ATT&CK Technique ID Exact Match
        ticket_techniques = set(TECHNIQUE_ID_REGEX.findall(ticket_text or ""))
        if ticket_techniques:
            ev_techniques = set(evidence_techniques or [])
            ev_techniques.update(TECHNIQUE_ID_REGEX.findall(evidence_text))
            for entity_id in (evidence_canonical_entities or []):
                for t in ticket_techniques:
                    if t.lower() in entity_id.lower():
                        ev_techniques.add(t)

            matched_techs = ticket_techniques & {t.upper() for t in ev_techniques}
            if matched_techs:
                signals.append(self.config.exact_technique_match_score)

        # 3. Deterministic Token Overlap
        ticket_tokens = set(tokenize_text(ticket_text or ""))
        if ticket_tokens:
            ev_tokens = set(tokenize_text(evidence_text))
            intersection_count = len(ticket_tokens & ev_tokens)
            denominator = max(1, min(len(ticket_tokens), self.config.max_token_denominator))
            overlap_ratio = min(1.0, intersection_count / float(denominator))
            token_score = overlap_ratio * self.config.token_overlap_scale
            signals.append(token_score)

        return max(0.0, min(1.0, max(signals)))

    def compute_fusion_score(
        self,
        raw_retrieval_score: Optional[float],
        retrieval_rank: Optional[int],
        retrieval_method: Optional[str],
        raw_graph_score: Optional[float],
        graph_hops: Optional[int],
        source: str,
        evidence_role: Optional[str],
        ticket_text: str,
        observables: List[Any],
        evidence_text: str,
        evidence_canonical_entities: Optional[List[str]] = None,
        evidence_techniques: Optional[List[str]] = None,
    ) -> Tuple[float, Dict[str, Any]]:
        """Compute final fusion score and full explainable ScoreTrace."""
        # 1. Normalize components
        s_retrieval = self.normalize_retrieval_score(
            raw_score=raw_retrieval_score,
            rank=retrieval_rank,
            retrieval_method=retrieval_method,
        )
        s_graph = self.normalize_graph_score(
            graph_score=raw_graph_score,
            hops=graph_hops,
        )
        s_source = self.source_reliability_score(
            source=source,
            evidence_role=evidence_role,
        )
        s_ticket = self.ticket_match_score(
            ticket_text=ticket_text,
            observables=observables,
            evidence_text=evidence_text,
            evidence_canonical_entities=evidence_canonical_entities,
            evidence_techniques=evidence_techniques,
        )

        # 2. Weighted combination
        c_retrieval = self.config.w_retrieval * s_retrieval
        c_graph = self.config.w_graph * s_graph
        c_source = self.config.w_source * s_source
        c_ticket = self.config.w_ticket * s_ticket

        final_score = c_retrieval + c_graph + c_source + c_ticket
        final_score = max(0.0, min(1.0, final_score))

        # 3. Transparent ScoreTrace dictionary
        score_trace = {
            "w_retrieval": self.config.w_retrieval,
            "w_graph": self.config.w_graph,
            "w_source": self.config.w_source,
            "w_ticket": self.config.w_ticket,
            "raw_retrieval_score": round(raw_retrieval_score or 0.0, 4),
            "norm_retrieval_score": round(s_retrieval, 4),
            "raw_graph_score": round(raw_graph_score or 0.0, 4),
            "norm_graph_score": round(s_graph, 4),
            "source_reliability_score": round(s_source, 4),
            "ticket_match_score": round(s_ticket, 4),
            "component_retrieval": round(c_retrieval, 4),
            "component_graph": round(c_graph, 4),
            "component_source": round(c_source, 4),
            "component_ticket": round(c_ticket, 4),
            "final_fusion_score": round(final_score, 4),
        }

        return final_score, score_trace

