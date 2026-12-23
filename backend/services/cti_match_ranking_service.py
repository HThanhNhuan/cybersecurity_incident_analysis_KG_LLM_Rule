from typing import List, Set

from backend.models.security_ticket import CTIMatch, SecurityTicket


class CTIMatchRankingService:
    """Service to rank and select the most relevant CTI matches from a SecurityTicket."""

    def rank_matches(self, ticket: SecurityTicket, top_k: int = 3) -> List[CTIMatch]:
        """
        Ranks ticket.cti_matches using heuristic sorting:
        1. similarity_score (descending)
        2. count of exact indicator matches (descending)
        3. total count of matched indicators (descending)

        Returns top_k matches.
        """
        if top_k <= 0 or not ticket.cti_matches:
            return []

        # Collect exact indicator strings from telemetry and iocs
        exact_indicators: Set[str] = set()
        if ticket.telemetry.domain and ticket.telemetry.domain.strip():
            exact_indicators.add(ticket.telemetry.domain.strip().lower())
        if ticket.telemetry.url and ticket.telemetry.url.strip():
            exact_indicators.add(ticket.telemetry.url.strip().lower())
        for ioc in ticket.iocs:
            if ioc.value and ioc.value.strip():
                exact_indicators.add(ioc.value.strip().lower())

        def scoring_key(match: CTIMatch):
            score = match.similarity_score if match.similarity_score is not None else 0.0

            # Count how many matched indicators are exact indicators
            exact_count = sum(
                1 for ind in match.matched_indicators if ind.strip().lower() in exact_indicators
            )
            total_count = len(match.matched_indicators)

            return (score, exact_count, total_count)

        # Sort descending by (similarity_score, exact_count, total_count)
        sorted_matches = sorted(ticket.cti_matches, key=scoring_key, reverse=True)

        return sorted_matches[:top_k]

