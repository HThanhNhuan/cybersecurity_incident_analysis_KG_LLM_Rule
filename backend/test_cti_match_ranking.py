"""
Test script for CTIMatchRankingService.
Verifies ranking CTI matches heuristically by similarity score, exact match count,
and total matched indicator count.
"""

import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.models.security_ticket import (
    BrowserTelemetry,
    IOCItem,
    IOCType,
    SecurityTicket,
)
from backend.services.cti_match_ranking_service import CTIMatchRankingService
from backend.services.ticket_enrichment_service import TicketEnrichmentService


def test_cti_match_ranking():
    # 1. Prepare enriched ticket with multiple CTI matches
    ticket = SecurityTicket(
        ticket_id="TICKET-RANKING-001",
        ingestion_source="browser_extension",
        telemetry=BrowserTelemetry(
            domain="kubernetes",
            url="https://kubernetes.io/docs/secrets",
            page_title="Kubernetes Secrets Documentation",
            page_context="Kubernetes Secrets management and exposed tokens...",
        ),
        iocs=[
            IOCItem(
                type=IOCType.DOMAIN,
                value="kubernetes",
                extraction_source="telemetry_domain",
                tags=["secrets", "cloud_security"],
            )
        ],
    )

    enrichment_service = TicketEnrichmentService()
    ticket = enrichment_service.enrich_with_cti(ticket)

    total_matches = len(ticket.cti_matches)
    print(f"[*] Total CTI matches in ticket: {total_matches}")
    assert total_matches >= 3, f"Need at least 3 matches to test ranking, got {total_matches}"

    # 2. Rank top 3 matches
    ranking_service = CTIMatchRankingService()
    top_3 = ranking_service.rank_matches(ticket, top_k=3)

    # 3. Assertions
    assert len(top_3) == 3, f"Expected exactly 3 matches, got {len(top_3)}"

    print("\n=== TOP 3 RANKED CTI MATCHES ===")
    for idx, match in enumerate(top_3, start=1):
        print(f"Rank #{idx}:")
        print(f"  - Report ID:          {match.report_id}")
        print(f"  - Title:              {match.title}")
        print(f"  - Similarity Score:   {match.similarity_score}")
        print(f"  - Matched Indicators: {match.matched_indicators}")
        print()

    # 4. Verify descending ordering properties
    all_ranked = ranking_service.rank_matches(ticket, top_k=total_matches)
    assert len(all_ranked) == total_matches

    for i in range(len(all_ranked) - 1):
        curr_score = all_ranked[i].similarity_score or 0.0
        next_score = all_ranked[i + 1].similarity_score or 0.0
        assert curr_score >= next_score, (
            f"Ordering violation at index {i}: {curr_score} < {next_score}"
        )

    # The lowest scored match (0.5 - Report 15) should be at the end of all_ranked
    lowest_match = all_ranked[-1]
    assert lowest_match.similarity_score == 0.5
    assert lowest_match.report_id == "15"
    print(f"[*] Confirmed lowest ranked match: Report ID {lowest_match.report_id} with score {lowest_match.similarity_score}")

    print("\n=== TEST PASSED SUCCESSFULLY ===")


if __name__ == "__main__":
    test_cti_match_ranking()

