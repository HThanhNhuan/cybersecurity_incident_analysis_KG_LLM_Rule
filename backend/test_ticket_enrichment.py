"""
Test script for TicketEnrichmentService.
Verifies enriching a SecurityTicket with matching CTI reports from CTI-REALM.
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
from backend.services.ticket_enrichment_service import TicketEnrichmentService


def test_ticket_enrichment():
    service = TicketEnrichmentService()

    # Create a sample SecurityTicket with Kubernetes and secrets indicators
    ticket = SecurityTicket(
        ticket_id="TICKET-K8S-0001",
        ingestion_source="browser_extension",
        telemetry=BrowserTelemetry(
            domain="kubernetes",
            url="https://kubernetes.io/docs/concepts/configuration/secret/",
            page_title="Kubernetes Secrets Documentation",
            page_context="Exposed secret keys detected in cluster manifest...",
        ),
        iocs=[
            IOCItem(
                type=IOCType.DOMAIN,
                value="kubernetes",
                extraction_source="telemetry_domain",
                confidence=0.90,
                tags=["secrets", "cloud_security"],
            )
        ],
    )

    print(f"[*] Initial CTI matches count: {len(ticket.cti_matches)}")
    assert len(ticket.cti_matches) == 0

    # Enrich ticket
    enriched_ticket = service.enrich_with_cti(ticket)

    print(f"[*] Enriched CTI matches count: {len(enriched_ticket.cti_matches)}")
    assert len(enriched_ticket.cti_matches) >= 1, "Expected at least 1 CTI match"

    print("\n=== ENRICHED CTI MATCHES ===")
    for idx, match in enumerate(enriched_ticket.cti_matches, start=1):
        print(f"Match #{idx}:")
        print(f"  - Report ID:          {match.report_id}")
        print(f"  - Title:              {match.title}")
        print(f"  - Feed Name:          {match.feed_name}")
        print(f"  - Matched Indicators: {match.matched_indicators}")
        print(f"  - Similarity Score:   {match.similarity_score}")
        print()

    # Verify duplicate prevention: running enrichment again should not duplicate matches
    initial_matches_count = len(enriched_ticket.cti_matches)
    second_run_ticket = service.enrich_with_cti(enriched_ticket)
    assert len(second_run_ticket.cti_matches) == initial_matches_count, (
        f"Expected {initial_matches_count} matches after re-enrichment, "
        f"got {len(second_run_ticket.cti_matches)} (duplicates found!)"
    )

    print("=== TEST PASSED SUCCESSFULLY ===")


if __name__ == "__main__":
    test_ticket_enrichment()

