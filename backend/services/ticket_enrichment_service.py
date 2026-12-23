from typing import List, Optional, Set

from backend.models.security_ticket import CTIMatch, SecurityTicket
from backend.services.cti_realm_loader import CTIRealmLoader, CTIReport


class TicketEnrichmentService:
    """Service to enrich SecurityTicket with relevant CTI reports from CTI-REALM."""

    def __init__(self, loader: Optional[CTIRealmLoader] = None):
        self.loader = loader or CTIRealmLoader()

    def enrich_with_cti(self, ticket: SecurityTicket) -> SecurityTicket:
        """
        Enrich ticket.cti_matches by searching CTI reports using:
        - Domain and URL from ticket.telemetry
        - IOC values from ticket.iocs
        - Tags from ticket.iocs
        """
        # Ensure reports are loaded
        reports: List[CTIReport] = self.loader.load_reports() if self.loader.count() == 0 else list(self.loader._reports.values())

        # Collect exact indicators (score = 1.0)
        exact_indicators: Set[str] = set()
        if ticket.telemetry.domain and ticket.telemetry.domain.strip():
            exact_indicators.add(ticket.telemetry.domain.strip())
        if ticket.telemetry.url and ticket.telemetry.url.strip():
            exact_indicators.add(ticket.telemetry.url.strip())
        for ioc in ticket.iocs:
            if ioc.value and ioc.value.strip():
                exact_indicators.add(ioc.value.strip())

        # Collect keywords (score = 0.5)
        keywords: Set[str] = set()
        for ioc in ticket.iocs:
            for tag in ioc.tags:
                if tag and tag.strip():
                    keywords.add(tag.strip())

        # Track already matched report IDs to prevent duplicates
        existing_report_ids: Set[str] = {
            match.report_id for match in ticket.cti_matches if match.report_id
        }

        new_matches: List[CTIMatch] = []

        for report in reports:
            rep_id_str = str(report.id)
            if rep_id_str in existing_report_ids:
                continue

            report_title_lower = report.title.lower()
            report_content_lower = report.content.lower()
            report_tags_lower = [t.lower() for t in report.tags]

            matched_exact: List[str] = []
            matched_keywords: List[str] = []

            # 1. Check exact indicators
            for ind in exact_indicators:
                ind_lower = ind.lower()
                if (
                    ind_lower in report_title_lower
                    or ind_lower in report_content_lower
                    or ind_lower in report_tags_lower
                ):
                    matched_exact.append(ind)

            # 2. Check keywords
            for kw in keywords:
                kw_lower = kw.lower()
                # Skip if already matched as an exact indicator
                if kw in matched_exact:
                    continue
                if (
                    kw_lower in report_title_lower
                    or kw_lower in report_content_lower
                    or kw_lower in report_tags_lower
                ):
                    matched_keywords.append(kw)

            # Determine match and similarity score
            if matched_exact or matched_keywords:
                matched_all = matched_exact + matched_keywords
                score = 1.0 if matched_exact else 0.5

                match = CTIMatch(
                    report_id=rep_id_str,
                    title=report.title,
                    feed_name="CTI-REALM",
                    similarity_score=score,
                    matched_indicators=matched_all,
                )
                new_matches.append(match)
                existing_report_ids.add(rep_id_str)

        ticket.cti_matches.extend(new_matches)
        return ticket

