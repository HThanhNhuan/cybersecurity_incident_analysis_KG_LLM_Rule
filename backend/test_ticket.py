"""
Test script for verifying SecurityTicket model creation, serialization, and validation.
"""

from datetime import datetime, timezone
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.models.security_ticket import (
    BrowserTelemetry,
    CTIMatch,
    DetectionRule,
    GraphReasoningPath,
    IOCItem,
    IOCType,
    LLMClaim,
    MITREMapping,
    RuleFormat,
    SecurityTicket,
    ThreatVerdict,
    TicketSeverity,
    VerificationResult,
    VerificationStatus,
)


def create_sample_ticket() -> SecurityTicket:
    ticket = SecurityTicket(
        ticket_id="TICKET-2026-0001",
        ingestion_source="browser_extension",
        telemetry=BrowserTelemetry(
            url="http://malicious-login-portal.xyz/login.html",
            domain="malicious-login-portal.xyz",
            page_title="Corporate Single Sign-On Portal",
            page_context="<form action='http://185.220.101.5/harvest' method='POST'>...",
            referrer="https://webmail.company.com/",
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        ),
        iocs=[
            IOCItem(
                type=IOCType.DOMAIN,
                value="malicious-login-portal.xyz",
                extraction_source="telemetry_url",
                confidence=0.95,
                tags=["phishing", "credential_harvesting"],
            ),
            IOCItem(
                type=IOCType.IPV4,
                value="185.220.101.5",
                extraction_source="dom_form_action",
                confidence=0.90,
                tags=["c2_server", "drop_site"],
            ),
        ],
        cti_matches=[
            CTIMatch(
                report_id="DS-2026-09-18-0042",
                title="Active Phishing Campaign impersonating Corporate SSO",
                feed_name="DigitalSide",
                similarity_score=0.88,
                matched_indicators=["185.220.101.5"],
            )
        ],
        mitre_mapping=[
            MITREMapping(
                technique_id="T1566.002",
                technique_name="Phishing: Spearphishing Link",
                tactic_id="TA0001",
                tactic_name="Initial Access",
                stix_id="attack-pattern--232b7f21-aad9-4c88-9352-f48d659f23f7",
                confidence=0.92,
            ),
            MITREMapping(
                technique_id="T1056.003",
                technique_name="Input Capture: Web Portal Capture",
                tactic_id="TA0006",
                tactic_name="Credential Access",
                stix_id="attack-pattern--c32f8319-484b-4891-872f-5cb523f66857",
                confidence=0.85,
            ),
        ],
        evidence_scores={
            "ioc_reputation": 0.92,
            "cti_similarity": 0.88,
            "kg_path_consistency": 0.90,
        },
        llm_claims=[
            LLMClaim(
                claim_id="CLM-001",
                claim_type="credential_theft",
                subject="malicious-login-portal.xyz",
                relation="harvests_credentials_for",
                object="T1056.003",
                confidence=0.89,
                evidence_source="POST action targeting external host 185.220.101.5",
            )
        ],
        verification_results=[
            VerificationResult(
                claim_id="CLM-001",
                support_score=0.91,
                status=VerificationStatus.SUPPORTED,
                verifier="mitre_kg_checker",
                explanation="Verified path in ATT&CK KG linking credential harvesting form to T1056.003.",
            )
        ],
        graph_reasoning_score=0.90,
        reasoning_paths=[
            GraphReasoningPath(
                start_node="malicious-login-portal.xyz",
                end_node="TA0006 (Credential Access)",
                path=[
                    "malicious-login-portal.xyz",
                    "resolves_to",
                    "185.220.101.5",
                    "executes",
                    "T1056.003",
                    "belongs_to",
                    "TA0006",
                ],
                path_weight=0.90,
            )
        ],
        final_confidence=0.91,
        verdict=ThreatVerdict.MALICIOUS,
        severity=TicketSeverity.HIGH,
        generated_rules=[
            DetectionRule(
                rule_id="RULE-SIGMA-001",
                format=RuleFormat.SIGMA,
                title="Suspicious Outbound POST to Known Phishing Infrastructure",
                content=(
                    "title: Suspicious Outbound POST to Known Phishing Infrastructure\n"
                    "logsource:\n"
                    "  category: proxy\n"
                    "detection:\n"
                    "  selection:\n"
                    "    c-uri|contains: 'harvest'\n"
                    "    r-dns: 'malicious-login-portal.xyz'\n"
                    "  condition: selection\n"
                ),
                logsource={"category": "proxy"},
                is_valid=True,
                validation_errors=[],
            ),
            DetectionRule(
                rule_id="RULE-KQL-001",
                format=RuleFormat.KQL,
                title="DeviceNetworkEvents Suspicious Outbound Connection",
                content=(
                    "DeviceNetworkEvents\n"
                    "| where RemoteUrl has 'malicious-login-portal.xyz' "
                    "or RemoteIP == '185.220.101.5'\n"
                ),
                logsource={"table": "DeviceNetworkEvents"},
                is_valid=True,
                validation_errors=[],
            ),
        ],
        recommendation=(
            "1. Block domain malicious-login-portal.xyz on DNS/Proxy.\n"
            "2. Block IP 185.220.101.5 on perimeter firewall.\n"
            "3. Revoke active sessions and force password reset for users who visited the URL."
        ),
    )
    return ticket


def test_ticket_creation_and_serialization():
    # 1. Create sample ticket
    ticket = create_sample_ticket()

    assert ticket.ticket_id == "TICKET-2026-0001"
    assert ticket.ingestion_source == "browser_extension"
    assert ticket.telemetry.domain == "malicious-login-portal.xyz"
    assert len(ticket.iocs) == 2
    assert ticket.iocs[0].type == IOCType.DOMAIN
    assert ticket.verdict == ThreatVerdict.MALICIOUS
    assert ticket.severity == TicketSeverity.HIGH
    assert len(ticket.generated_rules) == 2
    assert ticket.generated_rules[0].format == RuleFormat.SIGMA
    assert ticket.generated_rules[1].format == RuleFormat.KQL
    assert ticket.created_at.tzinfo == timezone.utc

    # 2. Serialize to JSON
    json_str = ticket.model_dump_json(indent=2)
    assert "malicious-login-portal.xyz" in json_str
    assert "T1566.002" in json_str

    # 3. Deserialize back from JSON
    restored = SecurityTicket.model_validate_json(json_str)
    assert restored.ticket_id == ticket.ticket_id
    assert restored.verdict == ThreatVerdict.MALICIOUS
    assert restored.telemetry.url == ticket.telemetry.url
    assert len(restored.reasoning_paths) == 1
    assert restored.reasoning_paths[0].path[1] == "resolves_to"
    assert restored.generated_rules[0].is_valid is True

    print("=== TEST PASSED ===")
    print(f"Ticket ID: {restored.ticket_id}")
    print(f"Verdict: {restored.verdict.value.upper()} | Severity: {restored.severity.value.upper()}")
    print(f"Telemetry Domain: {restored.telemetry.domain}")
    print(f"IoC count: {len(restored.iocs)}")
    print(f"MITRE techniques: {[m.technique_id for m in restored.mitre_mapping]}")
    print(f"Rules generated ({len(restored.generated_rules)}): {[r.format.value for r in restored.generated_rules]}")
    print(f"Created at (UTC): {restored.created_at.isoformat()}")


if __name__ == "__main__":
    test_ticket_creation_and_serialization()
