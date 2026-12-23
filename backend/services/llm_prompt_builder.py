import json
from backend.services.cti_realm_loader import CTIReport


class LLMPromptBuilder:
    """Builds structured extraction prompts for LLMs to extract threat intelligence from CTI reports."""

    def build_cti_extraction_prompt(self, report: CTIReport) -> str:
        """
        Builds a prompt directing the LLM to extract grounded threat knowledge:
        - Threat Actors, Malware/Tools, Campaigns, Infrastructure, Behaviors
        - MITRE ATT&CK Techniques & Tactics
        - Indicators of Compromise (IoCs)
        - Relational claims (subject-relation-object) with exact evidence quotes
        """
        prompt = f"""You are an expert Cyber Threat Intelligence (CTI) analyst.
Your task is to analyze the following CTI report and extract structured threat intelligence.

### CRITICAL CONSTRAINTS:
1. Extract ONLY information directly supported by text in the report. Do NOT hallucinate or extrapolate facts not present.
2. All relational claims are CANDIDATE claims that will be verified later by a Knowledge Graph. Do NOT mark claims as universally true.
3. Every claim MUST include an 'evidence_source' field containing a short verbatim quote from the report demonstrating the assertion.
4. Output MUST be a single valid JSON object strictly matching the schema below, with no accompanying conversational prose.

### TARGET ENTITIES & RELATIONS:
- Threat Actors, Malware/Tools, Campaigns, Infrastructure, Vulnerabilities (CVE), Behaviors.
- MITRE ATT&CK Techniques and Tactics (e.g., T1059, T1036.003).
- Indicators of Compromise (IPv4, IPv6, Domain, URL, MD5, SHA1, SHA256, CVE, Other).
- Explicit relationships connecting entities (e.g., (Actor)-[uses]->(Malware), (Malware)-[executes]->(Technique), (Campaign)-[targets]->(Sector)).

### OUTPUT JSON SCHEMA:
{{
  "report_id": "{report.id}",
  "report_title": {json.dumps(report.title)},
  "claims": [
    {{
      "claim_id": "CLM-001",
      "claim_type": "technique_usage | attribution | infrastructure | vulnerability | behavior",
      "subject": "Entity name (e.g., TeamTNT, evil_wget, Docker Daemon)",
      "relation": "Relation predicate (e.g., uses_technique, drops_payload, exploits)",
      "object": "Target entity or technique (e.g., T1036.003, C2 Server)",
      "confidence": 0.90,
      "evidence_source": "Exact short excerpt from the report proving this claim"
    }}
  ],
  "extracted_iocs": [
    {{
      "type": "ipv4 | ipv6 | domain | url | md5 | sha1 | sha256 | cve | other",
      "value": "IOC string value",
      "extraction_source": "Where in the report it was found",
      "confidence": 0.95,
      "tags": ["relevant", "tags"]
    }}
  ],
  "mitre_mappings": [
    {{
      "technique_id": "Txxxx or Txxxx.xxx",
      "technique_name": "Technique Name",
      "tactic_id": "TAxxxx (optional)",
      "tactic_name": "Tactic Name (optional)",
      "stix_id": null,
      "confidence": 0.90
    }}
  ]
}}

### REPORT TO ANALYZE:
Report ID: {report.id}
Title: {report.title}
Link: {report.link or 'N/A'}
Tags: {', '.join(report.tags) if report.tags else 'N/A'}

Content:
\"\"\"
{report.content}
\"\"\"

Return ONLY the JSON object.
"""
        return prompt.strip()

