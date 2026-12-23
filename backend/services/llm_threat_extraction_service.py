import json
from abc import ABC, abstractmethod
from typing import Dict, Optional

from backend.models.cti_extraction import CTIExtractionResult
from backend.services.cti_realm_loader import CTIReport
from backend.services.llm_prompt_builder import LLMPromptBuilder


# --- Decoupled LLM Client Interface ---

class BaseLLMClient(ABC):
    """Abstract interface for LLM providers (e.g., OpenAI, Anthropic, Gemini, Ollama, vLLM)."""

    @abstractmethod
    def generate(self, prompt: str) -> str:
        """Generate response text for the given prompt."""
        pass


# --- Mock LLM Client for Testing & Local Pipeline Verification ---

class MockLLMClient(BaseLLMClient):
    """
    Mock LLM client that returns structured JSON for CTI reports without calling external APIs.
    Can be configured with custom canned responses or provide grounded defaults for CTI-REALM reports.
    """

    def __init__(self, canned_responses: Optional[Dict[str, str]] = None):
        self.canned_responses = canned_responses or {}

    def generate(self, prompt: str) -> str:
        # Check if a canned response was explicitly provided
        for key, response in self.canned_responses.items():
            if key in prompt:
                return response

        # Check for known CTI-REALM reports based on prompt content
        if "Threat Detection in the K8s Environment" in prompt or "Report ID: 2" in prompt:
            return json.dumps(
                {
                    "report_id": "2",
                    "report_title": "Threat Detection in the K8s Environment | by Anton Medvedev | Exness Tech Blog | Medium",
                    "claims": [
                        {
                            "claim_id": "CLM-R2-001",
                            "claim_type": "threat_actor_activity",
                            "subject": "TeamTNT",
                            "relation": "targets",
                            "object": "Docker and Kubernetes environments",
                            "confidence": 0.95,
                            "evidence_source": "Consider the activity of the TeamTNT group, known for attacking virtual and cloud infrastructures.",
                        },
                        {
                            "claim_id": "CLM-R2-002",
                            "claim_type": "technique_usage",
                            "subject": "TeamTNT",
                            "relation": "uses_technique",
                            "object": "T1036.003",
                            "confidence": 0.92,
                            "evidence_source": "The attacker tried to find and rename system utilities to evade signature-based detection.",
                        },
                        {
                            "claim_id": "CLM-R2-003",
                            "claim_type": "vulnerability_exploitation",
                            "subject": "CVE-2021-25742",
                            "relation": "allows_access_to",
                            "object": "ingress-nginx service account token",
                            "confidence": 0.90,
                            "evidence_source": "Vulnerability CVE-2021-25742 allows you, given an account with permissions to create ingress, to craft a malicious ingress resource and access the 'system:serviceaccount:ingress-nginx:ingress-nginx' service account token.",
                        },
                    ],
                    "extracted_iocs": [
                        {
                            "type": "ipv4",
                            "value": "10.130.8.242",
                            "extraction_source": "kube_api_audit_log",
                            "confidence": 0.85,
                            "tags": ["internal_ip", "attacker_source"],
                        },
                        {
                            "type": "md5",
                            "value": "ffe99296d0d826a4b27cc8812403965a",
                            "extraction_source": "tetragon_proc_hash",
                            "confidence": 0.90,
                            "tags": ["process_hash"],
                        },
                        {
                            "type": "cve",
                            "value": "CVE-2021-25742",
                            "extraction_source": "report_text",
                            "confidence": 0.95,
                            "tags": ["vulnerability", "k8s_ingress"],
                        },
                    ],
                    "mitre_mappings": [
                        {
                            "technique_id": "T1036.003",
                            "technique_name": "Masquerading: Rename System Utilities",
                            "tactic_id": "TA0005",
                            "tactic_name": "Defense Evasion",
                            "confidence": 0.92,
                        },
                        {
                            "technique_id": "T1068",
                            "technique_name": "Exploitation for Privilege Escalation",
                            "tactic_id": "TA0004",
                            "tactic_name": "Privilege Escalation",
                            "confidence": 0.88,
                        },
                    ],
                },
                indent=2,
            )

        # Generic grounded fallback for any other report
        return json.dumps(
            {
                "report_id": "1",
                "report_title": "Generic CTI Report",
                "claims": [
                    {
                        "claim_id": "CLM-GEN-001",
                        "claim_type": "security_practice",
                        "subject": "Kubernetes Secrets",
                        "relation": "stores_unencrypted_in",
                        "object": "etcd",
                        "confidence": 0.90,
                        "evidence_source": "Kubernetes Secrets are, by default, stored unencrypted in the API server's underlying data store (etcd).",
                    }
                ],
                "extracted_iocs": [],
                "mitre_mappings": [
                    {
                        "technique_id": "T1552",
                        "technique_name": "Unsecured Credentials",
                        "tactic_id": "TA0006",
                        "tactic_name": "Credential Access",
                        "confidence": 0.85,
                    }
                ],
            },
            indent=2,
        )


# --- Threat Extraction Business Service ---

class LLMThreatExtractionService:
    """Orchestrates structured threat intelligence extraction from CTI reports via LLM."""

    def __init__(
        self,
        llm_client: BaseLLMClient,
        prompt_builder: Optional[LLMPromptBuilder] = None,
    ):
        self.llm_client = llm_client
        self.prompt_builder = prompt_builder or LLMPromptBuilder()

    def extract(self, report: CTIReport) -> CTIExtractionResult:
        """
        Builds the grounded prompt, invokes LLM client, cleans JSON fences,
        and validates the result into a CTIExtractionResult Pydantic model.
        """
        prompt = self.prompt_builder.build_cti_extraction_prompt(report)
        raw_response = self.llm_client.generate(prompt)

        cleaned_json = self._clean_json(raw_response)
        data = json.loads(cleaned_json)

        return CTIExtractionResult.model_validate(data)

    @staticmethod
    def _clean_json(raw_text: str) -> str:
        """Strips markdown code fences (e.g. ```json ... ```) from LLM output."""
        text = raw_text.strip()
        if text.startswith("```json"):
            text = text[7:]
        elif text.startswith("```"):
            text = text[3:]
        if text.endswith("```"):
            text = text[:-3]
        return text.strip()

