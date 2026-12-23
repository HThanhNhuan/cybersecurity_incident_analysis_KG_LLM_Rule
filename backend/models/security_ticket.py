from datetime import datetime, timezone
from enum import StrEnum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


# --- Enums ---

class IOCType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    CVE = "cve"
    ATTACK_TECHNIQUE_ID = "attack_technique_id"
    EMAIL = "email"
    OTHER = "other"


class VerificationStatus(StrEnum):
    SUPPORTED = "supported"
    REFUTED = "refuted"
    CONFLICTING = "conflicting"
    UNVERIFIABLE = "unverifiable"


class ThreatVerdict(StrEnum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


class TicketSeverity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RuleFormat(StrEnum):
    SIGMA = "sigma"
    KQL = "kql"


# --- Submodels ---

class BrowserTelemetry(BaseModel):
    url: Optional[str] = None
    domain: Optional[str] = None
    page_title: Optional[str] = None
    page_context: Optional[str] = None
    referrer: Optional[str] = None
    user_agent: Optional[str] = None


class IOCItem(BaseModel):
    type: IOCType
    value: str
    extraction_source: Optional[str] = None
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    tags: List[str] = Field(default_factory=list)


class CTIMatch(BaseModel):
    report_id: Optional[str] = None
    title: Optional[str] = None
    feed_name: Optional[str] = None
    similarity_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    matched_indicators: List[str] = Field(default_factory=list)


class MITREMapping(BaseModel):
    technique_id: str
    technique_name: Optional[str] = None
    tactic_id: Optional[str] = None
    tactic_name: Optional[str] = None
    stix_id: Optional[str] = None
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class LLMClaim(BaseModel):
    claim_id: str
    claim_type: str
    subject: str
    relation: str
    object: str
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    evidence_source: Optional[str] = None


class VerificationResult(BaseModel):
    claim_id: str
    support_score: float = Field(ge=0.0, le=1.0)
    status: VerificationStatus
    verifier: Optional[str] = None
    explanation: Optional[str] = None


class GraphReasoningPath(BaseModel):
    start_node: str
    end_node: str
    path: List[str] = Field(default_factory=list)
    path_weight: Optional[float] = None


class DetectionRule(BaseModel):
    rule_id: str
    format: RuleFormat
    title: str
    content: str
    logsource: Optional[Dict[str, str]] = None
    is_valid: bool = False
    validation_errors: List[str] = Field(default_factory=list)


# --- Aggregate Root ---

class SecurityTicket(BaseModel):
    # ticket identity
    ticket_id: str
    ingestion_source: str = "browser_extension"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    # browser telemetry
    telemetry: BrowserTelemetry = Field(default_factory=BrowserTelemetry)

    # IOC extraction
    iocs: List[IOCItem] = Field(default_factory=list)

    # CTI enrichment
    cti_matches: List[CTIMatch] = Field(default_factory=list)

    # MITRE mapping
    mitre_mapping: List[MITREMapping] = Field(default_factory=list)

    # evidence_scores
    evidence_scores: Dict[str, float] = Field(default_factory=dict)

    # llm_claims
    llm_claims: List[LLMClaim] = Field(default_factory=list)

    # verification_results
    verification_results: List[VerificationResult] = Field(default_factory=list)

    # graph_reasoning_score & reasoning_paths
    graph_reasoning_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    reasoning_paths: List[GraphReasoningPath] = Field(default_factory=list)

    # final assessment & decision
    final_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    verdict: ThreatVerdict = ThreatVerdict.UNKNOWN
    severity: TicketSeverity = TicketSeverity.INFO

    # generated_rules & recommendation
    generated_rules: List[DetectionRule] = Field(default_factory=list)
    recommendation: Optional[str] = None