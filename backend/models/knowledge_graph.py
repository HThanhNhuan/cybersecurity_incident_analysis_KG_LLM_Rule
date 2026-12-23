from enum import StrEnum
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class NodeType(StrEnum):
    CTI_REPORT = "cti_report"
    THREAT_ACTOR = "threat_actor"
    MALWARE = "malware"
    TOOL = "tool"
    IOC = "ioc"
    ATTACK_TECHNIQUE = "attack_technique"
    TACTIC = "tactic"
    VULNERABILITY = "vulnerability"
    CAMPAIGN = "campaign"
    INFRASTRUCTURE = "infrastructure"
    RESOURCE = "resource"
    OTHER = "other"


class GraphNode(BaseModel):
    """Represents an entity node in the Cyber Threat Intelligence Knowledge Graph."""

    node_id: str
    node_type: NodeType
    name: str
    source: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Represents a directed relational edge in the Knowledge Graph with provenance tracking."""

    edge_id: str
    source_node_id: str
    target_node_id: str
    relation: str
    claim_id: Optional[str] = None
    support_score: Optional[float] = None
    evidence_source: Optional[str] = None
    report_id: Optional[str] = None
    verifier: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)

