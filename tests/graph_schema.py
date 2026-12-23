"""Graph Schema for Knowledge Graph v1 (KG v1).

Defines typed Pydantic models, ontology enums, confidence tiers, and deterministic
node and edge identifiers for multi-evidence cyber threat intelligence retrieval.

Design Reference: docs/KG_V1_DESIGN.md
"""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Deterministic UUIDv5 namespace for KG v1 edges
KG_EDGE_NAMESPACE = uuid.UUID("7c9b2e1a-5d4f-4a8b-9e1f-2c0d3e4f5a6b")


# =====================================================================
# ENUMS
# =====================================================================

class NodeType(str, Enum):
    """Ontological category of a Knowledge Graph node."""
    EVIDENCE = "evidence"
    CANONICAL_ENTITY = "canonical_entity"
    BENCHMARK_SCENARIO = "benchmark_scenario"
    TELEMETRY_SOURCE = "telemetry_source"
    DETECTION_STRATEGY = "detection_strategy"
    ANALYTIC = "analytic"


class RelationType(str, Enum):
    """Canonical edge relation predicates for KG v1."""
    # Scenario-to-Evidence & Evidence-to-Scenario
    RELATED_TO_SCENARIO = "RELATED_TO_SCENARIO"
    HAS_DETECTION_OBJECTIVE = "HAS_DETECTION_OBJECTIVE"
    REQUIRES_TELEMETRY_EVIDENCE = "REQUIRES_TELEMETRY_EVIDENCE"
    MAPS_TO_TECHNIQUE_EVIDENCE = "MAPS_TO_TECHNIQUE_EVIDENCE"

    # Scenario-to-Concept & Evidence-to-Concept
    REQUIRES_TELEMETRY = "REQUIRES_TELEMETRY"
    MAPS_TO_TECHNIQUE = "MAPS_TO_TECHNIQUE"
    GROUNDED_IN_TELEMETRY = "GROUNDED_IN_TELEMETRY"
    EVIDENCE_REFERS_TO = "EVIDENCE_REFERS_TO"

    # MITRE ATT&CK STIX Taxonomy
    BELONGS_TO = "BELONGS_TO"
    SUBTECHNIQUE_OF = "SUBTECHNIQUE_OF"
    DETECTS = "DETECTS"
    HAS_ANALYTIC = "HAS_ANALYTIC"
    USES = "USES"

    # Cross-Source Entity Correlation
    CORRELATED_WITH = "CORRELATED_WITH"


class EdgeConfidenceTier(str, Enum):
    """Confidence tier governing inclusion in retrieval graphs."""
    DETERMINISTIC = "DETERMINISTIC"  # Tier 1: exact join, structured STIX, verified ground truth
    STRONG = "STRONG"                # Tier 2: high-confidence correlation, evaluated in ablation
    CANDIDATE = "CANDIDATE"          # Tier 3: quarantined heuristics, excluded from runtime


class GraphScope(str, Enum):
    """Execution and isolation scope for graph edges and subgraphs."""
    OPERATIONAL = "OPERATIONAL"        # Safe for runtime traversal and context injection
    REFERENCE = "REFERENCE"            # Static domain taxonomy / ontology (MITRE STIX)
    EVALUATION_ONLY = "EVALUATION_ONLY"# Quarantined evaluation ground truth (never traversable at runtime)


# =====================================================================
# DETERMINISTIC IDENTIFIER BUILDERS
# =====================================================================

def build_scenario_node_id(task_id: str) -> str:
    """Build deterministic node_id for a benchmark scenario."""
    clean_id = task_id.strip()
    return f"scenario:{clean_id}"


def build_evidence_node_id(evidence_id: str) -> str:
    """Build deterministic node_id for an evidence record."""
    clean_id = evidence_id.strip()
    return f"evidence:{clean_id}"


def build_telemetry_node_id(source_name: str) -> str:
    """Build deterministic node_id for a telemetry log source."""
    norm = source_name.strip().lower()
    return f"telemetry:{norm}"


def build_entity_node_id(canonical_id: str) -> str:
    """Build deterministic node_id for a canonical entity."""
    clean_id = canonical_id.strip()
    if clean_id.startswith("entity:"):
        return clean_id
    return f"entity:{clean_id}"


def build_strategy_node_id(strategy_id: str) -> str:
    """Build deterministic node_id for a MITRE detection strategy."""
    clean_id = strategy_id.strip()
    return f"strategy:{clean_id}"


def build_analytic_node_id(analytic_id: str) -> str:
    """Build deterministic node_id for a MITRE analytic."""
    clean_id = analytic_id.strip()
    return f"analytic:{clean_id}"


def generate_deterministic_edge_id(
    source_id: str,
    relation_type: Union[RelationType, str],
    target_id: str,
) -> str:
    """Generate reproducible UUIDv5 edge identifier from endpoints and relation."""
    rel_str = relation_type.value if isinstance(relation_type, RelationType) else str(relation_type)
    seed = f"{source_id.strip()}|{rel_str.strip()}|{target_id.strip()}"
    return str(uuid.uuid5(KG_EDGE_NAMESPACE, seed))


def generate_scoped_edge_id(
    source_id: str,
    relation_type: Union[RelationType, str],
    target_id: str,
    graph_scope: Union[GraphScope, str],
) -> str:
    """Generate reproducible UUIDv5 edge identifier including graph scope."""
    rel_str = relation_type.value if isinstance(relation_type, RelationType) else str(relation_type)
    scope_str = graph_scope.value if isinstance(graph_scope, GraphScope) else str(graph_scope)
    seed = f"{source_id.strip()}|{rel_str.strip()}|{target_id.strip()}|{scope_str.strip()}"
    return str(uuid.uuid5(KG_EDGE_NAMESPACE, seed))


# =====================================================================
# NODE MODELS
# =====================================================================

class BaseGraphNode(BaseModel):
    """Base class for all nodes in Knowledge Graph v1."""

    node_id: str = Field(description="Deterministic node identifier (e.g., 'scenario:aks_002')")
    node_type: NodeType = Field(description="Ontological node category")
    name: str = Field(description="Human-readable label or title")
    source: str = Field(description="Originating dataset or system name")
    provenance: Optional[Dict[str, Any]] = Field(default=None, description="Detailed origin metadata")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Arbitrary adapter metadata")

    model_config = ConfigDict(extra="forbid")


class EvidenceNode(BaseGraphNode):
    """Represents a UnifiedEvidenceRecord anchored in the Knowledge Graph."""

    evidence_id: str = Field(description="Unique deterministic evidence UUID")
    evidence_role: str = Field(description="Epistemological role (e.g. benchmark_ground_truth)")
    evidence_type: str = Field(description="Ontological evidence type (detection, telemetry, attack_mapping)")
    raw_value: Any = Field(description="Original unedited payload from source")
    normalized_value: Any = Field(description="Canonical normalized string/object")
    context: str = Field(default="", description="Narrative or structural context")
    quality_flags: List[str] = Field(default_factory=list, description="Quality flags on record")
    source_record_id: Optional[str] = Field(default=None, description="Source record key if available")

    @model_validator(mode="before")
    @classmethod
    def set_defaults(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "node_type" not in data:
                data["node_type"] = NodeType.EVIDENCE
            if "node_id" not in data and "evidence_id" in data:
                data["node_id"] = build_evidence_node_id(str(data["evidence_id"]))
            if "name" not in data:
                ev_id = str(data.get("evidence_id", "unknown"))
                ev_type = str(data.get("evidence_type", "evidence"))
                data["name"] = f"Evidence ({ev_type}:{ev_id[:8]})"
            if "source" not in data:
                data["source"] = "evidence_catalog"
        return data


class CanonicalEntityNode(BaseGraphNode):
    """Represents an authoritative resolved entity across 13 supported types."""

    canonical_entity_id: str = Field(description="Canonical entity identifier (e.g. 'threat_actor:G0007')")
    entity_type: str = Field(description="One of 13 supported ontology types")
    canonical_value: str = Field(description="Canonical normalized string representation")
    display_name: str = Field(description="Human-friendly label")
    resolution_strength: str = Field(description="Resolution strength (DETERMINISTIC or STRONG)")
    aliases: List[str] = Field(default_factory=list, description="Verified synonymous names")
    source_evidence_ids: List[str] = Field(default_factory=list, description="Associated UnifiedEvidenceRecord IDs")

    @model_validator(mode="before")
    @classmethod
    def set_defaults(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "node_type" not in data:
                data["node_type"] = NodeType.CANONICAL_ENTITY
            if "node_id" not in data and "canonical_entity_id" in data:
                data["node_id"] = build_entity_node_id(str(data["canonical_entity_id"]))
            if "name" not in data:
                data["name"] = str(data.get("display_name", data.get("canonical_value", "Entity")))
            if "source" not in data:
                data["source"] = "canonical_entity_catalog"
        return data


class BenchmarkScenarioNode(BaseGraphNode):
    """Represents an evaluation scenario / ticket from CTI-REALM benchmark."""

    task_id: str = Field(description="Benchmark sample identifier (e.g., 'aks_002')")
    simulation: Optional[str] = Field(default=None, description="Simulation profile name")
    source_collection: str = Field(default="cti_realm_benchmark", description="Origin collection")
    source_file: str = Field(default="dataset_samples_stratified_50.jsonl", description="Source filename")
    source_record_hash: Optional[str] = Field(default=None, description="SHA-256 hash of raw record")

    @model_validator(mode="before")
    @classmethod
    def set_defaults(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "node_type" not in data:
                data["node_type"] = NodeType.BENCHMARK_SCENARIO
            if "node_id" not in data and "task_id" in data:
                data["node_id"] = build_scenario_node_id(str(data["task_id"]))
            if "name" not in data:
                sim = data.get("simulation")
                sim_str = f" ({sim})" if sim else ""
                data["name"] = f"Scenario {data.get('task_id')}{sim_str}"
            if "source" not in data:
                data["source"] = "cti_realm_benchmark"
        return data


class TelemetrySourceNode(BaseGraphNode):
    """Represents a telemetry table, log channel, or sensor data stream."""

    source_name: str = Field(description="Raw display name (e.g., 'AKSAudit')")
    normalized_name: str = Field(description="Normalized lowercase key (e.g., 'aksaudit')")
    platform: Optional[str] = Field(default=None, description="Platform (kubernetes, linux, azure, windows)")

    @model_validator(mode="before")
    @classmethod
    def set_defaults(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "node_type" not in data:
                data["node_type"] = NodeType.TELEMETRY_SOURCE
            raw_name = data.get("source_name", "")
            norm = data.get("normalized_name") or str(raw_name).strip().lower()
            data["normalized_name"] = norm
            if "node_id" not in data:
                data["node_id"] = build_telemetry_node_id(norm)
            if "name" not in data:
                data["name"] = f"Telemetry Source ({raw_name or norm})"
            if "source" not in data:
                data["source"] = "cti_realm_telemetry"
        return data


class DetectionStrategyNode(BaseGraphNode):
    """Represents a MITRE ATT&CK Detection Strategy (DETxxxx)."""

    strategy_id: str = Field(description="External ID (e.g., 'DET0217')")
    stix_id: str = Field(description="STIX 2.1 ID ('x-mitre-detection-strategy--...')")

    @model_validator(mode="before")
    @classmethod
    def set_defaults(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "node_type" not in data:
                data["node_type"] = NodeType.DETECTION_STRATEGY
            if "node_id" not in data and "strategy_id" in data:
                data["node_id"] = build_strategy_node_id(str(data["strategy_id"]))
            if "name" not in data:
                data["name"] = f"Detection Strategy {data.get('strategy_id')}"
            if "source" not in data:
                data["source"] = "mitre_attack_stix"
        return data


class AnalyticNode(BaseGraphNode):
    """Represents a MITRE ATT&CK Analytic (ANxxxx)."""

    analytic_id: str = Field(description="External ID (e.g., 'AN0608')")
    stix_id: str = Field(description="STIX 2.1 ID ('x-mitre-analytic--...')")
    log_sources: List[Dict[str, Any]] = Field(default_factory=list, description="Referenced log sources")

    @model_validator(mode="before")
    @classmethod
    def set_defaults(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "node_type" not in data:
                data["node_type"] = NodeType.ANALYTIC
            if "node_id" not in data and "analytic_id" in data:
                data["node_id"] = build_analytic_node_id(str(data["analytic_id"]))
            if "name" not in data:
                data["name"] = f"Analytic {data.get('analytic_id')}"
            if "source" not in data:
                data["source"] = "mitre_attack_stix"
        return data


# =====================================================================
# EDGE & PROVENANCE MODELS
# =====================================================================

class EdgeProvenance(BaseModel):
    """Granular source provenance tracking edge origin down to record hash."""

    source_file: str = Field(description="Origin filename (e.g. 'dataset_samples_stratified_50.jsonl')")
    source_path: str = Field(description="Relative path from workspace root")
    source_collection: str = Field(description="Collection name (e.g. 'cti_realm_benchmark')")
    source_record_id: Optional[str] = Field(default=None, description="Record ID in source (e.g. 'aks_002')")
    source_file_hash: Optional[str] = Field(default=None, description="SHA-256 hash of entire source file")
    source_record_hash: Optional[str] = Field(default=None, description="Deterministic SHA-256 of source record")
    loader_module: str = Field(description="Name of python loader module")
    extracted_at: Optional[str] = Field(default=None, description="ISO-8601 extraction timestamp")
    is_deterministic: bool = Field(default=True, description="True for exact key-joined relationships")

    model_config = ConfigDict(extra="forbid")


class KGEdge(BaseModel):
    """Directed relational edge in Knowledge Graph v1 with explicit confidence tier."""

    edge_id: str = Field(description="Deterministic UUIDv5 edge identifier")
    source_id: str = Field(description="Source node identifier")
    target_id: str = Field(description="Target node identifier")
    relation_type: RelationType = Field(description="Ontological predicate")
    confidence_tier: EdgeConfidenceTier = Field(description="Confidence tier (DETERMINISTIC, STRONG, CANDIDATE)")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Numerical confidence score")
    graph_scope: GraphScope = Field(description="Execution isolation scope")
    is_bidirectional: bool = Field(default=False, description="Whether edge is symmetrically traversable")
    provenance: EdgeProvenance = Field(description="Detailed origin provenance")
    support_provenance: List[EdgeProvenance] = Field(
        default_factory=list, description="Supporting provenance assertions for this logical edge"
    )
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional relational metadata")

    model_config = ConfigDict(extra="forbid")

    @property
    def is_traversable(self) -> bool:
        """Runtime traversal authorization (EVALUATION_ONLY edges are strictly quarantined)."""
        return self.graph_scope != GraphScope.EVALUATION_ONLY

    def add_support_assertion(self, prov: EdgeProvenance) -> None:
        """Add supporting provenance assertion, preserving deterministic sort order."""
        for existing in self.support_provenance:
            if (
                existing.source_file == prov.source_file
                and existing.source_record_id == prov.source_record_id
                and existing.source_record_hash == prov.source_record_hash
                and existing.loader_module == prov.loader_module
            ):
                return
        self.support_provenance.append(prov)
        self.support_provenance.sort(
            key=lambda p: (
                p.source_file or "",
                p.source_record_id or "",
                p.source_record_hash or "",
                p.loader_module or "",
            )
        )

    @model_validator(mode="after")
    def validate_confidence_tier(self) -> KGEdge:
        """Enforce strict confidence tier and scope constraints."""
        # 1. Candidate tier edges are strictly prohibited in the runtime graph
        if self.confidence_tier == EdgeConfidenceTier.CANDIDATE:
            raise ValueError(
                "Candidate tier edges are strictly quarantined and not supported in runtime graph."
            )

        # 2. Tier 1 deterministic edges must have confidence == 1.0 and is_deterministic == True
        if self.confidence_tier == EdgeConfidenceTier.DETERMINISTIC:
            if self.confidence != 1.0:
                raise ValueError(
                    f"Tier 1 DETERMINISTIC edge '{self.edge_id}' must have confidence=1.0, got {self.confidence}"
                )
            if not self.provenance.is_deterministic:
                raise ValueError(
                    f"Tier 1 DETERMINISTIC edge '{self.edge_id}' must have provenance.is_deterministic=True"
                )

        # 3. Tier 2 strong edges must not claim confidence=1.0
        if self.confidence_tier == EdgeConfidenceTier.STRONG:
            if self.confidence >= 1.0:
                raise ValueError(
                    f"Tier 2 STRONG edge '{self.edge_id}' cannot have confidence >= 1.0 (reserved for DETERMINISTIC)"
                )

        # 4. Initialize support_provenance with primary provenance if empty
        if not self.support_provenance:
            self.support_provenance = [self.provenance]

        return self

