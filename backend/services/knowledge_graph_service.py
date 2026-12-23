import re
from typing import Any, Dict, List, Optional, Set

import networkx as nx

from backend.models.cti_extraction import CTIExtractionResult
from backend.models.knowledge_graph import GraphEdge, GraphNode, NodeType
from backend.models.security_ticket import VerificationResult, VerificationStatus
from backend.services.cti_realm_loader import CTIReport
from backend.services.mitre_attack_service import MITREAttackService

TECHNIQUE_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
TACTIC_PATTERN = re.compile(r"^TA\d{4}$", re.IGNORECASE)
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)


class KnowledgeGraphService:
    """In-memory Knowledge Graph service using NetworkX MultiDiGraph for verified threat intelligence."""

    def __init__(self, mitre_service: Optional[MITREAttackService] = None):
        self.mitre_service = mitre_service or MITREAttackService()
        self.graph = nx.MultiDiGraph()
        self._nodes: Dict[str, GraphNode] = {}
        self._edges: Dict[str, GraphEdge] = {}

    # --- Query & Accessor Methods ---

    def node_count(self) -> int:
        """Return total number of nodes in the graph."""
        return self.graph.number_of_nodes()

    def edge_count(self) -> int:
        """Return total number of directed edges in the graph."""
        return self.graph.number_of_edges()

    def get_node(self, node_id: str) -> Optional[GraphNode]:
        """Retrieve GraphNode by its unique node_id."""
        return self._nodes.get(node_id)

    def find_nodes_by_type(self, node_type: NodeType) -> List[GraphNode]:
        """Filter and return all nodes of a specific NodeType."""
        return [node for node in self._nodes.values() if node.node_type == node_type]

    def get_neighbors(self, node_id: str) -> List[str]:
        """Return list of successor node IDs connected from the given node."""
        if not self.graph.has_node(node_id):
            return []
        return list(self.graph.successors(node_id))

    def get_paths(self, source_node_id: str, target_node_id: str, cutoff: int = 4) -> List[List[str]]:
        """Find all simple directed paths from source to target within cutoff hops."""
        if not self.graph.has_node(source_node_id) or not self.graph.has_node(target_node_id):
            return []
        try:
            return list(nx.all_simple_paths(self.graph, source=source_node_id, target=target_node_id, cutoff=cutoff))
        except nx.NetworkXNoPath:
            return []

    def export_json(self) -> Dict[str, Any]:
        """Export the graph as a serializable dictionary of nodes and edges."""
        return {
            "node_count": self.node_count(),
            "edge_count": self.edge_count(),
            "nodes": [node.model_dump() for node in self._nodes.values()],
            "edges": [edge.model_dump() for edge in self._edges.values()],
        }

    # --- Node & Edge Management ---

    def get_or_create_node(
        self,
        node_id: str,
        node_type: NodeType,
        name: str,
        source: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> GraphNode:
        """Retrieve existing node or create a new one, avoiding duplicates."""
        if node_id in self._nodes:
            # Update metadata if new keys provided
            if metadata:
                self._nodes[node_id].metadata.update(metadata)
            return self._nodes[node_id]

        node = GraphNode(
            node_id=node_id,
            node_type=node_type,
            name=name,
            source=source,
            metadata=metadata or {},
        )
        self._nodes[node_id] = node
        self.graph.add_node(node_id, **node.model_dump())
        return node

    def add_edge(self, edge: GraphEdge) -> None:
        """Add a directed edge with provenance tracking."""
        if edge.edge_id in self._edges:
            return

        # Ensure source and target nodes exist in graph
        if not self.graph.has_node(edge.source_node_id):
            raise ValueError(f"Source node '{edge.source_node_id}' does not exist in graph.")
        if not self.graph.has_node(edge.target_node_id):
            raise ValueError(f"Target node '{edge.target_node_id}' does not exist in graph.")

        self._edges[edge.edge_id] = edge
        self.graph.add_edge(
            edge.source_node_id,
            edge.target_node_id,
            key=edge.edge_id,
            **edge.model_dump(),
        )

    # --- Type Inference & Node ID Normalization ---

    def infer_node_type(self, name: str, is_subject: bool = True, claim_type: Optional[str] = None) -> NodeType:
        """Infer semantic NodeType from entity name, role, and context."""
        clean = name.strip()
        if TECHNIQUE_PATTERN.match(clean):
            return NodeType.ATTACK_TECHNIQUE
        if TACTIC_PATTERN.match(clean):
            return NodeType.TACTIC
        if CVE_PATTERN.match(clean):
            return NodeType.VULNERABILITY

        lower = clean.lower()
        # Specific known Threat Actors
        if lower in {"teamtnt", "lazarus", "lazarus group", "apt28", "apt29", "sandworm"}:
            return NodeType.THREAT_ACTOR

        # Security tokens, credentials & resources
        if any(w in lower for w in ["token", "secret", "serviceaccount", "credential", "password", "key"]):
            return NodeType.RESOURCE

        # Infrastructure & Environment keywords
        if any(w in lower for w in ["environment", "cluster", "node", "pod", "server", "infrastructure", "ingress"]):
            return NodeType.INFRASTRUCTURE

        # Tools & utilities
        if "tool" in (claim_type or "") or lower in {"tetragon", "kubectl", "docker", "wget", "evil_wget", "curl", "netcat", "kubeseal"}:
            return NodeType.TOOL

        # Role-based fallback for subjects in actor claims
        if is_subject and claim_type in {"threat_actor_activity", "attribution"}:
            return NodeType.THREAT_ACTOR

        return NodeType.OTHER

    def build_entity_node_id(self, name: str, node_type: NodeType) -> str:
        """Construct normalized unique node_id for deduplication."""
        clean = name.strip()
        if node_type == NodeType.ATTACK_TECHNIQUE:
            return f"technique:{clean.upper()}"
        if node_type == NodeType.TACTIC:
            return f"tactic:{clean.upper()}"
        if node_type == NodeType.VULNERABILITY:
            return f"vulnerability:{clean.upper()}"
        slug = re.sub(r"[^\w]+", "_", clean.lower()).strip("_")
        return f"{node_type.value}:{slug}"

    # --- MITRE ATT&CK Enrichment ---

    def enrich_mitre_technique(self, technique_id: str) -> Optional[GraphNode]:
        """Enrich Technique node using MITRE STIX data, including Tactic linkages."""
        tech_id_upper = technique_id.strip().upper()
        if not self.mitre_service.technique_exists(tech_id_upper):
            return None

        tech_meta = self.mitre_service.get_technique(tech_id_upper)
        node_id = f"technique:{tech_id_upper}"
        tech_node = self.get_or_create_node(
            node_id=node_id,
            node_type=NodeType.ATTACK_TECHNIQUE,
            name=f"{tech_meta['name']} ({tech_id_upper})",
            source="MITRE ATT&CK STIX",
            metadata={
                "technique_id": tech_id_upper,
                "stix_id": tech_meta.get("stix_id"),
                "is_subtechnique": tech_meta.get("is_subtechnique", False),
            },
        )

        # Enrich and link associated tactics
        for tactic in tech_meta.get("tactics", []):
            tactic_id = tactic.get("id")
            if tactic_id:
                tactic_id_upper = tactic_id.strip().upper()
                tactic_node_id = f"tactic:{tactic_id_upper}"
                self.get_or_create_node(
                    node_id=tactic_node_id,
                    node_type=NodeType.TACTIC,
                    name=f"{tactic.get('name')} ({tactic_id_upper})",
                    source="MITRE ATT&CK STIX",
                    metadata={
                        "tactic_id": tactic_id_upper,
                        "shortname": tactic.get("shortname"),
                    },
                )
                # Technique -> BELONGS_TO -> Tactic
                belongs_edge_id = f"edge:belongs_to:{node_id}->{tactic_node_id}"
                self.add_edge(
                    GraphEdge(
                        edge_id=belongs_edge_id,
                        source_node_id=node_id,
                        target_node_id=tactic_node_id,
                        relation="BELONGS_TO",
                        verifier="mitre_stix_ground_truth",
                    )
                )

        return tech_node

    # --- Verified Extraction Ingestion ---

    def add_verified_extraction(
        self,
        report: CTIReport,
        extraction: CTIExtractionResult,
        verification_results: List[VerificationResult],
    ) -> None:
        """
        Ingest verified CTI extraction into Knowledge Graph.
        STRICT RULE: Only claims with VerificationStatus.SUPPORTED are added.
        """
        # 1. Create CTI Report node
        report_node_id = f"report:{report.id}"
        report_node = self.get_or_create_node(
            node_id=report_node_id,
            node_type=NodeType.CTI_REPORT,
            name=report.title,
            source="CTI-REALM",
            metadata={
                "report_id": str(report.id),
                "title": report.title,
                "link": report.link,
                "tags": report.tags,
            },
        )

        # Map verification results by claim_id
        verif_map = {v.claim_id: v for v in verification_results}

        # 2. Add SUPPORTED claims
        for claim in extraction.claims:
            v_res = verif_map.get(claim.claim_id)
            # STRICT FILTER: Discard any claim that is NOT explicitly SUPPORTED
            if not v_res or v_res.status != VerificationStatus.SUPPORTED:
                continue

            # Subject node
            sub_type = self.infer_node_type(claim.subject, is_subject=True, claim_type=claim.claim_type)
            if sub_type == NodeType.ATTACK_TECHNIQUE:
                sub_node = self.enrich_mitre_technique(claim.subject) or self.get_or_create_node(
                    self.build_entity_node_id(claim.subject, sub_type), sub_type, claim.subject
                )
            else:
                sub_node = self.get_or_create_node(
                    self.build_entity_node_id(claim.subject, sub_type), sub_type, claim.subject
                )

            # Object node
            obj_type = self.infer_node_type(claim.object, is_subject=False, claim_type=claim.claim_type)
            if obj_type == NodeType.ATTACK_TECHNIQUE:
                obj_node = self.enrich_mitre_technique(claim.object) or self.get_or_create_node(
                    self.build_entity_node_id(claim.object, obj_type), obj_type, claim.object
                )
            else:
                obj_node = self.get_or_create_node(
                    self.build_entity_node_id(claim.object, obj_type), obj_type, claim.object
                )

            # Relational edge with provenance
            edge_id = f"edge:{claim.claim_id}:{sub_node.node_id}->{obj_node.node_id}"
            claim_edge = GraphEdge(
                edge_id=edge_id,
                source_node_id=sub_node.node_id,
                target_node_id=obj_node.node_id,
                relation=claim.relation,
                claim_id=claim.claim_id,
                support_score=v_res.support_score,
                evidence_source=claim.evidence_source,
                report_id=str(report.id),
                verifier=v_res.verifier,
            )
            self.add_edge(claim_edge)

            # Link report mentions entity
            mention_sub_id = f"edge:mentions:{report_node_id}->{sub_node.node_id}"
            self.add_edge(
                GraphEdge(
                    edge_id=mention_sub_id,
                    source_node_id=report_node_id,
                    target_node_id=sub_node.node_id,
                    relation="MENTIONS",
                    report_id=str(report.id),
                )
            )

            mention_obj_id = f"edge:mentions:{report_node_id}->{obj_node.node_id}"
            self.add_edge(
                GraphEdge(
                    edge_id=mention_obj_id,
                    source_node_id=report_node_id,
                    target_node_id=obj_node.node_id,
                    relation="MENTIONS",
                    report_id=str(report.id),
                )
            )

        # 3. Add Extracted IoCs
        for ioc in extraction.extracted_iocs:
            ioc_node_id = f"ioc:{ioc.type.value}:{ioc.value.strip().lower()}"
            ioc_node = self.get_or_create_node(
                node_id=ioc_node_id,
                node_type=NodeType.IOC,
                name=f"{ioc.type.value}:{ioc.value}",
                source=ioc.extraction_source or "report_text",
                metadata={
                    "ioc_type": ioc.type.value,
                    "value": ioc.value,
                    "tags": ioc.tags,
                    "extraction_source": ioc.extraction_source,
                    "confidence": ioc.confidence,
                },
            )
            # CTIReport -> CONTAINS_IOC -> IOC
            ioc_edge_id = f"edge:contains_ioc:{report_node_id}->{ioc_node_id}"
            self.add_edge(
                GraphEdge(
                    edge_id=ioc_edge_id,
                    source_node_id=report_node_id,
                    target_node_id=ioc_node_id,
                    relation="CONTAINS_IOC",
                    report_id=str(report.id),
                )
            )

        # 4. Enrich additional MITRE techniques mapped in extraction
        for mapping in extraction.mitre_mappings:
            tech_node = self.enrich_mitre_technique(mapping.technique_id)
            if tech_node:
                tech_edge_id = f"edge:mentions_tech:{report_node_id}->{tech_node.node_id}"
                self.add_edge(
                    GraphEdge(
                        edge_id=tech_edge_id,
                        source_node_id=report_node_id,
                        target_node_id=tech_node.node_id,
                        relation="MENTIONS_TECHNIQUE",
                        report_id=str(report.id),
                    )
                )
