"""Serialization and downstream retrieval adapter for EnrichedSecurityTicket."""

from __future__ import annotations

import copy
from datetime import datetime
import hashlib
import json
from typing import Any, Dict, List, Tuple

from backend.tickets.enrichment.enrichment_models import EnrichedSecurityTicket


class CustomJSONEncoder(json.JSONEncoder):
    """JSON encoder supporting datetime objects."""

    def default(self, o: Any) -> Any:
        if isinstance(o, datetime):
            return o.isoformat()
        return super().default(o)


def serialize_enriched_ticket(ticket: EnrichedSecurityTicket) -> Dict[str, Any]:
    """Serialize EnrichedSecurityTicket to a JSON-compatible dictionary."""
    data = ticket.model_dump()
    # Normalize datetimes to ISO strings
    return json.loads(json.dumps(data, cls=CustomJSONEncoder))


def to_canonical_json(data: Any) -> str:
    """Format data as deterministic canonical JSON string."""
    return json.dumps(data, indent=2, sort_keys=True, cls=CustomJSONEncoder)


def compute_enrichment_hash(ticket_dict: Dict[str, Any]) -> str:
    """Compute deterministic SHA-256 content hash for an enriched ticket.

    Excludes volatile processing-time timestamps and recursive hash fields:
    - created_at (top-level ingestion creation timestamp)
    - ingested_at (top-level ingestion processing timestamp)
    - captured_at (source event capture timestamp)
    - enrichment_provenance.enriched_at (ST-2 enrichment execution timestamp)
    - ingestion_provenance.captured_at (ST-1 ingestion/capture timestamp)
    - ingestion_provenance.ingested_at (ST-1 ingestion processing timestamp)
    - enrichment_hash (recursive self-reference)

    Ensures reproducible hash across runs for equivalent security content,
    grounding outcomes, configuration hashes, and runtime artifact identities.
    """
    clean_dict = copy.deepcopy(ticket_dict)

    # Exclude volatile top-level processing timestamps
    clean_dict.pop("created_at", None)
    clean_dict.pop("ingested_at", None)
    clean_dict.pop("captured_at", None)

    # Exclude volatile enrichment execution timestamp
    if "enrichment_provenance" in clean_dict and isinstance(clean_dict["enrichment_provenance"], dict):
        clean_dict["enrichment_provenance"].pop("enriched_at", None)

    # Exclude volatile ingestion timestamps
    if "ingestion_provenance" in clean_dict and isinstance(clean_dict["ingestion_provenance"], dict):
        clean_dict["ingestion_provenance"].pop("captured_at", None)
        clean_dict["ingestion_provenance"].pop("ingested_at", None)

    clean_dict.pop("enrichment_hash", None)

    canonical_encoded = json.dumps(
        clean_dict,
        sort_keys=True,
        separators=(",", ":"),
        cls=CustomJSONEncoder,
    ).encode("utf-8")

    return hashlib.sha256(canonical_encoded).hexdigest()


def enriched_ticket_to_retrieval_input(ticket: EnrichedSecurityTicket) -> Dict[str, Any]:
    """Adapter transforming EnrichedSecurityTicket into inputs for HybridRetrievalService.retrieve.

    Contract:
    - query_text: Consolidated sanitized title and description.
    - iocs: List of (type, normalized_value) tuples from validated observables.
    - attack_ids: Literal grounded MITRE ATT&CK technique IDs.
    - canonical_ids: Exclusively canonical entity IDs resolved with DETERMINISTIC strength.
      Strictly excludes raw evidence IDs and evaluation benchmark labels.
    """
    query_text = f"{ticket.title}\n{ticket.description}".strip()
    if not query_text and ticket.telemetry.page_context:
        query_text = ticket.telemetry.page_context.strip()

    iocs: List[Tuple[str, str]] = [
        (obs.type, obs.normalized_value) for obs in ticket.observables
    ]

    attack_ids: List[str] = [a.attack_id for a in ticket.grounded_attacks]

    # Only include DETERMINISTIC canonical entities
    canonical_ids: List[str] = [
        e.canonical_entity_id
        for e in ticket.grounded_entities
        if e.match_strength == "DETERMINISTIC"
    ]

    return {
        "query_text": query_text,
        "iocs": iocs,
        "attack_ids": attack_ids,
        "canonical_ids": canonical_ids,
    }


def build_pre_llm_context(ticket: EnrichedSecurityTicket) -> Dict[str, Any]:
    """Create an explicit structured context view for downstream LLM detection engineering.

    Separates technical observables into distinct semantic channels:
    - security_indicators: Actionable IoCs (IPs, hashes, domains, URLs) extracted from narrative or submitted.
    - source_context: Source URL and provenance context (never conflated with threat indicators).
    - attack_references: Explicit MITRE ATT&CK taxonomy references (not technical IoCs).
    - grounded_entities: Grounded canonical entities with authoritative STIX alignment.
    - grounded_attacks: Authoritative MITRE ATT&CK technique details.
    """
    from backend.tickets.ticket_models import ObservableRole

    security_indicators: List[Dict[str, Any]] = []
    source_context: List[Dict[str, Any]] = []
    attack_references: List[Dict[str, Any]] = []

    for obs in ticket.observables:
        obs_dict = {
            "type": obs.type,
            "value": obs.normalized_value,
            "raw_value": obs.raw_value,
            "normalized_value": obs.normalized_value,
            "role": obs.role.value if hasattr(obs.role, "value") else str(obs.role),
            "confidence": obs.confidence,
            "extraction_source": obs.extraction_source,
            "tags": list(obs.tags),
        }
        if obs.network_scope:
            obs_dict["network_scope"] = (
                obs.network_scope.value if hasattr(obs.network_scope, "value") else str(obs.network_scope)
            )

        if obs.role == ObservableRole.SOURCE_CONTEXT:
            source_context.append(obs_dict)
        elif obs.role == ObservableRole.ATTACK_REFERENCE or obs.type == "attack_technique_id":
            attack_references.append(obs_dict)
        else:
            security_indicators.append(obs_dict)

    # Authority alignment: ATT&CK STIX Grounding > Legacy Canonical Entity Labels
    authoritative_attacks_by_id = {a.attack_id: a for a in ticket.grounded_attacks}
    grounded_entities: List[Dict[str, Any]] = []
    for ent in ticket.grounded_entities:
        ent_dict = {
            "canonical_entity_id": ent.canonical_entity_id,
            "entity_type": ent.entity_type,
            "canonical_value": ent.canonical_value,
            "display_name": ent.display_name,
            "match_strength": ent.match_strength,
            "entity_resolution_supporting_evidence_ids": list(ent.entity_resolution_supporting_evidence_ids),
        }
        # Check if canonical entity has a technique display label or ID conflicting with STIX authority
        if ent.entity_type in ("attack_technique", "technique") or "T" in ent.canonical_entity_id:
            matching_attack = None
            for atk_id, atk in authoritative_attacks_by_id.items():
                if atk_id == ent.canonical_value or (atk.technique_name and atk.technique_name.lower() in ent.display_name.lower()):
                    matching_attack = atk
                    break
            if matching_attack:
                ent_dict["authoritative_attack"] = {
                    "attack_id": matching_attack.attack_id,
                    "technique_name": matching_attack.technique_name,
                    "parent_technique_id": matching_attack.parent_technique_id,
                    "tactics": list(matching_attack.tactics),
                    "platforms": list(matching_attack.platforms),
                    "revoked": matching_attack.revoked,
                    "deprecated": matching_attack.deprecated,
                }
                if ent.display_name != f"{matching_attack.attack_id} - {matching_attack.technique_name}":
                    ent_dict["legacy_display_name"] = ent.display_name
        grounded_entities.append(ent_dict)

    grounded_attacks = [
        {
            "attack_id": a.attack_id,
            "technique_name": a.technique_name,
            "is_subtechnique": a.is_subtechnique,
            "parent_technique_id": a.parent_technique_id,
            "tactics": list(a.tactics),
            "platforms": list(a.platforms),
            "revoked": a.revoked,
            "deprecated": a.deprecated,
        }
        for a in ticket.grounded_attacks
    ]

    return {
        "ticket_id": ticket.ticket_id,
        "title": ticket.title,
        "description": ticket.description,
        "severity": ticket.severity.value if hasattr(ticket.severity, "value") else str(ticket.severity),
        "source_url": ticket.source_url,
        "source_domain": ticket.source_domain,
        "security_indicators": security_indicators,
        "source_context": source_context,
        "attack_references": attack_references,
        "grounded_entities": grounded_entities,
        "grounded_attacks": grounded_attacks,
        "diagnostic_quality": ticket.enrichment_quality.model_dump(),
    }

