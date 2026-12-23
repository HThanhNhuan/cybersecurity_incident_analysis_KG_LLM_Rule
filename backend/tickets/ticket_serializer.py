"""Deterministic JSON serialization and Downstream Retrieval Adapter for ST-1."""

import hashlib
import json
from typing import Any, Dict, List, Optional, Union

from backend.tickets.ticket_models import NormalizedSecurityTicket


class TicketSerializer:
    """Handles deterministic canonical serialization, hashing, and downstream retrieval translation."""

    @staticmethod
    def to_canonical_dict(ticket: Union[NormalizedSecurityTicket, Dict[str, Any]]) -> Dict[str, Any]:
        """Convert a NormalizedSecurityTicket to a JSON-compatible dictionary."""
        if isinstance(ticket, NormalizedSecurityTicket):
            return ticket.model_dump(mode="json")
        return dict(ticket)

    @classmethod
    def compute_canonical_ticket_hash(
        cls,
        ticket: Union[NormalizedSecurityTicket, Dict[str, Any]],
        exclude_volatile_timestamps: bool = True,
    ) -> str:
        """Compute stable SHA-256 digest of ticket content, optionally excluding volatile timestamps."""
        d = cls.to_canonical_dict(ticket)
        hashable = json.loads(json.dumps(d, default=str))

        if exclude_volatile_timestamps:
            hashable.pop("created_at", None)
            hashable.pop("ingested_at", None)
            hashable.pop("captured_at", None)
            if "ingestion_provenance" in hashable and isinstance(hashable["ingestion_provenance"], dict):
                hashable["ingestion_provenance"].pop("captured_at", None)
                hashable["ingestion_provenance"].pop("ingested_at", None)

        canonical_json = json.dumps(hashable, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    @classmethod
    def to_canonical_json(
        cls,
        ticket: Union[NormalizedSecurityTicket, Dict[str, Any]],
        indent: Optional[int] = 2,
    ) -> str:
        """Serialize NormalizedSecurityTicket to formatted canonical JSON with sorted keys."""
        d = cls.to_canonical_dict(ticket)
        return json.dumps(d, indent=indent, sort_keys=True, ensure_ascii=False, default=str)

    @staticmethod
    def normalized_ticket_to_retrieval_input(ticket: NormalizedSecurityTicket) -> Dict[str, Any]:
        """Convert a NormalizedSecurityTicket into the exact input schema expected by HybridRetrievalService.

        Returns:
            Dict containing:
                - query_text (str): Combined sanitized title, narrative, and analyst note.
                - iocs (List[Tuple[str, str]]): List of (ioc_type, normalized_value) pairs.
                - attack_ids (List[str]): Explicit syntax-extracted MITRE ATT&CK technique IDs (no semantic inference).
                - canonical_ids (List[str]): Strictly empty list in ST-1 (reserved for future ST-2 semantic grounding).
        """
        text_parts = [ticket.title, ticket.description, ticket.analyst_note or ""]
        query_text = " ".join(p.strip() for p in text_parts if p and p.strip()).strip()

        # Collect normalized technical observables
        iocs: List[tuple[str, str]] = []
        for obs in ticket.observables:
            if obs.type in ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "cve"):
                iocs.append((obs.type, obs.normalized_value))

        # Collect explicit MITRE ATT&CK technique IDs (syntax-level only)
        attack_ids = [
            obs.normalized_value
            for obs in ticket.observables
            if obs.type == "attack_technique_id"
        ]

        return {
            "query_text": query_text,
            "iocs": iocs,
            "attack_ids": attack_ids,
            "canonical_ids": [],  # Strictly empty in ST-1
        }

