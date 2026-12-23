"""Canonical entity grounder for ST-2.

Grounds normalized observables against canonical entities resolved in the offline
knowledge graph, enforcing strict resolution-strength isolation (DETERMINISTIC
only by default; STRONG tier enabled only via explicit configuration).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.tickets.enrichment.enrichment_models import GroundedEntity
from backend.tickets.enrichment.runtime_evidence_index import compute_artifact_sha256
from backend.tickets.ticket_models import NormalizedObservable

OBS_TYPE_TO_ENTITY_TYPE: Dict[str, str] = {
    "ipv4": "ipv4",
    "ipv6": "ipv6",
    "domain": "domain",
    "url": "url",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "cve": "cve",
    "attack_technique_id": "attack_technique",
    "threat_actor": "threat_actor",
    "malware": "malware",
    "tool": "tool",
    "campaign": "campaign",
    "attack_tactic": "attack_tactic",
}


class CanonicalGrounder:
    """In-memory exact-match index over authoritative canonical entities."""

    def __init__(
        self,
        canonical_entities_path: Optional[str] = None,
        entities: Optional[List[Dict[str, Any]]] = None,
        allow_strong_grounding: bool = False,
        max_entities_per_obs: int = 5,
    ) -> None:
        self.canonical_entities_path = canonical_entities_path
        self.allow_strong_grounding = allow_strong_grounding
        self.max_entities_per_obs = max_entities_per_obs
        self.artifact_sha256: str = ""
        self._index: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self.entities_indexed: int = 0

        if entities is not None:
            self.artifact_sha256 = compute_artifact_sha256(in_memory_data=entities)
            self._build_index(entities)
        elif canonical_entities_path is not None:
            self._load_and_build(canonical_entities_path)

    def _load_and_build(self, path_str: str) -> None:
        path = Path(path_str)
        self.artifact_sha256 = compute_artifact_sha256(path_str=path_str)
        if not path.is_file():
            return
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        if isinstance(data, list):
            self._build_index(data)

    def _build_index(self, entities: List[Dict[str, Any]]) -> None:
        if not self.artifact_sha256:
            self.artifact_sha256 = compute_artifact_sha256(in_memory_data=entities)

        allowed_strengths = {"DETERMINISTIC"}
        if self.allow_strong_grounding:
            allowed_strengths.add("STRONG")

        for ent in entities:
            if not isinstance(ent, dict):
                continue
            strength = ent.get("resolution_strength")
            if strength not in allowed_strengths:
                continue

            etype = ent.get("entity_type")
            cval = (ent.get("canonical_value") or "").strip()
            if not etype or not cval:
                continue

            self.entities_indexed += 1
            self._index.setdefault((etype, cval), []).append(ent)

            # Index aliases
            for alias in ent.get("aliases", []):
                alias_str = str(alias).strip()
                if alias_str and alias_str != cval:
                    self._index.setdefault((etype, alias_str), []).append(ent)

    def lookup(self, obs: NormalizedObservable) -> List[GroundedEntity]:
        """Lookup canonical entities matching an observable."""
        obs_type = obs.type.strip().lower()
        norm_val = obs.normalized_value.strip()
        raw_val = obs.raw_value.strip()

        entity_type = OBS_TYPE_TO_ENTITY_TYPE.get(obs_type, obs_type)

        matched: List[Dict[str, Any]] = []
        if (entity_type, norm_val) in self._index:
            matched.extend(self._index[(entity_type, norm_val)])
        elif raw_val and (entity_type, raw_val) in self._index:
            matched.extend(self._index[(entity_type, raw_val)])

        # Deduplicate matched entities by canonical_entity_id
        seen_ids: Set[str] = set()
        deduped: List[Dict[str, Any]] = []
        for ent in matched:
            cid = ent.get("canonical_entity_id")
            if cid and cid not in seen_ids:
                seen_ids.add(cid)
                deduped.append(ent)

        deduped = deduped[: self.max_entities_per_obs]

        grounded: List[GroundedEntity] = []
        for ent in deduped:
            strength = ent.get("resolution_strength", "DETERMINISTIC")
            # Enforce configuration guard: never emit STRONG if not allowed
            if strength == "STRONG" and not self.allow_strong_grounding:
                continue

            supporting_ids = ent.get("source_evidence_ids", [])
            if isinstance(supporting_ids, list):
                sorted_supporting = sorted(list(str(s) for s in supporting_ids))
            else:
                sorted_supporting = []

            grounded.append(
                GroundedEntity(
                    observable_value=norm_val,
                    observable_type=obs.type,
                    canonical_entity_id=ent["canonical_entity_id"],
                    entity_type=ent["entity_type"],
                    canonical_value=ent["canonical_value"],
                    display_name=ent.get("display_name") or ent["canonical_value"],
                    match_strength=strength,
                    supporting_evidence_ids=sorted_supporting,
                )
            )

        grounded.sort(key=lambda x: x.canonical_entity_id)
        return grounded

