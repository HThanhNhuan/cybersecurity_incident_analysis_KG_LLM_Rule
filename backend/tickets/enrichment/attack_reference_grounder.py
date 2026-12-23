"""MITRE ATT&CK reference grounder for ST-2.

Grounds literal, explicit ATT&CK technique identifiers against the authentic
Enterprise ATT&CK STIX 2.1 dataset. Strictly forbids free-text semantic inference.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

from backend.tickets.enrichment.enrichment_models import AttackGrounding
from backend.tickets.enrichment.runtime_evidence_index import compute_artifact_sha256

ATTACK_TECHNIQUE_REGEX = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)


class AttackReferenceGrounder:
    """In-memory reference grounder for explicit MITRE ATT&CK technique IDs."""

    def __init__(
        self,
        attack_stix_path: Optional[str] = None,
        stix_objects: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self.attack_stix_path = attack_stix_path
        self.artifact_sha256: str = ""
        self.dataset_revision: Optional[str] = None
        self._index: Dict[str, Dict[str, Any]] = {}
        self.attack_objects_indexed: int = 0

        if stix_objects is not None:
            self.artifact_sha256 = compute_artifact_sha256(in_memory_data=stix_objects)
            self._build_index(stix_objects)
        elif attack_stix_path is not None:
            self._load_and_build(attack_stix_path)

    def _load_and_build(self, path_str: str) -> None:
        path = Path(path_str)
        self.artifact_sha256 = compute_artifact_sha256(path_str=path_str)
        if not path.is_file():
            return
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        if isinstance(data, dict):
            objs = data.get("objects", [])
        elif isinstance(data, list):
            objs = data
        else:
            objs = []
        self._build_index(objs)

    def _build_index(self, objects: List[Dict[str, Any]]) -> None:
        if not self.artifact_sha256:
            self.artifact_sha256 = compute_artifact_sha256(in_memory_data=objects)

        stix_to_mitre: Dict[str, str] = {}
        raw_techniques: Dict[str, Dict[str, Any]] = {}
        subtechnique_parents: Dict[str, str] = {}

        for obj in objects:
            if not isinstance(obj, dict):
                continue
            otype = obj.get("type")

            if otype == "x-mitre-collection":
                c_name = obj.get("name", "Enterprise ATT&CK")
                c_ver = obj.get("x_mitre_version")
                self.dataset_revision = f"{c_name} {c_ver}" if c_ver else str(c_name)

            elif otype == "attack-pattern":
                ext_refs = obj.get("external_references", [])
                mitre_id: Optional[str] = None
                for ref in ext_refs:
                    if ref.get("source_name") == "mitre-attack" and "external_id" in ref:
                        mitre_id = str(ref["external_id"]).strip().upper()
                        break

                if mitre_id and ATTACK_TECHNIQUE_REGEX.match(mitre_id):
                    stix_id = obj.get("id")
                    if stix_id:
                        stix_to_mitre[stix_id] = mitre_id

                    tactics: List[str] = []
                    for phase in obj.get("kill_chain_phases", []):
                        pname = phase.get("phase_name")
                        if pname and pname not in tactics:
                            tactics.append(pname)

                    revoked = bool(obj.get("revoked", False))
                    deprecated = bool(obj.get("x_mitre_deprecated", False))

                    raw_techniques[mitre_id] = {
                        "attack_id": mitre_id,
                        "technique_name": obj.get("name", mitre_id),
                        "is_subtechnique": "." in mitre_id,
                        "tactics": sorted(tactics),
                        "platforms": sorted(list(obj.get("x_mitre_platforms", []))),
                        "revoked": revoked,
                        "deprecated": deprecated,
                    }

            elif otype == "relationship" and obj.get("relationship_type") == "subtechnique-of":
                s_ref = obj.get("source_ref")
                t_ref = obj.get("target_ref")
                if s_ref and t_ref:
                    # We store the relationship refs to resolve once all attack-patterns are read
                    subtechnique_parents[s_ref] = t_ref

        # Resolve subtechnique-of relationships to literal MITRE IDs
        for sub_stix, parent_stix in subtechnique_parents.items():
            sub_mitre = stix_to_mitre.get(sub_stix)
            parent_mitre = stix_to_mitre.get(parent_stix)
            if sub_mitre and parent_mitre and sub_mitre in raw_techniques:
                raw_techniques[sub_mitre]["parent_technique_id"] = parent_mitre

        # Build final index
        self._index = raw_techniques
        self.attack_objects_indexed = len(self._index)

    def lookup(self, attack_id: str) -> Optional[AttackGrounding]:
        """Lookup an explicit MITRE ATT&CK technique ID.

        Strictly validates format and looks up in reference index.
        Returns AttackGrounding if found, None otherwise.
        """
        if not attack_id or not isinstance(attack_id, str):
            return None

        clean_id = attack_id.strip().upper()
        if not ATTACK_TECHNIQUE_REGEX.match(clean_id):
            return None

        data = self._index.get(clean_id)
        if not data:
            return None

        return AttackGrounding(
            attack_id=clean_id,
            technique_name=data["technique_name"],
            is_subtechnique=data["is_subtechnique"],
            parent_technique_id=data.get("parent_technique_id"),
            tactics=data.get("tactics", []),
            platforms=data.get("platforms", []),
            reference_source="enterprise-attack-stix",
            revoked=data.get("revoked", False),
            deprecated=data.get("deprecated", False),
        )

