"""MITRE ATT&CK STIX 2.1 Source Adapter.

Parses authentic STIX objects from enterprise-attack.json:
- 12 supported object types (attack-pattern, x-mitre-tactic, intrusion-set, malware,
  tool, campaign, course-of-action, x-mitre-data-source, x-mitre-data-component,
  x-mitre-detection-strategy, x-mitre-analytic, relationship).
- Preserves raw source names (including TA0005 'Stealth').
- Dynamically extracts collection versioning without hardcoding.
- Embeds full provenance and canonical JSON hashes into every RawSourceRecord.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Iterator, List, Optional, Set

from backend.adapters.base_adapter import BaseSourceAdapter, RawSourceRecord
from backend.models.evidence import (
    EvidenceSource,
    RecordHashBasis,
    compute_record_hash,
)


class MitreAttackAdapter(BaseSourceAdapter):
    """Adapter for authentic MITRE ATT&CK STIX 2.1 Enterprise repository."""

    STIX_REL_PATH = "datasets/attack-stix-data/enterprise-attack/enterprise-attack.json"
    REPO_REL_DIR = "datasets/attack-stix-data"

    SUPPORTED_TYPES: Set[str] = {
        "attack-pattern",
        "x-mitre-tactic",
        "intrusion-set",
        "malware",
        "tool",
        "campaign",
        "course-of-action",
        "x-mitre-data-source",
        "x-mitre-data-component",
        "x-mitre-detection-strategy",
        "x-mitre-analytic",
        "relationship",
    }

    def __init__(
        self,
        workspace_root: Optional[str] = None,
        filter_types: Optional[List[str]] = None,
    ):
        super().__init__(workspace_root=workspace_root)
        self.filter_types = set(filter_types) if filter_types else self.SUPPORTED_TYPES
        self._revision = self.get_git_commit(self.REPO_REL_DIR)
        self._collection_metadata: Dict[str, Any] = {}
        self._loaded_objects: Optional[List[Dict[str, Any]]] = None

    def get_source_revision(self) -> Optional[str]:
        return self._revision

    def validate_source(self) -> bool:
        abs_path = os.path.join(self.workspace_root, self.STIX_REL_PATH)
        return os.path.isfile(abs_path)

    def _ensure_loaded(self) -> List[Dict[str, Any]]:
        """Load STIX bundle from disk once and cache metadata."""
        if self._loaded_objects is None:
            abs_path = os.path.join(self.workspace_root, self.STIX_REL_PATH)
            with open(abs_path, "r", encoding="utf-8") as f:
                bundle = json.load(f)
            self._loaded_objects = bundle.get("objects", [])

            # Extract collection metadata
            coll_obj = next((o for o in self._loaded_objects if o.get("type") == "x-mitre-collection"), {})
            self._collection_metadata = {
                "collection_name": coll_obj.get("name"),
                "x_mitre_version": coll_obj.get("x_mitre_version"),
                "x_mitre_attack_spec_version": coll_obj.get("x_mitre_attack_spec_version"),
                "spec_version": coll_obj.get("spec_version", "2.1"),
            }
        return self._loaded_objects

    @property
    def collection_metadata(self) -> Dict[str, Any]:
        self._ensure_loaded()
        return self._collection_metadata

    def count_records(self) -> int:
        objs = self._ensure_loaded()
        return sum(1 for o in objs if o.get("type") in self.filter_types)

    def iter_records(self) -> Iterator[RawSourceRecord]:
        """Stream STIX objects as RawSourceRecord instances with full provenance."""
        objs = self._ensure_loaded()
        file_hash = self.compute_file_sha256(self.STIX_REL_PATH)

        for obj in objs:
            obj_type = obj.get("type")
            if obj_type not in self.filter_types:
                continue

            stix_id = str(obj.get("id"))
            record_hash = compute_record_hash(obj, basis=RecordHashBasis.CANONICAL_JSON)

            # Extract external_id and primary source_url from external_references
            external_id = None
            primary_url = None
            raw_source_name = None
            for ref in obj.get("external_references", []):
                if ref.get("external_id") and not external_id:
                    external_id = ref.get("external_id")
                    primary_url = ref.get("url")
                    raw_source_name = ref.get("source_name")

            # Extract aliases
            aliases: List[str] = []
            for alias_key in ("aliases", "x_mitre_aliases"):
                if alias_key in obj and isinstance(obj[alias_key], list):
                    aliases.extend(obj[alias_key])

            metadata: Dict[str, Any] = {
                "external_id": external_id,
                "name": obj.get("name"),
                "aliases": sorted(list(set(aliases))),
                "revoked": obj.get("revoked", False),
                "deprecated": obj.get("x_mitre_deprecated", False),
                "x_mitre_version": obj.get("x_mitre_version"),
                "x_mitre_attack_spec_version": obj.get("x_mitre_attack_spec_version", self._collection_metadata.get("x_mitre_attack_spec_version")),
                "spec_version": obj.get("spec_version", self._collection_metadata.get("spec_version", "2.1")),
                "x_mitre_domains": obj.get("x_mitre_domains", []),
                "kill_chain_phases": obj.get("kill_chain_phases", []),
                "raw_source_name": raw_source_name,
                "created": obj.get("created"),
                "modified": obj.get("modified"),
            }

            # Relationship-specific fields
            if obj_type == "relationship":
                metadata["source_ref"] = obj.get("source_ref")
                metadata["target_ref"] = obj.get("target_ref")
                metadata["relationship_type"] = obj.get("relationship_type")

            # Detection strategy analytic references
            if "x_mitre_analytic_refs" in obj:
                metadata["x_mitre_analytic_refs"] = obj["x_mitre_analytic_refs"]

            # Analytic log source references
            if "x_mitre_log_source_references" in obj:
                metadata["x_mitre_log_source_references"] = obj["x_mitre_log_source_references"]

            yield RawSourceRecord(
                source=EvidenceSource.MITRE_ATTACK,
                source_collection="enterprise_attack_stix",
                source_object_type=obj_type,
                source_file=os.path.basename(self.STIX_REL_PATH),
                source_path=self.STIX_REL_PATH,
                source_revision=self._revision,
                source_file_hash=file_hash,
                source_record_hash=record_hash,
                record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                hash_algorithm="sha256",
                source_record_id=stix_id,
                source_url=primary_url,
                raw_record=obj,
                raw_text=obj.get("description"),
                metadata=metadata,
            )

