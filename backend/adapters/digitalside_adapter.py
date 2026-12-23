"""DigitalSide Threat-Intel OSINT Source Adapter.

Parses authentic threat data across three distinct representations:
1. CSV: tabular attribute dumps with event_id, category, and object_uuid.
2. MISP JSON Feed: hierarchical event, attribute, and embedded object parsing with explicit parent linkage.
3. STIX 2.1: indicators, malware, observed-data, files, relationships, and reports.

Guarantees:
- Granular yields for misp_event, misp_attribute, misp_object, and misp_object_attribute.
- Explicit parent linkages (parent_event_uuid, parent_object_uuid).
- No cross-format merging at the adapter layer.
- Complete file/record hashes and provenance.
"""

from __future__ import annotations

import csv
import glob
import json
import os
from typing import Any, Dict, Iterator, List, Optional

from backend.adapters.base_adapter import BaseSourceAdapter, RawSourceRecord
from backend.models.evidence import (
    EvidenceSource,
    RecordHashBasis,
    compute_record_hash,
)


class DigitalSideAdapter(BaseSourceAdapter):
    """Adapter for authentic DigitalSide Threat-Intel OSINT datasets."""

    CSV_GLOB = "datasets/Threat-Intel/csv/*.csv"
    MISP_GLOB = "datasets/Threat-Intel/digitalside-misp-feed/*.json"
    STIX2_GLOB = "datasets/Threat-Intel/stix2/*.json"
    REPO_REL_DIR = "datasets/Threat-Intel"

    def __init__(
        self,
        workspace_root: Optional[str] = None,
        representation: str = "all",  # "all", "csv", "misp", "stix2"
        max_files: Optional[int] = None,
    ):
        super().__init__(workspace_root=workspace_root)
        self.representation = representation
        self.max_files = max_files
        self._revision = self.get_git_commit(self.REPO_REL_DIR)

    def get_source_revision(self) -> Optional[str]:
        return self._revision

    def validate_source(self) -> bool:
        csv_files = glob.glob(os.path.join(self.workspace_root, self.CSV_GLOB))
        misp_files = glob.glob(os.path.join(self.workspace_root, self.MISP_GLOB))
        stix2_files = glob.glob(os.path.join(self.workspace_root, self.STIX2_GLOB))
        return len(csv_files) > 0 and len(misp_files) > 0 and len(stix2_files) > 0

    def count_records(self) -> int:
        """Count total files available across representations."""
        count = 0
        if self.representation in ("all", "csv"):
            files = glob.glob(os.path.join(self.workspace_root, self.CSV_GLOB))
            count += len(files[:self.max_files] if self.max_files else files)
        if self.representation in ("all", "misp"):
            files = glob.glob(os.path.join(self.workspace_root, self.MISP_GLOB))
            count += len(files[:self.max_files] if self.max_files else files)
        if self.representation in ("all", "stix2"):
            files = glob.glob(os.path.join(self.workspace_root, self.STIX2_GLOB))
            count += len(files[:self.max_files] if self.max_files else files)
        return count

    def iter_records(self) -> Iterator[RawSourceRecord]:
        """Stream raw records across configured representations."""
        if self.representation in ("all", "csv"):
            yield from self._iter_csv()
        if self.representation in ("all", "misp"):
            yield from self._iter_misp()
        if self.representation in ("all", "stix2"):
            yield from self._iter_stix2()

    def _iter_csv(self) -> Iterator[RawSourceRecord]:
        """Stream CSV rows as individual RawSourceRecord instances."""
        files = sorted(glob.glob(os.path.join(self.workspace_root, self.CSV_GLOB)))
        if self.max_files:
            files = files[:self.max_files]

        for filepath in files:
            rel_path = os.path.relpath(filepath, self.workspace_root).replace("\\", "/")
            file_hash = self.compute_file_sha256(rel_path)

            with open(filepath, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    attr_uuid = row.get("uuid")
                    record_hash = compute_record_hash(row, basis=RecordHashBasis.CANONICAL_JSON)

                    metadata = {
                        "representation_type": "csv",
                        "event_id": row.get("event_id"),
                        "attribute_uuid": attr_uuid,
                        "object_uuid": row.get("object_uuid") or None,
                        "object_name": row.get("object_name") or None,
                        "object_meta_category": row.get("object_meta_category") or None,
                        "category": row.get("category"),
                        "type": row.get("type"),
                        "date": row.get("date"),
                        "to_ids": row.get("to_ids") == "1",
                        "comment": row.get("comment"),
                    }

                    yield RawSourceRecord(
                        source=EvidenceSource.DIGITALSIDE,
                        source_collection="digitalside_csv",
                        source_object_type="csv_attribute",
                        source_file=os.path.basename(rel_path),
                        source_path=rel_path,
                        source_revision=self._revision,
                        source_file_hash=file_hash,
                        source_record_hash=record_hash,
                        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                        hash_algorithm="sha256",
                        source_record_id=attr_uuid,
                        raw_record=row,
                        metadata=metadata,
                    )

    def _iter_misp(self) -> Iterator[RawSourceRecord]:
        """Stream MISP JSON files yielding event, attribute, and object records with parent linkage."""
        files = sorted(glob.glob(os.path.join(self.workspace_root, self.MISP_GLOB)))
        if self.max_files:
            files = files[:self.max_files]

        for filepath in files:
            rel_path = os.path.relpath(filepath, self.workspace_root).replace("\\", "/")
            file_hash = self.compute_file_sha256(rel_path)

            with open(filepath, "r", encoding="utf-8") as f:
                misp_json = json.load(f)

            event = misp_json.get("Event", {})
            event_uuid = event.get("uuid")
            event_info = event.get("info")
            event_record_hash = compute_record_hash(event, basis=RecordHashBasis.CANONICAL_JSON)

            # 1. Yield MISP Event record
            yield RawSourceRecord(
                source=EvidenceSource.DIGITALSIDE,
                source_collection="digitalside_misp",
                source_object_type="misp_event",
                source_file=os.path.basename(rel_path),
                source_path=rel_path,
                source_revision=self._revision,
                source_file_hash=file_hash,
                source_record_hash=event_record_hash,
                record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                hash_algorithm="sha256",
                source_record_id=event_uuid,
                raw_record=event,
                raw_text=event_info,
                metadata={
                    "representation_type": "misp",
                    "event_uuid": event_uuid,
                    "info": event_info,
                    "date": event.get("date"),
                    "threat_level_id": event.get("threat_level_id"),
                    "tags": [t.get("name") for t in event.get("Tag", []) if isinstance(t, dict)],
                },
            )

            # 2. Yield individual top-level MISP Attributes
            for attr in event.get("Attribute", []):
                attr_uuid = attr.get("uuid")
                attr_hash = compute_record_hash(attr, basis=RecordHashBasis.CANONICAL_JSON)

                yield RawSourceRecord(
                    source=EvidenceSource.DIGITALSIDE,
                    source_collection="digitalside_misp",
                    source_object_type="misp_attribute",
                    source_file=os.path.basename(rel_path),
                    source_path=rel_path,
                    source_revision=self._revision,
                    source_file_hash=file_hash,
                    source_record_hash=attr_hash,
                    record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                    hash_algorithm="sha256",
                    source_record_id=attr_uuid,
                    raw_record=attr,
                    metadata={
                        "representation_type": "misp",
                        "parent_event_uuid": event_uuid,
                        "event_uuid": event_uuid,
                        "attribute_uuid": attr_uuid,
                        "category": attr.get("category"),
                        "type": attr.get("type"),
                        "value": attr.get("value"),
                        "to_ids": attr.get("to_ids", False),
                        "comment": attr.get("comment"),
                    },
                )

            # 3. Yield embedded MISP Objects and their nested attributes
            for obj in event.get("Object", []):
                obj_uuid = obj.get("uuid")
                obj_hash = compute_record_hash(obj, basis=RecordHashBasis.CANONICAL_JSON)

                yield RawSourceRecord(
                    source=EvidenceSource.DIGITALSIDE,
                    source_collection="digitalside_misp",
                    source_object_type="misp_object",
                    source_file=os.path.basename(rel_path),
                    source_path=rel_path,
                    source_revision=self._revision,
                    source_file_hash=file_hash,
                    source_record_hash=obj_hash,
                    record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                    hash_algorithm="sha256",
                    source_record_id=obj_uuid,
                    raw_record=obj,
                    metadata={
                        "representation_type": "misp",
                        "parent_event_uuid": event_uuid,
                        "object_name": obj.get("name"),
                        "object_uuid": obj_uuid,
                        "meta_category": obj.get("meta-category"),
                        "description": obj.get("description"),
                    },
                )

                # Nested attributes inside the object
                for o_attr in obj.get("Attribute", []):
                    o_attr_uuid = o_attr.get("uuid")
                    o_attr_hash = compute_record_hash(o_attr, basis=RecordHashBasis.CANONICAL_JSON)

                    yield RawSourceRecord(
                        source=EvidenceSource.DIGITALSIDE,
                        source_collection="digitalside_misp",
                        source_object_type="misp_object_attribute",
                        source_file=os.path.basename(rel_path),
                        source_path=rel_path,
                        source_revision=self._revision,
                        source_file_hash=file_hash,
                        source_record_hash=o_attr_hash,
                        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                        hash_algorithm="sha256",
                        source_record_id=o_attr_uuid,
                        raw_record=o_attr,
                        metadata={
                            "representation_type": "misp",
                            "parent_event_uuid": event_uuid,
                            "parent_object_uuid": obj_uuid,
                            "object_uuid": obj_uuid,
                            "object_name": obj.get("name"),
                            "category": o_attr.get("category"),
                            "type": o_attr.get("type"),
                            "value": o_attr.get("value"),
                            "object_relation": o_attr.get("object_relation"),
                        },
                    )

    def _iter_stix2(self) -> Iterator[RawSourceRecord]:
        """Stream STIX 2.1 bundles yielding individual STIX objects."""
        files = sorted(glob.glob(os.path.join(self.workspace_root, self.STIX2_GLOB)))
        if self.max_files:
            files = files[:self.max_files]

        for filepath in files:
            rel_path = os.path.relpath(filepath, self.workspace_root).replace("\\", "/")
            file_hash = self.compute_file_sha256(rel_path)

            with open(filepath, "r", encoding="utf-8") as f:
                bundle = json.load(f)

            for obj in bundle.get("objects", []):
                obj_id = obj.get("id")
                obj_type = obj.get("type")
                record_hash = compute_record_hash(obj, basis=RecordHashBasis.CANONICAL_JSON)

                metadata: Dict[str, Any] = {
                    "representation_type": "stix2",
                    "stix_type": obj_type,
                    "name": obj.get("name"),
                }

                if obj_type == "indicator":
                    metadata["pattern"] = obj.get("pattern")
                    metadata["pattern_type"] = obj.get("pattern_type")
                    metadata["indicator_types"] = obj.get("indicator_types", [])
                    metadata["valid_from"] = obj.get("valid_from")
                    metadata["valid_until"] = obj.get("valid_until")
                elif obj_type == "relationship":
                    metadata["source_ref"] = obj.get("source_ref")
                    metadata["target_ref"] = obj.get("target_ref")
                    metadata["relationship_type"] = obj.get("relationship_type")
                elif obj_type == "file":
                    metadata["hashes"] = obj.get("hashes", {})

                yield RawSourceRecord(
                    source=EvidenceSource.DIGITALSIDE,
                    source_collection="digitalside_stix2",
                    source_object_type=f"stix2_{obj_type}",
                    source_file=os.path.basename(rel_path),
                    source_path=rel_path,
                    source_revision=self._revision,
                    source_file_hash=file_hash,
                    source_record_hash=record_hash,
                    record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                    hash_algorithm="sha256",
                    source_record_id=obj_id,
                    raw_record=obj,
                    raw_text=obj.get("description"),
                    metadata=metadata,
                )

