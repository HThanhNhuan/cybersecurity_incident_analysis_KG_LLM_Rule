"""Evidence Catalog Service.

Provides unified access, loading, and on-disk caching of authentic evidence records
and canonical entities across:
1. CTI-REALM (Narrative Reports & Benchmark Scenarios)
2. MITRE ATT&CK STIX 2.1
3. DigitalSide Threat-Intel Feeds (100 files experiment limit)

Preserves non-lossy provenance, source attribution, and entity linkages.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from backend.adapters.cti_realm_adapter import CTIRealmAdapter
from backend.adapters.digitalside_adapter import DigitalSideAdapter
from backend.adapters.mitre_attack_adapter import MitreAttackAdapter
from backend.extractors.cti_text_evidence_extractor import CTITextEvidenceExtractor
from backend.extractors.structured_evidence_extractor import StructuredEvidenceExtractor
from backend.models.evidence import UnifiedEvidenceRecord
from backend.services.evidence_dedup_service import EvidenceDedupService


class EvidenceCatalogService:
    """Manages loading, indexing, and disk-caching of the unified evidence catalog."""

    CACHE_REL_PATH = "outputs/retrieval_v1/evidence_catalog_cache.json"

    def __init__(self, workspace_root: Optional[str] = None):
        if workspace_root is None:
            workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.workspace_root = workspace_root
        self.cache_path = os.path.join(self.workspace_root, self.CACHE_REL_PATH)

    def load_canonical_entities(self) -> List[Dict[str, Any]]:
        """Load canonical entities from v1.2.1 comparison directory or v1.1 baseline."""
        v1_2_path = os.path.join(
            self.workspace_root, "outputs", "v1_2_comparison", "canonical_entities_v1_2.json"
        )
        if os.path.exists(v1_2_path):
            with open(v1_2_path, "r", encoding="utf-8") as f:
                return json.load(f)

        v1_1_path = os.path.join(self.workspace_root, "outputs", "canonical_entities.json")
        if os.path.exists(v1_1_path):
            with open(v1_1_path, "r", encoding="utf-8") as f:
                return json.load(f)

        return []

    def get_evidence_to_canonical_map(
        self, canonical_entities: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, List[str]]:
        """Build mapping from evidence_id to list of canonical_entity_ids."""
        if canonical_entities is None:
            canonical_entities = self.load_canonical_entities()

        mapping: Dict[str, List[str]] = {}
        for entity in canonical_entities:
            cid = entity.get("canonical_entity_id")
            if not cid:
                continue
            for eid in entity.get("source_evidence_ids", []):
                mapping.setdefault(eid, []).append(cid)
        return mapping

    def load_evidence_records(self, use_cache: bool = True) -> List[UnifiedEvidenceRecord]:
        """Load evidence records from disk cache if present, or ingest from authentic sources."""
        if use_cache and os.path.exists(self.cache_path):
            try:
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    cached_data = json.load(f)
                records = [UnifiedEvidenceRecord.model_validate(item) for item in cached_data.get("records", [])]
                if records:
                    return records
            except Exception as e:
                print(f"[!] Failed to load evidence cache from {self.cache_path} ({e}); re-ingesting...")

        records = self._ingest_all_evidence()

        # Cache on physical disk
        if use_cache:
            try:
                os.makedirs(os.path.dirname(self.cache_path), exist_ok=True)
                payload = {
                    "metadata": {
                        "cached_at": datetime.now(timezone.utc).isoformat(),
                        "total_records": len(records),
                        "scope": "DigitalSide (100 files limit), CTI-REALM, MITRE ATT&CK",
                    },
                    "records": [r.model_dump(mode="json") for r in records],
                }
                temp_path = f"{self.cache_path}.tmp"
                with open(temp_path, "w", encoding="utf-8") as f:
                    json.dump(payload, f)
                os.replace(temp_path, self.cache_path)
            except Exception as e:
                print(f"[!] Warning: Failed to write evidence cache ({e})")

        return records

    def _ingest_all_evidence(self) -> List[UnifiedEvidenceRecord]:
        """Ingest authentic evidence records across all three catalog sources."""
        mitre_adapter = MitreAttackAdapter(workspace_root=self.workspace_root)
        cti_extractor = CTITextEvidenceExtractor(mitre_adapter=mitre_adapter)
        struct_extractor = StructuredEvidenceExtractor()
        dedup_service = EvidenceDedupService()

        # 1. CTI Narrative Reports
        cti_records: List[UnifiedEvidenceRecord] = []
        for rec in CTIRealmAdapter(workspace_root=self.workspace_root, collection="reports").iter_records():
            cti_records.extend(cti_extractor.extract(rec).evidence_records)

        # 2. CTI Benchmark Scenarios
        benchmark_records: List[UnifiedEvidenceRecord] = []
        for rec in CTIRealmAdapter(workspace_root=self.workspace_root, collection="benchmark").iter_records():
            benchmark_records.extend(struct_extractor.extract(rec).evidence_records)

        # 3. MITRE ATT&CK
        mitre_records: List[UnifiedEvidenceRecord] = []
        for rec in mitre_adapter.iter_records():
            mitre_records.extend(struct_extractor.extract(rec).evidence_records)

        # 4. DigitalSide (100 files limit) + Deduplication
        ds_records: List[UnifiedEvidenceRecord] = []
        for rec in DigitalSideAdapter(workspace_root=self.workspace_root, max_files=100).iter_records():
            ds_records.extend(struct_extractor.extract(rec).evidence_records)
        deduped_ds = dedup_service.deduplicate(ds_records)

        all_evidence = cti_records + benchmark_records + mitre_records + deduped_ds
        return all_evidence
