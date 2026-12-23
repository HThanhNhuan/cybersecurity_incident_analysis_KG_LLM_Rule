"""Entity Resolution and Multi-Source Canonical Entity Service.

Provides:
1. Strict 13-type ontology support:
   - ipv4, domain, url, md5, sha1, sha256, cve
   - threat_actor, malware, tool, attack_technique, attack_tactic, campaign
2. Multi-tier resolution strengths:
   - DETERMINISTIC: exact hashes, normalized IPs, CVE IDs, ATT&CK IDs, STIX IDs, DigitalSide CSV-MISP UUIDs
   - STRONG: exact normalized canonical names (same type), authoritative MITRE STIX aliases, DigitalSide cross-representation matches
   - CANDIDATE: weak name similarity / partial token overlap (flagged only, NOT auto-merged)
   - NONE: single unmatched evidence entity
3. Strict Type Safety:
   - Entities of different types are NEVER merged (malware != tool, campaign != threat_actor, etc.)
4. Authoritative MITRE ATT&CK Resolver:
   - Resolves aliases (e.g. Sandworm -> Sandworm Team G0034) without substring matching
5. Quality Flag Preservation:
   - Inherits and propagates evidence quality flags (benign_infrastructure, etc.) without altering truth.
"""

from __future__ import annotations

import re
import uuid
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.models.candidate_entity_relation import CandidateEntityRelation
from backend.models.canonical_entity import (
    CANONICAL_ENTITY_NAMESPACE,
    CanonicalEntity,
    CorrelationType,
    EvidenceCorrelation,
    ResolutionStrength,
    SUPPORTED_ENTITY_TYPES,
    normalize_entity_type_name,
)
from backend.models.evidence import (
    DedupStrength,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    UnifiedEvidenceRecord,
)
from backend.models.normalized_entity import NormalizedEntity
from backend.services.normalization_service import NormalizationService

NON_TLD_FILE_EXTENSIONS = {
    "exe", "dll", "bin", "msi", "apk", "bat", "cmd", "sh", "ps1", "vbs",
    "jar", "so", "dylib", "sys", "iso", "img", "elf", "py", "c", "cpp",
    "h", "json", "xml", "txt", "log", "cfg", "ini", "conf", "yaml", "yml",
    "csv", "pdf", "docx", "xlsx"
}
KNOWN_FILE_EXTENSIONS = NON_TLD_FILE_EXTENSIONS

K8S_API_GROUPS = {
    "authorization.k8s.io",
    "rbac.authorization.k8s.io",
    "admissionregistration.k8s.io",
    "authentication.k8s.io",
    "certificates.k8s.io",
    "coordination.k8s.io",
    "networking.k8s.io",
    "policy.k8s.io",
    "scheduling.k8s.io",
    "storage.k8s.io",
    "node.k8s.io",
    "apps.k8s.io",
    "batch.k8s.io",
    "events.k8s.io",
    "autoscaling.k8s.io",
    "flowcontrol.apiserver.k8s.io",
    "discovery.k8s.io",
    "internal.apiserver.k8s.io",
    "resource.k8s.io",
    "snapshot.storage.k8s.io",
    "metrics.k8s.io",
    "custom.metrics.k8s.io",
    "external.metrics.k8s.io",
    "apiextensions.k8s.io",
}


class EntityResolutionService:
    """Performs deterministic and strong entity resolution across multi-source CTI evidence."""

    def __init__(self, normalization_service: Optional[NormalizationService] = None):
        self.norm = normalization_service or NormalizationService()
        self.unsupported_ontology_cases: Counter = Counter()
        self._mitre_by_external_id: Dict[str, Dict[str, Any]] = {}
        self._mitre_by_stix_id: Dict[str, Dict[str, Any]] = {}
        self._mitre_by_name: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._mitre_by_alias: Dict[Tuple[str, str], Dict[str, Any]] = {}

    # =========================================================================
    # BACKWARD COMPATIBILITY METHODS
    # =========================================================================

    def create_entity(
        self,
        entity_type: str,
        raw_value: str,
        display_value: Optional[str] = None,
        source: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> NormalizedEntity:
        clean_type = entity_type.strip().lower()
        disp_val = display_value.strip() if display_value else raw_value.strip()
        aliases = [disp_val] if disp_val != raw_value.strip() else [raw_value.strip()]
        meta = metadata.copy() if metadata else {}
        meta["original_value"] = raw_value

        if source:
            meta["sources"] = [source]

        if clean_type in {"cve", "vulnerability"}:
            can_val = self.norm.normalize_cve(raw_value)
            can_id = f"vulnerability:{can_val}"
            clean_type = "vulnerability"
            disp_val = can_val
        elif clean_type in {"attack_technique", "technique"}:
            can_val = self.norm.normalize_attack_technique(raw_value)
            can_id = f"technique:{can_val}"
            clean_type = "attack_technique"
        elif clean_type == "domain":
            can_val = self.norm.normalize_domain(raw_value)
            can_id = f"domain:{can_val}"
        elif clean_type == "url":
            can_val = self.norm.normalize_url(raw_value)
            can_id = f"url:{can_val}"
        elif clean_type in {"ipv4", "ip"}:
            can_val = self.norm.normalize_ipv4(raw_value)
            can_id = f"ipv4:{can_val}"
            clean_type = "ipv4"
        elif clean_type in {"hash", "md5", "sha1", "sha256"}:
            can_val = self.norm.normalize_hash(raw_value)
            hash_algo = self.norm.identify_hash_type(can_val)
            clean_type = hash_algo
            can_id = f"hash:{can_val}"
        else:
            can_val = self.norm.normalize_entity_text(raw_value)
            slug = re.sub(r"[^\w]+", "_", can_val).strip("_")
            can_id = f"{clean_type}:{slug}"

        if can_val not in [a.lower() for a in aliases]:
            aliases.append(can_val)

        return NormalizedEntity(
            canonical_id=can_id,
            entity_type=clean_type,
            canonical_value=can_val,
            display_value=disp_val,
            source=source,
            aliases=aliases,
            metadata=meta,
        )

    def resolve_entity(self, entity: NormalizedEntity) -> NormalizedEntity:
        return self.create_entity(
            entity_type=entity.entity_type,
            raw_value=entity.canonical_value,
            display_value=entity.display_value,
            source=entity.source,
            metadata=entity.metadata,
        )

    def merge_aliases(self, target_aliases: List[str], new_aliases: List[str]) -> List[str]:
        seen_lower = set()
        merged: List[str] = []
        for alias in target_aliases + new_aliases:
            if not alias or not alias.strip():
                continue
            clean = alias.strip()
            lower = clean.lower()
            if lower not in seen_lower:
                seen_lower.add(lower)
                merged.append(clean)
        return merged

    def merge_metadata(self, target_meta: Dict[str, Any], new_meta: Dict[str, Any]) -> Dict[str, Any]:
        merged = target_meta.copy()
        for key, new_val in new_meta.items():
            if key not in merged:
                merged[key] = new_val
            else:
                curr_val = merged[key]
                if isinstance(curr_val, list) and isinstance(new_val, list):
                    merged[key] = list(dict.fromkeys(curr_val + new_val))
                elif isinstance(curr_val, dict) and isinstance(new_val, dict):
                    merged[key] = self.merge_metadata(curr_val, new_val)
                elif curr_val is None:
                    merged[key] = new_val
        return merged

    def deduplicate_entities(self, entities: List[NormalizedEntity]) -> List[NormalizedEntity]:
        grouped: Dict[Tuple[str, str], NormalizedEntity] = {}
        for ent in entities:
            key = (ent.entity_type.lower(), ent.canonical_id)
            if key not in grouped:
                grouped[key] = ent.model_copy(deep=True)
                if "sources" not in grouped[key].metadata:
                    grouped[key].metadata["sources"] = [ent.source] if ent.source else []
                elif ent.source and ent.source not in grouped[key].metadata["sources"]:
                    grouped[key].metadata["sources"].append(ent.source)
            else:
                existing = grouped[key]
                existing.aliases = self.merge_aliases(existing.aliases, ent.aliases)
                existing_sources = existing.metadata.setdefault("sources", [])
                if existing.source and existing.source not in existing_sources:
                    existing_sources.append(existing.source)
                if ent.source and ent.source not in existing_sources:
                    existing_sources.append(ent.source)
                if existing_sources:
                    existing.source = ", ".join(sorted(set(existing_sources)))
                existing.metadata = self.merge_metadata(existing.metadata, ent.metadata)
                if len(ent.display_value) > len(existing.display_value) or (
                    ent.display_value != ent.display_value.lower() and existing.display_value == existing.display_value.lower()
                ):
                    existing.display_value = ent.display_value
        return list(grouped.values())

    # =========================================================================
    # MULTI-SOURCE RESOLUTION PIPELINE (V1.1 HARDENED)
    # =========================================================================

    def index_mitre_reference_knowledge(self, mitre_records: List[UnifiedEvidenceRecord]) -> None:
        """Build authoritative index of MITRE ATT&CK reference entities and aliases."""
        self._mitre_by_external_id.clear()
        self._mitre_by_stix_id.clear()
        self._mitre_by_name.clear()
        self._mitre_by_alias.clear()

        for rec in mitre_records:
            if rec.source != EvidenceSource.MITRE_ATTACK:
                continue

            ctx = rec.mitre_context
            stix_id = ctx.stix_id if ctx else rec.metadata.get("stix_id")
            ext_id = ctx.external_id if ctx else rec.metadata.get("external_id")

            ent_type = None
            if rec.entity_refs:
                ent_type = normalize_entity_type_name(rec.entity_refs[0].entity_type)
            elif rec.evidence_type == EvidenceType.ATTACK_MAPPING:
                ent_type = "attack_tactic" if str(rec.normalized_value).startswith("TA") else "attack_technique"

            if not ent_type or ent_type not in SUPPORTED_ENTITY_TYPES:
                continue

            disp_name = rec.raw_value if isinstance(rec.raw_value, str) else str(rec.normalized_value)
            canon_val = str(rec.normalized_value)
            aliases = []
            if rec.entity_refs:
                disp_name = rec.entity_refs[0].display_value or disp_name
                canon_val = str(rec.entity_refs[0].canonical_value)
                aliases = rec.entity_refs[0].aliases or []

            mitre_entry = {
                "stix_id": stix_id,
                "external_id": ext_id,
                "entity_type": ent_type,
                "display_name": disp_name,
                "canonical_value": canon_val,
                "aliases": aliases,
                "evidence_id": rec.evidence_id,
                "matrix": ctx.matrix if ctx else "enterprise",
            }

            if ext_id:
                self._mitre_by_external_id[ext_id.upper()] = mitre_entry
            if stix_id:
                self._mitre_by_stix_id[stix_id] = mitre_entry

            norm_name = disp_name.strip().lower()
            self._mitre_by_name[(ent_type, norm_name)] = mitre_entry
            norm_canon = canon_val.strip().lower()
            self._mitre_by_name[(ent_type, norm_canon)] = mitre_entry

            for alias in aliases:
                norm_alias = alias.strip().lower()
                if norm_alias:
                    self._mitre_by_alias[(ent_type, norm_alias)] = mitre_entry

    def extract_entity_candidate(self, rec: UnifiedEvidenceRecord) -> Optional[Dict[str, Any]]:
        """Extract a single standardized entity candidate from an evidence record."""
        # 1. From entity_refs
        if rec.entity_refs:
            ref = rec.entity_refs[0]
            ent_type = normalize_entity_type_name(ref.entity_type)
            if ent_type not in SUPPORTED_ENTITY_TYPES:
                self.unsupported_ontology_cases[ref.entity_type] += 1
                return None
            norm_val = str(ref.canonical_value).strip()
            norm_val = self._normalize_value_by_type(ent_type, norm_val)

            # Check if external_id is present in ref or context
            ext_id = rec.mitre_context.external_id if rec.mitre_context else rec.metadata.get("external_id")
            if not ext_id:
                cid = str(ref.canonical_id).strip()
                cid_clean = cid.split(":")[-1] if ":" in cid else cid
                if re.match(r"^(?:T\d{4}(?:\.\d{3})?|TA\d{4}|G\d{4}|S\d{4}|C\d{4})$", cid_clean, re.IGNORECASE):
                    ext_id = cid_clean.upper()
                elif re.match(r"^(?:T\d{4}(?:\.\d{3})?|TA\d{4}|G\d{4}|S\d{4}|C\d{4})$", norm_val, re.IGNORECASE):
                    ext_id = norm_val.upper()

            return {
                "evidence_id": rec.evidence_id,
                "source": rec.source.value,
                "entity_type": ent_type,
                "raw_value": rec.raw_value,
                "normalized_value": norm_val,
                "display_name": ref.display_value or str(rec.raw_value),
                "aliases": list(ref.aliases) if ref.aliases else [str(rec.raw_value)],
                "quality_flags": list(rec.quality_flags),
                "stix_id": rec.mitre_context.stix_id if rec.mitre_context else rec.metadata.get("stix_id"),
                "external_id": ext_id,
                "source_record_id": rec.provenance.source_record_id,
                "dedup_group_id": rec.provenance.dedup_group_id,
                "representation_type": rec.provenance.representation_type,
                "extracted_at": rec.provenance.extracted_at.isoformat() if rec.provenance.extracted_at else None,
            }

        # 2. From attack_mapping
        if rec.evidence_type == EvidenceType.ATTACK_MAPPING:
            raw_s = str(rec.raw_value).strip()
            norm_s = str(rec.normalized_value).strip().upper()
            ent_type = "attack_tactic" if norm_s.startswith("TA") else "attack_technique"
            return {
                "evidence_id": rec.evidence_id,
                "source": rec.source.value,
                "entity_type": ent_type,
                "raw_value": rec.raw_value,
                "normalized_value": norm_s,
                "display_name": norm_s,
                "aliases": [raw_s, norm_s],
                "quality_flags": list(rec.quality_flags),
                "stix_id": rec.mitre_context.stix_id if rec.mitre_context else rec.metadata.get("stix_id"),
                "external_id": norm_s,
                "source_record_id": rec.provenance.source_record_id,
                "dedup_group_id": rec.provenance.dedup_group_id,
                "representation_type": rec.provenance.representation_type,
                "extracted_at": rec.provenance.extracted_at.isoformat() if rec.provenance.extracted_at else None,
            }

        # 3. From indicator
        if rec.evidence_type == EvidenceType.INDICATOR:
            val = str(rec.normalized_value or rec.raw_value).strip()
            ent_type = self._infer_indicator_entity_type(val, rec)
            if ent_type and ent_type in SUPPORTED_ENTITY_TYPES:
                norm_val = self._normalize_value_by_type(ent_type, val)
                return {
                    "evidence_id": rec.evidence_id,
                    "source": rec.source.value,
                    "entity_type": ent_type,
                    "raw_value": rec.raw_value,
                    "normalized_value": norm_val,
                    "display_name": norm_val,
                    "aliases": [str(rec.raw_value)],
                    "quality_flags": list(rec.quality_flags),
                    "stix_id": None,
                    "external_id": norm_val if ent_type == "cve" else None,
                    "source_record_id": rec.provenance.source_record_id,
                    "dedup_group_id": rec.provenance.dedup_group_id,
                    "representation_type": rec.provenance.representation_type,
                    "extracted_at": rec.provenance.extracted_at.isoformat() if rec.provenance.extracted_at else None,
                }

        # 4. From entity
        if rec.evidence_type == EvidenceType.ENTITY:
            val = str(rec.normalized_value or rec.raw_value).strip()
            raw_ent_type = rec.metadata.get("entity_type") or "threat_actor"
            ent_type = normalize_entity_type_name(raw_ent_type)
            if ent_type not in SUPPORTED_ENTITY_TYPES:
                self.unsupported_ontology_cases[raw_ent_type] += 1
                return None
            norm_val = self._normalize_value_by_type(ent_type, val)
            return {
                "evidence_id": rec.evidence_id,
                "source": rec.source.value,
                "entity_type": ent_type,
                "raw_value": rec.raw_value,
                "normalized_value": norm_val,
                "display_name": str(rec.raw_value),
                "aliases": [str(rec.raw_value)],
                "quality_flags": list(rec.quality_flags),
                "stix_id": rec.metadata.get("stix_id"),
                "external_id": rec.metadata.get("external_id"),
                "source_record_id": rec.provenance.source_record_id,
                "dedup_group_id": rec.provenance.dedup_group_id,
                "representation_type": rec.provenance.representation_type,
                "extracted_at": rec.provenance.extracted_at.isoformat() if rec.provenance.extracted_at else None,
            }

        return None

    def _infer_indicator_entity_type(self, val: str, rec: UnifiedEvidenceRecord) -> Optional[str]:
        # Contextual / metadata check first
        raw_ioc_type = (rec.metadata.get("indicator_type") or rec.metadata.get("ioc_type") or "").lower()
        if raw_ioc_type in ("filename", "attachment", "file"):
            return None

        meta_type = rec.metadata.get("indicator_type") or rec.metadata.get("ioc_type")
        if meta_type:
            norm_mt = normalize_entity_type_name(meta_type)
            if norm_mt in SUPPORTED_ENTITY_TYPES:
                # If metadata claims domain, verify it is not structurally a filename
                if norm_mt == "domain":
                    if NormalizationService.is_structural_filename(val):
                        return None
                return norm_mt
            else:
                self.unsupported_ontology_cases[meta_type] += 1
                return None

        v = val.strip()

        # Reject ISO timestamps / dates
        if re.match(r"^\d{4}-\d{2}-\d{2}", v):
            return None

        # Standard indicators
        if re.match(r"^CVE-\d{4}-\d{4,7}$", v, re.IGNORECASE):
            return "cve"
        if v.startswith("http://") or v.startswith("https://"):
            return "url"
        parts = v.split(".")
        if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return "ipv4"
        if len(v) == 64 and all(c in "0123456789abcdefABCDEF" for c in v):
            return "sha256"
        if len(v) == 40 and all(c in "0123456789abcdefABCDEF" for c in v):
            return "sha1"
        if len(v) == 32 and all(c in "0123456789abcdefABCDEF" for c in v):
            return "md5"

        # Reject structural filenames (underscores, path separators, non-TLD file extensions)
        if NormalizationService.is_structural_filename(v):
            return None

        # Validate FQDN structure
        if re.match(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$", v):
            cand_lower = v.lower()
            if cand_lower.endswith(".k8s.io") or cand_lower.endswith(".kubernetes.io"):
                if cand_lower in K8S_API_GROUPS or any(cand_lower.endswith("." + g) for g in K8S_API_GROUPS):
                    return None
            return "domain"

        return None

    def _normalize_value_by_type(self, entity_type: str, val: str) -> str:
        v = str(val).strip()
        if entity_type == "ipv4":
            return self.norm.normalize_ipv4(v)
        if entity_type == "domain":
            return self.norm.normalize_domain(v)
        if entity_type == "url":
            return self.norm.normalize_url(v)
        if entity_type in ("md5", "sha1", "sha256"):
            return self.norm.normalize_hash(v).lower()
        if entity_type == "cve":
            return self.norm.normalize_cve(v)
        if entity_type in ("attack_technique", "attack_tactic", "campaign"):
            if re.match(r"^(?:T\d{4}(?:\.\d{3})?|TA\d{4}|C\d{4})$", v, re.IGNORECASE):
                return v.upper()
            return v.lower()
        return v.lower()

    def resolve_evidence_catalog(
        self, records: List[UnifiedEvidenceRecord]
    ) -> Tuple[List[CanonicalEntity], List[EvidenceCorrelation], Dict[str, Any], List[CandidateEntityRelation]]:
        self.index_mitre_reference_knowledge(records)

        candidates: List[Dict[str, Any]] = []
        for rec in records:
            cand = self.extract_entity_candidate(rec)
            if cand:
                candidates.append(cand)

        by_type: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for c in candidates:
            by_type[c["entity_type"]].append(c)

        canonical_entities: List[CanonicalEntity] = []
        correlations: List[EvidenceCorrelation] = []
        candidate_relations: List[CandidateEntityRelation] = []

        metrics = {
            "total_evidence_entity_refs": len(candidates),
            "total_canonical_entities": 0,
            "deterministic_merges": 0,
            "strong_merges": 0,
            "candidate_only_matches": 0,
            "correlated_canonical_entity_count": 0,
            "unresolved_entities": 0,
            "by_source": defaultdict(Counter),
            "by_entity_type": defaultdict(Counter),
            "cross_source_overlap": {
                "cti_mitre": 0,
                "cti_digitalside": 0,
                "mitre_digitalside": 0,
                "cti_mitre_digitalside": 0,
            },
            "digital_side_accounting": {
                "csv_misp_deterministic_duplicates": 0,
                "misp_stix2_strong_linkages": 0,
                "csv_stix2_strong_linkages": 0,
            },
            "unsupported_ontology_cases": dict(self.unsupported_ontology_cases),
        }

        for ent_type, type_candidates in by_type.items():
            resolved_for_type, corr_for_type, cand_rels_type = self._resolve_single_type(
                ent_type, type_candidates, metrics
            )
            canonical_entities.extend(resolved_for_type)
            correlations.extend(corr_for_type)
            candidate_relations.extend(cand_rels_type)

        metrics["total_canonical_entities"] = len(canonical_entities)
        metrics["merge_operation_count"] = metrics["deterministic_merges"] + metrics["strong_merges"]
        metrics["deterministic_merge_operations"] = metrics["deterministic_merges"]
        metrics["strong_merge_operations"] = metrics["strong_merges"]
        metrics["correlated_canonical_entity_count"] = len(correlations)
        metrics["resulting_canonical_cluster_count"] = len(correlations)
        metrics["representation_duplicate_pair_count"] = metrics["digital_side_accounting"]["csv_misp_deterministic_duplicates"]
        metrics["representation_duplicate_cluster_count"] = len([
            ce for ce in canonical_entities
            if "digitalside_csv_misp_shared_uuid" in ce.resolution_basis
        ])

        for ce in canonical_entities:
            srcs = set(ce.source_names)
            has_cti = any("cti" in s for s in srcs)
            has_mitre = any("mitre" in s for s in srcs)
            has_ds = any("digitalside" in s for s in srcs)

            if has_cti and has_mitre and has_ds:
                metrics["cross_source_overlap"]["cti_mitre_digitalside"] += 1
            if has_cti and has_mitre:
                metrics["cross_source_overlap"]["cti_mitre"] += 1
            if has_cti and has_ds:
                metrics["cross_source_overlap"]["cti_digitalside"] += 1
            if has_mitre and has_ds:
                metrics["cross_source_overlap"]["mitre_digitalside"] += 1

        return canonical_entities, correlations, metrics, candidate_relations

    def _resolve_single_type(
        self,
        ent_type: str,
        candidates: List[Dict[str, Any]],
        metrics: Dict[str, Any],
    ) -> Tuple[List[CanonicalEntity], List[EvidenceCorrelation], List[CandidateEntityRelation]]:
        parent = list(range(len(candidates)))
        cluster_bases: Dict[int, List[str]] = defaultdict(list)
        cluster_strengths: Dict[int, ResolutionStrength] = defaultdict(lambda: ResolutionStrength.NONE)

        def find(i: int) -> int:
            if parent[i] == i:
                return i
            parent[i] = find(parent[i])
            return parent[i]

        def union(i: int, j: int, strength: ResolutionStrength, basis: str) -> None:
            root_i = find(i)
            root_j = find(j)
            if root_i != root_j:
                parent[root_i] = root_j
                cluster_bases[root_j].extend(cluster_bases[root_i])
                cluster_bases[root_j].append(basis)
                curr_s = cluster_strengths[root_j]
                if strength == ResolutionStrength.DETERMINISTIC or curr_s == ResolutionStrength.DETERMINISTIC:
                    cluster_strengths[root_j] = ResolutionStrength.DETERMINISTIC
                elif strength == ResolutionStrength.STRONG or curr_s == ResolutionStrength.STRONG:
                    cluster_strengths[root_j] = ResolutionStrength.STRONG
                else:
                    cluster_strengths[root_j] = strength
            else:
                cluster_bases[root_j].append(basis)
                curr_s = cluster_strengths[root_j]
                if strength == ResolutionStrength.DETERMINISTIC:
                    cluster_strengths[root_j] = ResolutionStrength.DETERMINISTIC
                elif strength == ResolutionStrength.STRONG and curr_s != ResolutionStrength.DETERMINISTIC:
                    cluster_strengths[root_j] = ResolutionStrength.STRONG

        by_exact_norm: Dict[str, List[int]] = defaultdict(list)
        by_ds_uuid: Dict[Tuple[str, str], List[int]] = defaultdict(list)
        by_stix_id: Dict[str, List[int]] = defaultdict(list)
        by_ext_id: Dict[str, List[int]] = defaultdict(list)
        by_mitre_canonical_link: Dict[str, List[int]] = defaultdict(list)

        for idx, c in enumerate(candidates):
            norm_v = c["normalized_value"].lower()
            by_exact_norm[norm_v].append(idx)

            # DigitalSide intra-feed representation UUID indexing (CSV <-> MISP)
            if c.get("source") == "digitalside" and c.get("source_record_id"):
                ds_key = (c["source_record_id"], norm_v)
                by_ds_uuid[ds_key].append(idx)
            if c.get("stix_id"):
                by_stix_id[c["stix_id"]].append(idx)
            if c.get("external_id"):
                by_ext_id[c["external_id"].upper()].append(idx)

            # Check MITRE authoritative alias / name match
            if ent_type in ("threat_actor", "malware", "tool", "campaign"):
                names_to_try = [c["normalized_value"].lower(), str(c["raw_value"]).strip().lower()]
                for n in names_to_try:
                    mitre_hit = self._mitre_by_name.get((ent_type, n)) or self._mitre_by_alias.get((ent_type, n))
                    if mitre_hit:
                        mitre_canon = mitre_hit["canonical_value"].lower()
                        by_mitre_canonical_link[mitre_canon].append(idx)
                        break

        # 1. DETERMINISTIC MATCHING
        for (u_val, _), indices in by_ds_uuid.items():
            if len(indices) > 1:
                first = indices[0]
                for other in indices[1:]:
                    union(first, other, ResolutionStrength.DETERMINISTIC, "digitalside_csv_misp_shared_uuid")
                    metrics["digital_side_accounting"]["csv_misp_deterministic_duplicates"] += 1

        for ext_id_val, indices in by_ext_id.items():
            if len(indices) > 1:
                first = indices[0]
                for other in indices[1:]:
                    union(first, other, ResolutionStrength.DETERMINISTIC, "exact_attack_external_id")

        if ent_type in ("attack_technique", "attack_tactic"):
            for norm_val, indices in by_exact_norm.items():
                if len(indices) > 1:
                    first = indices[0]
                    for other in indices[1:]:
                        union(first, other, ResolutionStrength.DETERMINISTIC, "exact_attack_id")

        if ent_type in ("md5", "sha1", "sha256", "ipv4", "cve"):
            for norm_val, indices in by_exact_norm.items():
                if len(indices) > 1:
                    first = indices[0]
                    basis_name = f"exact_{ent_type}"
                    for other in indices[1:]:
                        union(first, other, ResolutionStrength.DETERMINISTIC, basis_name)

        # 2. STRONG MATCHING
        if ent_type in ("threat_actor", "malware", "tool", "campaign"):
            for mitre_canon_name, indices in by_mitre_canonical_link.items():
                if len(indices) > 1:
                    first = indices[0]
                    for other in indices[1:]:
                        union(first, other, ResolutionStrength.STRONG, "authoritative_mitre_alias")

            for norm_val, indices in by_exact_norm.items():
                if len(indices) > 1:
                    first = indices[0]
                    for other in indices[1:]:
                        union(first, other, ResolutionStrength.STRONG, "exact_normalized_canonical_name")

        if ent_type in ("domain", "url"):
            for norm_val, indices in by_exact_norm.items():
                if len(indices) > 1:
                    first = indices[0]
                    for other in indices[1:]:
                        union(first, other, ResolutionStrength.STRONG, "exact_normalized_indicator")

        if ent_type in ("md5", "sha1", "sha256", "ipv4", "domain", "url"):
            for norm_val, indices in by_exact_norm.items():
                ds_reps = {candidates[i].get("representation_type") for i in indices if candidates[i].get("source") == "digitalside"}
                if "misp" in ds_reps and "stix2" in ds_reps:
                    metrics["digital_side_accounting"]["misp_stix2_strong_linkages"] += 1
                if "csv" in ds_reps and "stix2" in ds_reps:
                    metrics["digital_side_accounting"]["csv_stix2_strong_linkages"] += 1

        # 3. BUILD CANONICAL ENTITIES FROM CLUSTERS
        clusters: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
        for idx, c in enumerate(candidates):
            root = find(idx)
            clusters[root].append(c)

        canonical_entities: List[CanonicalEntity] = []
        correlations: List[EvidenceCorrelation] = []

        for root, cluster_items in clusters.items():
            strength = cluster_strengths[root]
            bases = list(dict.fromkeys(cluster_bases[root]))

            if len(cluster_items) == 1 and strength == ResolutionStrength.NONE:
                strength = ResolutionStrength.NONE
                bases = ["single_source_unmatched"]
                metrics["unresolved_entities"] += 1
            elif strength == ResolutionStrength.DETERMINISTIC:
                metrics["deterministic_merges"] += (len(cluster_items) - 1)
            elif strength == ResolutionStrength.STRONG:
                metrics["strong_merges"] += (len(cluster_items) - 1)

            src_names = sorted(list({c["source"] for c in cluster_items}))
            ev_ids = [c["evidence_id"] for c in cluster_items]
            all_aliases = []
            for c in cluster_items:
                all_aliases.extend(c["aliases"])
            all_aliases = self.merge_aliases([], all_aliases)

            q_flags = sorted(list({flag for c in cluster_items for flag in c.get("quality_flags", [])}))

            best_display = cluster_items[0]["display_name"]
            best_canon_val = cluster_items[0]["normalized_value"]
            auth_refs = []

            for c in cluster_items:
                if c.get("external_id"):
                    auth_refs.append({"type": "mitre_external_id", "value": c["external_id"]})
                if c.get("stix_id"):
                    auth_refs.append({"type": "stix_id", "value": c["stix_id"]})
                n = c["normalized_value"].lower()
                m_hit = self._mitre_by_name.get((ent_type, n)) or self._mitre_by_alias.get((ent_type, n))
                if m_hit:
                    best_display = m_hit["display_name"]
                    best_canon_val = m_hit["canonical_value"]
                    auth_refs.append({"type": "mitre_canonical", "stix_id": m_hit["stix_id"], "external_id": m_hit["external_id"]})
                    break

            canon_id = self._generate_canonical_id(ent_type, best_canon_val, auth_refs)
            timestamps = [c["extracted_at"] for c in cluster_items if c.get("extracted_at")]
            first_seen = min(timestamps) if timestamps else None
            last_seen = max(timestamps) if timestamps else None

            ce = CanonicalEntity(
                canonical_entity_id=canon_id,
                entity_type=ent_type,
                canonical_value=best_canon_val,
                display_name=best_display,
                aliases=all_aliases,
                source_evidence_ids=ev_ids,
                source_names=src_names,
                resolution_strength=strength,
                resolution_basis=bases,
                authoritative_refs=auth_refs,
                first_seen=first_seen,
                last_seen=last_seen,
                quality_flags=q_flags,
            )
            canonical_entities.append(ce)

            if len(ev_ids) >= 2 or len(src_names) >= 2:
                corr_type = self._determine_correlation_type(ent_type)
                corr_id = str(uuid.uuid5(CANONICAL_ENTITY_NAMESPACE, f"corr|{canon_id}|{','.join(sorted(ev_ids))}"))
                rationale = f"Resolved via {', '.join(bases)} across {len(src_names)} source(s) ({', '.join(src_names)})"

                corr = EvidenceCorrelation(
                    correlation_id=corr_id,
                    canonical_entity_id=canon_id,
                    evidence_ids=ev_ids,
                    sources=src_names,
                    correlation_type=corr_type,
                    strength=strength,
                    rationale=rationale,
                    source_count=len(src_names),
                )
                correlations.append(corr)

            for src in src_names:
                metrics["by_source"][src]["canonical_entities"] += 1
            metrics["by_entity_type"][ent_type]["canonical_entities"] += 1

        # 4. CANDIDATE DETECTION (Flag Only, DO NOT Auto-Merge, DO NOT Pollute EvidenceCorrelation)
        candidate_relations: List[CandidateEntityRelation] = []
        if ent_type in ("threat_actor", "malware", "tool", "campaign"):
            for i in range(len(canonical_entities)):
                ce_a = canonical_entities[i]
                for j in range(i + 1, len(canonical_entities)):
                    ce_b = canonical_entities[j]
                    cand_match, reason, basis_cat = self._check_candidate_similarity(ce_a, ce_b)
                    if cand_match:
                        metrics["candidate_only_matches"] += 1
                        cand_id = str(uuid.uuid5(CANONICAL_ENTITY_NAMESPACE, f"cand|{ce_a.canonical_entity_id}|{ce_b.canonical_entity_id}"))
                        cand_rel = CandidateEntityRelation(
                            relation_id=cand_id,
                            entity_a_id=ce_a.canonical_entity_id,
                            entity_b_id=ce_b.canonical_entity_id,
                            entity_type=ent_type,
                            basis=reason,
                            basis_category=basis_cat,
                            candidate_score=0.5,
                            source_sets={
                                "entity_a_sources": sorted(list(set(ce_a.source_names))),
                                "entity_b_sources": sorted(list(set(ce_b.source_names))),
                            },
                            auto_merged=False,
                            manual_review=None,
                        )
                        candidate_relations.append(cand_rel)

        return canonical_entities, correlations, candidate_relations

    def _generate_canonical_id(self, entity_type: str, canon_val: str, auth_refs: List[Dict[str, Any]]) -> str:
        ext_ids = [ref["value"] for ref in auth_refs if ref.get("type") == "mitre_external_id"]
        if ext_ids:
            return f"{entity_type}:{ext_ids[0]}"

        if entity_type in ("cve", "ipv4", "domain", "url", "md5", "sha1", "sha256", "attack_technique", "attack_tactic"):
            return f"{entity_type}:{canon_val}"

        slug = re.sub(r"[^\w]+", "_", canon_val.lower()).strip("_")
        return f"{entity_type}:{slug}"

    def _determine_correlation_type(self, entity_type: str) -> CorrelationType:
        mapping = {
            "attack_technique": CorrelationType.SAME_ATTACK_TECHNIQUE,
            "attack_tactic": CorrelationType.SAME_ATTACK_TECHNIQUE,
            "threat_actor": CorrelationType.SAME_THREAT_ACTOR,
            "malware": CorrelationType.SAME_MALWARE,
            "campaign": CorrelationType.SAME_CAMPAIGN,
            "cve": CorrelationType.SAME_CVE,
            "ipv4": CorrelationType.SAME_INDICATOR,
            "domain": CorrelationType.SAME_INDICATOR,
            "url": CorrelationType.SAME_INDICATOR,
            "md5": CorrelationType.SAME_INDICATOR,
            "sha1": CorrelationType.SAME_INDICATOR,
            "sha256": CorrelationType.SAME_INDICATOR,
        }
        return mapping.get(entity_type, CorrelationType.SAME_ENTITY)

    def _check_candidate_similarity(self, a: CanonicalEntity, b: CanonicalEntity) -> Tuple[bool, str, str]:
        name_a = a.display_name.lower().strip()
        name_b = b.display_name.lower().strip()

        if name_a == name_b:
            return False, "", ""

        # 1. Version or variant name overlap
        base_len = min(len(name_a), len(name_b))
        if base_len >= 5:
            longer = name_a if len(name_a) > len(name_b) else name_b
            shorter = name_b if len(name_a) > len(name_b) else name_a
            if longer.startswith(shorter):
                suffix = longer[len(shorter):].strip(" -_")
                if re.match(r"^(?:v?\d+(?:\.\d+)?|[a-z])$", suffix):
                    return True, f"Version or variant name overlap ('{a.display_name}' vs '{b.display_name}')", "version_variant_overlap"

        # 2. Shared wiper family context
        if "shred" in name_a and "shred" in name_b and name_a != name_b:
            return True, f"Shared family naming pattern ('{a.display_name}' vs '{b.display_name}')", "shred_family_pattern"

        # 3. Wiper context
        if "wiper" in name_a and "wiper" in name_b and name_a != name_b:
            return True, f"Shared wiper naming pattern ('{a.display_name}' vs '{b.display_name}')", "wiper_pattern"

        # 4. Significant token overlap in multi-word names
        stopwords = {
            "team", "group", "the", "actor", "malware", "trojan", "backdoor",
            "downloader", "loader", "stealer", "ransomware", "worm", "bot",
            "virus", "spyware", "rat", "agent", "tool", "utility", "script",
            "linux", "windows", "macos", "android", "osx", "unix", "sample",
            "dropper", "framework", "suite", "module", "service", "client",
        }
        tokens_a = {t for t in re.split(r"[\s\-_]+", name_a) if len(t) >= 4 and t not in stopwords}
        tokens_b = {t for t in re.split(r"[\s\-_]+", name_b) if len(t) >= 4 and t not in stopwords}
        shared_tokens = tokens_a & tokens_b
        if shared_tokens and (len(tokens_a) >= 2 or len(tokens_b) >= 2):
            return True, f"Partial multi-word token overlap ({sorted(shared_tokens)})", "multiword_token_overlap"

        return False, "", ""
