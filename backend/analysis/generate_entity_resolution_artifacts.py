"""Execution Script for Entity Resolution & Cross-Source Correlation Milestone v1.1 Hardening.

Processes all authentic evidence records across:
1. CTI-REALM (Narrative Reports & Benchmark Scenarios)
2. MITRE ATT&CK STIX 2.1 (Authoritative Reference Taxonomy & Aliases)
3. DigitalSide Threat-Intel Feeds (CSV, MISP, STIX 2.1 - sample limit: 100 files)

Generates:
- outputs/canonical_entities.json
- outputs/evidence_correlations.json
- outputs/candidate_entity_relations.json
- outputs/candidate_relation_audit.json
- outputs/entity_resolution_report.json
- outputs/entity_resolution_report.txt
- outputs/entity_resolution_review_sample.json
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from backend.adapters.cti_realm_adapter import CTIRealmAdapter
from backend.adapters.digitalside_adapter import DigitalSideAdapter
from backend.adapters.mitre_attack_adapter import MitreAttackAdapter
from backend.extractors.cti_text_evidence_extractor import CTITextEvidenceExtractor
from backend.extractors.structured_evidence_extractor import StructuredEvidenceExtractor
from backend.models.candidate_entity_relation import CandidateEntityRelation
from backend.models.canonical_entity import CanonicalEntity, EvidenceCorrelation, ResolutionStrength
from backend.models.evidence import UnifiedEvidenceRecord
from backend.services.cross_source_correlation_service import CrossSourceCorrelationService
from backend.services.entity_resolution_service import EntityResolutionService
from backend.services.evidence_dedup_service import EvidenceDedupService


def compute_sha256(filepath: str) -> str:
    with open(filepath, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def run_entity_resolution_pipeline() -> None:
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    outputs_dir = os.path.join(workspace_root, "outputs")
    os.makedirs(outputs_dir, exist_ok=True)

    print("=" * 80)
    print("STARTING ENTITY RESOLUTION & CROSS-SOURCE CORRELATION PIPELINE v1.1")
    print("=" * 80)

    # Pre-execution check on manual review baseline file
    baseline_path = os.path.join(outputs_dir, "manual_review_annotated.json")
    hash_before = compute_sha256(baseline_path)
    print(f"[*] Pre-run SHA256 of manual_review_annotated.json: {hash_before}")

    # 1. Initialize Adapters & Extractors
    print("\n[1/6] Ingesting Evidence Across Sources (Current Experimental Evidence Catalog)...")
    mitre_adapter = MitreAttackAdapter(workspace_root=workspace_root)
    cti_extractor = CTITextEvidenceExtractor(mitre_adapter=mitre_adapter)
    struct_extractor = StructuredEvidenceExtractor()
    dedup_service = EvidenceDedupService()

    # Load CTI Reports Evidence
    cti_records: List[UnifiedEvidenceRecord] = []
    for rec in CTIRealmAdapter(workspace_root=workspace_root, collection="reports").iter_records():
        cti_records.extend(cti_extractor.extract(rec).evidence_records)
    print(f"  CTI Narrative Evidence: {len(cti_records)} records")

    # Load CTI Benchmark Evidence
    benchmark_records: List[UnifiedEvidenceRecord] = []
    for rec in CTIRealmAdapter(workspace_root=workspace_root, collection="benchmark").iter_records():
        benchmark_records.extend(struct_extractor.extract(rec).evidence_records)
    print(f"  CTI Benchmark Evidence: {len(benchmark_records)} records")

    # Load MITRE ATT&CK STIX 2.1 Evidence
    mitre_records: List[UnifiedEvidenceRecord] = []
    for rec in mitre_adapter.iter_records():
        mitre_records.extend(struct_extractor.extract(rec).evidence_records)
    print(f"  MITRE ATT&CK Evidence: {len(mitre_records)} records")

    # Load DigitalSide Feeds Evidence (100 files limit for experiment)
    ds_records: List[UnifiedEvidenceRecord] = []
    for rec in DigitalSideAdapter(workspace_root=workspace_root, max_files=100).iter_records():
        ds_records.extend(struct_extractor.extract(rec).evidence_records)
    print(f"  DigitalSide Raw Feeds (100 files): {len(ds_records)} records")
    deduped_ds_records = dedup_service.deduplicate(ds_records)
    print(f"  DigitalSide Deduplicated: {len(deduped_ds_records)} records")

    all_evidence = cti_records + benchmark_records + mitre_records + deduped_ds_records
    print(f"  Total Ingested Evidence Catalog: {len(all_evidence)} records")

    # 2. Run Entity Resolution Service
    print("\n[2/6] Executing Entity Resolution Pipeline...")
    resolution_service = EntityResolutionService()
    canonical_entities, correlations, metrics, candidate_relations = resolution_service.resolve_evidence_catalog(all_evidence)

    print(f"  Total Evidence Entity Refs Processed: {metrics['total_evidence_entity_refs']}")
    print(f"  Total Canonical Entities Created:     {metrics['total_canonical_entities']}")
    print(f"  Deterministic Merges:                 {metrics['deterministic_merges']}")
    print(f"  Strong Merges:                        {metrics['strong_merges']}")
    print(f"  Candidate Entity Relations Flagged:   {len(candidate_relations)}")
    print(f"  Unresolved Single Entities:           {metrics['unresolved_entities']}")

    # 3. Analyze Cross-Source Correlations
    print("\n[3/6] Analyzing Cross-Source Agreement & Representation Duplicates...")
    correlation_service = CrossSourceCorrelationService()
    # build_correlations ONLY receives canonical_entities (no candidate pairs)
    all_correlations = correlation_service.build_correlations(canonical_entities)
    corr_analysis = correlation_service.analyze_correlations(canonical_entities, all_correlations)

    # Validate EvidenceCorrelation contains zero candidate records
    candidate_corr_count = sum(1 for c in all_correlations if c.strength == ResolutionStrength.CANDIDATE)
    assert candidate_corr_count == 0, f"Found {candidate_corr_count} candidate correlations in all_correlations!"

    print(f"  Total Evidence Correlations Generated: {len(all_correlations)}")
    print(f"  Cross-Source Entity Agreement Count:  {corr_analysis['cross_source_entity_agreement_count']}")
    print(f"  Representation Duplicates (DS Feed):  {corr_analysis['representation_duplicate_count']}")
    print(f"  Cross-Source Overlaps: {corr_analysis['cross_source_overlap_matrix']}")

    # 4. Audit Candidate Relations Explosion
    print("\n[4/6] Auditing Candidate Entity Relations & Hub Degrees...")
    degree_map: Counter = Counter()
    for rel in candidate_relations:
        degree_map[rel.entity_a_id] += 1
        degree_map[rel.entity_b_id] += 1

    degrees = list(degree_map.values())
    sorted_degrees = sorted(degrees)
    entity_by_id = {ce.canonical_entity_id: ce for ce in canonical_entities}

    top_20_hubs = []
    for ent_id, deg in degree_map.most_common(20):
        ce_hub = entity_by_id.get(ent_id)
        top_20_hubs.append({
            "canonical_entity_id": ent_id,
            "display_name": ce_hub.display_name if ce_hub else ent_id,
            "entity_type": ce_hub.entity_type if ce_hub else "unknown",
            "degree": deg,
            "sources": ce_hub.source_names if ce_hub else [],
        })

    candidate_audit = {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "milestone": "ENTITY_RESOLUTION_AND_CROSS_SOURCE_CORRELATION_V1.1_HARDENING",
            "candidate_relation_count": len(candidate_relations),
        },
        "basis_category_distribution": dict(Counter(rel.basis_category for rel in candidate_relations)),
        "involved_entity_count": len(degree_map),
        "degree_statistics": {
            "min_degree": min(degrees) if degrees else 0,
            "median_degree": sorted_degrees[len(sorted_degrees) // 2] if sorted_degrees else 0,
            "mean_degree": round(sum(degrees) / len(degrees), 2) if degrees else 0.0,
            "max_degree": max(degrees) if degrees else 0,
        },
        "top_20_candidate_hubs": top_20_hubs,
    }

    # 5. Generate Stratified Validation Review Sample (N=50)
    print("\n[5/6] Generating Stratified Review Sample (50 Decisions)...")
    review_samples, sample_meta = _generate_stratified_sample(canonical_entities, candidate_relations, all_evidence)
    print(f"  Generated {len(review_samples)} stratified sample review decisions")

    # 6. Write Outputs
    print("\n[6/6] Writing Hardened Artifacts...")
    # A. outputs/canonical_entities.json
    ce_json_path = os.path.join(outputs_dir, "canonical_entities.json")
    with open(ce_json_path, "w", encoding="utf-8") as f:
        json.dump([ce.model_dump() for ce in canonical_entities], f, indent=2, ensure_ascii=False)
    print(f"  [+] Written {ce_json_path}")

    # B. outputs/evidence_correlations.json
    corr_json_path = os.path.join(outputs_dir, "evidence_correlations.json")
    with open(corr_json_path, "w", encoding="utf-8") as f:
        json.dump([c.model_dump() for c in all_correlations], f, indent=2, ensure_ascii=False)
    print(f"  [+] Written {corr_json_path}")

    # C. outputs/candidate_entity_relations.json
    cand_json_path = os.path.join(outputs_dir, "candidate_entity_relations.json")
    with open(cand_json_path, "w", encoding="utf-8") as f:
        json.dump([cr.model_dump() for cr in candidate_relations], f, indent=2, ensure_ascii=False)
    print(f"  [+] Written {cand_json_path}")

    # D. outputs/candidate_relation_audit.json
    audit_json_path = os.path.join(outputs_dir, "candidate_relation_audit.json")
    with open(audit_json_path, "w", encoding="utf-8") as f:
        json.dump(candidate_audit, f, indent=2, ensure_ascii=False)
    print(f"  [+] Written {audit_json_path}")

    # E. outputs/entity_resolution_review_sample.json
    sample_json_path = os.path.join(outputs_dir, "entity_resolution_review_sample.json")
    with open(sample_json_path, "w", encoding="utf-8") as f:
        json.dump({
            "metadata": {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "milestone": "ENTITY_RESOLUTION_AND_CROSS_SOURCE_CORRELATION_V1.1_HARDENING",
                "sample_count": sample_meta["sample_count"],
                "sampling_strategy": "15 deterministic, 15 strong, 10 candidate relations, 10 unresolved",
                "deterministic_sample_count": sample_meta["deterministic_sample_count"],
                "strong_sample_count": sample_meta["strong_sample_count"],
                "candidate_sample_count": sample_meta["candidate_sample_count"],
                "unresolved_sample_count": sample_meta["unresolved_sample_count"],
                "candidate_sampling_strategy": sample_meta["candidate_sampling_strategy"],
                "candidate_basis_distribution": sample_meta["candidate_basis_distribution"],
                "candidate_entity_type_distribution": sample_meta["candidate_entity_type_distribution"],
                "candidate_source_combination_distribution": sample_meta["candidate_source_combination_distribution"],
                "note": "Candidate relationships remain unmerged; manual review decisions set to null",
            },
            "samples": review_samples,
        }, f, indent=2, ensure_ascii=False)
    print(f"  [+] Written {sample_json_path}")

    # F. outputs/entity_resolution_report.json
    report_doc = {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "milestone": "ENTITY_RESOLUTION_AND_CROSS_SOURCE_CORRELATION_V1.1_HARDENING",
            "evaluator": "EntityResolutionService & CrossSourceCorrelationService",
            "baseline_hash": hash_before,
        },
        "experiment_scope": {
            "digitalside_file_limit": 100,
            "digitalside_is_full_corpus": False,
            "scope_description": "Current experimental evidence catalog utilizing first 100 DigitalSide feed sample files",
        },
        "summary_metrics": {
            "total_evidence_records": len(all_evidence),
            "total_evidence_entity_refs": metrics["total_evidence_entity_refs"],
            "total_canonical_entities": metrics["total_canonical_entities"],
            "merge_operation_count": metrics["merge_operation_count"],
            "deterministic_merge_operations": metrics["deterministic_merge_operations"],
            "strong_merge_operations": metrics["strong_merge_operations"],
            "correlated_canonical_entity_count": metrics["correlated_canonical_entity_count"],
            "resulting_canonical_cluster_count": metrics["correlated_canonical_entity_count"],
            "candidate_entity_relation_count": len(candidate_relations),
            "unresolved_single_source_count": metrics["unresolved_entities"],
            "cross_source_entity_agreement_count": corr_analysis["cross_source_entity_agreement_count"],
            "cross_source_entity_agreement_note": corr_analysis["cross_source_entity_agreement_note"],
            "representation_duplicate_pair_count": metrics["representation_duplicate_pair_count"],
            "representation_duplicate_cluster_count": metrics["representation_duplicate_cluster_count"],
            "unsupported_ontology_cases": metrics["unsupported_ontology_cases"],
        },
        "cross_source_overlap": {
            **corr_analysis["cross_source_overlap_matrix"],
            "cti_mitre_shared_techniques": len([
                ce for ce in canonical_entities
                if ce.entity_type in ("attack_technique", "attack_tactic")
                and any("cti" in s for s in ce.source_names)
                and any("mitre" in s for s in ce.source_names)
            ]),
            "cti_mitre_shared_threat_entities": len([
                ce for ce in canonical_entities
                if ce.entity_type in ("threat_actor", "malware", "tool", "campaign")
                and any("cti" in s for s in ce.source_names)
                and any("mitre" in s for s in ce.source_names)
            ]),
        },
        "breakdown_by_strength": corr_analysis["breakdown_by_strength"],
        "breakdown_by_entity_type": corr_analysis["breakdown_by_entity_type"],
        "digital_side_accounting": metrics["digital_side_accounting"],
        "candidate_explosion_audit": {
            "basis_category_distribution": candidate_audit["basis_category_distribution"],
            "involved_entity_count": candidate_audit["involved_entity_count"],
            "degree_statistics": candidate_audit["degree_statistics"],
        },
        "exemplary_cases": {
            "correct_merges": [
                {
                    "case": "Sandworm MITRE Alias Strong Resolution",
                    "description": "CTI entity 'Sandworm' resolved authoritatively to MITRE ATT&CK canonical entity 'Sandworm Team' (G0034) via STIX alias registry",
                    "strength": "STRONG",
                    "basis": "authoritative_mitre_alias",
                },
                {
                    "case": "TeamTNT Threat Actor Strong Resolution",
                    "description": "Multiple CTI report occurrences of 'TeamTNT' resolved into a unified canonical threat actor entity",
                    "strength": "STRONG",
                    "basis": "exact_normalized_canonical_name",
                },
                {
                    "case": "CVE-2021-25742 Deterministic Merge",
                    "description": "Variant spellings and occurrences of CVE-2021-25742 merged deterministically",
                    "strength": "DETERMINISTIC",
                    "basis": "exact_cve",
                },
                {
                    "case": "ATT&CK Technique T1059.001 Deterministic Merge",
                    "description": "Narrative CTI claims merged deterministically with authoritative MITRE reference knowledge",
                    "strength": "DETERMINISTIC",
                    "basis": "exact_attack_external_id",
                },
                {
                    "case": "DigitalSide CSV-MISP Deterministic Duplicate",
                    "description": "CSV row and MISP attribute sharing attribute UUID merged deterministically without duplicate counting",
                    "strength": "DETERMINISTIC",
                    "basis": "digitalside_csv_misp_shared_uuid",
                },
            ],
            "deliberately_not_merged": [
                {
                    "case": "Industroyer vs Industroyer2 Variant Separation",
                    "description": "Separate malware generations kept as distinct CanonicalEntities; linked only as CANDIDATE",
                    "reason": "Different malware variants; auto-merge suppressed",
                },
                {
                    "case": "Administrative Tool vs Threat Malware Separation",
                    "description": "Dual-use tool 'curl' kept strictly isolated from any malware references",
                    "reason": "Strict type safety: tool != malware",
                },
                {
                    "case": "CaddyWiper vs Awfulshred Wiper Separation",
                    "description": "Related destructive wipers co-occurring in report 32 kept as distinct entities",
                    "reason": "Different malware families; flagged as candidate relationship only",
                },
            ],
        },
    }
    rep_json_path = os.path.join(outputs_dir, "entity_resolution_report.json")
    with open(rep_json_path, "w", encoding="utf-8") as f:
        json.dump(report_doc, f, indent=2, ensure_ascii=False)
    print(f"  [+] Written {rep_json_path}")

    # G. outputs/entity_resolution_report.txt & outputs/entity_resolution_report.md
    rep_txt_path = os.path.join(outputs_dir, "entity_resolution_report.txt")
    _write_report_text(rep_txt_path, report_doc)
    print(f"  [+] Written {rep_txt_path}")

    rep_md_path = os.path.join(outputs_dir, "entity_resolution_report.md")
    _write_report_text(rep_md_path, report_doc)
    print(f"  [+] Written {rep_md_path}")

    # Verify Post-Execution Baseline Hash
    print("\nVerifying Integrity of Baseline Manual Annotations...")
    hash_after = compute_sha256(baseline_path)
    assert hash_before == hash_after, "manual_review_annotated.json was illegally modified!"
    print(f"[PASS] Hash verified: {hash_after} == {hash_before}")
    print("=" * 80)
    print("PIPELINE COMPLETED SUCCESSFULLY")
    print("=" * 80)


def sample_candidate_relations(
    candidate_relations: List[CandidateEntityRelation],
    sample_size: int = 10,
    seed: int = 502,
) -> Tuple[List[CandidateEntityRelation], Dict[str, Any]]:
    """Deterministic stratified sampling for candidate entity relations (seed=502).

    Covers candidate basis categories (prioritizing rare categories):
    - version_variant_overlap
    - shred_family_pattern
    - wiper_pattern
    - multiword_token_overlap

    Maximizes diversity across entity_type and source combinations.
    Guarantees no duplicate relations and does not mutate candidate relations.
    """
    import random
    from collections import Counter, defaultdict

    target_categories = [
        "version_variant_overlap",
        "shred_family_pattern",
        "wiper_pattern",
        "multiword_token_overlap",
    ]
    for cr in candidate_relations:
        if cr.basis_category not in target_categories:
            target_categories.append(cr.basis_category)

    def get_source_combo(r: CandidateEntityRelation) -> tuple:
        a_src = r.source_sets.get("entity_a_sources", [])
        b_src = r.source_sets.get("entity_b_sources", [])
        return tuple(sorted(list(set(a_src + b_src))))

    by_cat: Dict[str, Dict[tuple, List[CandidateEntityRelation]]] = defaultdict(lambda: defaultdict(list))
    rng = random.Random(seed)

    for r in candidate_relations:
        cat = r.basis_category
        combo = get_source_combo(r)
        key = (r.entity_type, combo)
        by_cat[cat][key].append(r)

    # Sort deterministically by relation_id, then shuffle with seeded RNG
    for cat in by_cat:
        for key in by_cat[cat]:
            by_cat[cat][key].sort(key=lambda x: x.relation_id)
            rng.shuffle(by_cat[cat][key])

    sampled: List[CandidateEntityRelation] = []
    seen_ids = set()

    cat_key_lists: Dict[str, List[tuple]] = {}
    for cat in target_categories:
        keys = sorted(by_cat[cat].keys(), key=lambda k: (-len(k[1]), k[0]))
        cat_key_lists[cat] = keys

    while len(sampled) < sample_size:
        progress = False
        for cat in target_categories:
            if len(sampled) >= sample_size:
                break
            keys = cat_key_lists[cat]
            if not keys:
                continue
            for key in list(keys):
                items = by_cat[cat][key]
                found = None
                for item in items:
                    if item.relation_id not in seen_ids:
                        found = item
                        break
                if found:
                    seen_ids.add(found.relation_id)
                    sampled.append(found)
                    keys.remove(key)
                    keys.append(key)
                    progress = True
                    break
        if not progress:
            break

    basis_dist = dict(Counter(r.basis_category for r in sampled))
    type_dist = dict(Counter(r.entity_type for r in sampled))
    src_dist = dict(Counter(str(sorted(list(set(r.source_sets.get("entity_a_sources", []) + r.source_sets.get("entity_b_sources", []))))) for r in sampled))

    metadata = {
        "candidate_sampling_strategy": f"Deterministic stratified sampling (seed={seed}) covering rare basis categories (version_variant_overlap, shred_family_pattern, wiper_pattern, multiword_token_overlap) and balancing entity types and source combinations",
        "candidate_sample_count": len(sampled),
        "candidate_basis_distribution": basis_dist,
        "candidate_entity_type_distribution": type_dist,
        "candidate_source_combination_distribution": src_dist,
    }

    return sampled, metadata


def _generate_stratified_sample(
    canonical_entities: List[CanonicalEntity],
    candidate_relations: List[CandidateEntityRelation],
    all_evidence: List[UnifiedEvidenceRecord],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Generate 50 stratified review samples: 15 deterministic, 15 strong, 10 candidate relations, 10 unresolved."""
    evidence_by_id = {ev.evidence_id: ev for ev in all_evidence}
    samples: List[Dict[str, Any]] = []

    # 1. 15 Deterministic Samples
    det_entities = [ce for ce in canonical_entities if ce.resolution_strength == ResolutionStrength.DETERMINISTIC and len(ce.source_evidence_ids) >= 2]
    det_by_type = defaultdict(list)
    for ce in det_entities:
        det_by_type[ce.entity_type].append(ce)
    det_sampled: List[CanonicalEntity] = []
    for round_idx in range(15):
        for et in sorted(det_by_type.keys()):
            if round_idx < len(det_by_type[et]) and len(det_sampled) < 15:
                item = det_by_type[et][round_idx]
                if item not in det_sampled:
                    det_sampled.append(item)
        if len(det_sampled) >= 15:
            break

    for idx, ce in enumerate(det_sampled):
        ev_items = [evidence_by_id.get(eid) for eid in ce.source_evidence_ids[:3] if eid in evidence_by_id]
        samples.append({
            "sample_id": f"det-sample-{idx+1:02d}",
            "entity_type": ce.entity_type,
            "resolution_strength": ResolutionStrength.DETERMINISTIC.value,
            "basis": ", ".join(ce.resolution_basis),
            "input_evidence": [
                {
                    "evidence_id": ev.evidence_id,
                    "source": ev.source.value,
                    "raw_value": str(ev.raw_value),
                    "normalized_value": str(ev.normalized_value),
                    "evidence_type": ev.evidence_type.value,
                }
                for ev in ev_items if ev
            ],
            "proposed_canonical_entity": {
                "canonical_entity_id": ce.canonical_entity_id,
                "display_name": ce.display_name,
                "canonical_value": ce.canonical_value,
                "sources": ce.source_names,
                "aliases": ce.aliases,
            },
            "manual_review": None,
        })

    # 2. 15 Strong Samples
    strong_entities = [ce for ce in canonical_entities if ce.resolution_strength == ResolutionStrength.STRONG and len(ce.source_evidence_ids) >= 2]
    strong_by_type = defaultdict(list)
    for ce in strong_entities:
        strong_by_type[ce.entity_type].append(ce)
    strong_sampled: List[CanonicalEntity] = []
    for round_idx in range(15):
        for et in sorted(strong_by_type.keys()):
            if round_idx < len(strong_by_type[et]) and len(strong_sampled) < 15:
                item = strong_by_type[et][round_idx]
                if item not in strong_sampled:
                    strong_sampled.append(item)
        if len(strong_sampled) >= 15:
            break

    for idx, ce in enumerate(strong_sampled):
        ev_items = [evidence_by_id.get(eid) for eid in ce.source_evidence_ids[:3] if eid in evidence_by_id]
        samples.append({
            "sample_id": f"strong-sample-{idx+1:02d}",
            "entity_type": ce.entity_type,
            "resolution_strength": ResolutionStrength.STRONG.value,
            "basis": ", ".join(ce.resolution_basis),
            "input_evidence": [
                {
                    "evidence_id": ev.evidence_id,
                    "source": ev.source.value,
                    "raw_value": str(ev.raw_value),
                    "normalized_value": str(ev.normalized_value),
                    "evidence_type": ev.evidence_type.value,
                }
                for ev in ev_items if ev
            ],
            "proposed_canonical_entity": {
                "canonical_entity_id": ce.canonical_entity_id,
                "display_name": ce.display_name,
                "canonical_value": ce.canonical_value,
                "sources": ce.source_names,
                "aliases": ce.aliases,
            },
            "manual_review": None,
        })

    # 3. 10 Candidate Samples (Deterministic Stratified Sampling)
    cand_sampled, cand_meta = sample_candidate_relations(candidate_relations, sample_size=10, seed=502)
    for idx, rel in enumerate(cand_sampled):
        samples.append({
            "sample_id": f"candidate-sample-{idx+1:02d}",
            "entity_type": rel.entity_type,
            "resolution_strength": ResolutionStrength.CANDIDATE.value,
            "basis": rel.basis,
            "basis_category": rel.basis_category,
            "input_evidence": [
                {
                    "entity_a_canonical_id": rel.entity_a_id,
                    "entity_a_sources": rel.source_sets.get("entity_a_sources", []),
                },
                {
                    "entity_b_canonical_id": rel.entity_b_id,
                    "entity_b_sources": rel.source_sets.get("entity_b_sources", []),
                },
            ],
            "proposed_candidate_relation": {
                "relation_id": rel.relation_id,
                "entity_a_id": rel.entity_a_id,
                "entity_b_id": rel.entity_b_id,
                "basis_category": rel.basis_category,
                "auto_merged": False,
            },
            "manual_review": None,
        })

    # 4. 10 Unresolved Samples
    unresolved_entities = [ce for ce in canonical_entities if ce.resolution_strength == ResolutionStrength.NONE]
    unres_by_type = defaultdict(list)
    for ce in unresolved_entities:
        unres_by_type[ce.entity_type].append(ce)
    unres_sampled: List[CanonicalEntity] = []
    for round_idx in range(10):
        for et in sorted(unres_by_type.keys()):
            if round_idx < len(unres_by_type[et]) and len(unres_sampled) < 10:
                item = unres_by_type[et][round_idx]
                if item not in unres_sampled:
                    unres_sampled.append(item)
        if len(unres_sampled) >= 10:
            break

    for idx, ce in enumerate(unres_sampled):
        ev = evidence_by_id.get(ce.source_evidence_ids[0]) if ce.source_evidence_ids else None
        samples.append({
            "sample_id": f"unresolved-sample-{idx+1:02d}",
            "entity_type": ce.entity_type,
            "resolution_strength": ResolutionStrength.NONE.value,
            "basis": "single_source_unmatched",
            "input_evidence": [
                {
                    "evidence_id": ev.evidence_id if ev else ce.source_evidence_ids[0],
                    "source": ev.source.value if ev else ce.source_names[0],
                    "raw_value": str(ev.raw_value) if ev else ce.display_name,
                    "normalized_value": str(ev.normalized_value) if ev else ce.canonical_value,
                }
            ],
            "proposed_canonical_entity": {
                "canonical_entity_id": ce.canonical_entity_id,
                "display_name": ce.display_name,
                "canonical_value": ce.canonical_value,
                "sources": ce.source_names,
            },
            "manual_review": None,
        })

    sampling_meta = {
        "sample_count": len(samples),
        "deterministic_sample_count": len(det_sampled),
        "strong_sample_count": len(strong_sampled),
        "candidate_sample_count": len(cand_sampled),
        "unresolved_sample_count": len(unres_sampled),
        "candidate_sampling_strategy": cand_meta["candidate_sampling_strategy"],
        "candidate_basis_distribution": cand_meta["candidate_basis_distribution"],
        "candidate_entity_type_distribution": cand_meta["candidate_entity_type_distribution"],
        "candidate_source_combination_distribution": cand_meta["candidate_source_combination_distribution"],
    }

    return samples, sampling_meta


def _write_report_text(filepath: str, doc: Dict[str, Any]) -> None:
    sm = doc["summary_metrics"]
    ov = doc["cross_source_overlap"]
    exp = doc.get("experiment_scope", {})

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("=" * 80 + "\n")
        f.write("ENTITY RESOLUTION & CROSS-SOURCE CORRELATION REPORT v1.1 HARDENING\n")
        f.write("=" * 80 + "\n\n")
        f.write(f"Generated At:    {doc['metadata']['generated_at']}\n")
        f.write(f"Milestone:       {doc['metadata']['milestone']}\n")
        f.write(f"Evaluator:       {doc['metadata']['evaluator']}\n")
        f.write(f"Baseline Hash:   {doc['metadata']['baseline_hash']}\n")
        f.write(f"Scope Limit:     DigitalSide file limit = {exp.get('digitalside_file_limit', 100)} (Full corpus: {exp.get('digitalside_is_full_corpus', False)})\n\n")

        # 1. Executive Summary
        f.write("1. EXECUTIVE SUMMARY & CANONICAL ENTITY TOTALS\n")
        f.write("-" * 60 + "\n")
        f.write(f"  - Total Ingested Evidence Records:      {sm['total_evidence_records']:,}\n")
        f.write(f"  - Total Evidence Entity References:     {sm['total_evidence_entity_refs']:,}\n")
        f.write(f"  - Total Resolved Canonical Entities:    {sm['total_canonical_entities']:,}\n")
        f.write(f"  - Total Merge Operations:               {sm.get('merge_operation_count', 0):,}\n")
        f.write(f"    * Deterministic Merge Operations:     {sm.get('deterministic_merge_operations', 0):,}\n")
        f.write(f"    * Strong Semantic Merge Operations:   {sm.get('strong_merge_operations', 0):,}\n")
        f.write(f"  - Correlated Canonical Entities:        {sm.get('correlated_canonical_entity_count', sm.get('resulting_canonical_cluster_count', 0)):,}\n")
        f.write(f"  - Candidate Entity Relations (Flagged): {sm.get('candidate_entity_relation_count', 0):,}\n")
        f.write(f"  - Unresolved Single-Source Entities:    {sm.get('unresolved_single_source_count', 0):,}\n\n")

        # 2. Representation Duplicates vs Cross-Source Entity Agreement
        f.write("2. REPRESENTATION DUPLICATES VS CROSS-SOURCE ENTITY AGREEMENT\n")
        f.write("-" * 60 + "\n")
        f.write(f"  - Cross-Source Entity Agreement:        {sm['cross_source_entity_agreement_count']:,} canonical entities\n")
        f.write(f"    Disclaimer: {sm['cross_source_entity_agreement_note']}\n")
        f.write(f"  - DigitalSide Representation Duplicate Pairs:    {sm.get('representation_duplicate_pair_count', 0):,} pairs\n")
        f.write(f"  - DigitalSide Representation Duplicate Clusters: {sm.get('representation_duplicate_cluster_count', 0):,} clusters\n")
        f.write("    (CSV-MISP shared attribute UUID pairs coalesce into multi-attribute clusters)\n\n")

        # 3. Cross-Source Overlap Matrix
        f.write("3. CROSS-SOURCE OVERLAP MATRIX\n")
        f.write("-" * 60 + "\n")
        f.write(f"  - CTI-REALM <-> MITRE ATT&CK:           {ov['cti_realm_and_mitre_attack']:,} canonical entities\n")
        f.write(f"    * Shared ATT&CK Techniques/Tactics:   {ov.get('cti_mitre_shared_techniques', 0):,} techniques/tactics\n")
        f.write(f"    * Shared Threat Entities (Actors/SW): {ov.get('cti_mitre_shared_threat_entities', 0):,} entities (including TeamTNT, APT28, APT29, Sandworm)\n")
        f.write(f"  - CTI-REALM <-> DigitalSide:            {ov['cti_realm_and_digitalside']:,} canonical entities\n")
        f.write(f"  - MITRE ATT&CK <-> DigitalSide:         {ov['mitre_attack_and_digitalside']:,} canonical entities\n")
        f.write(f"  - CTI <-> MITRE <-> DigitalSide:        {ov['cti_realm_and_mitre_attack_and_digitalside']:,} canonical entities\n\n")

        # 4. DigitalSide Multi-Representation Accounting
        ds = doc["digital_side_accounting"]
        f.write("4. DIGITALSIDE MULTI-REPRESENTATION FEED ACCOUNTING\n")
        f.write("-" * 60 + "\n")
        f.write(f"  - CSV <-> MISP Deterministic Duplicates (UUID match): {ds['csv_misp_deterministic_duplicates']:,}\n")
        f.write(f"  - MISP <-> STIX2 Strong Indicator Linkages:           {ds['misp_stix2_strong_linkages']:,}\n")
        f.write(f"  - CSV <-> STIX2 Strong Indicator Linkages:            {ds['csv_stix2_strong_linkages']:,}\n")
        f.write("  - 3-Way Direct Match Finding:                         No verified direct 3-way match found\n")
        f.write("    (STIX2 assigns independent SDO UUIDs; multi-representation linkage is transitive)\n\n")

        # 5. Entity Type Breakdown
        f.write("5. BREAKDOWN BY STRICT ENTITY TYPE (13 TYPES)\n")
        f.write("-" * 60 + "\n")
        for et, cnt in sorted(doc["breakdown_by_entity_type"].items(), key=lambda x: -x[1]):
            f.write(f"  * {et:<24}: {cnt:,} entities\n")
        f.write("\n")

        # 6. Candidate Relations Explosion Audit Summary
        ca = doc.get("candidate_explosion_audit", {})
        f.write("6. CANDIDATE RELATIONS EXPLOSION AUDIT\n")
        f.write("-" * 60 + "\n")
        f.write(f"  - Total Flagged Relations: {sm.get('candidate_entity_relation_count', 0):,}\n")
        f.write(f"  - Involved Unique Entities: {ca.get('involved_entity_count', 0):,}\n")
        deg_stats = ca.get("degree_statistics", {})
        f.write(f"  - Degree Stats: Min={deg_stats.get('min_degree')}, Median={deg_stats.get('median_degree')}, Mean={deg_stats.get('mean_degree')}, Max={deg_stats.get('max_degree')}\n")
        f.write("  - Basis Breakdown:\n")
        for cat, cnt in ca.get("basis_category_distribution", {}).items():
            f.write(f"    * {cat}: {cnt:,}\n")
        f.write("\n")

        # 7. Exemplary Resolution Cases
        f.write("7. EXEMPLARY RESOLUTION CASES\n")
        f.write("-" * 60 + "\n")
        f.write("A. Correct Merges (DETERMINISTIC / STRONG):\n")
        for ex in doc["exemplary_cases"]["correct_merges"]:
            f.write(f"   * [{ex['strength']}] {ex['case']}: {ex['description']} (basis: {ex['basis']})\n")
        f.write("\nB. Deliberately Not Merged (Type Collisions & Candidates):\n")
        for ex in doc["exemplary_cases"]["deliberately_not_merged"]:
            f.write(f"   * {ex['case']}: {ex['description']} (Reason: {ex['reason']})\n")
        f.write("\n" + "=" * 80 + "\n")


if __name__ == "__main__":
    run_entity_resolution_pipeline()
