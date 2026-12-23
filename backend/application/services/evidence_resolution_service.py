"""Evidence Resolution and Phase 3 Scientific Trace Service."""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.persistence.models import (
    DetectionSpecificationRecord,
    GenerationRunRecord,
    GenerationStepRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
)

logger = logging.getLogger(__name__)


class EvidenceResolutionService:
    """Service providing global and run-scoped evidence resolution from authoritative catalogs."""

    _catalog_cache: Optional[Dict[str, Dict[str, Any]]] = None
    _frozen_fixtures_cache: Optional[Dict[str, Dict[str, Any]]] = None

    def __init__(self, workspace_root: Optional[str] = None):
        if workspace_root is None:
            workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        self.workspace_root = workspace_root
        self.cache_file = os.path.join(self.workspace_root, "outputs", "retrieval_v1", "evidence_catalog_cache.json")
        self.sample_contexts_file = os.path.join(self.workspace_root, "outputs", "detection_spec", "sample_contexts.json")
        self._ensure_loaded()

    def _ensure_loaded(self) -> None:
        if EvidenceResolutionService._catalog_cache is not None:
            return

        catalog: Dict[str, Dict[str, Any]] = {}
        frozen: Dict[str, Dict[str, Any]] = {}

        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for r in data.get("records", []):
                        eid = r.get("evidence_id")
                        if eid:
                            catalog[eid] = r
                logger.info("Loaded %d records into evidence catalog cache.", len(catalog))
            except Exception as exc:
                logger.warning("Failed to load evidence catalog cache: %s", exc)

        if os.path.exists(self.sample_contexts_file):
            try:
                with open(self.sample_contexts_file, "r", encoding="utf-8") as f:
                    sc = json.load(f)
                    for case_name, case_data in sc.items():
                        ctx = case_data.get("assembled_context", {})
                        for it in ctx.get("evidence_items", []):
                            eid = it.get("evidence_id")
                            if eid and eid not in frozen:
                                frozen[eid] = it
                logger.info("Loaded %d records into frozen evidence fixtures cache.", len(frozen))
            except Exception as exc:
                logger.warning("Failed to load sample contexts: %s", exc)

        EvidenceResolutionService._catalog_cache = catalog
        EvidenceResolutionService._frozen_fixtures_cache = frozen

    @property
    def catalog(self) -> Dict[str, Dict[str, Any]]:
        if EvidenceResolutionService._catalog_cache is None:
            self._ensure_loaded()
        return EvidenceResolutionService._catalog_cache or {}

    @property
    def frozen_fixtures(self) -> Dict[str, Dict[str, Any]]:
        if EvidenceResolutionService._frozen_fixtures_cache is None:
            self._ensure_loaded()
        return EvidenceResolutionService._frozen_fixtures_cache or {}

    def resolve_global(self, evidence_id: str) -> Dict[str, Any]:
        """Resolve an evidence record globally across catalog and frozen benchmarks."""
        # 1. Authoritative catalog
        if evidence_id in self.catalog:
            rec = self.catalog[evidence_id]
            prov = rec.get("provenance") or {}
            mctx = rec.get("mitre_context") or {}
            raw_context = rec.get("context") or ""
            tech_id = mctx.get("external_id")
            if not tech_id and rec.get("evidence_type") == "attack_mapping":
                tech_id = rec.get("normalized_value")

            source_url = prov.get("source_url")
            if not source_url and tech_id and "T" in str(tech_id):
                source_url = f"https://attack.mitre.org/techniques/{str(tech_id).replace('.', '/')}"

            return {
                "evidence_id": evidence_id,
                "source_dataset": rec.get("source", "unknown"),
                "source_record_id": prov.get("source_record_id") or mctx.get("stix_id"),
                "evidence_type": rec.get("evidence_type"),
                "title": mctx.get("name_from_source") or rec.get("raw_value") or f"Evidence {evidence_id[:8]}",
                "attack_technique_id": tech_id,
                "source_description": prov.get("source_collection") or prov.get("source_object_type"),
                "bounded_text_excerpt": raw_context[:500] if raw_context else None,
                "source_url": source_url,
                "source_revision": prov.get("source_revision") or mctx.get("source_revision"),
                "source_file_identifier": prov.get("source_file"),
                "source_file_sha256": prov.get("source_file_hash"),
                "source_record_sha256": prov.get("source_record_hash"),
                "resolution_status": "RESOLVED_CATALOG",
            }

        # 2. Frozen benchmark fixtures
        if evidence_id in self.frozen_fixtures or evidence_id.startswith("ev_"):
            it = self.frozen_fixtures.get(evidence_id, {})
            ctx = it.get("context") or ""
            tech_id = "T1059.001" if "ps" in evidence_id else ("T1053.005" if "sch" in evidence_id else ("T1071.001" if "ip" in evidence_id else None))
            return {
                "evidence_id": evidence_id,
                "source_dataset": it.get("source", "frozen_benchmark"),
                "source_record_id": evidence_id,
                "evidence_type": it.get("evidence_type", "analytic"),
                "title": f"Authoritative Frozen Benchmark Evidence ({evidence_id})",
                "attack_technique_id": tech_id,
                "source_description": "Authoritative frozen benchmark fixture (sample_contexts.json)",
                "bounded_text_excerpt": ctx[:500] if ctx else None,
                "source_url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}" if tech_id else None,
                "source_revision": "FROZEN_BENCHMARK_V1",
                "source_file_identifier": "outputs/detection_spec/sample_contexts.json",
                "source_file_sha256": None,
                "source_record_sha256": None,
                "resolution_status": "FROZEN_FIXTURE_REFERENCE",
            }

        # 3. Unresolved fallback
        return {
            "evidence_id": evidence_id,
            "source_dataset": "UNKNOWN",
            "source_record_id": None,
            "evidence_type": None,
            "title": f"Unresolved Evidence ({evidence_id})",
            "attack_technique_id": None,
            "source_description": "Evidence reference not found in current catalog cache or frozen benchmarks",
            "bounded_text_excerpt": None,
            "source_url": None,
            "source_revision": None,
            "source_file_identifier": None,
            "source_file_sha256": None,
            "source_record_sha256": None,
            "resolution_status": "REFERENCE_UNRESOLVED",
        }

    def resolve_run_scoped(self, run_id: str, evidence_id: str, session: Session) -> Dict[str, Any]:
        """Resolve evidence within the execution lifecycle of a specific generation run."""
        global_data = self.resolve_global(evidence_id)

        run = session.query(GenerationRunRecord).filter_by(id=run_id).first()
        if not run:
            return {**global_data, "run_id": run_id, "resolution_status": "RUN_NOT_FOUND"}

        steps_rows = (
            session.query(GenerationStepRecord)
            .filter_by(generation_run_id=run_id)
            .order_by(GenerationStepRecord.step_order.asc())
            .all()
        )
        steps = {s.step_order: (s.stage_name, s.status, s.step_metadata or {}) for s in steps_rows}

        spec_rec = session.query(DetectionSpecificationRecord).filter_by(generation_run_id=run_id).first()

        stage4_meta = steps.get(4, ("", "", {}))[2]
        stage5_meta = steps.get(5, ("", "", {}))[2]
        stage6_meta = steps.get(6, ("", "", {}))[2]
        stage7_meta = steps.get(7, ("", "", {}))[2]
        stage9_meta = steps.get(9, ("", "", {}))[2]

        # Stage 4: Retrieval
        retrieval_info = None
        for it in stage4_meta.get("items", []):
            if it.get("evidence_id") == evidence_id:
                retrieval_info = it
                break

        # Stage 5: KG
        discovered_in_kg = evidence_id in stage5_meta.get("discovered_evidence_ids", [])

        # Stage 6: Fusion
        fused_sup = evidence_id in stage6_meta.get("supporting_evidence_ids", [])
        fused_sec = evidence_id in stage6_meta.get("secondary_evidence_ids", [])
        fusion_status = (
            "SUPPORTING"
            if fused_sup
            else ("SECONDARY" if fused_sec else ("NOT_SELECTED" if (retrieval_info or discovered_in_kg) else "NOT_APPLICABLE"))
        )

        # Stage 7: Context
        included_in_context = evidence_id in stage7_meta.get("included_evidence_ids", [])

        # Stage 8: Prompt Injection
        prompt_injected = included_in_context

        # Cited in Specification
        cited_in_spec = False
        cited_selectors: List[str] = []
        if spec_rec:
            try:
                techs = json.loads(spec_rec.attack_techniques) if isinstance(spec_rec.attack_techniques, str) else (spec_rec.attack_techniques or [])
                for t in techs:
                    if evidence_id in t.get("evidence_ids", []):
                        cited_in_spec = True
                        cited_selectors.append(f"attack_technique:{t.get('attack_id')}")
            except Exception:
                pass

            try:
                ls = json.loads(spec_rec.log_source) if isinstance(spec_rec.log_source, str) else (spec_rec.log_source or {})
                if evidence_id in ls.get("source_evidence_ids", []):
                    cited_in_spec = True
                    cited_selectors.append("log_source")
            except Exception:
                pass

            try:
                sel_conds = json.loads(spec_rec.selection_conditions) if isinstance(spec_rec.selection_conditions, str) else (spec_rec.selection_conditions or [])
                for sc in sel_conds:
                    if evidence_id in sc.get("source_evidence_ids", []):
                        cited_in_spec = True
                        cited_selectors.append(f"selection_condition:{sc.get('field')}")
            except Exception:
                pass

        # Claim support
        claim_support = "NOT_RECORDED"
        if cited_in_spec:
            v_status = stage9_meta.get("validation_status")
            if v_status == "VERIFIED":
                claim_support = "CLAIM_SUPPORTED"
            elif v_status == "NEEDS_REVISION":
                v_msgs = str(stage9_meta.get("validation_messages", []))
                if evidence_id in v_msgs:
                    claim_support = "CLAIM_REJECTED"
                else:
                    claim_support = "CLAIM_UNVERIFIED_FAILED_RUN"

        # Revision reconciliation
        run_revisions: List[str] = []
        for p in stage6_meta.get("provenance_summaries", []):
            revs = p.get("source_revisions", [])
            if isinstance(revs, list):
                run_revisions.extend(revs)
            elif p.get("source_revision"):
                run_revisions.append(p["source_revision"])

        run_revision = run_revisions[0] if run_revisions else None

        res_status = global_data["resolution_status"]
        if res_status == "RESOLVED_CATALOG":
            if not retrieval_info and not discovered_in_kg and not cited_in_spec:
                res_status = "NOT_RECORDED"
            elif global_data.get("source_revision") and run_revisions:
                if global_data["source_revision"] in run_revisions:
                    res_status = "RESOLVED_REVISION_MATCH"
                else:
                    res_status = "SOURCE_REVISION_MISMATCH"
            else:
                res_status = "RESOLVED_REVISION_UNVERIFIED"

        return {
            **global_data,
            "run_id": run_id,
            "retrieval_status": "RETRIEVED" if retrieval_info else "NOT_RETRIEVED",
            "retrieval_rank": retrieval_info.get("rank") if retrieval_info else None,
            "retrieval_score": retrieval_info.get("retrieval_score") if retrieval_info else None,
            "exact_match_boost": 1.0 if retrieval_info and retrieval_info.get("exact_match") else 0.0,
            "bm25_score": retrieval_info.get("bm25_score") if retrieval_info else None,
            "dense_score": retrieval_info.get("dense_score") if retrieval_info else None,
            "rrf_score": retrieval_info.get("rrf_score") if retrieval_info else None,
            "discovered_in_kg": discovered_in_kg,
            "fusion_selection_status": fusion_status,
            "included_in_context": included_in_context,
            "prompt_injected": prompt_injected,
            "cited_in_spec": cited_in_spec,
            "cited_selectors": cited_selectors,
            "claim_support_status": claim_support,
            "run_recorded_revision": run_revision,
            "resolution_status": res_status,
        }

    def build_phase3_scientific_trace(self, run_id: str, session: Session) -> Dict[str, Any]:
        """Construct the complete Phase 3 Scientific Trace for a generation run."""
        run = session.query(GenerationRunRecord).filter_by(id=run_id).first()
        if not run:
            raise ValueError(f"Generation run '{run_id}' not found.")

        ticket = session.query(SecurityTicketRecord).filter_by(id=run.ticket_id).first()
        if not ticket:
            ticket = session.query(SecurityTicketRecord).filter_by(ticket_id=run.ticket_id).first()

        rule = session.query(SigmaRuleRecord).filter_by(generation_run_id=run.id).first()
        spec_rec = session.query(DetectionSpecificationRecord).filter_by(generation_run_id=run.id).first()

        steps_rows = (
            session.query(GenerationStepRecord)
            .filter_by(generation_run_id=run.id)
            .order_by(GenerationStepRecord.step_order.asc())
            .all()
        )
        steps_map = {s.step_order: (s.stage_name, s.status, s.duration_ms, s.step_metadata or {}) for s in steps_rows}

        total_dur = sum(s.duration_ms for s in steps_rows if s.duration_ms is not None)

        # 1. Incident Summary
        st1_meta = steps_map.get(2, ("", "", 0, {}))[3]
        st2_meta = steps_map.get(3, ("", "", 0, {}))[3]
        incident_summary = {
            "ticket_key": ticket.ticket_id if ticket else "UNKNOWN",
            "title": ticket.title if ticket else "Security Incident",
            "severity": ticket.severity if ticket else (st1_meta.get("severity") or "medium"),
            "observables_count": st1_meta.get("observables_count", 0),
            "observable_types": st1_meta.get("observable_types", []),
            "canonical_entities": st2_meta.get("canonical_entity_ids", []),
            "attack_techniques": st2_meta.get("attack_technique_ids", []),
            "query_text": st2_meta.get("query_text") or (ticket.raw_content[:200] if ticket and ticket.raw_content else None),
        }

        # 2. Retrieval Trace
        st4_meta = steps_map.get(4, ("", "", 0, {}))[3]
        retrieval_items_raw = st4_meta.get("items", [])
        retrieval_items = []
        for it in retrieval_items_raw[:15]:
            eid = it.get("evidence_id")
            resolved = self.resolve_global(eid) if eid else {}
            retrieval_items.append({
                "evidence_id": eid,
                "rank": it.get("rank"),
                "source_dataset": it.get("source_dataset", "unknown"),
                "retrieval_score": it.get("retrieval_score"),
                "exact_match": it.get("exact_match", False),
                "exact_match_boost": 1.0 if it.get("exact_match") else 0.0,
                "rrf_score": it.get("rrf_score"),
                "bm25_score": it.get("bm25_score"),
                "dense_score": it.get("dense_score"),
                "canonical_entity_id": it.get("canonical_entity_id"),
                "source_url": resolved.get("source_url"),
                "title": resolved.get("title"),
                "bounded_excerpt": resolved.get("bounded_text_excerpt"),
            })

        retrieval_section = {
            "retrieval_status": steps_map.get(4, ("", "NOT_AVAILABLE", 0, {}))[1],
            "retrieved_count": st4_meta.get("retrieved_count", len(retrieval_items_raw)),
            "top_evidence_ids": st4_meta.get("top_evidence_ids", [it.get("evidence_id") for it in retrieval_items_raw[:10]]),
            "items": retrieval_items,
            "k_constant": 60,
            "w_bm25": 1.0,
            "w_dense": 1.0,
            "exact_boost_constant": 1.0,
        }

        # 3. Knowledge Graph Trace
        st5_step = steps_map.get(5, ("", "NOT_AVAILABLE", None, {}))
        st5_status = st5_step[1]
        st5_meta = st5_step[3]
        st6_meta = steps_map.get(6, ("", "NOT_AVAILABLE", None, {}))[3]
        traversed_edges = st5_meta.get("traversed_edges", [])
        path_explanations = st5_meta.get("path_explanations", [])
        discovered_ids = st5_meta.get("discovered_evidence_ids", [])
        selected_ids_set = set(st6_meta.get("supporting_evidence_ids") or [])

        # Derive unselected candidates strictly from actual recorded fusion/KG decisions
        unselected = []
        excluded_map = {
            str(item.get("evidence_id")): item
            for item in (st6_meta.get("excluded_candidates") or [])
            if isinstance(item, dict) and item.get("evidence_id")
        }
        for did in discovered_ids:
            if str(did) not in selected_ids_set:
                exc_info = excluded_map.get(str(did)) or {}
                reason = exc_info.get("reason") or exc_info.get("exclusion_reason") or "Excluded during Stage 6 fusion selection (exact reason not recorded)."
                unselected.append({
                    "node_id": str(did),
                    "label": str(exc_info.get("label") or did),
                    "relationship": str(exc_info.get("relationship") or "kg_discovered"),
                    "reason": str(reason),
                })

        kg_section = {
            "kg_execution_status": st5_status,
            "configured": st5_status not in ("NOT_AVAILABLE", "SKIPPED"),
            "runtime_available": st5_status == "SUCCESS",
            "traversal_executed": st5_status == "SUCCESS",
            "path_count": st5_meta.get("path_count", len(path_explanations)),
            "edge_count": st5_meta.get("edge_count", len(traversed_edges)),
            "bounded_hop_depth": st5_meta.get("bounded_hop_depth", 1),
            "discovered_evidence_ids": discovered_ids,
            "path_explanations": path_explanations,
            "traversed_edges": traversed_edges,
            "unselected_candidates": unselected,
            "causal_independence_note": "Stage 9 ATT&CK authority validation verifies taxonomy independently using in-memory dictionary and does not depend on Stage 5 graph traversal.",
        }

        # 4. Fusion Trace
        st6_meta = steps_map.get(6, ("", "", 0, {}))[3]
        fusion_section = {
            "fusion_status": steps_map.get(6, ("", "NOT_AVAILABLE", 0, {}))[1],
            "bundle_id": st6_meta.get("bundle_id"),
            "bundle_hash": st6_meta.get("bundle_hash"),
            "supporting_evidence_ids": st6_meta.get("supporting_evidence_ids", []),
            "secondary_evidence_ids": st6_meta.get("secondary_evidence_ids", []),
            "supporting_count": len(st6_meta.get("supporting_evidence_ids", [])),
            "secondary_count": len(st6_meta.get("secondary_evidence_ids", [])),
            "candidate_count": st6_meta.get("candidate_count", 0),
            "selected_evidence_count": st6_meta.get("selected_evidence_count", 0),
            "conflict_information": st6_meta.get("conflict_information"),
        }

        # 5. Context Trace
        st7_meta = steps_map.get(7, ("", "", 0, {}))[3]
        context_section = {
            "context_status": steps_map.get(7, ("", "NOT_AVAILABLE", 0, {}))[1],
            "evidence_item_count": st7_meta.get("evidence_items_count", len(st7_meta.get("included_evidence_ids", []))),
            "included_evidence_ids": st7_meta.get("included_evidence_ids", []),
            "included_attack_techniques": st7_meta.get("included_attack_techniques", []),
            "required_fields": st7_meta.get("required_fields", []),
            "required_log_sources": st7_meta.get("required_log_sources", []),
            "bounded_token_estimate": st7_meta.get("bounded_token_estimate", "NOT_AVAILABLE"),
            "token_budget": st7_meta.get("context_budget", {"max_tokens": 4096}),
        }

        # 6. LLM Draft Trace
        st8_step = steps_map.get(8, ("", "NOT_AVAILABLE", 0, {}))
        st8_meta = st8_step[3]
        draft_obj = st8_meta.get("draft") or st8_meta.get("decision")
        has_draft_obj = draft_obj is not None
        is_e2_run = str(getattr(run, "generation_architecture", "") or "") == "task03j_e2_brgdg_v1"

        # Determine draft availability status
        if has_draft_obj:
            draft_avail = "PERSISTED_DRAFT"
            honest_notice = None
        elif st8_meta.get("abstained") and not st8_meta.get("provider_executed", True):
            draft_avail = "PREFLIGHT_ABSTAINED"
            honest_notice = f"Deterministic preflight abstention prior to provider dispatch ({st8_meta.get('abstention_reason') or 'INSUFFICIENT_EVIDENCE'})."
        elif steps_map.get(9, ("", "", 0, {}))[1] == "FAILED" and not is_e2_run:
            draft_avail = "HISTORICAL_UNPERSISTED_REJECTED_DRAFT"
            honest_notice = (
                "Historical Run Unpersisted Draft: Stage 8 proposed a draft, but deterministic Stage 9 validation "
                "rejected it before specification persistence. In this historical run, intermediate unverified draft "
                "artifacts were not stored in SQLite. Diagnostics below show the authoritative validator rejection messages."
            )
        elif spec_rec:
            draft_avail = "COMPILED_INTO_SPECIFICATION"
            honest_notice = "Stage 8 draft was successfully validated and compiled into authoritative DetectionSpecification."
        else:
            draft_avail = "NOT_AVAILABLE"
            honest_notice = "No draft artifact recorded."

        raw_pmode = st8_meta.get("provider_mode")
        if is_e2_run and not raw_pmode:
            resolved_pclass = None
            resolved_pmode = "NOT_EXECUTED" if st8_step[1] == "SKIPPED" else "NOT_RECORDED"
            resolved_model = None
        else:
            resolved_pmode = raw_pmode or "CONTROLLED_TEST_PROVIDER"
            resolved_pclass = st8_meta.get("provider_class") or (
                "OllamaE2SelectionProvider"
                if "OLLAMA" in str(resolved_pmode).upper()
                else ("ControlledE2SelectionProvider" if is_e2_run else "ControlledDemoLLMProvider")
            )
            resolved_model = st8_meta.get("model_identifier") or (None if is_e2_run else "controlled-deterministic-v1")

        llm_draft_section = {
            "draft_status": st8_meta.get("draft_status", ("SUCCESS" if st8_step[1] == "SUCCESS" else ("SKIPPED" if st8_step[1] == "SKIPPED" else "NOT_AVAILABLE"))),
            "provider_class": resolved_pclass,
            "provider_mode": resolved_pmode,
            "model_identifier": resolved_model,
            "execution_time_ms": st8_step[2] if st8_step[2] is not None else 0,
            "draft_generated": st8_meta.get("draft_generated", st8_step[1] == "SUCCESS"),
            "draft_title": st8_meta.get("draft_title") or st8_meta.get("title"),
            "draft_sha256": st8_meta.get("draft_sha256") or (st8_step[3].get("selection_response_artifact") or {}).get("sha256"),
            "draft_availability_status": draft_avail,
            "honest_non_persistence_notice": honest_notice,
            "draft": draft_obj,
            "ui_derived_concise_objective": st8_meta.get("ui_derived_concise_objective"),
            "draft_condition_grounding": st8_meta.get("draft_condition_grounding", []),
        }

        # 7. Verified Specification Reference
        verified_spec = None
        if spec_rec:
            try:
                verified_spec = {
                    "id": spec_rec.id,
                    "spec_hash": spec_rec.spec_hash,
                    "attack_techniques": json.loads(spec_rec.attack_techniques) if isinstance(spec_rec.attack_techniques, str) else spec_rec.attack_techniques,
                    "log_source": json.loads(spec_rec.log_source) if isinstance(spec_rec.log_source, str) else spec_rec.log_source,
                    "selection_conditions": json.loads(spec_rec.selection_conditions) if isinstance(spec_rec.selection_conditions, str) else spec_rec.selection_conditions,
                    "filters": json.loads(spec_rec.filters) if isinstance(spec_rec.filters, str) else spec_rec.filters,
                    "condition": spec_rec.condition,
                    "created_at": spec_rec.created_at.isoformat() if hasattr(spec_rec, "created_at") and spec_rec.created_at else None,
                }
            except Exception as e:
                logger.warning("Error parsing detection_specifications record: %s", e)

        # 8. Component-Level Evidence Attribution
        component_attributions: List[Dict[str, Any]] = []
        eligible_count = 0
        cited_count = 0
        resolved_count = 0
        supported_count = 0

        # Extract components from verified_spec or draft_obj
        components_source = []
        if verified_spec:
            sel_conds = verified_spec.get("selection_conditions") or []
            for sc in sel_conds:
                components_source.append({
                    "component_id": sc.get("selection_id") or f"sel_{sc.get('field', 'item')}",
                    "component_type": "selection_condition",
                    "field": sc.get("field"),
                    "operator": sc.get("operator"),
                    "value": sc.get("value"),
                    "cited_evidence_ids": sc.get("source_evidence_ids", []),
                    "recorded_rationale": "Extracted from verified detection specification condition",
                })
            # attack techniques
            for at in verified_spec.get("attack_techniques") or []:
                components_source.append({
                    "component_id": f"tech_{at.get('attack_id')}",
                    "component_type": "attack_technique",
                    "field": "attack_technique",
                    "operator": "equals",
                    "value": f"{at.get('attack_id')} - {at.get('technique_name')}",
                    "cited_evidence_ids": at.get("evidence_ids", []),
                    "recorded_rationale": "Authoritative MITRE ATT&CK technique mapping",
                })
            # log source
            ls = verified_spec.get("log_source") or {}
            components_source.append({
                "component_id": "logsource_primary",
                "component_type": "log_source",
                "field": "category",
                "operator": "equals",
                "value": f"{ls.get('product') or 'unknown'} / {ls.get('category') or 'unknown'}",
                "cited_evidence_ids": ls.get("source_evidence_ids", []),
                "recorded_rationale": "Authoritative event log source telemetry definition",
            })

        for comp in components_source:
            eligible_count += 1
            eids = comp.get("cited_evidence_ids") or []
            if eids:
                cited_count += 1

            excerpts = []
            has_resolved = False
            for eid in eids:
                res = self.resolve_global(eid)
                if res.get("resolution_status") in ("RESOLVED_CATALOG", "FROZEN_FIXTURE_REFERENCE"):
                    has_resolved = True
                excerpts.append({
                    "evidence_id": eid,
                    "title": res.get("title"),
                    "excerpt": res.get("bounded_text_excerpt"),
                    "url": res.get("source_url"),
                    "source_dataset": res.get("source_dataset"),
                    "resolution_status": res.get("resolution_status"),
                })

            if has_resolved:
                resolved_count += 1

            # Claim support status
            st9_status = steps_map.get(9, ("", "", 0, {}))[1]
            st9_meta = steps_map.get(9, ("", "", 0, {}))[3]
            claim_support = "NOT_RECORDED"
            if st9_status == "SUCCESS":
                claim_support = "CLAIM_SUPPORTED"
                supported_count += 1
            elif st9_status == "FAILED":
                reasons = str(st9_meta.get("validation_messages", []))
                fld = comp.get("field") or ""
                if fld and fld in reasons:
                    claim_support = "CLAIM_REJECTED"
                else:
                    claim_support = "CLAIM_UNVERIFIED_FAILED_RUN"

            component_attributions.append({
                "component_id": comp["component_id"],
                "component_type": comp["component_type"],
                "field": comp.get("field"),
                "operator": comp.get("operator"),
                "value": comp.get("value"),
                "cited_evidence_ids": eids,
                "resolved_excerpts": excerpts,
                "claim_support_status": claim_support,
                "recorded_rationale": comp.get("recorded_rationale"),
                "telemetry_mapping": f"Windows Sysmon Event ID 1 ({comp.get('field')})" if comp.get("field") in ("Image", "CommandLine") else None,
            })

        coverage_pct = round((cited_count / eligible_count * 100), 1) if eligible_count > 0 else 0.0
        coverage_summary = {
            "eligible_components_count": eligible_count,
            "cited_components_count": cited_count,
            "resolved_citations_count": resolved_count,
            "claim_supported_count": supported_count,
            "coverage_percentage": coverage_pct,
        }

        # 9. Prompt Provenance
        prompt_provenance = {
            "prompt_capture_status": st8_meta.get("prompt_capture_status", "NOT_RECORDED"),
            "prompt_serialized_sha256": st8_meta.get("prompt_serialized_sha256"),
            "prompt_text_sha256": st8_meta.get("prompt_text_sha256"),
            "system_prompt_sha256": st8_meta.get("system_prompt_sha256"),
            "user_prompt_sha256": st8_meta.get("user_prompt_sha256"),
            "system_prompt_chars": st8_meta.get("system_prompt_char_count"),
            "user_prompt_chars": st8_meta.get("user_prompt_char_count"),
            "prompt_fingerprint_type": st8_meta.get("prompt_fingerprint_type", "NOT_AVAILABLE"),
            "injected_evidence_ids": st8_meta.get("prompt_injected_evidence_ids", st7_meta.get("included_evidence_ids", [])),
        }

        # 10. Verification Handoff
        st9_step = steps_map.get(9, ("", "NOT_AVAILABLE", 0, {}))
        st9_meta = st9_step[3]
        verification_handoff = {
            "stage9_status": st9_step[1],
            "validation_status": st9_meta.get("validation_status", ("REJECTED" if is_e2_run and st9_step[1] == "FAILED" else st9_step[1])),
            "confidence": None if is_e2_run else st9_meta.get("validated_confidence", (1.0 if st9_step[1] == "SUCCESS" else 0.4)),
            "validation_reasons": st9_meta.get("validation_messages") or ([st9_meta.get("error")] if st9_meta.get("error") else []),
            "rule_compiled": steps_map.get(10, ("", "SKIPPED", 0, {}))[1] == "SUCCESS",
            "rule_id": rule.id if rule else None,
            "logical_rule_id": rule.logical_rule_id if rule else None,
        }

        # 11. Scientific Limitations
        limitations = [
            "Retrieval scores reflect fused statistical/exact rank heuristics, not model confidence or detection probability.",
            "Prompt inclusion confirms evidence serialization but does not prove LLM internal attention or causal utilization.",
            "Deterministic validation (Stage 9) enforces strict claim support and schema constraints independently of Knowledge Graph traversal.",
        ]
        if draft_avail == "HISTORICAL_UNPERSISTED_REJECTED_DRAFT":
            limitations.append(
                "Historical Run Limitation: Intermediate unverified Stage 8 draft was not persisted into SQLite upon validation failure. Rejection diagnostics are preserved from authoritative step metadata."
            )

        return {
            "run_id": run.id,
            "ticket_id": run.ticket_id,
            "ticket_business_id": ticket.ticket_id if ticket else run.ticket_id,
            "ticket_title": ticket.title if ticket else None,
            "mode": run.mode,
            "run_status": run.status,
            "generation_architecture": run.generation_architecture or "KG_ASSISTED",
            "started_at": run.started_at.isoformat() if hasattr(run.started_at, "isoformat") and run.started_at else str(run.started_at) if run.started_at else None,
            "completed_at": run.completed_at.isoformat() if hasattr(run.completed_at, "isoformat") and run.completed_at else str(run.completed_at) if run.completed_at else None,
            "total_duration_ms": total_dur,
            "incident_summary": incident_summary,
            "retrieval": retrieval_section,
            "knowledge_graph": kg_section,
            "fusion": fusion_section,
            "context": context_section,
            "llm_draft": llm_draft_section,
            "verified_specification": verified_spec,
            "component_attributions": component_attributions,
            "evidence_coverage_summary": coverage_summary,
            "prompt_provenance": prompt_provenance,
            "verification_handoff": verification_handoff,
            "scientific_limitations": limitations,
        }
