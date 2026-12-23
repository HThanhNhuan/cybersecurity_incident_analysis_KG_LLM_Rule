"""Trace Builder service for Research Integration Trace (Phase APP-3.6B).

Reconstructs structured, provenance-preserving research traces dynamically from
persisted relational application records (GenerationRunRecord, GenerationStepRecord,
EvidenceSnapshotRecord, DetectionSpecificationRecord, SigmaRuleRecord, ValidationRunRecord).

Scientific Boundaries Enforced:
- Anti-leakage: Asserts zero evaluation label contamination.
- Graph isolation: Asserts zero EVALUATION_ONLY scopes in traversed graph edges.
- Privacy: Never persists private model reasoning, chain-of-thought, or API keys.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.application.research_trace.trace_models import (
    ConformanceTrace,
    ContextTrace,
    FailureTrace,
    FusionTrace,
    GroundingTrace,
    KnowledgeGraphTrace,
    LLMDraftTrace,
    ResearchIntegrationTrace,
    RetrievalEvidenceItemTrace,
    RetrievalTrace,
    RevisionTrace,
    SigmaTrace,
    ST1Trace,
    ST2Trace,
    TraversedEdgeTrace,
    ValidationTrace,
)
from backend.detection_spec.provider_telemetry import (
    normalize_bool_provenance,
    normalize_external_execution_verified,
)
from backend.persistence.models import GenerationRunRecord


FORBIDDEN_LEAKAGE_TERMS = {
    "ground_truth_label",
    "target_evidence_ids",
    "expected_label",
    "expected_match",
    "evaluation_answer",
}

FORBIDDEN_PRIVACY_TERMS = {
    "chain_of_thought",
    "internal_cot",
    "model_reasoning",
}


class ResearchTraceBuilder:
    """Builds a ResearchIntegrationTrace dynamically from persisted generation records."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def build_trace(self, generation_run_id: str) -> ResearchIntegrationTrace:
        """Construct a complete ResearchIntegrationTrace for a generation run.

        Args:
            generation_run_id: UUID of the target generation run.

        Returns:
            Structured ResearchIntegrationTrace object.

        Raises:
            ValueError: If generation run cannot be found or if evaluation leakage is detected.
        """
        run = self.session.query(GenerationRunRecord).filter(
            GenerationRunRecord.id == generation_run_id
        ).first()

        if run is None:
            raise ValueError(f"Generation run '{generation_run_id}' not found in database.")

        ticket = run.ticket
        steps_by_stage = {step.stage_name: step for step in (run.steps or [])}

        # 1. ST-1 Trace
        st1 = self._build_st1_trace(ticket, steps_by_stage.get("TICKET_INGESTED"))

        # 2. ST-2 Trace
        st2 = self._build_st2_trace(ticket, steps_by_stage.get("ENRICHMENT_COMPLETED"))

        # 3. Retrieval Trace
        retrieval = self._build_retrieval_trace(steps_by_stage.get("RETRIEVAL_COMPLETED"))

        # 4. Knowledge Graph Trace
        kg = self._build_kg_trace(steps_by_stage.get("KG_COMPLETED"))

        # 5. Evidence Fusion Trace
        fusion = self._build_fusion_trace(run, steps_by_stage.get("FUSION_COMPLETED"))

        # 6. Grounding Trace
        grounding = self._build_grounding_trace(steps_by_stage.get("CONTEXT_BUILT"))

        # 7. Context Trace
        context = self._build_context_trace(steps_by_stage.get("CONTEXT_BUILT"))

        # 8. LLM Draft Trace
        llm_draft = self._build_llm_draft_trace(steps_by_stage.get("DRAFT_GENERATED"))

        # 9. Validation Trace
        validation = self._build_validation_trace(run, steps_by_stage.get("SPEC_VERIFIED"))

        # 9b. Revision Trace (subordinate to Stage 8/9; APP-4.4C-SUP)
        revision = self._build_revision_trace(run, steps_by_stage.get("SPEC_VERIFIED"))

        # 10. Sigma Trace
        sigma = self._build_sigma_trace(run, steps_by_stage.get("RULE_COMPILED"))

        # 11. Conformance Trace
        conformance = self._build_conformance_trace(run, steps_by_stage.get("RULE_VALIDATED"))

        # 12. Failure Trace (if run failed)
        failure = self._build_failure_trace(run)

        # 13. Evidence & Graph-Triple 6-Stage Lineage (additive; NOT_RECORDED for historical rows)
        ev_lineage_status, ev_lineage, triple_lineage = self._extract_evidence_lineage(
            run=run,
            spec_step=steps_by_stage.get("SPEC_VERIFIED"),
            draft_step=steps_by_stage.get("DRAFT_GENERATED"),
        )

        trace = ResearchIntegrationTrace(
            trace_version="1.0.0",
            generation_run_id=run.id,
            ticket_id=ticket.ticket_id if ticket else "UNKNOWN",
            mode=run.mode,
            generation_architecture=run.generation_architecture or "UNSPECIFIED",
            generation_run_status=run.status,
            created_at=run.started_at.isoformat() if run.started_at else "",
            st1=st1,
            st2=st2,
            retrieval=retrieval,
            knowledge_graph=kg,
            fusion=fusion,
            grounding=grounding,
            context=context,
            llm_draft=llm_draft,
            validation=validation,
            revision=revision,
            sigma=sigma,
            conformance=conformance,
            failure=failure,
            evidence_lineage_status=ev_lineage_status,
            evidence_lineage=ev_lineage,
            graph_triple_lineage=triple_lineage,
        )

        # Enforce anti-leakage and evaluation isolation assertions
        self.verify_evaluation_isolation(trace)

        return trace

    def _build_st1_trace(self, ticket: Any, step: Any) -> ST1Trace:
        meta = step.step_metadata if step and step.step_metadata else {}
        observables = ticket.observables if ticket and ticket.observables else []
        obs_count = meta.get("observables_count", len(observables))
        obs_types = meta.get(
            "observable_types",
            sorted(list({o.get("type", "") for o in observables if isinstance(o, dict) and o.get("type")})),
        )
        obs_summaries = meta.get(
            "observable_summaries",
            [
                {
                    "type": o.get("type", ""),
                    "normalized_value": o.get("normalized_value", ""),
                    "role": o.get("role", ""),
                }
                for o in observables
                if isinstance(o, dict)
            ],
        )
        return ST1Trace(
            quality_gate_result=meta.get("quality_gate_result", ticket.quality_gate_result if ticket else {}),
            observable_count=obs_count,
            observable_types=obs_types,
            normalized_observable_summaries=obs_summaries,
            severity=meta.get("severity", ticket.severity if ticket else "medium"),
        )

    def _build_st2_trace(self, ticket: Any, step: Any) -> ST2Trace:
        meta = step.step_metadata if step and step.step_metadata else {}
        return ST2Trace(
            canonical_entity_ids=meta.get("canonical_entity_ids", []),
            attack_technique_ids=meta.get("attack_technique_ids", []),
            query_text=meta.get("query_text", ticket.title if ticket else None),
            grounded_reference_count=meta.get("grounded_evidence_count", 0),
            enrichment_status=step.status if step else "NOT_AVAILABLE",
        )

    def _build_retrieval_trace(self, step: Any) -> RetrievalTrace:
        if step is None:
            return RetrievalTrace(retrieval_status="NOT_AVAILABLE")
        meta = step.step_metadata or {}
        items = []
        for it in meta.get("items", []):
            items.append(RetrievalEvidenceItemTrace(
                evidence_id=it.get("evidence_id", ""),
                source_dataset=it.get("source_dataset"),
                source_uri=it.get("source_uri"),
                retrieval_score=it.get("retrieval_score"),
                canonical_entity_id=it.get("canonical_entity_id"),
                rank=it.get("rank"),
                exact_match=it.get("exact_match"),
                bm25_score=it.get("bm25_score"),
                dense_score=it.get("dense_score"),
                rrf_score=it.get("rrf_score"),
            ))
        return RetrievalTrace(
            retrieval_status=step.status,
            retrieved_count=meta.get("retrieved_count", len(items)),
            top_evidence_ids=meta.get("top_evidence_ids", [i.evidence_id for i in items[:10]]),
            evidence_items=items,
        )

    def _build_kg_trace(self, step: Any) -> KnowledgeGraphTrace:
        if step is None:
            return KnowledgeGraphTrace(kg_execution_status="NOT_AVAILABLE_FLAT_RETRIEVAL")
        meta = step.step_metadata or {}
        traversed = []
        for e in meta.get("traversed_edges", []):
            traversed.append(TraversedEdgeTrace(
                source_node=e.get("source_node", ""),
                relation=e.get("relation", ""),
                target_node=e.get("target_node", ""),
            ))
        return KnowledgeGraphTrace(
            kg_execution_status=meta.get("kg_mode", step.status),
            seed_ids=meta.get("seed_ids", []),
            candidate_node_ids=meta.get("candidate_node_ids", []),
            discovered_evidence_ids=meta.get("discovered_evidence_ids", meta.get("kg_discovered_evidence_ids", [])),
            path_count=meta.get("kg_path_count", meta.get("path_count", 0)),
            edge_count=meta.get("kg_edge_count", meta.get("edge_count", len(traversed))),
            bounded_hop_depth=meta.get("bounded_hop_depth", 2 if meta.get("kg_expanded") else 0),
            path_explanations=meta.get("path_explanations", []),
            traversed_edges=traversed,
            prospective_quarantine_status=meta.get("prospective_quarantine_status"),
            prospective_evaluation_eligible=meta.get("prospective_evaluation_eligible"),
            blocked_stats=meta.get("blocked_stats") or {},
        )

    def _build_fusion_trace(self, run: GenerationRunRecord, step: Any) -> FusionTrace:
        meta = step.step_metadata if step and step.step_metadata else {}
        snap = run.evidence_snapshot
        bundle_id = meta.get("bundle_id") or (snap.bundle_id if snap else None)
        return FusionTrace(
            fusion_status=step.status if step else "NOT_AVAILABLE",
            bundle_id=bundle_id,
            bundle_hash=None,
            supporting_evidence_ids=meta.get("supporting_evidence_ids", []),
            secondary_evidence_ids=meta.get("secondary_evidence_ids", []),
            conflict_information=meta.get("conflict_information"),
            candidate_count=meta.get("candidate_count", 0),
            selected_evidence_count=meta.get("selected_evidence_count", meta.get("supporting_evidence_count", 0)),
            provenance_summaries=meta.get("provenance_summaries", []),
            selected_evidence_ids_by_origin=meta.get("selected_evidence_ids_by_origin"),
            excluded_candidates=meta.get("excluded_candidates", []),
            graph_context_selected_triples=meta.get("graph_context_selected_triples", []),
        )

    def _build_grounding_trace(self, step: Any) -> GroundingTrace:
        if step is None:
            return GroundingTrace(grounding_status="NOT_AVAILABLE")
        meta = step.step_metadata or {}
        req_fields = meta.get("required_fields", [])
        req_logs = meta.get("required_log_sources", [])
        status = "GROUNDED" if (req_fields and req_logs) else ("FAILED" if step.status == "FAILED" else "NOT_AVAILABLE")
        return GroundingTrace(
            grounding_status=status,
            required_fields=req_fields,
            required_log_sources=req_logs,
        )

    def _build_context_trace(self, step: Any) -> ContextTrace:
        if step is None:
            return ContextTrace(context_status="NOT_AVAILABLE")
        meta = step.step_metadata or {}
        included_eids = meta.get("included_evidence_ids", [])

        # Exact missing vs zero semantics (Task 4)
        kg_count = meta.get("kg_triples_injected_count")
        if "kg_prompt_injection_status" in meta:
            kg_status = meta["kg_prompt_injection_status"]
        elif kg_count is not None:
            kg_status = f"KG_TRIPLES_INJECTED = {kg_count}"
        else:
            kg_status = "KG_PROMPT_INJECTION_NOT_RECORDED"

        selected_eids = meta.get("selected_evidence_ids", included_eids)
        ctx_selected_eids = meta.get("context_selected_evidence_ids", selected_eids)
        prompt_injected_eids = meta.get("prompt_injected_evidence_ids", [])

        return ContextTrace(
            context_status=step.status,
            evidence_bundle_id=meta.get("evidence_bundle_id") or meta.get("bundle_id"),
            included_evidence_ids=included_eids,
            selected_evidence_ids=selected_eids,
            context_selected_evidence_ids=ctx_selected_eids,
            prompt_injected_evidence_ids=prompt_injected_eids,
            kg_triples_injected_count=kg_count,
            kg_prompt_injection_status=kg_status,
            context_fingerprint=meta.get("context_fingerprint"),
            context_object_sha256=meta.get("context_object_sha256", meta.get("context_fingerprint")),
            prompt_serialized_sha256=meta.get("prompt_serialized_sha256"),
            prompt_text_sha256=meta.get("prompt_text_sha256", meta.get("prompt_serialized_sha256")),
            token_budget_estimate=meta.get("token_budget_estimate", meta.get("bounded_token_estimate")),
            included_attack_techniques=meta.get("included_attack_techniques", []),
            required_fields=meta.get("required_fields", []),
            required_log_sources=meta.get("required_log_sources", []),
            platforms=meta.get("platforms", []),
            evidence_item_count=meta.get("evidence_items_count", len(included_eids)),
            bounded_token_estimate=meta.get("bounded_token_estimate", "NOT_AVAILABLE"),
            context_truncation_diagnostics=meta.get("context_truncation_diagnostics", {}),
            context_budget=meta.get("context_budget", {}),
            context_evidence_items=meta.get("context_evidence_items", []),
            included_evidence_ids_by_origin=meta.get("included_evidence_ids_by_origin"),
            included_graph_triples=meta.get("included_graph_triples", []),
            excluded_evidence_items=meta.get("excluded_evidence_items", []),
            excluded_graph_items=meta.get("excluded_graph_items", []),
        )

    def _build_llm_draft_trace(self, step: Any) -> LLMDraftTrace:
        if step is None:
            return LLMDraftTrace(
                draft_status="NOT_AVAILABLE",
                provider_class="None",
                provider_mode="NOT_AVAILABLE",
                model_identifier=None,
            )
        meta = step.step_metadata or {}
        prov_cls = meta.get("provider_class", "None")
        raw_tel = meta.get("provider_telemetry")
        tel_dict = raw_tel if isinstance(raw_tel, dict) else None
        has_recorded_tel = bool(tel_dict and tel_dict.get("invocation_id"))
        tel_status = "RECORDED" if has_recorded_tel else "NOT_RECORDED"

        inferred_from_class = False
        if "provider_mode" in meta:
            prov_mode = meta["provider_mode"]
        elif prov_cls and prov_cls != "None":
            inferred_from_class = True
            if prov_cls in ("GeminiProvider", "OpenAIResponsesProvider"):
                prov_mode = "EXTERNAL_LIVE_PROVIDER"
            elif prov_cls == "ControlledDemoLLMProvider" or prov_cls in (
                "FakeLLMProvider",
                "ControlledTestLLMProvider",
                "LiveLLMProvider",
            ) or any(k in prov_cls for k in ("Mock", "Fake", "Controlled", "Deterministic", "Test")):
                prov_mode = "CONTROLLED_TEST_PROVIDER"
            else:
                prov_mode = "UNKNOWN_UNVERIFIED_PROVIDER"
        else:
            prov_mode = "NOT_AVAILABLE"

        model_id = meta.get("model_identifier") if prov_mode != "NOT_AVAILABLE" else None

        if has_recorded_tel and tel_dict is not None:
            raw_id_source = tel_dict.get("provider_identity_source") or meta.get("provider_identity_source")
            prov_trusted_ext = normalize_bool_provenance(
                tel_dict.get("provider_trusted_external"),
                present=("provider_trusted_external" in tel_dict),
            )
            if raw_id_source == "SPOOFED_CLASS_IDENTITY_MISMATCH":
                id_verification = "SPOOFED_REJECTED"
            elif raw_id_source in ("EXPLICIT_TRUSTED_IMPLEMENTATION", "EXPLICIT_CLASS_ALLOWLIST") and prov_trusted_ext is True:
                id_verification = "VERIFIED_EXACT_IMPLEMENTATION"
            elif prov_mode == "CONTROLLED_TEST_PROVIDER":
                id_verification = "RECORDED_NON_EXTERNAL"
            else:
                id_verification = "UNVERIFIED"

            ext_verified = normalize_external_execution_verified(
                tel_dict.get("external_execution_verified"),
                present=("external_execution_verified" in tel_dict),
                telemetry=tel_dict,
                require_telemetry_corroboration=True,
            )
            exec_origin = tel_dict.get("execution_origin")
            tx_kind = tel_dict.get("transport_kind")
            ep_cls = tel_dict.get("endpoint_classification")
            eff_ep = tel_dict.get("effective_endpoint")
            vendor_prov = tel_dict.get("vendor_execution_provenance")
            sci_elig = tel_dict.get("scientific_eligibility")
            req_model = tel_dict.get("requested_model")
            run_model = tel_dict.get("runtime_model")
            exec_status = tel_dict.get("execution_status")
            fp_scope = tel_dict.get("fingerprint_scope")
            req_fp = tel_dict.get("request_fingerprint_sha256")
            prov_req_id = tel_dict.get("provider_request_id")
            att_count = tel_dict.get("attempt_count")
            tx_disp_count = tel_dict.get("transport_dispatch_count")
            tx_resp_count = tel_dict.get("transport_response_count")
            ext_disp_count = tel_dict.get("actual_external_dispatch_count")
            ext_resp_count = tel_dict.get("external_response_count")
            http_sc = tel_dict.get("http_status")
            in_tok = tel_dict.get("prompt_tokens")
            out_tok = tel_dict.get("completion_tokens")
            tot_tok = tel_dict.get("total_tokens")
            err_code = tel_dict.get("sanitized_error_code")
            err_msg = tel_dict.get("sanitized_error_message")
            inv_id = tel_dict.get("invocation_id")
        else:
            # R2-04 & R2-03: Historical or uninstrumented metadata is NEVER verified identity or verified execution
            prov_trusted_ext = False if (prov_cls and prov_cls != "None") else None
            if inferred_from_class:
                raw_id_source = "HISTORICAL_CLASS_NAME_INFERENCE"
                id_verification = "HISTORICAL_INFERRED_UNVERIFIED"
            elif prov_cls and prov_cls != "None":
                raw_id_source = meta.get("provider_identity_source") or "HISTORICAL_LEGACY_METADATA_UNVERIFIED"
                id_verification = "HISTORICAL_UNVERIFIED"
            else:
                raw_id_source = meta.get("provider_identity_source")
                id_verification = "NOT_AVAILABLE"

            ext_verified = normalize_external_execution_verified(
                meta.get("external_execution_verified"),
                present=("external_execution_verified" in meta),
                telemetry=None,
                require_telemetry_corroboration=True,
            )
            exec_origin = meta.get("execution_origin")
            tx_kind = meta.get("transport_kind")
            ep_cls = meta.get("endpoint_classification")
            eff_ep = meta.get("effective_endpoint")
            vendor_prov = meta.get("vendor_execution_provenance")
            sci_elig = meta.get("scientific_eligibility")
            req_model = meta.get("requested_model")
            run_model = meta.get("runtime_model")
            exec_status = meta.get("execution_status")
            fp_scope = meta.get("fingerprint_scope")
            req_fp = meta.get("request_fingerprint_sha256")
            prov_req_id = meta.get("provider_request_id")
            att_count = meta.get("attempt_count")
            tx_disp_count = meta.get("transport_dispatch_count")
            tx_resp_count = meta.get("transport_response_count")
            ext_disp_count = meta.get("actual_external_dispatch_count")
            ext_resp_count = meta.get("external_response_count")
            http_sc = meta.get("http_status")
            in_tok = meta.get("prompt_tokens")
            out_tok = meta.get("completion_tokens")
            tot_tok = meta.get("total_tokens")
            err_code = meta.get("sanitized_error_code")
            err_msg = meta.get("sanitized_error_message")
            inv_id = meta.get("invocation_id")

        return LLMDraftTrace(
            draft_status=meta.get("draft_status", step.status),
            provider_class=prov_cls,
            provider_mode=prov_mode,
            model_identifier=model_id,
            draft_generated=meta.get("draft_generated", step.status == "SUCCESS"),
            draft_title=meta.get("draft_title") or meta.get("title"),
            draft_sha256=meta.get("draft_sha256"),
            context_fingerprint=meta.get("context_fingerprint"),
            prompt_serialized_sha256=meta.get("prompt_serialized_sha256"),
            prompt_text_sha256=meta.get("prompt_text_sha256", meta.get("prompt_serialized_sha256")),
            system_prompt_sha256=meta.get("system_prompt_sha256"),
            user_prompt_sha256=meta.get("user_prompt_sha256"),
            prompt_capture_status=meta.get("prompt_capture_status", "NOT_RECORDED"),
            system_prompt_char_count=meta.get("system_prompt_char_count"),
            user_prompt_char_count=meta.get("user_prompt_char_count"),
            persisted_system_prompt_text=meta.get("persisted_system_prompt_text"),
            persisted_user_prompt_text=meta.get("persisted_user_prompt_text"),
            prompt_injected_evidence_ids=meta.get("prompt_injected_evidence_ids", []),
            prompt_evidence_body_included_ids=meta.get("prompt_evidence_body_included_ids", []),
            draft_artifact_type=meta.get("draft_artifact_type", "PARSED_NORMALIZED_SPECIFICATION_DRAFT"),
            raw_provider_response_captured=meta.get("raw_provider_response_captured", False),
            draft_schema_version=meta.get("draft_schema_version", "1.0"),
            draft_evidence_ids=meta.get("draft_evidence_ids", []),
            draft_attack_technique_ids=meta.get("draft_attack_technique_ids", []),
            draft=meta.get("draft"),
            ui_derived_concise_objective=meta.get("ui_derived_concise_objective"),
            objective_summary_origin=meta.get("objective_summary_origin", "UI_DERIVED_SUMMARY_NOT_LLM_OUTPUT"),
            draft_condition_grounding=meta.get("draft_condition_grounding", []),
            validation_status=meta.get("validation_status"),
            verified_spec_id=meta.get("verified_spec_id"),
            provider_telemetry_status=tel_status,
            invocation_id=inv_id,
            provider_trusted_external=prov_trusted_ext,
            provider_identity_source=raw_id_source,
            provider_identity_verification=id_verification,
            execution_origin=exec_origin,
            transport_kind=tx_kind,
            endpoint_classification=ep_cls,
            effective_endpoint=eff_ep,
            vendor_execution_provenance=vendor_prov,
            scientific_eligibility=sci_elig,
            requested_model=req_model,
            runtime_model=run_model,
            execution_status=exec_status,
            external_execution_verified=ext_verified,
            fingerprint_scope=fp_scope,
            request_fingerprint_sha256=req_fp,
            provider_request_id=prov_req_id,
            attempt_count=att_count,
            transport_dispatch_count=tx_disp_count,
            transport_response_count=tx_resp_count,
            actual_external_dispatch_count=ext_disp_count,
            external_response_count=ext_resp_count,
            http_status=http_sc,
            prompt_tokens=in_tok,
            completion_tokens=out_tok,
            total_tokens=tot_tok,
            sanitized_error_code=err_code,
            sanitized_error_message=err_msg,
            provider_telemetry=tel_dict,
            citation_status=meta.get("citation_status"),
            cited_evidence_ids_by_origin=meta.get("cited_evidence_ids_by_origin"),
            unknown_cited_evidence_ids=meta.get("unknown_cited_evidence_ids", []),
            prompt_exposure_verification=meta.get("prompt_exposure_verification"),
        )

    def _build_validation_trace(self, run: GenerationRunRecord, step: Any) -> ValidationTrace:
        meta = step.step_metadata if step and step.step_metadata else {}
        spec = run.detection_specification
        status = meta.get("validation_status") or (spec.validation_status if spec else (step.status if step else "NOT_AVAILABLE"))
        conf = meta.get("validated_confidence") or (spec.validated_confidence if spec else None)
        reasons = meta.get("public_validation_reasons") or meta.get("validation_messages") or []
        verified_id = meta.get("verified_spec_id") or (spec.id if spec else None)
        verified_spec_dict = meta.get("verified_specification")
        if verified_spec_dict is None and spec is not None:
            verified_spec_dict = {
                "id": spec.id,
                "title": spec.title,
                "validation_status": spec.validation_status,
                "validated_confidence": spec.validated_confidence,
                "attack_techniques": spec.attack_techniques,
                "log_source": spec.log_source,
                "selection_conditions": spec.selection_conditions,
                "filters": spec.filters,
                "condition": spec.condition,
                "spec_hash": spec.spec_hash,
            }
        return ValidationTrace(
            validation_status=status,
            confidence=conf,
            validation_issue_count=meta.get("validation_issue_count", len(reasons)),
            public_validation_reasons=reasons,
            field_decisions=meta.get("field_decisions", []),
            allowed_schema=meta.get("allowed_schema", {}),
            applied_constraints=meta.get("applied_constraints", []),
            failure_category=meta.get("failure_category"),
            sigma_compilation_blocked=meta.get("sigma_compilation_blocked", status != "VERIFIED"),
            verified_specification=verified_spec_dict,
            verified_spec_id=verified_id,
            claim_attribution_result=meta.get("claim_attribution_result"),
        )

    def _extract_evidence_lineage(
        self,
        *,
        run: GenerationRunRecord,
        spec_step: Any,
        draft_step: Any,
    ) -> tuple[str, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Extract 6-stage evidence & triple lineage without backfilling legacy rows."""
        for st in (spec_step, draft_step):
            if st is not None and isinstance(getattr(st, "step_metadata", None), dict):
                ev_lin = st.step_metadata.get("evidence_lineage")
                tr_lin = st.step_metadata.get("graph_triple_lineage")
                if isinstance(ev_lin, dict):
                    return "RECORDED", ev_lin, tr_lin if isinstance(tr_lin, dict) else None
        snap = getattr(run, "evidence_snapshot", None)
        snap_json = getattr(snap, "summary_json", None) if snap else None
        if isinstance(snap_json, dict) and isinstance(snap_json.get("evidence_lineage"), dict):
            ev_lin = snap_json["evidence_lineage"]
            tr_lin = snap_json.get("graph_triple_lineage")
            return "RECORDED", ev_lin, tr_lin if isinstance(tr_lin, dict) else None
        return "NOT_RECORDED", None, None

    def _build_revision_trace(self, run: GenerationRunRecord, step: Any) -> RevisionTrace:
        meta = (step.step_metadata or {}).get("revision") if step and step.step_metadata else None
        if not meta:
            return RevisionTrace(revision_status="REVISION_NOT_RECORDED")
        from backend.persistence.models import DraftRevisionAttemptRecord

        rows = (
            self.session.query(DraftRevisionAttemptRecord)
            .filter(DraftRevisionAttemptRecord.generation_run_id == run.id)
            .order_by(DraftRevisionAttemptRecord.attempt_index)
            .all()
        )
        attempts: List[Dict[str, Any]] = []
        for r in rows:
            p = r.payload or {}
            reval = p.get("revalidation") or {}
            attempts.append({
                "attempt_id": r.id,
                "attempt_index": r.attempt_index,
                "parent_attempt_id": r.parent_attempt_id,
                "engine_class": r.engine_class,
                "execution_mode": r.execution_mode,
                "provenance_category": r.provenance_category,
                "prompt_sha256": r.prompt_sha256,
                "feedback_sha256": r.feedback_sha256,
                "original_validation_status": r.original_validation_status,
                "applied_error_codes": r.applied_error_codes,
                "feedback": p.get("feedback"),
                "transformations": p.get("transformations"),
                "unrepairable": p.get("unrepairable"),
                "original_draft_sha256": r.original_draft_sha256,
                "revised_draft_sha256": r.revised_draft_sha256,
                "revised_draft": p.get("revised_draft"),
                "revalidation_status": reval.get("status"),
                "revalidation_messages": reval.get("messages"),
                "revalidation_constraints": reval.get("applied_constraints"),
                "preservation": p.get("preservation"),
                "status": r.status,
                "failure_reason": r.failure_reason,
                "duration_ms": r.duration_ms,
                "token_usage": p.get("token_usage"),
                "cost_usd": p.get("cost_usd"),
            })
        return RevisionTrace(
            revision_status=meta.get("status", "REVISION_NOT_RECORDED"),
            policy=meta.get("policy"),
            revision_session_id=meta.get("revision_session_id"),
            original_draft_id=meta.get("original_draft_id"),
            original_draft_sha256=meta.get("original_draft_sha256"),
            final_draft_sha256=meta.get("final_draft_sha256"),
            attempt_count=meta.get("attempt_count", 0),
            stop_reason=meta.get("stop_reason"),
            final_status=meta.get("final_status"),
            attempts=attempts,
        )

    def _build_sigma_trace(self, run: GenerationRunRecord, step: Any) -> SigmaTrace:
        meta = step.step_metadata if step and step.step_metadata else {}
        rule = run.sigma_rules[0] if run.sigma_rules else None
        return SigmaTrace(
            rule_id=meta.get("rule_id") or (rule.id if rule else None),
            logical_rule_id=rule.logical_rule_id if rule else None,
            version=rule.version if rule else None,
            status=rule.status if rule else None,
            sigma_title=meta.get("sigma_title") or (rule.title if rule else None),
            sigma_level=meta.get("sigma_level") or (rule.level if rule else None),
            sigma_logsource=meta.get("sigma_logsource") or (rule.manifest.get("logsource") if rule and rule.manifest else None),
            rule_artifact_path=rule.artifact_path if rule else None,
        )

    def _build_conformance_trace(self, run: GenerationRunRecord, step: Any) -> ConformanceTrace:
        meta = step.step_metadata if step and step.step_metadata else {}
        rule = run.sigma_rules[0] if run.sigma_rules else None
        val_run = rule.validation_runs[0] if rule and rule.validation_runs else None
        conf_status = meta.get("conformance_status") or (val_run.conformance_status if val_run else (step.status if step else "NOT_AVAILABLE"))
        return ConformanceTrace(
            external_validation_status=conf_status,
            parser_status=meta.get("parser_status", "PASS" if val_run and val_run.pysigma_valid else "NOT_AVAILABLE"),
            schema_status=meta.get("schema_status", "PASS" if val_run and val_run.schema_valid else "NOT_AVAILABLE"),
            error_count=meta.get("error_count", 0),
            warning_count=meta.get("warning_count", 0),
        )

    def _build_failure_trace(self, run: GenerationRunRecord) -> Optional[FailureTrace]:
        if run.status != "FAILED":
            return None
        last_completed = None
        for step in sorted(run.steps or [], key=lambda s: s.step_order):
            if step.status == "SUCCESS":
                last_completed = step.stage_name
        return FailureTrace(
            last_completed_stage=last_completed,
            failed_stage=run.current_stage,
            public_error_code=run.error_code,
            public_reason=run.safe_error_message,
        )

    @classmethod
    def verify_evaluation_isolation(cls, trace: ResearchIntegrationTrace) -> None:
        """Assert zero evaluation label leakage and enforce strict research boundaries.

        Recursively inspects the serialized trace dictionary.
        Raises:
            ValueError: If any forbidden evaluation label or privacy-violating string is detected.
        """
        trace_dict = trace.model_dump()

        def _check_node(node: Any, path: str = "") -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    key_lower = str(k).lower()
                    for term in FORBIDDEN_LEAKAGE_TERMS:
                        if term in key_lower:
                            raise ValueError(f"Evaluation leakage detected at '{path}.{k}': forbidden term '{term}'")
                    for term in FORBIDDEN_PRIVACY_TERMS:
                        if term in key_lower:
                            raise ValueError(f"Privacy boundary violation at '{path}.{k}': forbidden term '{term}'")
                    _check_node(v, f"{path}.{k}" if path else str(k))
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    _check_node(item, f"{path}[{idx}]")
            elif isinstance(node, str):
                val_lower = node.lower()
                for term in FORBIDDEN_LEAKAGE_TERMS:
                    if term in val_lower:
                        raise ValueError(f"Evaluation leakage detected in value at '{path}': forbidden term '{term}'")
                for term in FORBIDDEN_PRIVACY_TERMS:
                    if term in val_lower:
                        raise ValueError(f"Privacy boundary violation in value at '{path}': forbidden term '{term}'")
                if "sk-" in node:
                    raise ValueError(f"API key pattern detected at '{path}'")

        _check_node(trace_dict)

        # Assert no EVALUATION_ONLY scope in KnowledgeGraph trace
        for edge in trace.knowledge_graph.traversed_edges:
            rel = edge.relation.upper()
            if "EVALUAT" in rel or "EVALUATION" in edge.source_node.upper() or "EVALUATION" in edge.target_node.upper():
                raise ValueError(f"Evaluation edge detected in KnowledgeGraphTrace: {edge}")

