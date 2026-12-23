"""Generation workflow application service.

Orchestrates detection rule generation across two modes:
1. FROZEN_DEMO: Re-uses authoritative frozen artifacts without live LLM calls,
   projecting existing deterministic seeded records idempotently.
2. LIVE_GENERATION: Executes research pipeline on custom tickets, failing closed
   with APPLICATION_INTEGRATION_BLOCKER if upstream runtime research services or grounding
   contracts are unavailable, or LLM_GENERATION_DISABLED if OPENAI_LIVE_ENABLED is false.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml
from sqlalchemy.orm import Session

from backend.application.dto.generation_dto import GenerationRunDTO
from backend.application.dto.rule_dto import SigmaRuleDTO
from backend.application.seed.authoritative_seed_loader import (
    AUTHORITATIVE_CASES,
    AuthoritativeSeedLoader,
    _deterministic_uuid,
)
from backend.detection_spec.context_assembler import DetectionContextAssembler
from backend.detection_spec.context_models import DetectionGenerationContext
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_serializer import compute_detection_spec_hash
from backend.detection_spec.detection_spec_service import DetectionSpecificationService
from backend.detection_spec.detection_spec_validator import (
    DetectionSpecValidator,
    _normalize_lineage_origin,
)
from backend.detection_spec.prompt_exposure_verifier import verify_serialized_prompt_exposure
from backend.graph.expansion.traversal_policy import TraversalPolicy
from backend.detection_spec.provider_telemetry import (
    AttemptOutcomeRecord,
    ProviderExecutionTelemetry,
    classify_provider_identity,
    compute_request_fingerprint,
    compute_scientific_eligibility,
    new_invocation_id,
    resolve_provider_identity,
    sanitize_provider_text,
    utc_now_iso,
)
from backend.fusion.evidence_fusion_service import EvidenceFusionService
from backend.fusion.fusion_models import EvidenceBundle
from backend.persistence.models import (
    DetectionSpecificationRecord,
    EvidenceSnapshotRecord,
    GenerationRunRecord,
    GenerationStepRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
    TranslationRunRecord,
    ValidationRunRecord,
)
from backend.persistence.repositories import (
    GenerationRunRepository,
    SecurityTicketRepository,
    SigmaRuleRepository,
    TranslationRunRepository,
    ValidationRunRepository,
)
from backend.rule_backend.splunk_backend_adapter import SplunkBackendAdapter
from backend.rule_generation import DeterministicSigmaCompiler
from backend.rule_validation import ExternalSigmaValidator
from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
from backend.tickets.ticket_ingestion_service import TicketIngestionService
from backend.tickets.ticket_models import NormalizedSecurityTicket, RawSecurityTicketInput


def get_deterministic_uuid(case_id: str, entity_name: str) -> str:
    """Public helper to get deterministic UUIDs matching AuthoritativeSeedLoader."""
    return _deterministic_uuid(case_id, entity_name)


class GenerationWorkflowService:
    """Application service for the detection rule generation lifecycle."""

    def __init__(
        self,
        session: Session,
        llm_provider: Optional[Any] = None,
        retriever: Optional[Any] = None,
        graph_service: Optional[Any] = None,
        fusion_service: Optional[EvidenceFusionService] = None,
        grounding_adapter: Optional[Any] = None,
        repo_root: Optional[Path] = None,
        revision_policy: Optional[str] = None,
        revision_engine: Optional[Any] = None,
        enable_single_turn_llm_repair: bool = False,
    ) -> None:
        self.session = session
        self.revision_policy = revision_policy
        self.revision_engine = revision_engine
        self.enable_single_turn_llm_repair = bool(enable_single_turn_llm_repair)
        self.llm_provider = llm_provider
        self.retriever = retriever
        self.graph_service = graph_service
        self.fusion_service = fusion_service or EvidenceFusionService()
        self.grounding_adapter = grounding_adapter
        self.repo_root = repo_root or Path(__file__).resolve().parent.parent.parent.parent
        self.ticket_repo = SecurityTicketRepository(session)
        self.gen_repo = GenerationRunRepository(session)
        self.rule_repo = SigmaRuleRepository(session)
        self.val_repo = ValidationRunRepository(session)
        self.trans_repo = TranslationRunRepository(session)

    def run_generation(
        self,
        ticket_id: str,
        mode: str = "FROZEN_DEMO",
        case_id: Optional[str] = None,
        logical_rule_id: Optional[str] = None,
        methodology: str = "legacy_v1",
        provider_mode: Optional[str] = None,
        existing_run_id: Optional[str] = None,
    ) -> Tuple[GenerationRunDTO, Optional[SigmaRuleDTO]]:
        """Execute detection rule generation workflow.

        Args:
            ticket_id: UUID or business ticket_id of the ticket.
            mode: FROZEN_DEMO or LIVE_GENERATION.
            case_id: Optional case identifier for FROZEN_DEMO.
            logical_rule_id: Optional logical rule group ID.

        Returns:
            Tuple of (GenerationRunDTO, Optional[SigmaRuleDTO]).
        """
        if mode == "FROZEN_DEMO":
            resolved_case = case_id or "case_01_powershell_encoded"
            return self.open_frozen_case(resolved_case)
        elif mode == "LIVE_GENERATION":
            if methodology not in ("task03j_e2_brgdg_v1", "legacy_v1"):
                raise ValueError(f"Unsupported generation methodology: {methodology}")
            ticket = self.ticket_repo.get_by_id(ticket_id)
            if not ticket:
                ticket = self.ticket_repo.get_by_ticket_id(ticket_id)
            if not ticket:
                raise ValueError(f"Security ticket not found for id/ticket_id: {ticket_id}")
            return self._run_live_generation(
                ticket,
                logical_rule_id,
                methodology=methodology,
                provider_mode=provider_mode,
                existing_run_id=existing_run_id,
            )
        else:
            raise ValueError(f"Unsupported generation mode: {mode}")

    def create_pending_run(
        self,
        *,
        ticket_id: str,
        methodology: str = "task03j_e2_brgdg_v1",
    ) -> GenerationRunDTO:
        """Persist a RUNNING GenerationRunRecord before asynchronous execution."""
        if methodology not in ("task03j_e2_brgdg_v1", "legacy_v1"):
            raise ValueError(f"Unsupported generation methodology: {methodology}")
        ticket = self.ticket_repo.get_by_id(ticket_id) or self.ticket_repo.get_by_ticket_id(ticket_id)
        if not ticket:
            raise ValueError(f"Security ticket not found for id/ticket_id: {ticket_id}")
        existing_running = (
            self.session.query(GenerationRunRecord)
            .filter(
                GenerationRunRecord.ticket_id == ticket.id,
                GenerationRunRecord.status == "RUNNING",
            )
            .first()
        )
        if existing_running is not None:
            raise RuntimeError(f"DUPLICATE_RUNNING_GENERATION:{existing_running.id}")

        is_e2 = methodology == "task03j_e2_brgdg_v1"
        run_id = str(uuid.uuid4())
        run_record = GenerationRunRecord(
            id=run_id,
            ticket_id=ticket.id,
            mode="LIVE_GENERATION",
            status="RUNNING",
            current_stage="CREATED",
            research_checkpoint="task03j_e2_brgdg_v1" if is_e2 else "f38dd00",
            authoritative_case_id=None,
            generation_architecture="task03j_e2_brgdg_v1" if is_e2 else ("KG_ASSISTED" if self.graph_service is not None else "FLAT_RETRIEVAL_NO_KG"),
            started_at=datetime.now(timezone.utc),
        )
        self.gen_repo.save(run_record)
        self.gen_repo.add_step(
            GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="CREATED",
                step_order=1,
                status="SUCCESS",
                execution_mode="EXECUTED",
                duration_ms=None,
            )
        )
        self.session.commit()
        reloaded = self.gen_repo.get_by_id(run_id)
        steps = self.gen_repo.get_steps(run_id)
        return GenerationRunDTO.from_record(reloaded or run_record, steps=steps)

    def open_frozen_case(self, case_id: str) -> Tuple[GenerationRunDTO, Optional[SigmaRuleDTO]]:
        """Resolve and project authoritative frozen research case records.

        Guarantees:
        - Re-uses deterministic records created by AuthoritativeSeedLoader.
        - Idempotent: Zero duplicate rules, versions, or runs created on repeated calls.
        - Historical stage durations are None (null) with execution_mode = IMPORTED_FROZEN or NOT_AVAILABLE.
        """
        run_uuid = get_deterministic_uuid(case_id, "generation_run")
        run_rec = self.gen_repo.get_by_id(run_uuid)

        # If not seeded yet in database, load deterministically via AuthoritativeSeedLoader
        if not run_rec:
            case_cfg = next((c for c in AUTHORITATIVE_CASES if c["case_id"] == case_id), None)
            if not case_cfg:
                raise ValueError(f"Unknown frozen case ID: {case_id}")
            loader = AuthoritativeSeedLoader(self.session, self.repo_root)
            loader._seed_case(case_cfg)
            self.session.commit()
            run_rec = self.gen_repo.get_by_id(run_uuid)

        rule_uuid = get_deterministic_uuid(case_id, "sigma_rule_v1")
        rule_rec = self.rule_repo.get_by_id(rule_uuid)

        steps = self.gen_repo.get_steps(run_uuid)
        run_dto = GenerationRunDTO.from_record(run_rec, steps=steps)
        rule_dto = SigmaRuleDTO.from_record(rule_rec) if rule_rec else None
        return run_dto, rule_dto

    def build_generation_context(
        self, ticket: SecurityTicketRecord
    ) -> Dict[str, Any]:
        """Execute Stages 1-7 (Ingestion through Context Assembly) to construct a bounded generation context.

        Shared public harness ensuring identical research context construction across both
        runtime live generation workflow and offline/repetition stability experiments.

        Pipeline Stages:
        1. ST-1: Ticket Ingestion & Normalization
        2. ST-2: Ticket Enrichment
        3. Stage 4: Hybrid Retrieval & Ranking
        4. Stage 5: Knowledge Graph Expansion & Discovery
        5. Stage 6: Evidence Fusion & Candidate Attribution
        6. Stage 7: Authoritative Grounding & Detection Context Assembly

        Returns:
            Dict containing:
            - context: DetectionGenerationContext
            - ticket_id: str
            - generation_architecture: str ("KG_ASSISTED" | "FLAT_RETRIEVAL_NO_KG")
            - retrieval_mode: str (e.g. "HYBRID_BM25_DENSE_RRF")
            - kg_mode: str ("EXECUTED" | "NOT_AVAILABLE_FLAT_RETRIEVAL")
            - kg_candidate_count: int
            - kg_path_count: int
            - bundle_id: str
            - context_fingerprint: str (SHA-256)
            - bundle: EvidenceBundle
            - enriched_ticket: Any
            - retrieval_results: List[Any]
            - global_retrieval_trace: Dict[str, Any]
        """
        # 1. ST-1: Ingest & Normalize
        sev = ticket.severity.lower() if ticket.severity else "medium"
        raw_input = RawSecurityTicketInput(
            source="analyst_manual",
            page_title=ticket.title,
            raw_text=ticket.raw_content,
            severity=sev,
        )
        norm_ticket = TicketIngestionService().ingest(raw_input)

        # 2. ST-2: Enrich
        enriched_ticket = TicketEnrichmentService().enrich(norm_ticket)

        # 3. Stage 4: Retrieval
        if self.retriever is None:
            raise ValueError("No retriever configured on GenerationWorkflowService.")

        if hasattr(self.retriever, "retrieve_for_ticket"):
            raw_ret = self.retriever.retrieve_for_ticket(enriched_ticket)
        elif hasattr(self.retriever, "retrieve"):
            from backend.tickets.enrichment.enrichment_serializer import (
                enriched_ticket_to_retrieval_input,
            )

            ret_in = enriched_ticket_to_retrieval_input(enriched_ticket)
            sig = inspect.signature(self.retriever.retrieve)
            kwargs: Dict[str, Any] = {
                "iocs": ret_in.get("iocs"),
                "attack_ids": ret_in.get("attack_ids"),
                "canonical_ids": ret_in.get("canonical_ids"),
            }
            if "query_text" in sig.parameters:
                kwargs["query_text"] = ret_in.get("query_text", "")

            raw_ret = self.retriever.retrieve(**kwargs)
        else:
            raise ValueError("Retriever does not implement retrieve or retrieve_for_ticket.")

        if isinstance(raw_ret, tuple):
            retrieval_results = raw_ret[0]
            global_trace = raw_ret[1] if len(raw_ret) > 1 and isinstance(raw_ret[1], dict) else {}
        else:
            retrieval_results = raw_ret
            global_trace = {}

        raw_mode = global_trace.get("mode") if isinstance(global_trace, dict) else None
        if raw_mode and isinstance(raw_mode, str) and raw_mode.strip():
            raw_mode_clean = raw_mode.strip()
            if "hybrid_rrf" in raw_mode_clean.lower():
                retrieval_mode = "HYBRID_BM25_DENSE_RRF"
            else:
                retrieval_mode = raw_mode_clean.upper()
        else:
            retrieval_mode = "RETRIEVAL_MODE_NOT_REPORTED"

        # 4. Stage 5: Knowledge Graph Expansion
        kg_result = None
        has_compatible_kg_interface = False
        kg_discovered_eids: Optional[List[str]] = None
        kg_paths: Optional[List[str]] = None
        kg_edges: Optional[List[Any]] = None
        kg_method_d_candidates: Optional[Any] = None
        kg_runtime_graph: Optional[Any] = None
        kg_evidence_catalog: Optional[Any] = None
        kg_mode = "NOT_AVAILABLE_FLAT_RETRIEVAL"

        if self.graph_service is not None:
            seed_eids = [
                getattr(r, "evidence_id", "")
                for r in (retrieval_results or [])
                if getattr(r, "evidence_id", "")
            ]
            if hasattr(self.graph_service, "expand"):
                sig = inspect.signature(self.graph_service.expand)
                if "ticket" in sig.parameters and "retrieval_results" in sig.parameters:
                    kg_result = self.graph_service.expand(
                        ticket=enriched_ticket, retrieval_results=retrieval_results
                    )
                elif "seed_evidence_ids" in sig.parameters:
                    kg_result = self.graph_service.expand(seed_evidence_ids=seed_eids)
                else:
                    try:
                        kg_result = self.graph_service.expand(
                            ticket=enriched_ticket, retrieval_results=retrieval_results
                        )
                    except TypeError:
                        kg_result = self.graph_service.expand(seed_evidence_ids=seed_eids)
            elif hasattr(self.graph_service, "rerank"):
                kg_result = self.graph_service.rerank(
                    ticket=enriched_ticket, flat_results=retrieval_results
                )
            elif callable(self.graph_service):
                kg_result = self.graph_service(enriched_ticket, retrieval_results)
            else:
                kg_result = getattr(self.graph_service, "result", self.graph_service)

            if isinstance(kg_result, dict):
                kg_discovered_eids = kg_result.get("discovered_evidence_ids")
                kg_paths = kg_result.get("path_explanations")
                kg_edges = kg_result.get("traversed_edges")
                kg_method_d_candidates = kg_result.get("method_d_candidates") or kg_result.get("ranked_candidates")
                kg_runtime_graph = kg_result.get("runtime_graph")
                kg_evidence_catalog = kg_result.get("evidence_catalog")
            elif kg_result is not None:
                kg_discovered_eids = getattr(kg_result, "discovered_evidence_ids", None)
                kg_paths = getattr(kg_result, "path_explanations", None)
                kg_edges = getattr(kg_result, "traversed_edges", None)
                kg_method_d_candidates = getattr(kg_result, "method_d_candidates", None) or getattr(
                    kg_result, "ranked_candidates", None
                )
                kg_runtime_graph = getattr(kg_result, "runtime_graph", None) or getattr(
                    self.graph_service, "graph", None
                )
                kg_evidence_catalog = getattr(kg_result, "evidence_catalog", None)

            has_compatible_kg_interface = any(
                x is not None
                for x in [
                    kg_discovered_eids,
                    kg_paths,
                    kg_edges,
                    kg_method_d_candidates,
                    kg_runtime_graph,
                    kg_evidence_catalog,
                ]
            )
            if has_compatible_kg_interface:
                kg_mode = "EXECUTED"

        # Explicitly check if KG contributed actual non-empty content to fusion
        kg_contributed_to_fusion = bool(
            (kg_discovered_eids and len(kg_discovered_eids) > 0)
            or (kg_paths and len(kg_paths) > 0)
            or (kg_edges and len(kg_edges) > 0)
            or (kg_method_d_candidates and len(kg_method_d_candidates) > 0)
        )

        generation_architecture = (
            "KG_ASSISTED"
            if (self.graph_service is not None and kg_contributed_to_fusion)
            else "FLAT_RETRIEVAL_NO_KG"
        )

        # 5. Stage 6: Evidence Fusion
        fuse_kwargs: Dict[str, Any] = {
            "ticket": enriched_ticket,
            "flat_results": retrieval_results,
        }
        if self.graph_service is not None and kg_contributed_to_fusion:
            if kg_method_d_candidates:
                fuse_kwargs["method_d_candidates"] = kg_method_d_candidates
            if kg_discovered_eids:
                fuse_kwargs["discovered_evidence_ids"] = kg_discovered_eids
            if kg_paths:
                fuse_kwargs["path_explanations"] = kg_paths
            if kg_edges:
                fuse_kwargs["traversed_edges"] = kg_edges
            if kg_runtime_graph is not None:
                fuse_kwargs["runtime_graph"] = kg_runtime_graph
            if kg_evidence_catalog is not None:
                fuse_kwargs["evidence_catalog"] = kg_evidence_catalog

        bundle = self.fusion_service.fuse(**fuse_kwargs)

        # 6. Apply authoritative grounding contracts
        if self.grounding_adapter is not None:
            if hasattr(self.grounding_adapter, "apply_grounding"):
                self.grounding_adapter.apply_grounding(bundle, enriched_ticket)
            elif callable(self.grounding_adapter):
                self.grounding_adapter(bundle, enriched_ticket)

        if not bundle.detection_context.required_fields or not bundle.detection_context.required_log_sources:
            raise ValueError(
                f"Authoritative runtime grounding contract is not available for ticket {ticket.ticket_id}."
            )

        # 7. Assemble bounded generation context
        ctx = DetectionContextAssembler.assemble(ticket=enriched_ticket, bundle=bundle)

        kg_cand_count = (
            len(kg_discovered_eids)
            if kg_discovered_eids is not None
            else (len(kg_method_d_candidates) if kg_method_d_candidates is not None else 0)
        )
        kg_path_count = len(kg_paths) if kg_paths is not None else 0

        # Record provenance metadata
        ctx.context_provenance["generation_architecture"] = generation_architecture
        ctx.context_provenance["retrieval_mode"] = retrieval_mode
        ctx.context_provenance["kg_mode"] = kg_mode
        ctx.context_provenance["kg_contributed_to_fusion"] = kg_contributed_to_fusion
        ctx.context_provenance["kg_candidate_count"] = kg_cand_count
        ctx.context_provenance["kg_path_count"] = kg_path_count
        ctx.context_provenance["bundle_id"] = bundle.bundle_id

        raw_json = ctx.model_dump_json(indent=2)
        fp = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

        return {
            "ticket_id": ticket.ticket_id,
            "context": ctx,
            "generation_architecture": generation_architecture,
            "retrieval_mode": retrieval_mode,
            "kg_mode": kg_mode,
            "kg_contributed_to_fusion": kg_contributed_to_fusion,
            "kg_candidate_count": kg_cand_count,
            "kg_path_count": kg_path_count,
            "bundle_id": bundle.bundle_id,
            "context_fingerprint": fp,
            "bundle": bundle,
            "enriched_ticket": enriched_ticket,
            "retrieval_results": retrieval_results,
            "global_retrieval_trace": global_trace,
        }

    def _run_live_generation(
        self,
        ticket: SecurityTicketRecord,
        logical_rule_id: Optional[str] = None,
        methodology: str = "task03j_e2_brgdg_v1",
        provider_mode: Optional[str] = None,
        existing_run_id: Optional[str] = None,
    ) -> Tuple[GenerationRunDTO, Optional[SigmaRuleDTO]]:
        """Execute LIVE_GENERATION workflow with fail-closed security policy.

        Enforces:
        - Retained E2 methodology (`task03j_e2_brgdg_v1`) by default, or explicit `legacy_v1`.
        - Never silently falls back to legacy heuristic when `task03j_e2_brgdg_v1` is requested.
        """
        started_at = datetime.now(timezone.utc)

        # Initial architecture mode: retained E2 or legacy KG_ASSISTED / FLAT_RETRIEVAL_NO_KG
        is_e2 = methodology == "task03j_e2_brgdg_v1"
        arch_mode = "task03j_e2_brgdg_v1" if is_e2 else ("KG_ASSISTED" if self.graph_service is not None else "FLAT_RETRIEVAL_NO_KG")

        if existing_run_id:
            run_record = self.gen_repo.get_by_id(existing_run_id)
            if run_record is None:
                raise ValueError(f"Pre-created generation run '{existing_run_id}' not found.")
            run_id = run_record.id
        else:
            run_id = str(uuid.uuid4())
            run_record = GenerationRunRecord(
                id=run_id,
                ticket_id=ticket.id,
                mode="LIVE_GENERATION",
                status="RUNNING",
                current_stage="CREATED",
                research_checkpoint="task03j_e2_brgdg_v1" if is_e2 else "f38dd00",
                authoritative_case_id=None,
                generation_architecture=arch_mode,
                started_at=started_at,
            )
            self.gen_repo.save(run_record)

            # Stage 1: CREATED (Lifecycle Transition)
            step_created = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="CREATED",
                step_order=1,
                status="SUCCESS",
                execution_mode="EXECUTED",
                duration_ms=None,
            )
            self.gen_repo.add_step(step_created)

        # Stage 2: TICKET_INGESTED (Genuine ST-1 Execution)
        t_start = time.perf_counter()
        sev = ticket.severity.lower() if ticket.severity else "medium"
        raw_input = RawSecurityTicketInput(
            source="analyst_manual",
            page_title=ticket.title,
            raw_text=ticket.raw_content,
            severity=sev,
        )
        normalized_ticket: NormalizedSecurityTicket = TicketIngestionService().ingest(raw_input)
        duration_ms = int((time.perf_counter() - t_start) * 1000)

        obs_types = sorted(list({getattr(obs, "type", "") for obs in normalized_ticket.observables if getattr(obs, "type", "")}))
        obs_summaries = [
            {
                "type": getattr(obs, "type", ""),
                "normalized_value": getattr(obs, "normalized_value", ""),
                "role": getattr(obs, "role", ""),
            }
            for obs in normalized_ticket.observables
        ]
        step_ingested = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="TICKET_INGESTED",
            step_order=2,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=duration_ms,
            step_metadata={
                "observables_count": len(normalized_ticket.observables),
                "observable_types": obs_types,
                "observable_summaries": obs_summaries,
                "severity": sev,
                "quality_gate_result": (
                    normalized_ticket.quality.model_dump(mode="json")
                    if hasattr(normalized_ticket, "quality") and normalized_ticket.quality
                    else getattr(normalized_ticket, "quality_gate_result", {})
                ),
            },
        )
        self.gen_repo.add_step(step_ingested)
        run_record.current_stage = "TICKET_INGESTED"
        self.gen_repo.save(run_record)

        # Stage 3: ENRICHMENT_COMPLETED (Genuine ST-2 Execution)
        t_start = time.perf_counter()
        enriched_ticket = TicketEnrichmentService().enrich(normalized_ticket)
        duration_ms = int((time.perf_counter() - t_start) * 1000)

        step_enriched = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="ENRICHMENT_COMPLETED",
            step_order=3,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=duration_ms,
            step_metadata={
                "grounded_evidence_count": len(enriched_ticket.grounded_evidence),
                "grounded_entities_count": len(enriched_ticket.grounded_entities),
                "grounded_attacks_count": len(enriched_ticket.grounded_attacks),
                "canonical_entity_ids": [getattr(e, "canonical_id", "") for e in enriched_ticket.grounded_entities if getattr(e, "canonical_id", "")],
                "attack_technique_ids": [getattr(a, "technique_id", "") for a in enriched_ticket.grounded_attacks if getattr(a, "technique_id", "")],
                "query_text": getattr(enriched_ticket, "query_text", "") or ticket.raw_content[:200],
                "enrichment_status": "SUCCESS",
            },
        )
        self.gen_repo.add_step(step_enriched)
        run_record.current_stage = "ENRICHMENT_COMPLETED"
        self.gen_repo.save(run_record)

        # Stage 4: RETRIEVAL_COMPLETED (Check for real research retrieval interface)
        retrieval_results = None
        if self.retriever is not None:
            t_start = time.perf_counter()
            global_trace: Dict[str, Any] = {}
            try:
                if hasattr(self.retriever, "retrieve_for_ticket"):
                    retrieval_results = self.retriever.retrieve_for_ticket(enriched_ticket)
                elif hasattr(self.retriever, "retrieve"):
                    from backend.tickets.enrichment.enrichment_serializer import (
                        enriched_ticket_to_retrieval_input,
                    )

                    ret_in = enriched_ticket_to_retrieval_input(enriched_ticket)
                    sig = inspect.signature(self.retriever.retrieve)
                    kwargs: Dict[str, Any] = {
                        "iocs": ret_in.get("iocs"),
                        "attack_ids": ret_in.get("attack_ids"),
                        "canonical_ids": ret_in.get("canonical_ids"),
                    }
                    if "query_text" in sig.parameters:
                        kwargs["query_text"] = ret_in.get("query_text", "")

                    raw_ret = self.retriever.retrieve(**kwargs)
                    if isinstance(raw_ret, tuple):
                        retrieval_results = raw_ret[0]
                        global_trace = raw_ret[1] if len(raw_ret) > 1 and isinstance(raw_ret[1], dict) else {}
                    else:
                        retrieval_results = raw_ret
                        global_trace = {}
                else:
                    global_trace = {}

                raw_mode = global_trace.get("mode") if isinstance(global_trace, dict) else None
                if raw_mode and isinstance(raw_mode, str) and raw_mode.strip():
                    raw_mode_clean = raw_mode.strip()
                    if "hybrid_rrf" in raw_mode_clean.lower():
                        retrieval_mode = "HYBRID_BM25_DENSE_RRF"
                    else:
                        retrieval_mode = raw_mode_clean.upper()
                else:
                    retrieval_mode = "RETRIEVAL_MODE_NOT_REPORTED"

                duration_ms = int((time.perf_counter() - t_start) * 1000)
                items_trace = []
                top_eids = []
                for idx, r in enumerate((retrieval_results or [])[:20]):
                    eid = getattr(r, "evidence_id", "")
                    if eid:
                        top_eids.append(eid)
                    trace_info = getattr(r, "metadata", {}).get("retrieval_trace", {}) if hasattr(r, "metadata") else {}
                    ranks = trace_info.get("ranks", {})
                    scores = trace_info.get("scores", {})
                    items_trace.append({
                        "evidence_id": eid,
                        "source_dataset": getattr(r, "source", None),
                        "source_uri": getattr(r, "provenance", {}).get("source_uri") if isinstance(getattr(r, "provenance", None), dict) else None,
                        "retrieval_score": round(float(getattr(r, "fused_score", None) or getattr(r, "raw_score", 0.0)), 4),
                        "canonical_entity_id": (getattr(r, "canonical_entity_ids", []) or [None])[0] if getattr(r, "canonical_entity_ids", None) else None,
                        "rank": getattr(r, "rank", idx + 1),
                        "exact_match": "exact_match" in trace_info.get("retrievers", []) if "retrievers" in trace_info else None,
                        "bm25_score": scores.get("bm25"),
                        "dense_score": scores.get("dense"),
                        "rrf_score": trace_info.get("rrf_score"),
                    })

                step_retrieval = GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_id,
                    stage_name="RETRIEVAL_COMPLETED",
                    step_order=4,
                    status="SUCCESS",
                    execution_mode="EXECUTED",
                    duration_ms=duration_ms,
                    step_metadata={
                        "retrieved_count": len(retrieval_results or []),
                        "top_evidence_ids": top_eids[:10],
                        "items": items_trace,
                        "retrieval_mode": retrieval_mode,
                    },
                )
                self.gen_repo.add_step(step_retrieval)
                run_record.current_stage = "RETRIEVAL_COMPLETED"
                self.gen_repo.save(run_record)
            except Exception as exc:
                step_retrieval = GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_id,
                    stage_name="RETRIEVAL_COMPLETED",
                    step_order=4,
                    status="FAILED",
                    execution_mode="EXECUTED",
                    duration_ms=0,
                    step_metadata={"error": "Retrieval execution failed"},
                )
                self.gen_repo.add_step(step_retrieval)
                return self._fail_run(
                    run_record,
                    error_code="RETRIEVAL_EXECUTION_FAILED",
                    safe_error_msg="Retrieval execution failed.",
                    internal_debug_trace=str(exc),
                    failed_stage_order=4,
                    failed_stage_name="RETRIEVAL_COMPLETED",
                )
        else:
            # APPLICATION_INTEGRATION_BLOCKER: No synthetic retrieval permitted
            step_retrieval = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="RETRIEVAL_COMPLETED",
                step_order=4,
                status="FAILED",
                execution_mode="NOT_AVAILABLE",
                duration_ms=0,
                step_metadata={
                    "error_code": "APPLICATION_INTEGRATION_BLOCKER",
                    "reason": "Runtime retrieval pipeline interface not integrated with live security ticket (HybridRetrievalService requires offline evaluation harness).",
                },
            )
            self.gen_repo.add_step(step_retrieval)
            return self._fail_run(
                run_record,
                error_code="APPLICATION_INTEGRATION_BLOCKER",
                safe_error_msg="Runtime retrieval pipeline cannot be executed for live tickets without modifying frozen research modules.",
                internal_debug_trace="No runtime retriever provided. Frozen research modules must remain unmodified.",
                failed_stage_order=4,
                failed_stage_name="RETRIEVAL_COMPLETED",
            )

        # Stage 5: KG_COMPLETED
        kg_result = None
        has_kg_outputs = False
        kg_discovered_eids: Optional[List[str]] = None
        kg_paths: Optional[List[str]] = None
        kg_edges: Optional[List[Any]] = None
        kg_method_d_candidates: Optional[Any] = None
        kg_runtime_graph: Optional[Any] = None
        kg_evidence_catalog: Optional[Any] = None
        kg_expansion_stats: Optional[Dict[str, Any]] = None
        kg_blocked_stats: Optional[Dict[str, int]] = None
        kg_cand_count: int = 0
        kg_path_count: int = 0
        kg_edge_count: int = 0
        kg_contributed_to_fusion: bool = False
        prospective_quarantine_status = "NOT_APPLICABLE_FLAT_ARM"
        prospective_evaluation_eligible = True
        prospective_ineligibility_reason: Optional[str] = None
        assigned_arch_mode = run_record.generation_architecture

        if self.graph_service is None:
            step_kg = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="KG_COMPLETED",
                step_order=5,
                status="NOT_AVAILABLE",
                execution_mode="NOT_AVAILABLE",
                duration_ms=None,
                step_metadata={
                    "kg_expanded": False,
                    "reason": "RUNTIME_KG_NOT_AVAILABLE",
                    "kg_mode": "NOT_AVAILABLE_FLAT_RETRIEVAL",
                    "kg_contributed_to_fusion": False,
                    "prospective_quarantine_status": "NOT_APPLICABLE_FLAT_ARM",
                    "prospective_evaluation_eligible": True,
                    "seed_ids": [],
                    "candidate_node_ids": [],
                    "discovered_evidence_ids": [],
                    "path_count": 0,
                    "edge_count": 0,
                    "bounded_hop_depth": 0,
                    "path_explanations": [],
                    "traversed_edges": [],
                },
            )
            self.gen_repo.add_step(step_kg)
            run_record.current_stage = "KG_COMPLETED"
            if not is_e2:
                run_record.generation_architecture = "FLAT_RETRIEVAL_NO_KG"
            self.gen_repo.save(run_record)
        else:
            t_start = time.perf_counter()
            try:
                seed_eids = [
                    getattr(r, "evidence_id", "")
                    for r in (retrieval_results or [])
                    if getattr(r, "evidence_id", "")
                ]
                # Trusted scenario identity only if explicitly provided on ticket provenance (never fabricated)
                trusted_scenario_id = getattr(enriched_ticket, "trusted_scenario_id", None) or getattr(
                    ticket, "trusted_scenario_id", None
                )
                if isinstance(trusted_scenario_id, str):
                    trusted_scenario_id = trusted_scenario_id.strip() or None
                else:
                    trusted_scenario_id = None

                active_policy = TraversalPolicy(
                    origin_scenario_id=trusted_scenario_id,
                    quarantine_benchmark_scenarios_without_origin=True,
                )

                if hasattr(self.graph_service, "expand"):
                    sig = inspect.signature(self.graph_service.expand)
                    if "ticket" in sig.parameters and "retrieval_results" in sig.parameters:
                        kg_result = self.graph_service.expand(
                            ticket=enriched_ticket, retrieval_results=retrieval_results
                        )
                    elif "seed_evidence_ids" in sig.parameters:
                        if "policy" in sig.parameters:
                            kg_result = self.graph_service.expand(
                                seed_evidence_ids=seed_eids, policy=active_policy
                            )
                        else:
                            kg_result = self.graph_service.expand(seed_evidence_ids=seed_eids)
                    else:
                        try:
                            kg_result = self.graph_service.expand(
                                ticket=enriched_ticket, retrieval_results=retrieval_results
                            )
                        except TypeError:
                            kg_result = self.graph_service.expand(seed_evidence_ids=seed_eids)
                elif hasattr(self.graph_service, "rerank"):
                    kg_result = self.graph_service.rerank(
                        ticket=enriched_ticket, flat_results=retrieval_results
                    )
                elif callable(self.graph_service):
                    kg_result = self.graph_service(enriched_ticket, retrieval_results)
                else:
                    kg_result = getattr(self.graph_service, "result", self.graph_service)

                duration_ms = max(1, int((time.perf_counter() - t_start) * 1000))

                # Extract factual KG outputs
                if isinstance(kg_result, dict):
                    kg_discovered_eids = kg_result.get("discovered_evidence_ids")
                    kg_paths = kg_result.get("path_explanations")
                    kg_edges = kg_result.get("traversed_edges")
                    kg_method_d_candidates = kg_result.get("method_d_candidates") or kg_result.get("ranked_candidates")
                    kg_runtime_graph = kg_result.get("runtime_graph")
                    kg_evidence_catalog = kg_result.get("evidence_catalog")
                    kg_expansion_stats = kg_result.get("expansion_stats")
                    kg_blocked_stats = kg_result.get("blocked_stats")
                elif kg_result is not None:
                    kg_discovered_eids = getattr(kg_result, "discovered_evidence_ids", None)
                    kg_paths = getattr(kg_result, "path_explanations", None)
                    kg_edges = getattr(kg_result, "traversed_edges", None)
                    kg_method_d_candidates = getattr(kg_result, "method_d_candidates", None) or getattr(
                        kg_result, "ranked_candidates", None
                    )
                    kg_runtime_graph = getattr(kg_result, "runtime_graph", None) or getattr(
                        self.graph_service, "graph", None
                    )
                    kg_evidence_catalog = getattr(kg_result, "evidence_catalog", None)
                    kg_expansion_stats = getattr(kg_result, "expansion_stats", None)
                    kg_blocked_stats = getattr(kg_result, "blocked_stats", None)

                # Check if graph service produced compatible output that can feed EvidenceFusionService
                has_kg_outputs = any(
                    x is not None
                    for x in [
                        kg_discovered_eids,
                        kg_paths,
                        kg_edges,
                        kg_method_d_candidates,
                        kg_runtime_graph,
                        kg_evidence_catalog,
                    ]
                )

                if not has_kg_outputs:
                    # Injected graph service executed but returned incompatible output that cannot influence fusion
                    step_kg = GenerationStepRecord(
                        id=str(uuid.uuid4()),
                        generation_run_id=run_id,
                        stage_name="KG_COMPLETED",
                        step_order=5,
                        status="FAILED",
                        execution_mode="EXECUTED",
                        duration_ms=duration_ms,
                        step_metadata={
                            "error_code": "APPLICATION_INTEGRATION_BLOCKER",
                            "reason": "RUNTIME_KG_FUSION_ADAPTER_NOT_AVAILABLE",
                            "details": "Injected graph_service did not produce outputs compatible with EvidenceFusionService.",
                        },
                    )
                    self.gen_repo.add_step(step_kg)
                    return self._fail_run(
                        run_record,
                        error_code="APPLICATION_INTEGRATION_BLOCKER",
                        safe_error_msg="Runtime Knowledge Graph output cannot be integrated with evidence fusion.",
                        internal_debug_trace="graph_service returned an incompatible object lacking discovered_evidence_ids, path_explanations, traversed_edges, method_d_candidates, or runtime_graph.",
                        failed_stage_order=5,
                        failed_stage_name="KG_COMPLETED",
                    )

                kg_cand_count = (
                    len(kg_discovered_eids)
                    if kg_discovered_eids is not None
                    else (len(kg_method_d_candidates) if kg_method_d_candidates is not None else 0)
                )
                kg_path_count = len(kg_paths) if kg_paths is not None else 0
                kg_edge_count = len(kg_edges) if kg_edges is not None else 0

                edge_hops_map = (
                    kg_expansion_stats.get("traversed_edge_hops", {})
                    if isinstance(kg_expansion_stats, dict)
                    else {}
                )
                safe_edges = []
                if kg_edges:
                    for e in kg_edges:
                        s_id = getattr(e, "source_id", getattr(e, "source", ""))
                        rel = getattr(e, "relation", getattr(e, "relation_type", ""))
                        t_id = getattr(e, "target_id", getattr(e, "target", ""))
                        scope = getattr(e, "scope", getattr(e, "graph_scope", "OPERATIONAL"))
                        scope_str = getattr(scope, "value", str(scope))
                        if "EVALUATION" in scope_str.upper():
                            raise ValueError(f"EVALUATION_ONLY edge detected in runtime graph expansion: {e}")
                        if str(s_id).startswith("scenario:") or str(t_id).startswith("scenario:"):
                            raise ValueError(f"Scenario-prohibited edge detected in runtime graph expansion: {e}")
                        e_id = getattr(e, "edge_id", None)
                        safe_edges.append({
                            "source_node": str(s_id),
                            "relation": getattr(rel, "value", str(rel)),
                            "target_node": str(t_id),
                            "hop": edge_hops_map.get(e_id) if e_id else None,
                            "confidence": getattr(e, "confidence", None),
                            "confidence_tier": getattr(getattr(e, "confidence_tier", None), "value", None),
                        })

                # Stage 5 prospective scenario quarantine check (B0-F03) + projection truth
                q_audit = kg_expansion_stats.get("quarantine_audit") if isinstance(kg_expansion_stats, dict) else None
                graph_stats = getattr(getattr(self.graph_service, "graph", None), "stats", None) or {}
                b_cross = int((kg_blocked_stats or {}).get("blocked_cross_scenario", 0))
                b_eval = int((kg_blocked_stats or {}).get("blocked_evaluation_only", 0))
                if isinstance(q_audit, dict):
                    q_audit = dict(q_audit)
                    proj_active = bool(graph_stats.get("in_memory_runtime_projection_active", False))
                    raw_disk_iso = graph_stats.get("raw_artifact_physically_isolated", None)
                    if proj_active or raw_disk_iso is False:
                        q_audit["historical_artifact_physically_isolated"] = bool(raw_disk_iso)
                        q_audit["in_memory_projection_isolated"] = bool(q_audit.get("physically_isolated_runtime_graph", False))
                        q_audit["projected_bgt_evidence_nodes_excluded"] = int(
                            graph_stats.get("projected_bgt_evidence_nodes_excluded", 0)
                        )
                        q_audit["isolation_scope"] = (
                            "physically_isolated_runtime_graph reflects the projected in-memory RuntimeKnowledgeGraph only; "
                            "historical on-disk artifacts remain unmutated."
                        )
                    phys_iso = bool(q_audit.get("physically_isolated_runtime_graph", False))
                    if phys_iso and b_cross == 0 and b_eval == 0:
                        prospective_quarantine_status = (
                            "RUNTIME_PROJECTED_ISOLATED_GRAPH"
                            if (proj_active or raw_disk_iso is False)
                            else "PHYSICALLY_ISOLATED_RUNTIME_GRAPH"
                        )
                        prospective_evaluation_eligible = True
                        prospective_ineligibility_reason = None
                    elif (
                        trusted_scenario_id is not None
                        and q_audit.get("eval_edges_in_graph", 0) == 0
                        and q_audit.get("benchmark_gt_evidence_nodes_in_graph", 0) == 0
                    ):
                        prospective_quarantine_status = "SCENARIO_QUARANTINE_ENFORCED"
                        prospective_evaluation_eligible = True
                        prospective_ineligibility_reason = None
                    else:
                        prospective_quarantine_status = "INELIGIBLE_PROHIBITED_SCENARIO_OR_EVAL_MATERIAL"
                        prospective_evaluation_eligible = False
                        prospective_ineligibility_reason = (
                            "Runtime graph contained scenario or benchmark/eval-only material without verified isolation."
                        )
                else:
                    prospective_quarantine_status = "INELIGIBLE_QUARANTINE_UNVERIFIED"
                    prospective_evaluation_eligible = False
                    prospective_ineligibility_reason = (
                        "Stage 5 graph_service did not emit verifiable quarantine_audit metadata."
                    )

                kg_contributed_to_fusion = bool(
                    (kg_discovered_eids and len(kg_discovered_eids) > 0)
                    or (kg_paths and len(kg_paths) > 0)
                    or (kg_edges and len(kg_edges) > 0)
                    or (kg_method_d_candidates and len(kg_method_d_candidates) > 0)
                )
                # Preserve assigned experiment arm independently from observed KG contribution (B0-F04)
                arch_mode = assigned_arch_mode or "KG_ASSISTED"

                kg_meta: Dict[str, Any] = {
                    "kg_expanded": True,
                    "kg_mode": "EXECUTED",
                    "kg_contributed_to_fusion": kg_contributed_to_fusion,
                    "kg_candidate_count": kg_cand_count,
                    "kg_path_count": kg_path_count,
                    "kg_edge_count": kg_edge_count,
                    "seed_ids": seed_eids,
                    "candidate_node_ids": kg_discovered_eids or [],
                    "discovered_evidence_ids": kg_discovered_eids or [],
                    "bounded_hop_depth": 2,
                    "path_explanations": kg_paths or [],
                    "traversed_edges": safe_edges,
                    "blocked_stats": kg_blocked_stats or {},
                    "quarantine_audit": q_audit,
                    "trusted_scenario_id": trusted_scenario_id,
                    "prospective_quarantine_status": prospective_quarantine_status,
                    "prospective_evaluation_eligible": prospective_evaluation_eligible,
                    "prospective_ineligibility_reason": prospective_ineligibility_reason,
                }
                if kg_discovered_eids:
                    kg_meta["kg_discovered_evidence_ids"] = kg_discovered_eids

                step_kg = GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_id,
                    stage_name="KG_COMPLETED",
                    step_order=5,
                    status="SUCCESS",
                    execution_mode="EXECUTED",
                    duration_ms=duration_ms,
                    step_metadata=kg_meta,
                )
                self.gen_repo.add_step(step_kg)
                run_record.current_stage = "KG_COMPLETED"
                run_record.generation_architecture = arch_mode
                self.gen_repo.save(run_record)
            except Exception as exc:
                step_kg = GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_id,
                    stage_name="KG_COMPLETED",
                    step_order=5,
                    status="FAILED",
                    execution_mode="EXECUTED",
                    duration_ms=0,
                    step_metadata={"error": "KG expansion failed"},
                )
                self.gen_repo.add_step(step_kg)
                return self._fail_run(
                    run_record,
                    error_code="KG_EXECUTION_FAILED",
                    safe_error_msg="Knowledge Graph expansion failed.",
                    internal_debug_trace=str(exc),
                    failed_stage_order=5,
                    failed_stage_name="KG_COMPLETED",
                )

        # Stage 6: FUSION_COMPLETED (Genuine EvidenceFusionService Execution)
        t_start = time.perf_counter()
        try:
            fuse_kwargs: Dict[str, Any] = {
                "ticket": enriched_ticket,
                "flat_results": retrieval_results,
            }
            if self.graph_service is not None and (kg_contributed_to_fusion or kg_runtime_graph is not None):
                if kg_method_d_candidates is not None:
                    fuse_kwargs["method_d_candidates"] = kg_method_d_candidates
                if kg_discovered_eids is not None:
                    fuse_kwargs["discovered_evidence_ids"] = kg_discovered_eids
                if kg_paths is not None:
                    fuse_kwargs["path_explanations"] = kg_paths
                if kg_edges is not None:
                    fuse_kwargs["traversed_edges"] = kg_edges
                if kg_runtime_graph is not None:
                    fuse_kwargs["runtime_graph"] = kg_runtime_graph
                if kg_evidence_catalog is not None:
                    fuse_kwargs["evidence_catalog"] = kg_evidence_catalog
                if isinstance(kg_expansion_stats, dict):
                    fuse_kwargs["expansion_stats"] = kg_expansion_stats

            bundle = self.fusion_service.fuse(**fuse_kwargs)
            duration_ms = int((time.perf_counter() - t_start) * 1000)

            prov = getattr(bundle, "provenance_summary", None)
            f_meta = getattr(bundle, "fusion_metadata", {}) or {}
            sel_by_orig_raw = f_meta.get("selected_evidence_ids_by_origin", {})
            sel_by_orig_canon = {
                "FLAT_ONLY": list(sel_by_orig_raw.get("FLAT", [])),
                "KG_ONLY": list(sel_by_orig_raw.get("GRAPH_DISCOVERED", [])),
                "DUAL_ORIGIN": list(sel_by_orig_raw.get("DUAL", [])),
            }
            pooled_by_orig_raw = f_meta.get("pooled_evidence_ids_by_origin", {})
            pooled_by_orig_canon = {
                "FLAT_ONLY": list(pooled_by_orig_raw.get("FLAT", [])),
                "KG_ONLY": list(pooled_by_orig_raw.get("GRAPH_DISCOVERED", [])),
                "DUAL_ORIGIN": list(pooled_by_orig_raw.get("DUAL", [])),
            }
            flat_ret_ids = [
                getattr(r, "evidence_id", "")
                for r in (retrieval_results or [])
                if getattr(r, "evidence_id", "")
            ]
            kg_disc_set = set(kg_discovered_eids or [])
            discovered_by_orig_canon = {
                "FLAT_ONLY": [eid for eid in flat_ret_ids if eid not in kg_disc_set],
                "KG_ONLY": [eid for eid in (kg_discovered_eids or []) if eid not in set(flat_ret_ids)],
                "DUAL_ORIGIN": [eid for eid in flat_ret_ids if eid in kg_disc_set],
            }

            step_fusion = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="FUSION_COMPLETED",
                step_order=6,
                status="SUCCESS",
                execution_mode="EXECUTED",
                duration_ms=duration_ms,
                step_metadata={
                    "bundle_id": bundle.bundle_id,
                    "supporting_evidence_count": len(bundle.supporting_evidence),
                    "supporting_evidence_ids": [getattr(e, "evidence_id", "") for e in bundle.supporting_evidence],
                    "secondary_evidence_ids": [getattr(e, "evidence_id", "") for e in getattr(bundle, "secondary_evidence", [])],
                    "candidate_count": f_meta.get("candidates_pooled", len(retrieval_results or []) + (len(kg_discovered_eids) if kg_discovered_eids else 0)),
                    "selected_evidence_count": len(bundle.supporting_evidence),
                    "discovered_evidence_ids_by_origin": discovered_by_orig_canon,
                    "pooled_evidence_ids_by_origin": pooled_by_orig_canon,
                    "selected_evidence_ids_by_origin": sel_by_orig_canon,
                    "exact_match_anchors_protected_ids": list(f_meta.get("exact_match_anchors_protected_ids", [])),
                    "excluded_candidates": list(f_meta.get("excluded_candidates", [])),
                    "graph_context_selected_triples": list(f_meta.get("graph_context_selected_triples", [])),
                    "excluded_graph_edges": list(f_meta.get("excluded_graph_edges", [])),
                    "graph_context_breakdown": dict(f_meta.get("graph_context_breakdown", {})),
                    "prospective_quarantine_status": prospective_quarantine_status,
                    "prospective_evaluation_eligible": prospective_evaluation_eligible,
                    "provenance_summaries": [
                        {
                            "sources": getattr(prov, "evidence_sources", []),
                            "source_revisions": getattr(prov, "source_revisions", []),
                            "count_by_source": getattr(prov, "evidence_count_by_source", {}),
                        }
                    ] if prov else [],
                },
            )
            self.gen_repo.add_step(step_fusion)
            run_record.current_stage = "FUSION_COMPLETED"
            self.gen_repo.save(run_record)

            # Persist live EvidenceSnapshotRecord
            top_eids = [
                getattr(e, "evidence_id", "")
                for e in (bundle.supporting_evidence or [])[:5]
            ]
            if self.graph_service is not None and has_kg_outputs:
                snap_summary = {
                    "retrieved_count": len(retrieval_results or []),
                    "fusion_supporting_evidence_count": len(bundle.supporting_evidence),
                    "top_evidence_ids": top_eids,
                    "bundle_id": bundle.bundle_id,
                    "kg_mode": "EXECUTED",
                    "kg_candidate_count": (
                        len(kg_discovered_eids)
                        if kg_discovered_eids is not None
                        else (len(kg_method_d_candidates) if kg_method_d_candidates is not None else 0)
                    ),
                    "kg_path_count": len(kg_paths) if kg_paths is not None else 0,
                    "selected_evidence_ids_by_origin": sel_by_orig_canon,
                    "selected_graph_triples_count": len(f_meta.get("graph_context_selected_triples", [])),
                    "prospective_quarantine_status": prospective_quarantine_status,
                    "prospective_evaluation_eligible": prospective_evaluation_eligible,
                }
                if kg_discovered_eids:
                    snap_summary["kg_discovered_evidence_ids"] = kg_discovered_eids
            else:
                snap_summary = {
                    "retrieved_count": len(retrieval_results or []),
                    "fusion_supporting_evidence_count": len(bundle.supporting_evidence),
                    "top_evidence_ids": top_eids,
                    "bundle_id": bundle.bundle_id,
                    "kg_mode": "NOT_AVAILABLE_FLAT_RETRIEVAL",
                    "selected_evidence_ids_by_origin": sel_by_orig_canon,
                    "selected_graph_triples_count": 0,
                    "prospective_quarantine_status": prospective_quarantine_status,
                    "prospective_evaluation_eligible": prospective_evaluation_eligible,
                }

            snap_rec = EvidenceSnapshotRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                retrieval_artifact_path=None,
                retrieval_sha256=None,
                kg_artifact_path=None,
                kg_sha256=None,
                fusion_artifact_path=None,
                fusion_sha256=None,
                bundle_id=bundle.bundle_id,
                summary_json=snap_summary,
                created_at=datetime.now(timezone.utc),
            )
            self.gen_repo.save_evidence_snapshot(snap_rec)

        except Exception as exc:
            step_fusion = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="FUSION_COMPLETED",
                step_order=6,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=0,
                step_metadata={"error": "Evidence fusion failed"},
            )
            self.gen_repo.add_step(step_fusion)
            return self._fail_run(
                run_record,
                error_code="FUSION_EXECUTION_FAILED",
                safe_error_msg="Evidence fusion failed.",
                internal_debug_trace=str(exc),
                failed_stage_order=6,
                failed_stage_name="FUSION_COMPLETED",
            )

        if is_e2:
            return self._run_e2_tail_stages(
                run_record=run_record,
                ticket=ticket,
                enriched_ticket=enriched_ticket,
                bundle=bundle,
                logical_rule_id=logical_rule_id,
                provider_mode=provider_mode,
            )

        # Grounding boundary check: Authoritative grounding contracts
        if self.grounding_adapter is not None:
            if hasattr(self.grounding_adapter, "apply_grounding"):
                self.grounding_adapter.apply_grounding(bundle, enriched_ticket)
            elif callable(self.grounding_adapter):
                self.grounding_adapter(bundle, enriched_ticket)

        if not bundle.detection_context.required_fields or not bundle.detection_context.required_log_sources:
            step_grounding = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="CONTEXT_BUILT",
                step_order=7,
                status="FAILED",
                execution_mode="NOT_AVAILABLE",
                duration_ms=0,
                step_metadata={
                    "error_code": "APPLICATION_INTEGRATION_BLOCKER",
                    "reason": "RUNTIME_GROUNDING_CONTRACT_NOT_AVAILABLE",
                    "details": "Authoritative grounding contracts (required_fields, required_log_sources) not provided by runtime adapter.",
                },
            )
            self.gen_repo.add_step(step_grounding)
            return self._fail_run(
                run_record,
                error_code="APPLICATION_INTEGRATION_BLOCKER",
                safe_error_msg="Authoritative runtime grounding contract is not available for this ticket.",
                internal_debug_trace="Required detection fields or log sources missing and no authoritative grounding adapter provided.",
                failed_stage_order=7,
                failed_stage_name="CONTEXT_BUILT",
            )

        # Stage 7: CONTEXT_BUILT (Genuine Context Assembler Execution; prompt-pure projection per B0-F04)
        origin_by_eid: Dict[str, str] = {
            item.evidence_id: _normalize_lineage_origin(item.candidate_origin)
            for item in (bundle.supporting_evidence or [])
        }
        t_start = time.perf_counter()
        try:
            ctx = DetectionContextAssembler.assemble(ticket=enriched_ticket, bundle=bundle)
            duration_ms = int((time.perf_counter() - t_start) * 1000)

            proj_canonical_str = DetectionContextAssembler.sanitize_prompt_projection_json(ctx)
            ctx_sha256 = hashlib.sha256(proj_canonical_str.encode("utf-8")).hexdigest()
            ctx_digest_16 = ctx_sha256[:16]
            inc_eids = [getattr(e, "evidence_id", "") for e in ctx.evidence_items]
            inc_by_orig_canon: Dict[str, List[str]] = {
                "FLAT_ONLY": [],
                "KG_ONLY": [],
                "DUAL_ORIGIN": [],
                "UNKNOWN_ORIGIN": [],
            }
            for e in ctx.evidence_items:
                eid = getattr(e, "evidence_id", "")
                if not eid:
                    continue
                o_canon = origin_by_eid.get(eid) or _normalize_lineage_origin(getattr(e, "candidate_origin", None))
                origin_by_eid[eid] = o_canon
                inc_by_orig_canon[o_canon].append(eid)

            inc_triples = [
                {
                    "source_node_id": g.source_node_id,
                    "relation_type": g.relation_type,
                    "target_node_id": g.target_node_id,
                    "hop": g.hop,
                    "confidence_tier": g.confidence_tier,
                    "context_origin": g.context_origin,
                }
                for g in getattr(ctx, "graph_context", []) or []
            ]
            proj_metrics = getattr(ctx, "prompt_projection_metrics", {}) or {}
            est_tokens = proj_metrics.get("estimated_tokens_char_div_4") or max(1, (len(proj_canonical_str.encode("utf-8")) + 3) // 4)
            ctx_evidence_items_serialized = [
                {
                    "slot_index": idx,
                    "evidence_id": getattr(e, "evidence_id", ""),
                    "evidence_role": getattr(e, "evidence_role", None),
                    "evidence_type": getattr(e, "evidence_type", ""),
                    "source": getattr(e, "source", ""),
                    "normalized_value": getattr(e, "normalized_value", None),
                    "raw_value": getattr(e, "raw_value", None),
                    "context": getattr(e, "context", None),
                    "candidate_origin": getattr(e, "candidate_origin", None),
                    "final_score": getattr(e, "final_score", None),
                    "graph_hops": getattr(e, "graph_hops", None),
                    "graph_relevance_score": getattr(e, "graph_relevance_score", None),
                }
                for idx, e in enumerate(ctx.evidence_items)
            ]

            step_ctx = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="CONTEXT_BUILT",
                step_order=7,
                status="SUCCESS",
                execution_mode="EXECUTED",
                duration_ms=duration_ms,
                step_metadata={
                    "evidence_bundle_id": bundle.bundle_id,
                    "bundle_id": bundle.bundle_id,
                    "evidence_items_count": len(ctx.evidence_items),
                    "context_selected_evidence_ids": inc_eids,
                    "selected_evidence_ids": inc_eids,
                    "included_evidence_ids": inc_eids,
                    "included_evidence_ids_by_origin": inc_by_orig_canon,
                    "excluded_evidence_items": list(getattr(ctx, "excluded_evidence_items", []) or []),
                    "included_graph_triples": inc_triples,
                    "excluded_graph_items": list(getattr(ctx, "excluded_graph_items", []) or []),
                    "prompt_injected_evidence_ids": [],
                    "kg_triples_injected_count": None,
                    "kg_prompt_injection_status": "PENDING_STAGE8_SERIALIZATION",
                    "context_fingerprint": ctx_sha256,
                    "context_digest_16": ctx_digest_16,
                    "context_object_sha256": ctx_sha256,
                    "context_slot_count": len(ctx.evidence_items),
                    "included_attack_techniques": list(bundle.detection_context.attack_techniques),
                    "required_fields": list(bundle.detection_context.required_fields),
                    "required_log_sources": list(bundle.detection_context.required_log_sources),
                    "platforms": list(getattr(bundle.detection_context, "platforms", []) or []),
                    "bounded_token_estimate": f"~{est_tokens} tokens",
                    "token_budget_estimate": f"~{est_tokens} tokens",
                    "estimated_tokens_char_div_4": est_tokens,
                    "prompt_projection_chars": proj_metrics.get("prompt_projection_chars", len(proj_canonical_str)),
                    "prompt_projection_utf8_bytes": proj_metrics.get("prompt_projection_utf8_bytes", len(proj_canonical_str.encode("utf-8"))),
                    "context_truncation_diagnostics": dict(ctx.context_truncation_diagnostics or {}),
                    "context_budget": dict(getattr(ctx, "context_budget", {}) or {}),
                    "context_evidence_items": ctx_evidence_items_serialized,
                },
            )
            self.gen_repo.add_step(step_ctx)
            run_record.current_stage = "CONTEXT_BUILT"
            self.gen_repo.save(run_record)
        except Exception as exc:
            step_ctx = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="CONTEXT_BUILT",
                step_order=7,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=0,
                step_metadata={"error": "Context assembly failed"},
            )
            self.gen_repo.add_step(step_ctx)
            return self._fail_run(
                run_record,
                error_code="CONTEXT_ASSEMBLY_FAILED",
                safe_error_msg="Detection context assembly failed.",
                internal_debug_trace=str(exc),
                failed_stage_order=7,
                failed_stage_name="CONTEXT_BUILT",
            )

        # Stage 8: DRAFT_GENERATED (LLM Boundary Check & Telemetry Persistence)
        from backend.application.integration.llm_runtime_factory import (
            LLMConfigurationError,
            LLMRuntimeFactory,
        )

        def _telemetry_step_fields(
            tel_obj: Optional[ProviderExecutionTelemetry],
            fallback_provider: Any = None,
            *,
            forced_invocation_id: Optional[str] = None,
            err_code: Optional[str] = None,
            err_msg: Optional[str] = None,
        ) -> Dict[str, Any]:
            secret_hint = getattr(fallback_provider, "_api_key", None)
            secret_str = secret_hint if isinstance(secret_hint, str) else None
            if tel_obj is None:
                now = utc_now_iso()
                ident = resolve_provider_identity(fallback_provider)
                eff_origin = ident.default_execution_origin
                dispatch_count = (
                    0
                    if eff_origin
                    in ("CONTROLLED_DETERMINISTIC", "FAKE_TEST_PROVIDER", "PRE_DISPATCH_CONFIG_ERROR")
                    else None
                )
                resp_count = 0 if dispatch_count == 0 else None
                req_m = (
                    getattr(fallback_provider, "model", None)
                    or getattr(fallback_provider, "model_identifier", None)
                    or getattr(fallback_provider, "model_name", None)
                )
                if not isinstance(req_m, str) or not req_m.strip():
                    req_m = None
                clean_msg = sanitize_provider_text(err_msg, secret_str) if err_msg else None
                exec_status = "NOT_DISPATCHED_CONFIG_ERROR" if fallback_provider is None else "FAILED"
                tel_obj = ProviderExecutionTelemetry(
                    invocation_id=forced_invocation_id or new_invocation_id(),
                    generation_run_id=run_id,
                    invocation_purpose="SPEC_DRAFT",
                    provider_class=ident.provider_class,
                    provider_vendor=ident.provider_vendor,
                    provider_mode=ident.provider_mode,
                    provider_trusted_external=ident.trusted_external,
                    provider_identity_source=ident.identity_source,
                    execution_origin=eff_origin,
                    transport_kind=(
                        "CONTROLLED_IN_MEMORY"
                        if eff_origin == "CONTROLLED_DETERMINISTIC"
                        else (
                            "FAKE_TEST_STUB"
                            if eff_origin == "FAKE_TEST_PROVIDER"
                            else ("NONE_PRE_DISPATCH" if eff_origin == "PRE_DISPATCH_CONFIG_ERROR" else "UNKNOWN")
                        )
                    ),
                    endpoint_classification=(
                        "NOT_APPLICABLE"
                        if eff_origin in ("CONTROLLED_DETERMINISTIC", "FAKE_TEST_PROVIDER", "PRE_DISPATCH_CONFIG_ERROR")
                        else "UNVERIFIED_ENDPOINT"
                    ),
                    effective_endpoint=None,
                    vendor_execution_provenance=(
                        "NOT_DISPATCHED"
                        if eff_origin == "PRE_DISPATCH_CONFIG_ERROR"
                        else (
                            "CONTROLLED_NOT_VENDOR"
                            if eff_origin == "CONTROLLED_DETERMINISTIC"
                            else ("FAKE_TEST_NOT_VENDOR" if eff_origin == "FAKE_TEST_PROVIDER" else "UNKNOWN_UNVERIFIED")
                        )
                    ),
                    scientific_eligibility=compute_scientific_eligibility(
                        execution_origin=eff_origin,
                        execution_status=exec_status,
                        trusted_external=ident.trusted_external,
                        external_execution_verified=False,
                    ),
                    requested_model=req_m,
                    runtime_model=None,
                    execution_status=exec_status,
                    external_execution_verified=False,
                    fingerprint_scope="CANONICAL_EFFECTIVE_REQUEST_PARAMETERS",
                    request_fingerprint_sha256=compute_request_fingerprint(
                        provider_vendor=ident.provider_vendor,
                        requested_model=req_m,
                        invocation_purpose="SPEC_DRAFT",
                        system_prompt="",
                        user_prompt="",
                    ),
                    attempt_count=0 if fallback_provider is None else 1,
                    transport_dispatch_count=dispatch_count,
                    transport_response_count=resp_count,
                    actual_external_dispatch_count=dispatch_count,
                    external_response_count=resp_count,
                    attempt_outcomes=(
                        []
                        if fallback_provider is None
                        else [
                            AttemptOutcomeRecord(
                                attempt_number=1,
                                outcome="PROVIDER_ERROR",
                                execution_origin=eff_origin,
                                transport_dispatched=False,
                                sanitized_error_code=err_code,
                                sanitized_error_message=clean_msg,
                            )
                        ]
                    ),
                    retry_reasons=[],
                    started_at_utc=now,
                    completed_at_utc=now,
                    error_category="CONFIG_ERROR" if fallback_provider is None else "PROVIDER_ERROR",
                    sanitized_error_code=err_code,
                    sanitized_error_message=clean_msg,
                )
            else:
                updates: Dict[str, Any] = {}
                if tel_obj.generation_run_id != run_id:
                    updates["generation_run_id"] = run_id
                if forced_invocation_id and tel_obj.invocation_id != forced_invocation_id:
                    updates["invocation_id"] = forced_invocation_id
                if tel_obj.sanitized_error_message:
                    re_sanitized = sanitize_provider_text(tel_obj.sanitized_error_message, secret_str)
                    if re_sanitized != tel_obj.sanitized_error_message:
                        updates["sanitized_error_message"] = re_sanitized
                if updates:
                    tel_obj = tel_obj.model_copy(update=updates)

            tel_dict = tel_obj.model_dump(mode="json")
            return {
                "provider_class": tel_obj.provider_class,
                "provider_vendor": tel_obj.provider_vendor,
                "provider_mode": tel_obj.provider_mode,
                "provider_trusted_external": tel_obj.provider_trusted_external,
                "provider_identity_source": tel_obj.provider_identity_source,
                "execution_origin": tel_obj.execution_origin,
                "transport_kind": tel_obj.transport_kind,
                "endpoint_classification": tel_obj.endpoint_classification,
                "effective_endpoint": tel_obj.effective_endpoint,
                "vendor_execution_provenance": tel_obj.vendor_execution_provenance,
                "scientific_eligibility": tel_obj.scientific_eligibility,
                "requested_model": tel_obj.requested_model,
                "runtime_model": tel_obj.runtime_model,
                "model_identifier": tel_obj.runtime_model or tel_obj.requested_model,
                "invocation_id": tel_obj.invocation_id,
                "invocation_purpose": tel_obj.invocation_purpose,
                "execution_status": tel_obj.execution_status,
                "external_execution_verified": tel_obj.external_execution_verified,
                "fingerprint_scope": tel_obj.fingerprint_scope,
                "request_fingerprint_sha256": tel_obj.request_fingerprint_sha256,
                "provider_request_id": tel_obj.provider_request_id,
                "attempt_count": tel_obj.attempt_count,
                "transport_dispatch_count": tel_obj.transport_dispatch_count,
                "transport_response_count": tel_obj.transport_response_count,
                "actual_external_dispatch_count": tel_obj.actual_external_dispatch_count,
                "external_response_count": tel_obj.external_response_count,
                "attempt_outcomes": tel_dict["attempt_outcomes"],
                "retry_reasons": tel_dict["retry_reasons"],
                "timeout_seconds": tel_obj.timeout_seconds,
                "http_status": tel_obj.http_status,
                "prompt_tokens": tel_obj.prompt_tokens,
                "completion_tokens": tel_obj.completion_tokens,
                "total_tokens": tel_obj.total_tokens,
                "provider_latency_ms": tel_obj.latency_ms,
                "provider_started_at_utc": tel_obj.started_at_utc,
                "provider_completed_at_utc": tel_obj.completed_at_utc,
                "error_category": tel_obj.error_category,
                "sanitized_error_code": tel_obj.sanitized_error_code,
                "sanitized_error_message": tel_obj.sanitized_error_message,
                "provider_telemetry": tel_dict,
            }

        if self.llm_provider is None:
            try:
                self.llm_provider = LLMRuntimeFactory.get_llm_provider()
            except Exception as cfg_exc:
                cfg_tel = getattr(cfg_exc, "telemetry", None)
                cfg_code = (
                    getattr(cfg_exc, "error_code", None)
                    or (cfg_tel.sanitized_error_code if isinstance(cfg_tel, ProviderExecutionTelemetry) else None)
                    or ("LLM_GENERATION_DISABLED" if "disabled" in cfg_exc.__class__.__name__.lower() else "LLM_CONFIGURATION_ERROR")
                )
                clean_cfg_msg = sanitize_provider_text(cfg_exc)
                cfg_meta = _telemetry_step_fields(
                    cfg_tel if isinstance(cfg_tel, ProviderExecutionTelemetry) else None,
                    fallback_provider=None,
                    err_code=cfg_code,
                    err_msg=clean_cfg_msg,
                )
                cfg_meta["error_code"] = cfg_code
                cfg_meta["error"] = "LLM provider configuration/selection failed"
                cfg_meta["reason"] = clean_cfg_msg
                step_draft = GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_id,
                    stage_name="DRAFT_GENERATED",
                    step_order=8,
                    status="FAILED",
                    execution_mode="EXECUTED",
                    duration_ms=0,
                    step_metadata=cfg_meta,
                )
                self.gen_repo.add_step(step_draft)
                run_fail_code = (
                    cfg_code
                    if isinstance(cfg_exc, LLMConfigurationError)
                    else ("LLM_GENERATION_DISABLED" if "disabled" in cfg_exc.__class__.__name__.lower() else cfg_code)
                )
                return self._fail_run(
                    run_record,
                    error_code=run_fail_code,
                    safe_error_msg=f"LLM provider configuration failed ({cfg_code}).",
                    internal_debug_trace=clean_cfg_msg,
                    failed_stage_order=8,
                    failed_stage_name="DRAFT_GENERATED",
                )
        else:
            # R1-01: Enforce execution policy even when an explicit provider instance was injected
            try:
                LLMRuntimeFactory.validate_direct_provider_injection(self.llm_provider)
            except Exception as inj_exc:
                inj_tel = getattr(inj_exc, "telemetry", None)
                inj_code = (
                    getattr(inj_exc, "error_code", None)
                    or (inj_tel.sanitized_error_code if isinstance(inj_tel, ProviderExecutionTelemetry) else None)
                    or "LLM_CONFIGURATION_ERROR"
                )
                clean_inj_msg = sanitize_provider_text(inj_exc)
                inj_meta = _telemetry_step_fields(
                    inj_tel if isinstance(inj_tel, ProviderExecutionTelemetry) else None,
                    fallback_provider=None,
                    err_code=inj_code,
                    err_msg=clean_inj_msg,
                )
                inj_meta["error_code"] = inj_code
                inj_meta["error"] = "Injected LLM provider rejected by active execution policy"
                inj_meta["reason"] = clean_inj_msg
                step_draft = GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_id,
                    stage_name="DRAFT_GENERATED",
                    step_order=8,
                    status="FAILED",
                    execution_mode="EXECUTED",
                    duration_ms=0,
                    step_metadata=inj_meta,
                )
                self.gen_repo.add_step(step_draft)
                return self._fail_run(
                    run_record,
                    error_code=inj_code,
                    safe_error_msg=f"LLM provider policy validation failed ({inj_code}).",
                    internal_debug_trace=clean_inj_msg,
                    failed_stage_order=8,
                    failed_stage_name="DRAFT_GENERATED",
                )

        if self.llm_provider is None:
            disabled_meta = _telemetry_step_fields(
                None,
                fallback_provider=None,
                err_code="LLM_GENERATION_DISABLED",
                err_msg="Live LLM generation is disabled and no controlled or explicit LLM provider is supplied.",
            )
            disabled_meta.update({
                "error_code": "LLM_GENERATION_DISABLED",
                "reason": "Live LLM generation is disabled and no LLM provider supplied",
            })
            step_draft = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="DRAFT_GENERATED",
                step_order=8,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=0,
                step_metadata=disabled_meta,
            )
            self.gen_repo.add_step(step_draft)
            return self._fail_run(
                run_record,
                error_code="LLM_GENERATION_DISABLED",
                safe_error_msg="LLM draft generation is disabled. Enable a live LLM provider or provide an explicit provider instance.",
                internal_debug_trace="LLM live generation is disabled and no llm_provider supplied.",
                failed_stage_order=8,
                failed_stage_name="DRAFT_GENERATED",
            )

        def _build_lineage_ledgers(
            *,
            stage8_status: str,
            citation_status: str,
            stage9_status: str,
            prompt_ver: Optional[Dict[str, Any]],
            repair_prompt_ver: Optional[Dict[str, Any]] = None,
            cited_all_ids: Optional[List[str]] = None,
            unknown_cited_ids: Optional[List[str]] = None,
            claim_attr: Optional[Dict[str, Any]] = None,
            primary_inv_id: Optional[str] = None,
            repair_inv_id: Optional[str] = None,
            repair_attempted_flag: bool = False,
            repair_replaced_spec: bool = False,
            repair_citation_status: str = "NOT_APPLICABLE",
        ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            p_ver = prompt_ver or {}
            rp_ver = repair_prompt_ver or {}
            active_p_ver = rp_ver if (repair_replaced_spec and repair_prompt_ver is not None) else p_ver
            active_p_verified = active_p_ver.get("verification_status") == "VERIFIED"
            ser_eids = (
                list(active_p_ver.get("prompt_evidence_body_verified_ids", []))
                if active_p_verified
                else []
            )
            ser_by_orig = (
                dict(active_p_ver.get("serialized_ids_by_origin", {
                    "FLAT_ONLY": [],
                    "KG_ONLY": [],
                    "DUAL_ORIGIN": [],
                    "UNKNOWN_ORIGIN": [],
                }))
                if active_p_verified
                else {"FLAT_ONLY": [], "KG_ONLY": [], "DUAL_ORIGIN": [], "UNKNOWN_ORIGIN": []}
            )
            ser_triples = (
                list(active_p_ver.get("prompt_serialized_triples", []))
                if active_p_verified
                else []
            )
            primary_ser_eids = (
                list(p_ver.get("prompt_evidence_body_verified_ids", []))
                if p_ver.get("verification_status") == "VERIFIED"
                else []
            )
            repair_ser_eids = (
                list(rp_ver.get("prompt_evidence_body_verified_ids", []))
                if rp_ver.get("verification_status") == "VERIFIED"
                else []
            )

            cited_set = list(cited_all_ids or [])
            unk_set = set(unknown_cited_ids or [])
            cited_valid = [eid for eid in cited_set if eid not in unk_set]
            cited_by_orig: Dict[str, List[str]] = {
                "FLAT_ONLY": [],
                "KG_ONLY": [],
                "DUAL_ORIGIN": [],
                "UNKNOWN_ORIGIN": [],
            }
            for eid in cited_valid:
                o_c = origin_by_eid.get(eid, "UNKNOWN_ORIGIN")
                cited_by_orig.setdefault(o_c, []).append(eid)

            ev_lineage = {
                "evidence_lineage_status": "RECORDED",
                "assigned_architecture": arch_mode,
                "prospective_quarantine_status": prospective_quarantine_status,
                "prospective_evaluation_eligible": prospective_evaluation_eligible,
                "stage_statuses": {
                    "DISCOVERED": "EXECUTED",
                    "SELECTED": "EXECUTED",
                    "INCLUDED": "EXECUTED",
                    "SERIALIZED": (
                        "VERIFIED"
                        if active_p_verified
                        else ("FAILED" if (repair_prompt_ver if repair_replaced_spec else prompt_ver) is not None else "NOT_REACHED")
                    ),
                    "CITED": citation_status,
                    "VERIFIED": stage9_status,
                },
                "DISCOVERED": {
                    "flat_count": len(flat_ret_ids),
                    "kg_count": len(kg_discovered_eids or []),
                    "by_origin": discovered_by_orig_canon,
                },
                "SELECTED": {
                    "count": len(bundle.supporting_evidence),
                    "evidence_ids": [e.evidence_id for e in bundle.supporting_evidence],
                    "by_origin": sel_by_orig_canon,
                    "exact_match_anchors_protected_ids": list(f_meta.get("exact_match_anchors_protected_ids", [])),
                    "excluded_candidates": list(f_meta.get("excluded_candidates", [])),
                },
                "INCLUDED": {
                    "count": len(inc_eids),
                    "evidence_ids": inc_eids,
                    "by_origin": inc_by_orig_canon,
                    "excluded_evidence_items": list(getattr(ctx, "excluded_evidence_items", []) or []),
                },
                "SERIALIZED": {
                    "verification_status": active_p_ver.get("verification_status", "NOT_REACHED"),
                    "prompt_verification_method": active_p_ver.get("prompt_verification_method"),
                    "count": len(ser_eids),
                    "evidence_ids": ser_eids,
                    "body_verified_evidence_ids": list(active_p_ver.get("prompt_evidence_body_verified_ids", [])),
                    "empty_body_ids": list(active_p_ver.get("prompt_empty_body_ids", [])),
                    "mismatched_body_ids": list(active_p_ver.get("prompt_mismatched_body_ids", [])),
                    "by_origin": ser_by_orig,
                    "primary_invocation_id": primary_inv_id,
                    "active_invocation_id": (repair_inv_id if repair_replaced_spec else primary_inv_id),
                    "active_invocation_source": ("REPAIR_DRAFT" if repair_replaced_spec else "PRIMARY_DRAFT"),
                    "stage8_outcome": stage8_status,
                },
                "CITED": {
                    "citation_status": citation_status,
                    "valid_cited_evidence_ids": cited_valid,
                    "by_origin": cited_by_orig,
                    "unknown_or_invalid_citations": list(unknown_cited_ids or []),
                },
                "VERIFIED": (
                    {
                        "spec_validation_status": claim_attr.get("spec_validation_status"),
                        "verified_evidence_ids": list(claim_attr.get("verified_evidence_ids", [])),
                        "by_origin": dict(claim_attr.get("verified_evidence_ids_by_origin", {})),
                        "unpromoted_evidence_statuses": dict(claim_attr.get("unpromoted_evidence_statuses", {})),
                        "accepted_claims_count": claim_attr.get("accepted_claims_count", 0),
                        "rejected_claims_count": claim_attr.get("rejected_claims_count", 0),
                        "accepted_claims_citing_origin_counts": dict(claim_attr.get("accepted_claims_citing_origin_counts", {})),
                        "rejected_claims_citing_origin_counts": dict(claim_attr.get("rejected_claims_citing_origin_counts", {})),
                        "claim_attributions": list(claim_attr.get("claim_attributions", [])),
                    }
                    if claim_attr is not None
                    else {
                        "spec_validation_status": stage9_status,
                        "verified_evidence_ids": [],
                        "by_origin": {"FLAT_ONLY": [], "KG_ONLY": [], "DUAL_ORIGIN": [], "UNKNOWN_ORIGIN": []},
                        "unpromoted_evidence_statuses": {},
                        "accepted_claims_count": 0,
                        "rejected_claims_count": 0,
                        "accepted_claims_citing_origin_counts": {},
                        "rejected_claims_citing_origin_counts": {},
                        "claim_attributions": [],
                    }
                ),
                "invocations": {
                    "active_invocation_source": ("REPAIR_DRAFT" if repair_replaced_spec else "PRIMARY_DRAFT"),
                    "primary": {
                        "invocation_id": primary_inv_id,
                        "invocation_purpose": "SPEC_DRAFT",
                        "serialized_status": p_ver.get("verification_status", "NOT_REACHED"),
                        "serialized_evidence_ids": primary_ser_eids,
                        "citation_status": (
                            "SUPERSEDED_BY_REPAIR" if repair_replaced_spec else citation_status
                        ),
                    },
                    "repair": (
                        {
                            "executed": True,
                            "replaced_primary_spec": repair_replaced_spec,
                            "invocation_id": repair_inv_id,
                            "invocation_purpose": "REPAIR_DRAFT",
                            "serialized_status": rp_ver.get("verification_status", "NOT_REACHED"),
                            "serialized_evidence_ids": repair_ser_eids,
                            "citation_status": (
                                citation_status if repair_replaced_spec else repair_citation_status
                            ),
                        }
                        if repair_attempted_flag
                        else {"executed": False, "status": "NOT_APPLICABLE_DISABLED_BY_POLICY"}
                    ),
                },
            }

            triple_lineage = {
                "graph_triple_lineage_status": "RECORDED",
                "TRAVERSED": {
                    "count": len(safe_edges) if self.graph_service is not None else 0,
                    "triples": safe_edges if self.graph_service is not None else [],
                },
                "SELECTED": {
                    "count": len(f_meta.get("graph_context_selected_triples", [])),
                    "triples": list(f_meta.get("graph_context_selected_triples", [])),
                    "excluded_graph_edges": list(f_meta.get("excluded_graph_edges", [])),
                },
                "INCLUDED": {
                    "count": len(inc_triples),
                    "triples": inc_triples,
                    "excluded_graph_items": list(getattr(ctx, "excluded_graph_items", []) or []),
                },
                "SERIALIZED": {
                    "count": len(ser_triples),
                    "triples": ser_triples,
                    "kg_prompt_injection_status": p_ver.get("kg_prompt_injection_status", "NOT_REACHED"),
                },
                "CITED": {
                    "status": "NOT_APPLICABLE",
                    "reason": "DetectionSpecification cites evidence_ids rather than graph triples.",
                },
                "VERIFIED": {
                    "status": (claim_attr or {}).get("graph_triple_verification_status", "NOT_APPLICABLE"),
                    "reason": (claim_attr or {}).get(
                        "graph_triple_verification_reason",
                        "DetectionSpecification has no triple-level citation target; triple verification is NOT_APPLICABLE.",
                    ),
                },
            }
            return ev_lineage, triple_lineage

        # Execute genuine LLM generation with strict caller-bound invocation_id correlation
        expected_inv_id = new_invocation_id()
        expected_repair_inv_id = new_invocation_id()
        while expected_repair_inv_id == expected_inv_id:
            expected_repair_inv_id = new_invocation_id()
        t_start = time.perf_counter()
        try:
            spec_service = DetectionSpecificationService(provider=self.llm_provider)
            spec_result = spec_service.generate_specification(
                ticket=enriched_ticket,
                bundle=bundle,
                max_repair_attempts=(1 if self.enable_single_turn_llm_repair else 0),
                generation_run_id=run_id,
                invocation_purpose="SPEC_DRAFT",
                invocation_id=expected_inv_id,
                repair_invocation_id=expected_repair_inv_id,
            )
            duration_ms = int((time.perf_counter() - t_start) * 1000)
        except Exception as exc:
            duration_ms = max(0, int((time.perf_counter() - t_start) * 1000))
            raw_exc_tel = getattr(exc, "telemetry", None)
            secret_hint = getattr(self.llm_provider, "_api_key", None)
            clean_exc_msg = sanitize_provider_text(
                exc, secret_hint if isinstance(secret_hint, str) else None
            )
            exc_code = getattr(exc, "error_code", None) or exc.__class__.__name__.upper()
            # R1-05: Accept attached exception telemetry ONLY if strictly matching this invocation & run
            verified_exc_tel = (
                raw_exc_tel
                if isinstance(raw_exc_tel, ProviderExecutionTelemetry)
                and raw_exc_tel.invocation_id == expected_inv_id
                and raw_exc_tel.generation_run_id == run_id
                else None
            )
            fail_meta = _telemetry_step_fields(
                verified_exc_tel,
                fallback_provider=self.llm_provider,
                forced_invocation_id=expected_inv_id,
                err_code=exc_code,
                err_msg=clean_exc_msg,
            )
            # Preserve serialized prompt evidence if prompt serialization completed prior to failure (B0-F02)
            ser_ev = getattr(exc, "serialized_prompt_evidence", None)
            fail_prompt_ver: Optional[Dict[str, Any]] = None
            fail_inv_id = (
                ser_ev.get("invocation_id")
                if isinstance(ser_ev, dict) and isinstance(ser_ev.get("invocation_id"), str) and ser_ev.get("invocation_id").strip()
                else expected_inv_id
            )
            if isinstance(ser_ev, dict) and isinstance(ser_ev.get("user_prompt"), str):
                f_sys = ser_ev.get("system_prompt") or ""
                f_usr = ser_ev.get("user_prompt") or ""
                f_ctx = ser_ev.get("context") or ctx
                f_obs_inv = (
                    getattr(verified_exc_tel, "invocation_id", None)
                    if verified_exc_tel is not None
                    else fail_inv_id
                )
                fail_prompt_ver = verify_serialized_prompt_exposure(
                    system_prompt=f_sys,
                    user_prompt=f_usr,
                    trusted_context=f_ctx,
                    origin_by_evidence_id=origin_by_eid,
                    expected_invocation_id=fail_inv_id,
                    observed_invocation_id=f_obs_inv,
                )
                f_sys_sha = hashlib.sha256(f_sys.encode("utf-8")).hexdigest()
                f_usr_sha = hashlib.sha256(f_usr.encode("utf-8")).hexdigest()
                f_comb_sha = hashlib.sha256(f"{f_sys}\n{f_usr}".encode("utf-8")).hexdigest()
                fail_ser_eids = list(fail_prompt_ver.get("prompt_serialized_evidence_ids", []))
                fail_meta.update({
                    "prompt_capture_status": "CAPTURED_BEFORE_PROVIDER_FAILURE",
                    "prompt_construction_status": "CONSTRUCTED",
                    "prompt_serialization_status": fail_prompt_ver.get("verification_status"),
                    "envelope_verification_status": "NOT_EXERCISED_IN_WORKFLOW",
                    "dispatch_status": fail_meta.get("execution_origin") or "PRE_DISPATCH_FAILURE",
                    "external_execution_status": (
                        "VERIFIED_EXTERNAL" if fail_meta.get("external_execution_verified") is True else "NOT_VERIFIED_EXTERNAL"
                    ),
                    "context_fingerprint": ctx_sha256,
                    "system_prompt_sha256": f_sys_sha,
                    "user_prompt_sha256": f_usr_sha,
                    "prompt_serialized_sha256": f_comb_sha,
                    "prompt_text_sha256": f_comb_sha,
                    "system_prompt_char_count": len(f_sys),
                    "user_prompt_char_count": len(f_usr),
                    "persisted_system_prompt_text": f_sys,
                    "persisted_user_prompt_text": f_usr,
                    "prompt_injected_evidence_ids": fail_ser_eids,
                    "prompt_evidence_body_included_ids": list(
                        fail_prompt_ver.get("prompt_evidence_body_verified_ids", [])
                    ),
                    "kg_triples_injected_count": fail_prompt_ver.get("kg_triples_injected_count"),
                    "kg_prompt_injection_status": fail_prompt_ver.get("kg_prompt_injection_status"),
                    "prompt_exposure_verification": {
                        k: v for k, v in fail_prompt_ver.items() if k != "parsed_context_projection"
                    },
                    "citation_status": "NOT_REACHED",
                })
                if step_ctx and step_ctx.step_metadata:
                    upd_ctx = dict(step_ctx.step_metadata)
                    upd_ctx["prompt_injected_evidence_ids"] = fail_ser_eids
                    upd_ctx["kg_triples_injected_count"] = fail_prompt_ver.get("kg_triples_injected_count")
                    upd_ctx["kg_prompt_injection_status"] = fail_prompt_ver.get("kg_prompt_injection_status")
                    upd_ctx["prompt_serialized_sha256"] = f_comb_sha
                    upd_ctx["prompt_text_sha256"] = f_comb_sha
                    step_ctx.step_metadata = upd_ctx
                    self.gen_repo.add_step(step_ctx)
            else:
                fail_meta.update({
                    "prompt_construction_status": "FAILED_BEFORE_PROMPT",
                    "prompt_serialization_status": "NOT_REACHED",
                    "envelope_verification_status": "NOT_EXERCISED_IN_WORKFLOW",
                    "dispatch_status": fail_meta.get("execution_origin") or "PRE_DISPATCH_FAILURE",
                    "external_execution_status": "NOT_VERIFIED_EXTERNAL",
                    "citation_status": "NOT_REACHED",
                })

            fail_ev_lineage, fail_triple_lineage = _build_lineage_ledgers(
                stage8_status="FAILED",
                citation_status="NOT_REACHED",
                stage9_status="NOT_REACHED",
                prompt_ver=fail_prompt_ver,
                primary_inv_id=fail_meta.get("invocation_id", expected_inv_id),
            )
            fail_meta["evidence_lineage"] = fail_ev_lineage
            fail_meta["graph_triple_lineage"] = fail_triple_lineage
            snap_upd = dict(snap_rec.summary_json or {})
            snap_upd["evidence_lineage_status"] = "RECORDED"
            snap_upd["evidence_lineage"] = fail_ev_lineage
            snap_upd["graph_triple_lineage"] = fail_triple_lineage
            snap_rec.summary_json = snap_upd
            self.gen_repo.save_evidence_snapshot(snap_rec)

            fail_meta["error"] = "LLM draft generation failed"
            fail_meta["error_code"] = "LLM_DRAFT_FAILED"
            fail_meta["provider_error_code"] = exc_code
            step_draft = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="DRAFT_GENERATED",
                step_order=8,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=duration_ms,
                step_metadata=fail_meta,
            )
            self.gen_repo.add_step(step_draft)
            return self._fail_run(
                run_record,
                error_code="LLM_DRAFT_FAILED",
                safe_error_msg=f"Detection specification draft generation failed ({exc_code}).",
                internal_debug_trace=clean_exc_msg,
                failed_stage_order=8,
                failed_stage_name="DRAFT_GENERATED",
            )

        if not spec_result or not spec_result.specification:
            null_meta = _telemetry_step_fields(
                getattr(spec_result, "provider_telemetry", None) if spec_result else None,
                fallback_provider=self.llm_provider,
                err_code="LLM_EMPTY_SPECIFICATION",
                err_msg="Specification generation returned null",
            )
            null_meta["error"] = "Specification generation returned null"
            step_draft = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="DRAFT_GENERATED",
                step_order=8,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=duration_ms,
                step_metadata=null_meta,
            )
            self.gen_repo.add_step(step_draft)
            return self._fail_run(
                run_record,
                error_code="LLM_DRAFT_FAILED",
                safe_error_msg="Detection specification draft generation returned null.",
                internal_debug_trace="spec_service.generate_specification returned None or empty specification.",
                failed_stage_order=8,
                failed_stage_name="DRAFT_GENERATED",
            )

        spec = spec_result.specification
        req_telemetry = getattr(spec_result, "provider_telemetry", None)
        success_tel_fields = _telemetry_step_fields(
            req_telemetry if isinstance(req_telemetry, ProviderExecutionTelemetry) else None,
            fallback_provider=self.llm_provider,
        )
        prov_cls = success_tel_fields["provider_class"]
        prov_mode = success_tel_fields["provider_mode"]
        model_id = success_tel_fields["model_identifier"]

        # Extract Structured Unverified LLM Detection Specification Draft
        # (Bản nháp Detection Specification có cấu trúc do LLM sinh ra trước validation)
        unverified_draft_dict = {
            "title": spec.title,
            "detection_objective": spec.detection_objective,
            "attack_techniques": [
                at.model_dump(mode="json") if hasattr(at, "model_dump") else dict(at)
                for at in spec.attack_techniques
            ],
            "log_source": (
                spec.log_source.model_dump(mode="json")
                if hasattr(spec.log_source, "model_dump")
                else dict(spec.log_source)
            ),
            "required_fields": list(spec.required_fields),
            "selection_conditions": [
                sc.model_dump(mode="json") if hasattr(sc, "model_dump") else dict(sc)
                for sc in spec.selection_conditions
            ],
            "filters": [
                f.model_dump(mode="json") if hasattr(f, "model_dump") else dict(f)
                for f in spec.filters
            ],
            "condition": spec.condition,
            "rationale": getattr(spec, "rationale", ""),
            "evidence_ids": list(spec.evidence_ids),
            "model_confidence": getattr(spec, "model_confidence", None),
            "limitations": list(getattr(spec, "limitations", [])),
        }

        draft_canonical_str = json.dumps(unverified_draft_dict, sort_keys=True, default=str)
        draft_sha256 = hashlib.sha256(draft_canonical_str.encode("utf-8")).hexdigest()
        sys_prompt_text = spec_result.system_prompt or ""
        user_prompt_text = spec_result.user_prompt or ""
        system_prompt_sha256 = hashlib.sha256(sys_prompt_text.encode("utf-8")).hexdigest()
        user_prompt_sha256 = hashlib.sha256(user_prompt_text.encode("utf-8")).hexdigest()
        prompt_str = f"{sys_prompt_text}\n{user_prompt_text}"
        prompt_text_sha256 = hashlib.sha256(prompt_str.encode("utf-8")).hexdigest()
        prompt_serialized_sha256 = prompt_text_sha256

        # Structured prompt exposure verification (B0-F07 / R1-04)
        primary_obs_inv_id = (
            getattr(req_telemetry, "invocation_id", None)
            if isinstance(req_telemetry, ProviderExecutionTelemetry)
            else expected_inv_id
        )
        prompt_ver = verify_serialized_prompt_exposure(
            system_prompt=sys_prompt_text,
            user_prompt=user_prompt_text,
            trusted_context=ctx,
            origin_by_evidence_id=origin_by_eid,
            expected_invocation_id=expected_inv_id,
            observed_invocation_id=primary_obs_inv_id,
        )
        confirmed_prompt_injected_eids = list(prompt_ver.get("prompt_serialized_evidence_ids", []))
        prompt_evidence_body_included_ids = list(prompt_ver.get("prompt_evidence_body_verified_ids", []))
        kg_triples_serialized_count = prompt_ver.get("kg_triples_injected_count")
        kg_prompt_status = prompt_ver.get("kg_prompt_injection_status", "PROMPT_PARSE_FAILED")

        repair_tel = getattr(spec_result, "repair_provider_telemetry", None)
        repair_inv_id_val = getattr(repair_tel, "invocation_id", None)
        repair_ran = bool(getattr(spec_result, "repair_attempted", False))
        repair_prompt_ver: Optional[Dict[str, Any]] = None
        if repair_ran and getattr(spec_result, "repair_user_prompt", None):
            repair_prompt_ver = verify_serialized_prompt_exposure(
                system_prompt=getattr(spec_result, "repair_system_prompt", None) or "",
                user_prompt=getattr(spec_result, "repair_user_prompt", None) or "",
                trusted_context=ctx,
                origin_by_evidence_id=origin_by_eid,
                expected_invocation_id=expected_repair_inv_id,
                observed_invocation_id=repair_inv_id_val,
            )

        repair_tel_matches_expected = bool(
            isinstance(repair_inv_id_val, str)
            and bool(repair_inv_id_val.strip())
            and repair_inv_id_val == expected_repair_inv_id
        )
        llm_repair_replaced_spec = bool(
            repair_ran
            and repair_tel_matches_expected
            and getattr(spec_result, "raw_repair_output", None) is not None
            and not any(
                str(m).startswith(("Repair rejected:", "Repair failed schema validation:"))
                for m in (getattr(spec, "validation_messages", None) or [])
            )
        )
        repair_outcome = (
            "REPAIRED_REPLACED_PRIMARY"
            if llm_repair_replaced_spec
            else (
                "REPAIR_FAILED_OR_REJECTED_KEPT_PRIMARY"
                if repair_ran
                else (
                    "NOT_APPLICABLE_NOT_NEEDS_REVISION"
                    if self.enable_single_turn_llm_repair
                    else "DISABLED_BY_POLICY"
                )
            )
        )
        winning_prompt_ver = (
            repair_prompt_ver if (llm_repair_replaced_spec and repair_prompt_ver is not None) else prompt_ver
        )
        winning_inv_id = (
            repair_inv_id_val if llm_repair_replaced_spec else success_tel_fields.get("invocation_id")
        )

        is_draft_parse_rejected = (
            spec.validation_status == ValidationStatus.REJECTED and spec.title.startswith("Rejected:")
        )
        citation_status = "DRAFT_PARSE_REJECTED" if is_draft_parse_rejected else "RECORDED"

        # Gather all component + top-level citations; separate unknown/invalid from valid lineage (B0-F08 / R1-04)
        all_draft_cited_set = set(spec.evidence_ids or [])
        for at in spec.attack_techniques:
            all_draft_cited_set.update(at.evidence_ids or [])
        all_draft_cited_set.update(spec.log_source.source_evidence_ids or [])
        for sc in spec.selection_conditions:
            all_draft_cited_set.update(sc.evidence_ids or [])
        for fl in spec.filters:
            all_draft_cited_set.update(fl.evidence_ids or [])
        all_draft_cited_ordered = sorted(all_draft_cited_set)
        winning_prompt_ok = (winning_prompt_ver or {}).get("verification_status") == "VERIFIED"
        serialized_eid_set = (
            set((winning_prompt_ver or {}).get("prompt_evidence_body_verified_ids", []))
            if winning_prompt_ok
            else set()
        )
        unknown_cited_eids = sorted(all_draft_cited_set - serialized_eid_set)
        valid_cited_by_origin: Dict[str, List[str]] = {
            "FLAT_ONLY": [],
            "KG_ONLY": [],
            "DUAL_ORIGIN": [],
            "UNKNOWN_ORIGIN": [],
        }
        for eid in all_draft_cited_ordered:
            if eid in serialized_eid_set:
                o_c = origin_by_eid.get(eid, "UNKNOWN_ORIGIN")
                valid_cited_by_origin.setdefault(o_c, []).append(eid)

        # Deterministic UI-derived 10-20 word objective summary (explicitly marked as UI_DERIVED_SUMMARY_NOT_LLM_OUTPUT)
        ls_cat = spec.log_source.category or "telemetry"
        ls_prod = spec.log_source.product or "host"
        rf_list = ", ".join(spec.required_fields[:3]) if spec.required_fields else "no telemetry fields"
        ev_cnt = len(spec.evidence_ids)
        ui_derived_concise_objective = (
            f"Proposes {ls_prod} {ls_cat} detection targeting {rf_list} grounded in {ev_cnt} cited evidence item(s) before deterministic verification."
        )

        # Evaluate field-level evidence grounding for each condition in the draft
        from backend.detection_spec.detection_spec_validator import evaluate_condition_evidence_grounding
        ctx_ev_map = {getattr(e, "evidence_id", ""): e for e in ctx.evidence_items}
        ctx_allowed_fields_norm = {
            f.lower().strip() for f in (bundle.detection_context.required_fields or []) if isinstance(f, str)
        }
        draft_condition_grounding: List[Dict[str, Any]] = []
        for sc in spec.selection_conditions:
            g_res = evaluate_condition_evidence_grounding(
                field=sc.field,
                operator=sc.operator.value if hasattr(sc.operator, "value") else str(sc.operator),
                value=sc.value,
                cited_eids=list(sc.evidence_ids),
                evidence_map=ctx_ev_map,
                allowed_fields_norm=ctx_allowed_fields_norm,
                log_source_str=spec.log_source.category or spec.log_source.product or "process_creation",
            )
            draft_condition_grounding.append({
                "condition_id": sc.selection_id,
                "component_type": "selection_condition",
                "field": sc.field,
                "operator": sc.operator.value if hasattr(sc.operator, "value") else str(sc.operator),
                "value": sc.value,
                "evidence_ids": list(sc.evidence_ids),
                "grounding_status": g_res["grounding_status"],
                "grounding_reason": g_res["grounding_reason"],
                "source_records": g_res["source_records"],
                "telemetry_field_mapping": g_res["telemetry_field_mapping"],
                "per_evidence_support": g_res.get("per_evidence_support", {}),
            })

        # Update Stage 7 step metadata with confirmed serialized exposure & triple counts
        if step_ctx and step_ctx.step_metadata:
            updated_ctx_meta = dict(step_ctx.step_metadata)
            updated_ctx_meta["prompt_injected_evidence_ids"] = confirmed_prompt_injected_eids
            updated_ctx_meta["kg_triples_injected_count"] = kg_triples_serialized_count
            updated_ctx_meta["kg_prompt_injection_status"] = kg_prompt_status
            updated_ctx_meta["prompt_serialized_sha256"] = prompt_serialized_sha256
            updated_ctx_meta["prompt_text_sha256"] = prompt_text_sha256
            step_ctx.step_metadata = updated_ctx_meta
            self.gen_repo.add_step(step_ctx)

        step_draft_meta = {
            **success_tel_fields,
            "title": spec.title,
            "draft_generated": not is_draft_parse_rejected,
            "provider_class": prov_cls,
            "provider_mode": prov_mode,
            "model_identifier": model_id,
            "draft_title": spec.title,
            "draft_sha256": draft_sha256,
            "context_fingerprint": ctx_sha256,
            "prompt_serialized_sha256": prompt_serialized_sha256,
            "prompt_text_sha256": prompt_text_sha256,
            "system_prompt_sha256": system_prompt_sha256,
            "user_prompt_sha256": user_prompt_sha256,
            "prompt_capture_status": "CAPTURED_AT_RUNTIME",
            "prompt_construction_status": "CONSTRUCTED",
            "prompt_serialization_status": prompt_ver.get("verification_status"),
            "repair_prompt_serialization_status": (
                (repair_prompt_ver or {}).get("verification_status") if repair_ran else "NOT_APPLICABLE"
            ),
            "envelope_verification_status": "NOT_EXERCISED_IN_WORKFLOW",
            "dispatch_status": success_tel_fields.get("execution_origin") or "UNKNOWN_UNVERIFIED",
            "external_execution_status": (
                "VERIFIED_EXTERNAL" if success_tel_fields.get("external_execution_verified") is True else "NOT_VERIFIED_EXTERNAL"
            ),
            "active_invocation_source": ("REPAIR_DRAFT" if llm_repair_replaced_spec else "PRIMARY_DRAFT"),
            "active_invocation_id": winning_inv_id,
            "single_turn_repair_policy": ("ENABLED_MAX_1" if self.enable_single_turn_llm_repair else "DISABLED_DEFAULT"),
            "repair_attempted": repair_ran,
            "repair_outcome": repair_outcome,
            "expected_repair_invocation_id": expected_repair_inv_id,
            "repair_provider_telemetry": (
                repair_tel.model_dump(mode="json") if hasattr(repair_tel, "model_dump") else None
            ),
            "primary_raw_provider_output_captured": spec_result.raw_provider_output is not None,
            "raw_repair_output_captured": getattr(spec_result, "raw_repair_output", None) is not None,
            "correction_mechanism_taxonomy": {
                "transport_retry_count": getattr(req_telemetry, "retry_count", 0) if req_telemetry is not None else 0,
                "single_turn_llm_repair_executed": repair_ran,
                "deterministic_revision_policy": self.revision_policy,
            },
            "system_prompt_char_count": len(sys_prompt_text),
            "system_prompt_utf8_byte_count": prompt_ver.get("system_prompt_utf8_byte_count"),
            "user_prompt_char_count": len(user_prompt_text),
            "user_prompt_utf8_byte_count": prompt_ver.get("user_prompt_utf8_byte_count"),
            "estimated_tokens_char_div_4": prompt_ver.get("estimated_tokens_char_div_4"),
            "persisted_system_prompt_text": sys_prompt_text,
            "persisted_user_prompt_text": user_prompt_text,
            "prompt_fingerprint_type": "RECONSTRUCTED_PROMPT_TEXT",
            "prompt_payload_note": "Hashes UTF-8 reconstructed system_prompt and user_prompt text, not provider-specific wire-level HTTP envelope.",
            "prompt_injected_evidence_ids": confirmed_prompt_injected_eids,
            "prompt_evidence_body_included_ids": prompt_evidence_body_included_ids,
            "kg_triples_injected_count": kg_triples_serialized_count,
            "kg_prompt_injection_status": kg_prompt_status,
            "prompt_exposure_verification": {
                k: v for k, v in prompt_ver.items() if k != "parsed_context_projection"
            },
            "repair_prompt_exposure_verification": (
                {k: v for k, v in repair_prompt_ver.items() if k != "parsed_context_projection"}
                if repair_prompt_ver is not None
                else None
            ),
            "context_selected_evidence_ids": inc_eids,
            "draft_artifact_type": "PARSED_NORMALIZED_SPECIFICATION_DRAFT",
            "raw_provider_response_captured": spec_result.raw_provider_output is not None,
            "draft_evidence_ids": list(spec.evidence_ids),
            "citation_status": citation_status,
            "cited_evidence_ids_by_origin": valid_cited_by_origin,
            "unknown_cited_evidence_ids": unknown_cited_eids,
            "draft_attack_technique_ids": [getattr(at, "attack_id", "") for at in spec.attack_techniques],
            "draft_status": "UNVERIFIED",
            "unverified_notice": "UNVERIFIED – parsed and normalized by Pydantic before deterministic validation",
            "draft_schema_version": "1.0",
            "draft": unverified_draft_dict,
            "ui_derived_concise_objective": ui_derived_concise_objective,
            "objective_summary_origin": "UI_DERIVED_SUMMARY_NOT_LLM_OUTPUT",
            "draft_condition_grounding": draft_condition_grounding,
        }
        step_draft = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="DRAFT_GENERATED",
            step_order=8,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=duration_ms,
            step_metadata=step_draft_meta,
        )
        step_draft = self.gen_repo.add_step(step_draft)
        run_record.current_stage = "DRAFT_GENERATED"
        self.gen_repo.save(run_record)

        # Stage 9: SPEC_VERIFIED (Hard Gate)
        t_start = time.perf_counter()
        validator_instance = DetectionSpecValidator()
        allowed_schema_meta = {
            "required_log_sources": list(bundle.detection_context.required_log_sources),
            "platforms": list(getattr(bundle.detection_context, "platforms", []) or []),
            "required_fields": list(bundle.detection_context.required_fields),
        }

        if spec_result.specification.validation_status == ValidationStatus.REJECTED and spec_result.specification.title.startswith("Rejected:"):
            # Pre-validator schema or parser boundary rejection captured in Stage 8
            val_status = ValidationStatus.REJECTED
            val_messages = list(spec_result.specification.validation_messages)
            val_conf = 0.0
            field_decisions = []
            applied_constraints = [
                {
                    "constraint_id": "C0_SCHEMA_AND_PARSER_BOUNDARY",
                    "name": "JSON Parser & Pydantic Draft Schema Boundary",
                    "status": "FAIL",
                }
            ]
            criterion_traces = [
                {
                    "constraint_id": "C0_SCHEMA_AND_PARSER_BOUNDARY",
                    "name": "JSON Parser & Pydantic Draft Schema Boundary",
                    "status": "FAIL",
                    "reason": val_messages[0] if val_messages else "Draft failed JSON parser or Pydantic schema validation.",
                    "evaluated_component_ids": ["draft_payload"],
                    "evaluated_evidence_ids": [],
                }
            ]
            confidence_trace = {
                "formula_branch": "REJECTED",
                "sel_score": 0.0,
                "tech_score": 0.0,
                "log_score": 0.0,
                "ev_score": 0.0,
                "raw_score": 0.0,
                "clamped_score": 0.0,
                "formula_version": "v1.2.0-deterministic",
            }
            failure_category = "SCHEMA_REJECTION"
        else:
            val_status, val_messages, val_conf, field_decisions = validator_instance.validate_detailed(
                spec_result.specification, ctx
            )
            applied_constraints = list(validator_instance.last_applied_constraints)
            telemetry = getattr(validator_instance, "last_validation_telemetry", {})
            criterion_traces = list(telemetry.get("criterion_traces", []))
            confidence_trace = dict(telemetry.get("confidence_trace", {}))
            failure_category = None if (
                val_status == ValidationStatus.VERIFIED
                or str(getattr(val_status, "value", val_status)).upper() == "VERIFIED"
            ) else "SEMANTIC_GROUNDING_REJECTION"

        duration_ms = int((time.perf_counter() - t_start) * 1000)

        is_verified = (
            val_status == ValidationStatus.VERIFIED
            or str(getattr(val_status, "value", val_status)).upper() == "VERIFIED"
        )

        # ---- APP-4.4C-SUP: optional bounded revision, subordinate to Stage 8/9 (never a new stage) ----
        revision_meta: Optional[Dict[str, Any]] = None
        if self.revision_policy is not None:
            revision_meta = {
                "policy": self.revision_policy,
                "status": "NOT_TRIGGERED_INITIALLY_VERIFIED" if is_verified else "NOT_TRIGGERED",
                "attempt_count": 0,
            }
        if not is_verified and self.revision_policy is not None:
            from backend.detection_spec.draft_revision import RevisionOrchestrator, draft_sha256
            from backend.persistence.repositories import RevisionAttemptRepository

            initial_validation = {
                "status": getattr(val_status, "value", str(val_status)),
                "messages": list(val_messages or []),
                "confidence": val_conf,
                "field_decisions": field_decisions,
                "applied_constraints": applied_constraints,
            }
            parsed_spec = None if failure_category == "SCHEMA_REJECTION" else spec_result.specification
            rev = RevisionOrchestrator(self.revision_policy, self.revision_engine).run(
                parsed_spec, ctx, initial_validation, run_id=run_id, ticket_ref=ticket.ticket_id
            )
            persisted = True
            if rev["attempts"]:
                persisted = RevisionAttemptRepository(self.session).add_session_attempts(rev["attempts"])
            revision_meta = {
                "policy": rev["policy"],
                "revision_session_id": rev["revision_session_id"],
                "original_draft_id": rev["original_draft_id"],
                "original_draft_sha256": rev["original_draft_sha256"],
                "attempt_count": len(rev["attempts"]),
                "attempt_ids": [a["attempt_id"] for a in rev["attempts"]],
                "stop_reason": rev["stop_reason"],
                "final_status": rev["final_status"],
                "status": "PERSISTED" if persisted else "REVISION_PERSISTENCE_FAILED",
            }
            if persisted and rev["final_verified"] and rev["final_spec"] is not None:
                spec_result.specification = rev["final_spec"]
                fv = rev["final_validation"]
                val_status = ValidationStatus.VERIFIED
                val_messages = fv["messages"]
                val_conf = fv["confidence"]
                field_decisions = fv["field_decisions"]
                applied_constraints = fv["applied_constraints"]
                failure_category = None
                is_verified = True
                revision_meta["final_draft_sha256"] = draft_sha256(rev["final_spec"])
                revision_meta["revised_after_rejection"] = True

        # Evidence-level B0-F01 / B0-F09 / R1-03 attribution & canonical 6-stage lineage ledgers
        # Bind strictly to the winning invocation (LLM repair when repair replaced spec; otherwise primary)
        if llm_repair_replaced_spec:
            active_prompt_ver = repair_prompt_ver
            active_ser_inv_id = repair_inv_id_val
            active_expected_inv_id = expected_repair_inv_id
        else:
            active_prompt_ver = prompt_ver
            active_ser_inv_id = success_tel_fields.get("invocation_id")
            active_expected_inv_id = expected_inv_id

        active_inv_valid = isinstance(active_ser_inv_id, str) and bool(active_ser_inv_id.strip())
        active_expected_valid = isinstance(active_expected_inv_id, str) and bool(active_expected_inv_id.strip())
        active_prov_ok = bool(
            active_prompt_ver is not None
            and active_prompt_ver.get("verification_status") == "VERIFIED"
            and active_inv_valid
            and active_expected_valid
            and active_ser_inv_id.strip() == active_expected_inv_id.strip()
        )
        active_ser_eids = (
            set(active_prompt_ver.get("prompt_evidence_body_verified_ids", []))
            if active_prov_ok
            else set()
        )

        if is_draft_parse_rejected:
            claim_attr_result = {
                "spec_validation_status": "REJECTED",
                "serialized_invocation_id": active_ser_inv_id,
                "provenance_requirements_satisfied": active_prov_ok,
                "claim_attributions": [],
                "evidence_verdicts": {},
                "verified_evidence_ids": [],
                "verified_evidence_ids_by_origin": {
                    "FLAT_ONLY": [],
                    "KG_ONLY": [],
                    "DUAL_ORIGIN": [],
                    "UNKNOWN_ORIGIN": [],
                },
                "unpromoted_evidence_statuses": {},
                "accepted_claims_count": 0,
                "rejected_claims_count": 0,
                "accepted_claims_citing_origin_counts": {
                    "FLAT_ONLY": 0,
                    "KG_ONLY": 0,
                    "DUAL_ORIGIN": 0,
                    "UNKNOWN_ORIGIN": 0,
                },
                "rejected_claims_citing_origin_counts": {
                    "FLAT_ONLY": 0,
                    "KG_ONLY": 0,
                    "DUAL_ORIGIN": 0,
                    "UNKNOWN_ORIGIN": 0,
                },
                "graph_triple_verification_status": "NOT_APPLICABLE",
                "graph_triple_verification_reason": "Draft failed JSON/schema parse prior to semantic verification.",
            }
        else:
            claim_attr_result = DetectionSpecValidator.build_evidence_claim_attribution(
                spec=spec_result.specification,
                context=ctx,
                validation_status=val_status,
                field_decisions=field_decisions,
                criterion_traces=criterion_traces,
                evidence_origin_map=origin_by_eid,
                serialized_evidence_ids=active_ser_eids,
                serialized_invocation_id=active_ser_inv_id,
                expected_invocation_id=active_expected_inv_id,
                provenance_requirements_satisfied=active_prov_ok,
            )

        canonical_ev_lineage, canonical_triple_lineage = _build_lineage_ledgers(
            stage8_status="FAILED" if is_draft_parse_rejected else "SUCCESS",
            citation_status=citation_status,
            stage9_status=getattr(val_status, "value", str(val_status)),
            prompt_ver=prompt_ver,
            repair_prompt_ver=repair_prompt_ver,
            cited_all_ids=all_draft_cited_ordered,
            unknown_cited_ids=unknown_cited_eids,
            claim_attr=claim_attr_result,
            primary_inv_id=success_tel_fields.get("invocation_id"),
            repair_inv_id=repair_inv_id_val,
            repair_attempted_flag=repair_ran,
            repair_replaced_spec=llm_repair_replaced_spec,
            repair_citation_status=(
                "RECORDED"
                if (repair_ran and llm_repair_replaced_spec)
                else ("REPAIR_REJECTED_OR_KEPT_PRIMARY" if repair_ran else "NOT_APPLICABLE")
            ),
        )

        # Update snapshot cleanly with final 6-stage lineage ledgers
        snap_upd_final = dict(snap_rec.summary_json or {})
        snap_upd_final["evidence_lineage_status"] = "RECORDED"
        snap_upd_final["evidence_lineage"] = canonical_ev_lineage
        snap_upd_final["graph_triple_lineage"] = canonical_triple_lineage
        snap_rec.summary_json = snap_upd_final
        self.gen_repo.save_evidence_snapshot(snap_rec)

        if not is_verified:
            # Update draft metadata with validation failure reasons for research auditing
            updated_draft_meta = dict(step_draft.step_metadata or {})
            updated_draft_meta["validation_status"] = getattr(val_status, "value", str(val_status))
            updated_draft_meta["validation_messages"] = val_messages
            updated_draft_meta["validated_confidence"] = val_conf
            updated_draft_meta["field_decisions"] = field_decisions
            updated_draft_meta["evidence_lineage"] = canonical_ev_lineage
            updated_draft_meta["graph_triple_lineage"] = canonical_triple_lineage
            step_draft.step_metadata = updated_draft_meta
            self.gen_repo.add_step(step_draft)

            step_spec = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="SPEC_VERIFIED",
                step_order=9,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=duration_ms,
                step_metadata={
                    "validation_status": getattr(val_status, "value", str(val_status)),
                    "validated_confidence": val_conf,
                    "validation_issue_count": len(val_messages or []),
                    "public_validation_reasons": val_messages,
                    "validation_messages": val_messages,
                    "field_decisions": field_decisions,
                    "allowed_schema": allowed_schema_meta,
                    "applied_constraints": applied_constraints,
                    "criterion_traces": criterion_traces,
                    "confidence_trace": confidence_trace,
                    "failure_category": failure_category,
                    "sigma_compilation_blocked": True,
                    "draft_status": "UNVERIFIED",
                    "revision": revision_meta,
                    "claim_attribution_result": claim_attr_result,
                    "evidence_lineage": canonical_ev_lineage,
                    "graph_triple_lineage": canonical_triple_lineage,
                },
            )
            self.gen_repo.add_step(step_spec)
            return self._fail_run(
                run_record,
                error_code="DETECTION_SPEC_NOT_VERIFIED",
                safe_error_msg="Detection specification did not pass deterministic verification.",
                internal_debug_trace="; ".join(val_messages) if val_messages else "Detection spec validation failed.",
                failed_stage_order=9,
                failed_stage_name="SPEC_VERIFIED",
            )

        spec_uuid = str(uuid.uuid4())
        updated_draft_meta = dict(step_draft.step_metadata or {})
        updated_draft_meta["validation_status"] = "VERIFIED"
        updated_draft_meta["verified_spec_id"] = spec_uuid
        updated_draft_meta["field_decisions"] = field_decisions
        updated_draft_meta["evidence_lineage"] = canonical_ev_lineage
        updated_draft_meta["graph_triple_lineage"] = canonical_triple_lineage
        step_draft.step_metadata = updated_draft_meta
        self.gen_repo.add_step(step_draft)

        spec = spec_result.specification
        spec_hash = compute_detection_spec_hash(spec)
        verified_spec_summary = {
            "id": spec_uuid,
            "title": spec.title,
            "validation_status": "VERIFIED",
            "validated_confidence": float(val_conf),
            "attack_techniques": [at.model_dump() for at in spec.attack_techniques],
            "log_source": spec.log_source.model_dump(),
            "required_fields": list(spec.required_fields),
            "selection_conditions": [sc.model_dump() for sc in spec.selection_conditions],
            "filters": [f.model_dump() for f in spec.filters],
            "condition": spec.condition,
            "evidence_ids": list(spec.evidence_ids),
            "spec_hash": spec_hash,
        }

        step_spec = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="SPEC_VERIFIED",
            step_order=9,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=duration_ms,
            step_metadata={
                "validation_status": "VERIFIED",
                "validated_confidence": float(val_conf),
                "validation_issue_count": len(val_messages or []),
                "public_validation_reasons": val_messages or [],
                "field_decisions": field_decisions,
                "allowed_schema": allowed_schema_meta,
                "applied_constraints": applied_constraints,
                "criterion_traces": criterion_traces,
                "confidence_trace": confidence_trace,
                "failure_category": None,
                "sigma_compilation_blocked": False,
                "verified_specification": verified_spec_summary,
                "verified_spec_id": spec_uuid,
                "revision": revision_meta,
                "claim_attribution_result": claim_attr_result,
                "evidence_lineage": canonical_ev_lineage,
                "graph_triple_lineage": canonical_triple_lineage,
            },
        )
        self.gen_repo.add_step(step_spec)
        run_record.current_stage = "SPEC_VERIFIED"
        self.gen_repo.save(run_record)

        # Persist DetectionSpecificationRecord from validated spec ONLY when VERIFIED
        spec_rec = DetectionSpecificationRecord(
            id=spec_uuid,
            generation_run_id=run_id,
            title=spec.title,
            validation_status="VERIFIED",
            validated_confidence=float(val_conf),
            attack_techniques=[at.model_dump() for at in spec.attack_techniques],
            log_source=spec.log_source.model_dump(),
            selection_conditions=[sc.model_dump() for sc in spec.selection_conditions],
            filters=[f.model_dump() for f in spec.filters],
            condition=spec.condition,
            spec_hash=spec_hash,
            generated_at=datetime.now(timezone.utc),
        )
        self.gen_repo.save_detection_spec(spec_rec)

        # Stage 10: RULE_COMPILED
        t_start = time.perf_counter()
        comp_res = DeterministicSigmaCompiler().compile(spec_result.specification, context=ctx)
        duration_ms = int((time.perf_counter() - t_start) * 1000)

        if not comp_res.rule or comp_res.yaml_rule is None:
            step_compile = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="RULE_COMPILED",
                step_order=10,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=duration_ms,
                step_metadata={"error": "; ".join(str(i) for i in comp_res.issues)},
            )
            self.gen_repo.add_step(step_compile)
            return self._fail_run(
                run_record,
                error_code="COMPILATION_FAILED",
                safe_error_msg="Sigma rule compilation failed.",
                internal_debug_trace="; ".join(str(i) for i in comp_res.issues),
                failed_stage_order=10,
                failed_stage_name="RULE_COMPILED",
            )

        step_compile = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="RULE_COMPILED",
            step_order=10,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=duration_ms,
            step_metadata={
                "rule_id": comp_res.rule.id,
                "sigma_title": comp_res.rule.title or ticket.title,
                "sigma_level": str(comp_res.rule.level or "high"),
                "sigma_logsource": comp_res.rule.logsource.model_dump() if hasattr(comp_res.rule, "logsource") and hasattr(comp_res.rule.logsource, "model_dump") else {},
                "compilation_manifest": comp_res.manifest.model_dump() if comp_res.manifest else {},
                "compiler_version": getattr(comp_res.manifest, "compiler_version", "v1.0.0-deterministic") if comp_res.manifest else "v1.0.0-deterministic",
            },
        )
        self.gen_repo.add_step(step_compile)
        run_record.current_stage = "RULE_COMPILED"
        self.gen_repo.save(run_record)

        # Stage 11: RULE_VALIDATED (Hard Gate)
        t_start = time.perf_counter()
        val_result = ExternalSigmaValidator().validate_yaml(comp_res.yaml_rule)
        duration_ms = int((time.perf_counter() - t_start) * 1000)

        is_val_pass = (
            val_result.overall_status.value == "PASS"
            if hasattr(val_result.overall_status, "value")
            else str(val_result.overall_status).upper() == "PASS"
        )
        conformance = "CONFORMANCE_VERIFIED" if is_val_pass else "CONFORMANCE_FAILED"

        # Resolve toolchain versions & timing breakdown for prospective telemetry from real measurements
        measured_timing = getattr(val_result, "timing_breakdown_ms", None) or {}
        total_measured = measured_timing.get("total_measured_ms", 0.0)
        orchestration_overhead = max(0.0, round(float(duration_ms) - float(total_measured), 2))
        timing_breakdown = {
            "total_validation_ms": float(duration_ms),
            "yaml_parse_ms": measured_timing.get("yaml_parse_ms", 0.0),
            "schema_validate_ms": measured_timing.get("schema_validate_ms", 0.0),
            "pysigma_parse_ms": measured_timing.get("pysigma_parse_ms", 0.0),
            "semantic_preservation_ms": measured_timing.get("semantic_preservation_ms", 0.0),
            "total_measured_ms": total_measured,
            "orchestration_overhead_ms": orchestration_overhead,
        }
        toolchain_versions = getattr(val_result, "toolchain_versions", None) or {}

        # Prepare rule record
        l_rule_id = logical_rule_id or f"LR-{ticket.ticket_id}"
        latest_existing = self.rule_repo.get_latest_by_logical_id(l_rule_id)
        next_version = (latest_existing.version + 1) if latest_existing else 1

        rule_bytes = comp_res.yaml_rule.encode("utf-8")
        rule_uuid = str(uuid.uuid4())
        rule_rec = SigmaRuleRecord(
            id=rule_uuid,
            logical_rule_id=l_rule_id,
            version=next_version,
            generation_run_id=run_id,
            detection_specification_id=spec_rec.id,
            title=comp_res.rule.title or ticket.title,
            level=str(comp_res.rule.level or "high"),
            sigma_yaml=comp_res.yaml_rule,
            manifest=comp_res.manifest.model_dump() if comp_res.manifest else {},
            artifact_path=None,
            artifact_sha256=hashlib.sha256(rule_bytes).hexdigest(),
            authoritative_case_id=None,
            status="ACTIVE" if is_val_pass else "INVALID",
            created_at=datetime.now(timezone.utc),
        )
        self.rule_repo.save(rule_rec)

        # Persist ValidationRunRecord immediately (for BOTH pass and fail)
        val_issues = [
            i.model_dump() if hasattr(i, "model_dump") else dict(i)
            for i in (val_result.warnings + val_result.errors)
        ]
        val_run_rec = ValidationRunRecord(
            id=str(uuid.uuid4()),
            rule_id=rule_rec.id,
            conformance_status=conformance,
            pysigma_valid=(
                val_result.pysigma_parse_status.value == "PASS"
                if hasattr(val_result, "pysigma_parse_status")
                else True
            ),
            schema_valid=(
                val_result.schema_validation_status.value == "PASS"
                if hasattr(val_result, "schema_validation_status")
                else True
            ),
            issues=val_issues,
            evaluated_at=datetime.now(timezone.utc),
        )
        self.val_repo.save(val_run_rec)

        if not is_val_pass:
            step_val = GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="RULE_VALIDATED",
                step_order=11,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=duration_ms,
                step_metadata={
                    "conformance_status": conformance,
                    "parser_status": getattr(val_result.pysigma_parse_status, "value", str(val_result.pysigma_parse_status)),
                    "schema_status": getattr(val_result.schema_validation_status, "value", str(val_result.schema_validation_status)),
                    "error_count": len(val_result.errors),
                    "warning_count": len(val_result.warnings),
                    "issues": [str(i) for i in (val_result.warnings + val_result.errors)],
                    "toolchain_versions": toolchain_versions,
                    "timing_breakdown_ms": timing_breakdown,
                },
            )
            self.gen_repo.add_step(step_val)
            return self._fail_run(
                run_record,
                error_code="SIGMA_CONFORMANCE_FAILED",
                safe_error_msg="Generated Sigma rule failed external conformance validation.",
                internal_debug_trace="; ".join(str(i) for i in (val_result.warnings + val_result.errors)),
                failed_stage_order=11,
                failed_stage_name="RULE_VALIDATED",
            )

        step_val = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="RULE_VALIDATED",
            step_order=11,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=duration_ms,
            step_metadata={
                "conformance_status": conformance,
                "parser_status": getattr(val_result.pysigma_parse_status, "value", str(val_result.pysigma_parse_status)),
                "schema_status": getattr(val_result.schema_validation_status, "value", str(val_result.schema_validation_status)),
                "error_count": len(val_result.errors),
                "warning_count": len(val_result.warnings),
                "toolchain_versions": toolchain_versions,
                "timing_breakdown_ms": timing_breakdown,
            },
        )
        self.gen_repo.add_step(step_val)
        run_record.current_stage = "RULE_VALIDATED"
        self.gen_repo.save(run_record)

        # Stage 12: RULE_READY (Lifecycle Transition)
        step_ready = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="RULE_READY",
            step_order=12,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=None,
            step_metadata={
                "rule_id": rule_rec.id,
                "logical_rule_id": l_rule_id,
                "version": next_version,
                "generation_run_id": run_id,
                "rule_yaml_sha256": rule_rec.artifact_sha256,
                "rule_file_sha256": rule_rec.artifact_sha256,
                "storage_backend": "DATABASE_INLINE_AND_FILESYSTEM",
                "lifecycle_state": "RULE_READY",
                "note": "Rule readiness verified by external Sigma conformance validation",
            },
        )
        self.gen_repo.add_step(step_ready)
        run_record.current_stage = "RULE_READY"
        run_record.status = "COMPLETED"
        run_record.completed_at = datetime.now(timezone.utc)
        self.gen_repo.save(run_record)

        # Downstream optional translation run (RULE-3)
        t_start = time.perf_counter()
        try:
            trans_res = SplunkBackendAdapter().translate(comp_res.yaml_rule, pipeline_name="sysmon")
            duration_ms = int((time.perf_counter() - t_start) * 1000)
            is_success = (
                trans_res.conversion_status.value == "PASS"
                if hasattr(trans_res.conversion_status, "value")
                else str(trans_res.conversion_status) == "PASS"
            )
            trans_status = "SUCCESS" if is_success else "FAILED"
            err_msg = (
                "; ".join(trans_res.conversion_errors)
                if getattr(trans_res, "conversion_errors", None)
                else None
            )
            trans_rec = TranslationRunRecord(
                id=str(uuid.uuid4()),
                rule_id=rule_rec.id,
                target_backend="splunk",
                pipeline="sysmon",
                conversion_status=trans_status,
                query_text=getattr(trans_res, "generated_query", None),
                field_compatibility=None,
                pipeline_field_compatibility=None,
                error_message=err_msg,
                translated_at=datetime.now(timezone.utc),
            )
            self.trans_repo.save(trans_rec)
        except Exception as exc:
            trans_rec = TranslationRunRecord(
                id=str(uuid.uuid4()),
                rule_id=rule_rec.id,
                target_backend="splunk",
                pipeline="sysmon",
                conversion_status="FAILED",
                query_text=None,
                field_compatibility=None,
                pipeline_field_compatibility=None,
                error_message="Translation execution failed.",
                translated_at=datetime.now(timezone.utc),
            )
            self.trans_repo.save(trans_rec)

        self.session.commit()

        run_record = self.gen_repo.get_by_id(run_id)
        steps = self.gen_repo.get_steps(run_id)
        return GenerationRunDTO.from_record(run_record, steps=steps), SigmaRuleDTO.from_record(rule_rec)

    def _run_e2_tail_stages(
        self,
        *,
        run_record: GenerationRunRecord,
        ticket: SecurityTicketRecord,
        enriched_ticket: Any,
        bundle: Any,
        logical_rule_id: Optional[str],
        provider_mode: Optional[str],
    ) -> Tuple[GenerationRunDTO, Optional[SigmaRuleDTO]]:
        """Execute retained E2 (task03j_e2_brgdg_v1) methodology for Stages 7-12."""
        from sqlalchemy import func
        from backend.application.e2_methodology import (
            adapt_application_to_e2_inputs,
            run_retained_e2_pipeline,
        )
        from backend.rule_validation.sigma_validation_models import ValidationStatusLevel

        run_id = run_record.id
        adapted = adapt_application_to_e2_inputs(
            ticket=ticket,
            enriched_ticket=enriched_ticket,
            bundle=bundle,
        )
        ticket_dict = adapted["ticket_dict"]
        observed_records = adapted["observed_records"]
        reference_records = adapted["reference_records"]
        inferred_cat = ticket_dict.get("logsource_category", "unknown")
        inferred_platform = ticket_dict.get("platform", "unknown")

        outcome = run_retained_e2_pipeline(
            run_id=run_id,
            ticket_dict=ticket_dict,
            observed_records=observed_records,
            reference_records=reference_records,
            provider_mode=provider_mode,
            adapter_diagnostics=adapted.get("adapter_diagnostics"),
        )

        cand_art = outcome.artifacts.get("candidate_registry") or {}
        req_art = outcome.artifacts.get("requirements") or {}
        step7 = GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="CONTEXT_BUILT",
            step_order=7,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=outcome.stage_durations_ms.get("CONTEXT_BUILT"),
            source_artifact_path=cand_art.get("path"),
            source_artifact_sha256=cand_art.get("sha256"),
            step_metadata={
                "methodology_version": outcome.methodology_version,
                "field_level_trace": adapted["field_level_trace"],
                "graph_provenance": adapted["graph_provenance"],
                "behavioral_requirements": outcome.req_bundle_dict,
                "requirement_mapping": outcome.req_mapping_dict,
                "canonical_candidates": outcome.gsel_bundle_dict.get("behavioral_hypotheses") or [],
                "feasibility": outcome.feasibility_dict,
                "stage7_diagnostics": outcome.stage7_diagnostics,
                "requirements_artifact": req_art,
            },
        )
        self.gen_repo.add_step(step7)
        run_record.current_stage = "CONTEXT_BUILT"
        self.session.commit()

        prov = outcome.provider_result
        req_sel_art = outcome.artifacts.get("selection_request") or {}
        resp_sel_art = outcome.artifacts.get("selection_response") or {}

        if outcome.terminal_status == "ABSTAINED":
            if outcome.provider_executed and prov is not None:
                # Model abstention AFTER provider execution
                step8 = GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_id,
                    stage_name="DRAFT_GENERATED",
                    step_order=8,
                    status="SUCCESS",
                    execution_mode="EXECUTED",
                    duration_ms=prov.duration_ms,
                    source_artifact_path=resp_sel_art.get("path"),
                    source_artifact_sha256=resp_sel_art.get("sha256"),
                    step_metadata={
                        "methodology_version": outcome.methodology_version,
                        "provider_executed": True,
                        "provider_mode": prov.provider_mode,
                        "model_identifier": prov.model_identifier,
                        "response_model_identifier": prov.response_model_identifier,
                        "model_digest": prov.model_digest,
                        "execution_origin": prov.execution_origin,
                        "transport_kind": prov.transport_kind,
                        "quantization_identity": prov.quantization_identity,
                        "dispatch_count": prov.dispatch_count,
                        "response_count": prov.response_count,
                        "abstained": True,
                        "abstention_origin": outcome.abstention_origin,
                        "abstention_reason": outcome.abstention_reason,
                        "selection_request_artifact": req_sel_art,
                        "selection_response_artifact": resp_sel_art,
                    },
                )
            else:
                # Preflight deterministic abstention BEFORE provider execution
                step8 = GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_id,
                    stage_name="DRAFT_GENERATED",
                    step_order=8,
                    status="SKIPPED",
                    execution_mode="SKIPPED",
                    duration_ms=None,
                    step_metadata={
                        "provider_executed": False,
                        "abstained": True,
                        "abstention_origin": outcome.abstention_origin or "PREFLIGHT_FEASIBILITY",
                        "abstention_reason": outcome.abstention_reason,
                    },
                )
            self.gen_repo.add_step(step8)
            for name, order in [("SPEC_VERIFIED", 9), ("RULE_COMPILED", 10), ("RULE_VALIDATED", 11), ("RULE_READY", 12)]:
                self.gen_repo.add_step(GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_id,
                    stage_name=name,
                    step_order=order,
                    status="SKIPPED",
                    execution_mode="SKIPPED",
                    duration_ms=None,
                    step_metadata={
                        "skipped_due_to": "ABSTAINED",
                        "abstention_origin": outcome.abstention_origin,
                        "abstention_reason": outcome.abstention_reason,
                    },
                ))
            run_record.status = "ABSTAINED"
            run_record.current_stage = "DRAFT_GENERATED"
            run_record.safe_error_message = outcome.abstention_reason
            run_record.completed_at = datetime.now(timezone.utc)
            self.gen_repo.save(run_record)
            self.session.commit()
            reloaded = self.gen_repo.get_by_id(run_id)
            steps = self.gen_repo.get_steps(run_id)
            return GenerationRunDTO.from_record(reloaded or run_record, steps=steps), None

        stage8_failure_codes = {
            "PROVIDER_UNAVAILABLE",
            "PROVIDER_DISABLED",
            "PROVIDER_TIMEOUT",
            "PROVIDER_HTTP_ERROR",
            "PROVIDER_MALFORMED_RESPONSE",
            "UNKNOWN_PROVIDER",
            "MODEL_CONFIG_INVALID",
            "MODEL_DIGEST_MISMATCH",
            "DECISION_SCHEMA_INVALID",
            "UNAUTHORIZED_CANDIDATE_ALIAS",
            "UNAUTHORIZED_GRAPH_ALIAS",
        }
        if outcome.terminal_status == "FAILED" and outcome.failure_code in stage8_failure_codes:
            self.gen_repo.add_step(GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="DRAFT_GENERATED",
                step_order=8,
                status="FAILED",
                execution_mode="EXECUTED" if outcome.provider_executed else "NOT_AVAILABLE",
                duration_ms=outcome.stage_durations_ms.get("DRAFT_GENERATED"),
                source_artifact_path=(resp_sel_art.get("path") if outcome.provider_executed else req_sel_art.get("path")),
                source_artifact_sha256=(resp_sel_art.get("sha256") if outcome.provider_executed else req_sel_art.get("sha256")),
                step_metadata={
                    "error_code": outcome.failure_code,
                    "error": outcome.failure_message,
                    "provider_executed": outcome.provider_executed,
                    "selection_request_artifact": req_sel_art,
                    "selection_response_artifact": resp_sel_art,
                },
            ))
            return self._fail_run(
                run_record,
                error_code=outcome.failure_code or "DRAFT_GENERATION_FAILED",
                safe_error_msg=outcome.failure_message or "E2 selection failed.",
                failed_stage_order=8,
                failed_stage_name="DRAFT_GENERATED",
            )

        self.gen_repo.add_step(GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="DRAFT_GENERATED",
            step_order=8,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=prov.duration_ms if prov else outcome.stage_durations_ms.get("DRAFT_GENERATED"),
            source_artifact_path=resp_sel_art.get("path"),
            source_artifact_sha256=resp_sel_art.get("sha256"),
            step_metadata={
                "methodology_version": outcome.methodology_version,
                "provider_executed": outcome.provider_executed,
                "provider_mode": prov.provider_mode if prov else None,
                "model_identifier": prov.model_identifier if prov else None,
                "response_model_identifier": prov.response_model_identifier if prov else None,
                "model_digest": prov.model_digest if prov else None,
                "execution_origin": prov.execution_origin if prov else None,
                "transport_kind": prov.transport_kind if prov else None,
                "quantization_identity": prov.quantization_identity if prov else None,
                "dispatch_count": prov.dispatch_count if prov else 0,
                "response_count": prov.response_count if prov else 0,
                "selection_request_artifact": req_sel_art,
                "selection_response_artifact": resp_sel_art,
                "selected_aliases": (outcome.parsed_decision or {}).get("selected_aliases") or [],
                "decision": outcome.parsed_decision,
            },
        ))
        run_record.current_stage = "DRAFT_GENERATED"
        self.session.commit()

        ver_art = outcome.artifacts.get("verification") or {}
        stage9_failure_codes = {
            "MATERIALIZATION_FAILED",
            "C0_REJECTED",
            "BEHAVIORAL_VERIFICATION_REJECTED",
            "CANONICALIZATION_FAILED",
        }
        if outcome.terminal_status == "FAILED" and outcome.failure_code in stage9_failure_codes:
            self.gen_repo.add_step(GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="SPEC_VERIFIED",
                step_order=9,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=outcome.stage_durations_ms.get("SPEC_VERIFIED"),
                source_artifact_path=ver_art.get("path"),
                source_artifact_sha256=ver_art.get("sha256"),
                step_metadata={"error_code": outcome.failure_code, "error": outcome.failure_message, "c0": outcome.c0_result, "behavioral_verification": outcome.behavioral_verification},
            ))
            return self._fail_run(
                run_record,
                error_code=outcome.failure_code or "SPEC_VERIFICATION_FAILED",
                safe_error_msg=outcome.failure_message or "E2 verification failed.",
                failed_stage_order=9,
                failed_stage_name="SPEC_VERIFIED",
            )

        spec_dict = outcome.final_spec_dict or {}
        spec_hash = hashlib.sha256(json.dumps(spec_dict, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        spec_rec = DetectionSpecificationRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            title=str(spec_dict.get("title") or ticket.title),
            validation_status="VERIFIED",
            validated_confidence=None,
            attack_techniques=list(spec_dict.get("attack_techniques") or []),
            log_source=dict(spec_dict.get("log_source") or {"category": inferred_cat, "product": inferred_platform}),
            selection_conditions=list(spec_dict.get("selection_conditions") or []),
            filters=list(spec_dict.get("filters") or []),
            condition=str(spec_dict.get("condition") or "selection"),
            spec_hash=spec_hash,
            generated_at=datetime.now(timezone.utc),
        )
        self.session.add(spec_rec)

        self.gen_repo.add_step(GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="SPEC_VERIFIED",
            step_order=9,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=outcome.stage_durations_ms.get("SPEC_VERIFIED"),
            source_artifact_path=ver_art.get("path"),
            source_artifact_sha256=ver_art.get("sha256"),
            step_metadata={"c0": outcome.c0_result, "behavioral_verification": outcome.behavioral_verification, "spec_hash": spec_hash},
        ))
        run_record.current_stage = "SPEC_VERIFIED"
        self.session.commit()

        sigma_art = outcome.artifacts.get("sigma_rule") or {}
        if outcome.terminal_status == "FAILED" and outcome.failure_code == "SIGMA_COMPILATION_FAILED":
            self.gen_repo.add_step(GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="RULE_COMPILED",
                step_order=10,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=outcome.stage_durations_ms.get("RULE_COMPILED"),
                step_metadata={"error_code": outcome.failure_code, "error": outcome.failure_message, "spec_hash": spec_hash},
            ))
            return self._fail_run(
                run_record,
                error_code=outcome.failure_code or "SIGMA_COMPILATION_FAILED",
                safe_error_msg=outcome.failure_message or "Sigma compilation failed.",
                failed_stage_order=10,
                failed_stage_name="RULE_COMPILED",
            )

        self.gen_repo.add_step(GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="RULE_COMPILED",
            step_order=10,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=outcome.stage_durations_ms.get("RULE_COMPILED"),
            source_artifact_path=sigma_art.get("path"),
            source_artifact_sha256=sigma_art.get("sha256"),
            step_metadata={"spec_hash": spec_hash, "sigma_artifact": sigma_art},
        ))
        run_record.current_stage = "RULE_COMPILED"
        self.session.commit()

        val_art = outcome.artifacts.get("validation") or {}
        val_res = outcome.validation_result
        if outcome.terminal_status == "FAILED":
            self.gen_repo.add_step(GenerationStepRecord(
                id=str(uuid.uuid4()),
                generation_run_id=run_id,
                stage_name="RULE_VALIDATED",
                step_order=11,
                status="FAILED",
                execution_mode="EXECUTED",
                duration_ms=outcome.stage_durations_ms.get("RULE_VALIDATED"),
                source_artifact_path=val_art.get("path"),
                source_artifact_sha256=val_art.get("sha256"),
                step_metadata={"error_code": outcome.failure_code, "error": outcome.failure_message},
            ))
            return self._fail_run(
                run_record,
                error_code=outcome.failure_code or "SIGMA_CONFORMANCE_FAILED",
                safe_error_msg=outcome.failure_message or "Sigma validation failed.",
                failed_stage_order=11,
                failed_stage_name="RULE_VALIDATED",
            )

        l_rule_id = logical_rule_id or f"LR-{ticket.ticket_id}"
        max_ver = (
            self.session.query(func.max(SigmaRuleRecord.version))
            .filter(SigmaRuleRecord.logical_rule_id == l_rule_id)
            .scalar()
        )
        next_version = int(max_ver or 0) + 1
        rule_uuid = str(uuid.uuid4())
        rule_rec = SigmaRuleRecord(
            id=rule_uuid,
            logical_rule_id=l_rule_id,
            version=next_version,
            generation_run_id=run_id,
            detection_specification_id=spec_rec.id,
            title=str(spec_dict.get("title") or ticket.title),
            level=str(spec_dict.get("level") or (ticket.severity or "medium").lower()),
            sigma_yaml=outcome.sigma_yaml or "",
            manifest={"methodology_version": outcome.methodology_version, "spec_hash": spec_hash, "artifacts": outcome.artifacts},
            artifact_path=sigma_art.get("path"),
            artifact_sha256=sigma_art.get("sha256") or "",
            authoritative_case_id=None,
            status="ACTIVE",
            created_at=datetime.now(timezone.utc),
        )
        self.rule_repo.save(rule_rec)

        pysigma_ok = bool(val_res and val_res.pysigma_parse_status == ValidationStatusLevel.PASS)
        schema_ok = bool(val_res and val_res.schema_validation_status in (ValidationStatusLevel.PASS, ValidationStatusLevel.WARNING))
        conformance_str = "CONFORMANCE_VERIFIED" if (pysigma_ok and schema_ok) else "CONFORMANCE_FAILED"
        val_rec = ValidationRunRecord(
            id=str(uuid.uuid4()),
            rule_id=rule_rec.id,
            conformance_status=conformance_str,
            pysigma_valid=pysigma_ok,
            schema_valid=schema_ok,
            issues=[{"severity": i.severity, "message": i.message} for i in (list(val_res.errors) + list(val_res.warnings))] if val_res else [],
            evaluated_at=datetime.now(timezone.utc),
        )
        self.val_repo.save(val_rec)

        self.gen_repo.add_step(GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="RULE_VALIDATED",
            step_order=11,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=outcome.stage_durations_ms.get("RULE_VALIDATED"),
            source_artifact_path=val_art.get("path"),
            source_artifact_sha256=val_art.get("sha256"),
            step_metadata={"rule_id": rule_rec.id, "conformance_status": conformance_str},
        ))

        self.gen_repo.add_step(GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_id,
            stage_name="RULE_READY",
            step_order=12,
            status="SUCCESS",
            execution_mode="EXECUTED",
            duration_ms=0,
            step_metadata={"rule_id": rule_rec.id, "rule_version": next_version, "methodology_version": outcome.methodology_version},
        ))

        run_record.current_stage = "RULE_READY"
        run_record.status = "COMPLETED"
        run_record.completed_at = datetime.now(timezone.utc)
        self.gen_repo.save(run_record)
        self.session.commit()

        reloaded = self.gen_repo.get_by_id(run_id)
        if reloaded is not None:
            self.session.refresh(reloaded)
        steps = self.gen_repo.get_steps(run_id)
        run_dto = GenerationRunDTO.from_record(reloaded or run_record, steps=steps)
        if not run_dto.rule_id:
            run_dto.rule_id = rule_rec.id
        return run_dto, SigmaRuleDTO.from_record(rule_rec)

    def _fail_run(
        self,
        run_record: GenerationRunRecord,
        error_code: str,
        safe_error_msg: str,
        internal_debug_trace: Optional[str] = None,
        failed_stage_order: int = 1,
        failed_stage_name: Optional[str] = None,
    ) -> Tuple[GenerationRunDTO, Optional[SigmaRuleDTO]]:
        """Record downstream skipped stages and commit failed run status."""
        stage_names = [
            ("CREATED", 1),
            ("TICKET_INGESTED", 2),
            ("ENRICHMENT_COMPLETED", 3),
            ("RETRIEVAL_COMPLETED", 4),
            ("KG_COMPLETED", 5),
            ("FUSION_COMPLETED", 6),
            ("CONTEXT_BUILT", 7),
            ("DRAFT_GENERATED", 8),
            ("SPEC_VERIFIED", 9),
            ("RULE_COMPILED", 10),
            ("RULE_VALIDATED", 11),
            ("RULE_READY", 12),
        ]
        for name, order in stage_names:
            if order > failed_stage_order:
                skipped_step = GenerationStepRecord(
                    id=str(uuid.uuid4()),
                    generation_run_id=run_record.id,
                    stage_name=name,
                    step_order=order,
                    status="SKIPPED",
                    execution_mode="SKIPPED",
                    duration_ms=None,
                    step_metadata={"skipped_due_to": error_code},
                )
                self.gen_repo.add_step(skipped_step)

        if failed_stage_name:
            run_record.current_stage = failed_stage_name
        run_record.status = "FAILED"
        run_record.error_code = error_code
        run_record.safe_error_message = safe_error_msg
        run_record.internal_debug_trace = internal_debug_trace
        run_record.completed_at = datetime.now(timezone.utc)
        self.gen_repo.save(run_record)
        self.session.commit()

        reloaded = self.gen_repo.get_by_id(run_record.id)
        steps = self.gen_repo.get_steps(run_record.id)
        return GenerationRunDTO.from_record(reloaded or run_record, steps=steps), None
