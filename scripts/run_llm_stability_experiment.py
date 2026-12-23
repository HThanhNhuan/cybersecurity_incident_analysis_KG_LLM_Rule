#!/usr/bin/env python3
"""CLI utility to execute the LLM Generation Stability Experiment (Phase APP-5.6).

Empirically tests the generation stability of EXTERNAL LIVE LLM Detection Specification
Drafts across independent repetitions under a fixed ticket and evidence context.

Usage:
    # Dry run (build and freeze contexts, verify setup, zero API calls):
    python scripts/run_llm_stability_experiment.py --dry-run

    # Live experiment (requires OPENAI_LIVE_ENABLED=true and OPENAI_API_KEY):
    python scripts/run_llm_stability_experiment.py --runs-per-ticket 5
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is in sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Attempt to load .env once
try:
    from dotenv import load_dotenv

    load_dotenv(dotenv_path=REPO_ROOT / ".env", override=False)
except ImportError:
    pass

from backend.analysis.llm_stability_evaluator import (
    LLMStabilityExperimentRunner,
    LiveLLMExperimentNotAvailableError,
    compute_context_fingerprint,
)
from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory
from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.detection_spec.context_assembler import DetectionContextAssembler
from backend.detection_spec.context_models import DetectionGenerationContext
from backend.persistence.database import DEFAULT_DB_URL, get_session
from backend.tickets.enrichment.enrichment_serializer import enriched_ticket_to_retrieval_input
from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
from backend.tickets.ticket_ingestion_service import TicketIngestionService
from backend.tickets.ticket_models import RawSecurityTicketInput

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("llm_stability_cli")

DEFAULT_REPRESENTATIVE_TICKETS = [
    "TICKET-LLM-001",       # PowerShell encoded command (T1059.001)
    "TICKET-LIVE-E2E-002",  # Scheduled task / persistence (T1053.005)
    "TICKET-LIVE-E2E-003",  # Process execution / LOLBin (Certutil URLCache)
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run LLM Generation Stability Experiment under fixed context."
    )
    parser.add_argument(
        "--runs-per-ticket",
        type=int,
        default=5,
        help="Number of independent repetitions per ticket (default: 5).",
    )
    parser.add_argument(
        "--tickets",
        type=str,
        default=",".join(DEFAULT_REPRESENTATIVE_TICKETS),
        help="Comma-separated ticket IDs to evaluate (default: 3 representative tickets).",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=str(REPO_ROOT / "outputs" / "llm_stability"),
        help="Output directory for trials CSV, summary JSON, and Markdown (default: outputs/llm_stability).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Build and freeze contexts, test readiness, but do not execute live API calls.",
    )
    return parser.parse_args()


def build_fixed_contexts(
    ticket_ids: List[str],
) -> Dict[str, Dict[str, Any]]:
    """Build and assemble bounded DetectionGenerationContext for each ticket once using real pipeline.

    Synchronized with the full SigmaGen pipeline via GenerationWorkflowService.build_generation_context:
    Ticket -> ST-1 (Ingest) -> ST-2 (Enrich) -> Retrieval -> Knowledge Graph Expansion
    -> Evidence Fusion -> Grounding Contract Adapter -> Context Assembly -> FREEZE.
    """
    os.environ["RESEARCH_RUNTIME_ENABLED"] = "true"
    runtime = ResearchRuntimeFactory.get_research_runtime(repo_root=REPO_ROOT)
    from backend.application.services.generation_workflow_service import GenerationWorkflowService

    contexts: Dict[str, Dict[str, Any]] = {}

    with get_session() as session:
        wf = GenerationWorkflowService(
            session=session,
            retriever=runtime.retriever,
            graph_service=runtime.graph_service,
            grounding_adapter=runtime.grounding_adapter,
            repo_root=REPO_ROOT,
        )
        for tid in ticket_ids:
            logger.info("Building fixed context for ticket: %s", tid)
            t_rec = wf.ticket_repo.get_by_ticket_id(tid)
            if not t_rec:
                raise ValueError(f"Ticket not found in database: {tid}")

            ctx_envelope = wf.build_generation_context(t_rec)
            contexts[tid] = ctx_envelope
            logger.info(
                "Context built for %s: arch=%s, retrieval_mode=%s, kg_mode=%s, candidates=%d, paths=%d, fp=%s",
                tid,
                ctx_envelope["generation_architecture"],
                ctx_envelope["retrieval_mode"],
                ctx_envelope["kg_mode"],
                ctx_envelope["kg_candidate_count"],
                ctx_envelope["kg_path_count"],
                ctx_envelope["context_fingerprint"][:12],
            )

    return contexts


def main() -> int:
    args = parse_args()
    ticket_ids = [t.strip() for t in args.tickets.split(",") if t.strip()]
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 80)
    print("SIGMAGEN — LLM GENERATION STABILITY EXPERIMENT")
    print(f"Target Tickets ({len(ticket_ids)}): {ticket_ids}")
    print(f"Repetitions per Ticket: {args.runs_per_ticket}")
    print(f"Output Directory: {output_dir}")
    print("=" * 80)

    # 1. Build and freeze contexts
    print("\n[STEP 1/3] Building and freezing experimental contexts via SigmaGen pipeline...")
    contexts = build_fixed_contexts(ticket_ids)
    runner = LLMStabilityExperimentRunner(
        runs_per_ticket=args.runs_per_ticket,
        output_dir=output_dir,
    )
    fingerprints = runner.freeze_and_save_contexts(contexts)
    for tid, fp in fingerprints.items():
        item = contexts[tid]
        arch = item["generation_architecture"]
        ret_mode = item["retrieval_mode"]
        kg_mode = item["kg_mode"]
        kg_contributed = item.get("kg_contributed_to_fusion", False)
        kg_cands = item["kg_candidate_count"]
        kg_paths = item.get("kg_path_count", 0)
        bundle_id = item.get("bundle_id", "N/A")
        print(f"  * Ticket {tid} [{arch}, ret_mode={ret_mode}, kg_mode={kg_mode}, kg_contributed={kg_contributed}, cands={kg_cands}, paths={kg_paths}]:")
        print(f"    bundle_id = {bundle_id}")
        print(f"    fingerprint = sha256:{fp} (frozen)")

    # 2. Check live provider readiness
    print("\n[STEP 2/3] Checking EXTERNAL_LIVE_PROVIDER readiness...")
    provider_type = LLMRuntimeFactory.get_selected_provider_type()
    live_enabled = LLMRuntimeFactory.is_live_enabled()
    readiness = LLMRuntimeFactory.probe_readiness()

    if provider_type == "gemini":
        configured_model = os.getenv("GEMINI_MODEL", "").strip() or "gemini-2.5-flash"
        has_api_key = bool(os.getenv("GEMINI_API_KEY", "").strip())
        provider_class_name = "GeminiProvider"
        sampling_setting = "temperature=0.0"
        structured_output_mode = "JSON-mode generation with local Pydantic schema validation"
    else:
        configured_model = os.getenv("OPENAI_MODEL", "").strip() or "N/A"
        has_api_key = bool(os.getenv("OPENAI_API_KEY", "").strip())
        provider_class_name = "OpenAIResponsesProvider"
        sampling_setting = "provider_default_sampling"
        structured_output_mode = "Native OpenAI JSON schema-constrained structured output"

    print(f"  * Selected Provider: {provider_type}")
    print(f"  * Provider Class: {provider_class_name}")
    print(f"  * Configured Model: {configured_model}")
    print(f"  * Sampling Setting: {sampling_setting}")
    print(f"  * Structured Output Mode: {structured_output_mode}")
    print(f"  * {provider_type.capitalize()} API Key Present: {has_api_key}")
    print(f"  * Readiness: {readiness}")

    if args.dry_run:
        print("\n" + "=" * 80)
        print("[INFO] DRY RUN COMPLETED SUCCESSFULLY.")
        print(f"  - Sampling Setting: {sampling_setting}")
        print(f"  - Structured Output Mode: {structured_output_mode}")
        print("  - Contexts built and frozen via full pipeline for all representative tickets.")
        for tid, item in contexts.items():
            print(f"    - {tid}:")
            print(f"        retrieval_mode: {item['retrieval_mode']}")
            print(f"        kg_mode: {item['kg_mode']}")
            print(f"        kg_contributed_to_fusion: {item.get('kg_contributed_to_fusion', False)}")
            print(f"        kg_candidate_count: {item['kg_candidate_count']}")
            print(f"        kg_path_count: {item.get('kg_path_count', 0)}")
            print(f"        generation_architecture: {item['generation_architecture']}")
            print(f"        bundle_id: {item.get('bundle_id')}")
            print(f"        context_fingerprint: {item.get('context_fingerprint')}")
        print("  - Zero live API calls executed.")
        if readiness != "AVAILABLE":
            print(f"  - Status: LIVE EXPERIMENT READY BUT NOT EXECUTED ({readiness}).")
        else:
            print("  - Status: LIVE EXPERIMENT READY FOR 1×1 SMOKE TEST (Provider is available).")
        print("=" * 80)
        return 0

    if readiness != "AVAILABLE":
        if provider_type == "gemini":
            err_msg = (
                f"GEMINI_LLM_EXPERIMENT_NOT_AVAILABLE: Live external Gemini provider is not configured "
                f"(status={readiness!r}, GEMINI_MODEL={configured_model!r}, API Key Present={has_api_key}). "
                "Refusing to execute live experiment with mock/controlled providers."
            )
        else:
            err_msg = (
                f"LIVE_LLM_EXPERIMENT_NOT_AVAILABLE: Live external OpenAI provider is not enabled "
                f"or not configured (status={readiness!r}, OPENAI_LIVE_ENABLED={live_enabled!r}). "
                "Refusing to execute live experiment with mock/controlled providers."
            )
        print(f"\n[ERROR] {err_msg}", file=sys.stderr)
        return 1

    # 3. Execute live experiment
    print(f"\n[STEP 3/3] Executing {len(ticket_ids) * args.runs_per_ticket} live generation calls...")
    summary = runner.execute_experiment(contexts)

    print("\n" + "=" * 80)
    print("LIVE STABILITY EXPERIMENT COMPLETED")
    print(f"Total Attempted: {summary.total_attempted_calls}")
    print(f"Successful Provider Calls: {summary.successful_provider_responses}")
    print(f"Failed API Calls: {summary.failed_api_calls}")
    print(f"Schema-Valid Responses: {summary.schema_valid_model_responses}")
    print(f"Structured Output Failures: {summary.structured_output_failures}")
    print(f"Provider Success Rate: {summary.overall_provider_success_rate * 100:.1f}%")
    print(f"Structured Output Success Rate: {summary.overall_structured_output_success_rate * 100:.1f}%")
    print(f"Verification Pass Rate: {summary.overall_verification_pass_rate * 100:.1f}%")
    fj_str = f"{summary.mean_field_jaccard:.3f}" if summary.mean_field_jaccard is not None else "N/A"
    aj_str = f"{summary.mean_attack_jaccard:.3f}" if summary.mean_attack_jaccard is not None else "N/A"
    ls_str = f"{summary.mean_log_source_agreement * 100:.1f}%" if summary.mean_log_source_agreement is not None else "N/A"
    cond_str = f"{summary.mean_condition_agreement * 100:.1f}%" if summary.mean_condition_agreement is not None else "N/A"
    print(f"Mean Field Jaccard: {fj_str}")
    print(f"Mean ATT&CK Jaccard: {aj_str}")
    print(f"Mean Log Source Agreement: {ls_str}")
    print(f"Mean Condition Agreement: {cond_str}")
    print("=" * 80)
    return 0


if __name__ == "__main__":
    sys.exit(main())
