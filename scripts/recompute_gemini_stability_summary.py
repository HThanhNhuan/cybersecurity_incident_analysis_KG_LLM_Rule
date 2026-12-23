#!/usr/bin/env python3
"""Recomputes LLM Stability Summary artifacts from existing 15 trial records.

Zero live API calls are executed.
Enforces statistical corrections:
1. Stability pairwise metrics require N_successful_drafts >= 2.
2. For tickets with < 2 successful drafts (TICKET-LIVE-E2E-003), stability metrics are set to None / N/A.
3. Overall means average ONLY over evaluable tickets with >= 2 successful drafts.
4. Latency statistics are partitioned into all_attempts, successful_generations, and failed_attempts.
5. Scientific wording updated:
   - "Output variation among successful generations was observed under identical frozen contexts and fixed sampling configuration."
   - "Variability was observed despite temperature=0.0."
6. Preserves the conclusion: GEMINI 3×5 LLM STABILITY EXPERIMENT INCOMPLETE.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path
import shutil
import sys
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.analysis.llm_stability_evaluator import (
    StabilityExperimentSummary,
    StabilityTrialRecord,
    TicketStabilityMetrics,
    compute_numeric_stats,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("recompute_stability")


def parse_csv_trials(csv_path: Path) -> List[StabilityTrialRecord]:
    trials: List[StabilityTrialRecord] = []
    with open(csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            lat = float(r["latency_ms"]) if r.get("latency_ms") and r["latency_ms"] != "N/A" else None
            conf = float(r["validated_confidence"]) if r.get("validated_confidence") and r["validated_confidence"] != "N/A" else None
            inp_t = int(r["input_tokens"]) if r.get("input_tokens") and r["input_tokens"] != "N/A" else None
            out_t = int(r["output_tokens"]) if r.get("output_tokens") and r["output_tokens"] != "N/A" else None
            tot_t = int(r["total_tokens"]) if r.get("total_tokens") and r["total_tokens"] != "N/A" else None
            err_cats = [c.strip() for c in r.get("error_categories", "").split(";") if c.strip() and c.strip() != "NONE"]
            val_msgs = [m.strip() for m in r.get("validation_messages", "").split(";") if m.strip()]

            trials.append(
                StabilityTrialRecord(
                    experiment_id=r["experiment_id"],
                    trial_id=r["trial_id"],
                    ticket_id=r["ticket_id"],
                    repetition_index=int(r["repetition_index"]),
                    model_identifier=r["model_identifier"],
                    provider_mode=r["provider_mode"],
                    started_at=r["started_at"],
                    context_fingerprint=r["context_fingerprint"],
                    provider_call_status=r["provider_call_status"],
                    structured_output_status=r["structured_output_status"],
                    validation_status=r["validation_status"],
                    validator_status=r["validator_status"],
                    latency_ms=lat,
                    validated_confidence=conf,
                    validation_messages=val_msgs,
                    error_categories=err_cats,
                    input_tokens=inp_t,
                    output_tokens=out_t,
                    total_tokens=tot_t,
                    generation_error=r.get("generation_error") or None,
                )
            )
    return trials


def recompute_gemini_stability(output_dir: Path) -> StabilityExperimentSummary:
    csv_path = output_dir / "llm_stability_trials.csv"
    json_path = output_dir / "llm_stability_summary.json"

    if not csv_path.exists() or not json_path.exists():
        raise FileNotFoundError(f"Missing required artifact in {output_dir}")

    trials = parse_csv_trials(csv_path)
    with open(json_path, "r", encoding="utf-8") as f:
        old_data = json.load(f)

    # 1. Partitioned latencies across all 15 attempts
    all_latencies = [t.latency_ms for t in trials if t.latency_ms is not None]
    succ_latencies = [
        t.latency_ms for t in trials
        if t.latency_ms is not None
        and t.provider_call_status == "SUCCESS"
        and t.structured_output_status == "SUCCESS"
    ]
    fail_latencies = [
        t.latency_ms for t in trials
        if t.latency_ms is not None
        and (t.provider_call_status == "FAILED" or t.structured_output_status == "FAILED")
    ]

    all_att_stats = compute_numeric_stats(all_latencies)
    succ_gen_stats = compute_numeric_stats(succ_latencies)
    fail_att_stats = compute_numeric_stats(fail_latencies)

    latency_summary = {
        "all_attempts": all_att_stats,
        "successful_generations": succ_gen_stats,
        "failed_attempts": fail_att_stats,
        "all_attempt_latency": all_att_stats,
        "successful_generation_latency": succ_gen_stats,
        "failed_attempt_latency": fail_att_stats,
    }

    # 2. Recompute per-ticket metrics and classify evaluability
    ticket_metrics: Dict[str, TicketStabilityMetrics] = {}
    tickets_evaluable: List[str] = []
    tickets_not_evaluable: List[str] = []

    field_jaccards_evaluable: List[float] = []
    attack_jaccards_evaluable: List[float] = []
    sel_fields_evaluable: List[float] = []
    sel_values_evaluable: List[float] = []
    logsource_agree_evaluable: List[float] = []
    cond_agree_evaluable: List[float] = []

    tickets_order = ["TICKET-LLM-001", "TICKET-LIVE-E2E-002", "TICKET-LIVE-E2E-003"]

    for tid in tickets_order:
        t_trials = [t for t in trials if t.ticket_id == tid]
        old_tm = old_data.get("ticket_metrics", {}).get(tid, {})

        t_all_lat = [t.latency_ms for t in t_trials if t.latency_ms is not None]
        t_succ_lat = [
            t.latency_ms for t in t_trials
            if t.latency_ms is not None
            and t.provider_call_status == "SUCCESS"
            and t.structured_output_status == "SUCCESS"
        ]
        t_fail_lat = [
            t.latency_ms for t in t_trials
            if t.latency_ms is not None
            and (t.provider_call_status == "FAILED" or t.structured_output_status == "FAILED")
        ]

        t_all_stat = compute_numeric_stats(t_all_lat)
        t_succ_stat = compute_numeric_stats(t_succ_lat)
        t_fail_stat = compute_numeric_stats(t_fail_lat)

        t_latency_stats = {
            "all_attempts": t_all_stat,
            "successful_generations": t_succ_stat,
            "failed_attempts": t_fail_stat,
            "all_attempt_latency": t_all_stat,
            "successful_generation_latency": t_succ_stat,
            "failed_attempt_latency": t_fail_stat,
        }

        # Check evaluability: requires at least 2 successful provider calls
        succ_calls = sum(1 for t in t_trials if t.provider_call_status == "SUCCESS" and t.structured_output_status == "SUCCESS")
        evaluable = succ_calls >= 2

        if evaluable:
            tickets_evaluable.append(tid)
            rf_jacc = old_tm.get("required_fields_jaccard")
            att_jacc = old_tm.get("attack_jaccard")
            sf_jacc = old_tm.get("selection_fields_jaccard")
            sv_jacc = old_tm.get("selection_values_jaccard")
            ls_agree = old_tm.get("log_source_agreement_rate")
            ls_ident = old_tm.get("log_source_all_identical")
            cd_agree = old_tm.get("condition_agreement_rate")
            cd_ident = old_tm.get("condition_all_identical")

            if rf_jacc and rf_jacc.get("mean") is not None:
                field_jaccards_evaluable.append(rf_jacc["mean"])
            if att_jacc and att_jacc.get("mean") is not None:
                attack_jaccards_evaluable.append(att_jacc["mean"])
            if sf_jacc and sf_jacc.get("mean") is not None:
                sel_fields_evaluable.append(sf_jacc["mean"])
            if sv_jacc and sv_jacc.get("mean") is not None:
                sel_values_evaluable.append(sv_jacc["mean"])
            if ls_agree is not None:
                logsource_agree_evaluable.append(ls_agree)
            if cd_agree is not None:
                cond_agree_evaluable.append(cd_agree)

            stability_status = "EVALUABLE"
        else:
            tickets_not_evaluable.append(tid)
            rf_jacc = None
            att_jacc = None
            sf_jacc = None
            sv_jacc = None
            ls_agree = None
            ls_ident = None
            cd_agree = None
            cd_ident = None
            stability_status = "NOT_EVALUABLE_INSUFFICIENT_SAMPLES"

        ticket_metrics[tid] = TicketStabilityMetrics(
            ticket_id=tid,
            runs=old_tm.get("runs", len(t_trials)),
            successful_provider_calls=old_tm.get("successful_provider_calls", succ_calls),
            failed_provider_calls=old_tm.get("failed_provider_calls", len(t_trials) - succ_calls),
            schema_valid_responses=old_tm.get("schema_valid_responses", succ_calls),
            structured_output_failures=old_tm.get("structured_output_failures", 0),
            validator_execution_failures=old_tm.get("validator_execution_failures", 0),
            successful_validator_executions=old_tm.get("successful_validator_executions", succ_calls),
            verified_count=old_tm.get("verified_count", 0),
            needs_revision_count=old_tm.get("needs_revision_count", 0),
            rejected_count=old_tm.get("rejected_count", 0),
            provider_success_rate=old_tm.get("provider_success_rate", 0.0),
            structured_output_success_rate=old_tm.get("structured_output_success_rate", 0.0),
            validator_execution_success_rate=old_tm.get("validator_execution_success_rate", 0.0),
            verification_pass_rate=old_tm.get("verification_pass_rate", 0.0),
            validation_failure_rate=old_tm.get("validation_failure_rate", 0.0),
            required_fields_jaccard=rf_jacc,
            attack_jaccard=att_jacc,
            selection_fields_jaccard=sf_jacc,
            selection_values_jaccard=sv_jacc,
            log_source_agreement_rate=ls_agree,
            log_source_all_identical=ls_ident,
            condition_agreement_rate=cd_agree,
            condition_all_identical=cd_ident,
            context_fingerprint=old_tm.get("context_fingerprint", ""),
            context_fixed=old_tm.get("context_fixed", True),
            generation_architecture=old_tm.get("generation_architecture", "KG_ASSISTED"),
            kg_mode=old_tm.get("kg_mode", "EXECUTED"),
            kg_contributed_to_fusion=old_tm.get("kg_contributed_to_fusion", True),
            stability_evaluable=evaluable,
            stability_status=stability_status,
            error_counts=old_tm.get("error_counts", {}),
            latency_stats=t_latency_stats,
            token_stats=old_tm.get("token_stats", {}),
        )

    # 3. Overall Means strictly averaged over evaluable tickets
    mean_fj = round(sum(field_jaccards_evaluable) / len(field_jaccards_evaluable), 4) if field_jaccards_evaluable else None
    mean_aj = round(sum(attack_jaccards_evaluable) / len(attack_jaccards_evaluable), 4) if attack_jaccards_evaluable else None
    mean_sf = round(sum(sel_fields_evaluable) / len(sel_fields_evaluable), 4) if sel_fields_evaluable else None
    mean_sv = round(sum(sel_values_evaluable) / len(sel_values_evaluable), 4) if sel_values_evaluable else None
    mean_ls = round(sum(logsource_agree_evaluable) / len(logsource_agree_evaluable), 4) if logsource_agree_evaluable else None
    mean_cd = round(sum(cond_agree_evaluable) / len(cond_agree_evaluable), 4) if cond_agree_evaluable else None

    scientific_claim = (
        "The stability experiment evaluates the selected Gemini model under the fixed SigmaGen grounded context. "
        "Output variation among successful generations was observed under identical frozen contexts and fixed sampling configuration; "
        "variability was observed despite temperature=0.0."
    )

    limitations = [
        "Measures generation stability strictly under a fixed ticket and evidence context for the selected model and scope.",
        "Output variation among successful generations was observed under identical frozen contexts and fixed sampling configuration.",
        "Variability was observed despite temperature=0.0.",
        "Does not generalize to unconstrained prompting or arbitrary foundation models.",
        "A small sample size (e.g. 5 runs per ticket) provides an empirical snapshot of short-term variance but cannot guarantee absolute determinism.",
        "Validation pass rate measures conformance to DetectionSpecValidator rules; it does not measure arbitrary semantic truth outside authoritative telemetry.",
    ]

    summary = StabilityExperimentSummary(
        experiment_id=old_data["experiment_id"],
        execution_timestamp=old_data["execution_timestamp"],
        provider_mode=old_data["provider_mode"],
        model_identifier=old_data["model_identifier"],
        provider_class=old_data["provider_class"],
        sampling_setting=old_data["sampling_setting"],
        structured_output_mode=old_data["structured_output_mode"],
        number_of_tickets=old_data["number_of_tickets"],
        runs_per_ticket=old_data["runs_per_ticket"],
        total_attempted_calls=old_data["total_attempted_calls"],
        successful_provider_responses=old_data["successful_provider_responses"],
        failed_api_calls=old_data["failed_api_calls"],
        schema_valid_model_responses=old_data["schema_valid_model_responses"],
        structured_output_failures=old_data["structured_output_failures"],
        validator_execution_failures=old_data["validator_execution_failures"],
        successful_validator_executions=old_data["successful_validator_executions"],
        overall_provider_success_rate=old_data["overall_provider_success_rate"],
        overall_structured_output_success_rate=old_data["overall_structured_output_success_rate"],
        overall_validator_execution_success_rate=old_data["overall_validator_execution_success_rate"],
        overall_verification_pass_rate=old_data["overall_verification_pass_rate"],
        overall_status_distribution=old_data["overall_status_distribution"],
        mean_field_jaccard=mean_fj,
        mean_attack_jaccard=mean_aj,
        mean_selection_fields_jaccard=mean_sf,
        mean_selection_values_jaccard=mean_sv,
        mean_log_source_agreement=mean_ls,
        mean_condition_agreement=mean_cd,
        validator_error_distribution=old_data["validator_error_distribution"],
        latency_summary=latency_summary,
        token_summary=old_data["token_summary"],
        ticket_metrics=ticket_metrics,
        context_fingerprints=old_data["context_fingerprints"],
        all_contexts_fixed=old_data["all_contexts_fixed"],
        context_architectures=old_data["context_architectures"],
        limitations=limitations,
        scientific_claim=scientific_claim,
        tickets_evaluable_for_stability=tickets_evaluable,
        tickets_not_evaluable_for_stability=tickets_not_evaluable,
        trials=trials,
    )

    # Write out updated summary JSON and MD
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(summary.to_dict(), f, indent=2)
    logger.info("Updated %s", json_path)

    md_path = output_dir / "llm_stability_summary.md"
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(summary.to_markdown())
    logger.info("Updated %s", md_path)

    return summary


def main():
    target_dir = REPO_ROOT / "outputs" / "llm_stability_gemini_final"
    logger.info("Recomputing summary for %s", target_dir)
    summary = recompute_gemini_stability(target_dir)

    # Mirror to workspace root if different
    ws_dir = Path("c:/CT502H/outputs/llm_stability_gemini_final")
    if ws_dir.resolve() != target_dir.resolve():
        logger.info("Mirroring recomputed summary to %s", ws_dir)
        ws_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target_dir / "llm_stability_summary.json", ws_dir / "llm_stability_summary.json")
        shutil.copy2(target_dir / "llm_stability_summary.md", ws_dir / "llm_stability_summary.md")

    print("\n" + "=" * 80)
    print("RECOMPUTATION COMPLETE — ZERO LIVE API CALLS")
    print(f"Total Attempts: {summary.total_attempted_calls}")
    print(f"Successful Calls: {summary.successful_provider_responses}")
    print(f"Failed Calls: {summary.failed_api_calls}")
    print(f"Evaluable Tickets ({len(summary.tickets_evaluable_for_stability)}): {summary.tickets_evaluable_for_stability}")
    print(f"Non-evaluable Tickets ({len(summary.tickets_not_evaluable_for_stability)}): {summary.tickets_not_evaluable_for_stability}")
    print(f"Mean Field Jaccard: {summary.mean_field_jaccard}")
    print(f"Mean ATT&CK Jaccard: {summary.mean_attack_jaccard}")
    print(f"Mean Log Source Agreement: {summary.mean_log_source_agreement}")
    print(f"Mean Condition Agreement: {summary.mean_condition_agreement}")
    print("=" * 80)


if __name__ == "__main__":
    main()
