"""Task 03C Full SIED V1 Broader Benchmark Runner (16 Cases x 3 Configs = 48 Cells).

Standalone, durable-checkpointing runner supporting safe resume and automatic
aggregation/reporting. Defaults to --mode preflight (zero LLM calls).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    count_unique_normalized_predicates,
    materialize_gsel_v2_candidates,
)
from backend.detection_spec.task01_semantic_refinement import (
    audit_narrative_claims,
    canonicalize_verified_dnf_spec,
)
from backend.detection_spec.task03_claim_reconciliation import (
    reconcile_structured_required_claims,
    verify_selected_graph_provenance,
)
from backend.detection_spec.typed_predicate_grounding_c0_v2 import (
    _ast_to_dnf,
    verify_gsel_v2_spec_with_c0_v2,
)
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2, fuse_v2_research
from backend.services.task02_kg_refinement import (
    attribute_task02_predicates,
    build_task02_candidates,
    enrich_st2_task02,
    retrieve_with_kg_task02,
)
from backend.tickets.st1_v2 import ingest_st1_v2
from scripts.run_task03_experiment import (
    BAL_GT_PATH,
    BENIGN_EVENTS_PATH,
    CASES_DIR,
    CAT_PATH,
    GATE5_FREEZE_SHA256,
    GATE5_FREEZE_ZIP,
    KG_DIR,
    OUT_DIR,
    RUNTIME_CONFIG,
    SYSTEM_PROMPT,
    Task03LLMDecision,
    _call_ollama_once,
    _estimate_tokens,
    _sha256_bytes,
    _sha256_file,
    build_alias_maps,
    build_ollama_chat_payload,
    build_task03_response_schema,
    build_task03_user_prompt,
    replay_task03_rule,
    validate_and_resolve_task03_decision,
    verify_ollama_model_digest,
)

ROOT = Path(r"c:\CT502H\thesis-cti")
BENCH_DIR = OUT_DIR / "task03_full_benchmark"
REQ_DIR = BENCH_DIR / "requests"
RESP_DIR = BENCH_DIR / "responses"
CKPT_DIR = BENCH_DIR / "checkpoints"
SPEC_DIR = BENCH_DIR / "specs"
YAML_DIR = BENCH_DIR / "sigma_yamls"
TRACE_DIR = BENCH_DIR / "traces"

HIST_MANIFEST_PATH = OUT_DIR / "TASK03_FINAL_EXECUTION_MANIFEST.json"
HIST_RESP_DIR = OUT_DIR / "task03_live_run/responses"

MANIFEST_PATH = BENCH_DIR / "TASK03C_EXECUTION_MANIFEST.json"
REPRO_PATH = BENCH_DIR / "TASK03C_REPRODUCIBILITY_MANIFEST.json"
PREFLIGHT_MD_PATH = BENCH_DIR / "TASK03C_PREFLIGHT_REPORT.md"
PROGRESS_PATH = BENCH_DIR / "TASK03C_PROGRESS.json"

ALL_16_CASES = [
    "pub_01_otrf_bitsadmin_download",
    "pub_02_otrf_netsh_firewall",
    "pub_03_otrf_esentutl_sam_copy",
    "pub_04_otrf_psh_httplistener",
    "pub_05_splunk_schtasks",
    "pub_06_otrf_registry_run_key",
    "pub_07_splunk_encoded_powershell",
    "pub_08_splunk_rundll32_temp_dll",
    "syn_01_certutil_decode",
    "syn_02_mshta_remote_hta",
    "syn_03_regsvr32_squiblydoo",
    "syn_04_lsass_procdump",
    "syn_05_wmic_shadowcopy_delete",
    "syn_06_dns_dga_beacon",
    "syn_07_startup_folder_drop",
    "syn_08_insufficient_evidence_ctrl",
]
CONTROL_CASES = {"syn_08_insufficient_evidence_ctrl"}
CONFIGS = ("M2_A", "M3", "M2_B")
MAX_NEW_LIVE_REQUESTS = 48


def _check_context_budget_nonfatal(user_prompt: str, schema_dict: Dict[str, Any]) -> Dict[str, Any]:
    sys_tok = _estimate_tokens(SYSTEM_PROMPT)
    usr_tok = _estimate_tokens(user_prompt)
    schema_tok = _estimate_tokens(json.dumps(schema_dict))
    raw_in = sys_tok["tokens"] + usr_tok["tokens"] + schema_tok["tokens"] + 128
    buffered_in = int(raw_in * 1.15)
    num_ctx = int(RUNTIME_CONFIG["num_ctx"])
    num_predict = int(RUNTIME_CONFIG["num_predict"])
    ok = (buffered_in + num_predict) <= num_ctx
    return {
        "tokenizer": usr_tok["tokenizer"],
        "raw_estimated_input_tokens": raw_in,
        "buffered_input_tokens_1_15x": buffered_in,
        "num_ctx": num_ctx,
        "num_predict": num_predict,
        "budget_safe": ok,
        "blocker": None if ok else f"CONTEXT_BUDGET_EXCEEDED: {buffered_in} + {num_predict} > {num_ctx}",
    }


def _collect_all_hashes() -> Dict[str, Any]:
    case_hashes: Dict[str, Dict[str, str]] = {}
    for cid in ALL_16_CASES:
        cdir = CASES_DIR / cid
        case_hashes[cid] = {
            f: _sha256_file(cdir / f)
            for f in ("security_ticket.json", "generation_events.jsonl", "evidence_sources.json", "evaluation_events.jsonl")
        }
    return {
        "catalog_sha256": _sha256_file(CAT_PATH),
        "kg_nodes_sha256": _sha256_file(KG_DIR / "runtime_nodes.jsonl"),
        "kg_edges_sha256": _sha256_file(KG_DIR / "runtime_edges.jsonl"),
        "canonical_entities_sha256": _sha256_file(ROOT / "outputs/canonical_entities.json"),
        "approved_gt_sha256": _sha256_file(BAL_GT_PATH),
        "benign_robustness_sha256": _sha256_file(BENIGN_EVENTS_PATH),
        "task01_module_sha256": _sha256_file(ROOT / "backend/detection_spec/task01_semantic_refinement.py"),
        "task02_module_sha256": _sha256_file(ROOT / "backend/services/task02_kg_refinement.py"),
        "task03_reconciliation_sha256": _sha256_file(ROOT / "backend/detection_spec/task03_claim_reconciliation.py"),
        "runner_sha256": _sha256_file(Path(__file__)),
        "gate5_freeze_sha256": _sha256_file(GATE5_FREEZE_ZIP),
        "cases": case_hashes,
    }


def _build_all_48_contexts() -> List[Dict[str, Any]]:
    kg_nodes_by_id: Dict[str, Dict[str, Any]] = {}
    for l in (KG_DIR / "runtime_nodes.jsonl").read_text(encoding="utf-8").splitlines():
        if l.strip():
            n = json.loads(l)
            kg_nodes_by_id[n.get("node_id") or n.get("id")] = n

    retriever = SharedDetectionRetrieverV2(CAT_PATH, KG_DIR / "runtime_edges.jsonl")
    contexts: List[Dict[str, Any]] = []

    for cid in ALL_16_CASES:
        cdir = CASES_DIR / cid
        ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
        gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
        raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])

        s1 = ingest_st1_v2(ticket_id=cid, title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
        s2 = enrich_st2_task02(s1, canonical_entities_path=ROOT / "outputs/canonical_entities.json", kg_nodes_path=KG_DIR / "runtime_nodes.jsonl", kg_edges_path=KG_DIR / "runtime_edges.jsonl")
        q = f"{ticket['title']} {ticket['description']} " + " ".join(
            f"{o.normalized_fields.get('Image', '')} {o.normalized_fields.get('CommandLine', '')} {o.normalized_fields.get('QueryName', '')} {o.normalized_fields.get('TargetObject', '')} {o.normalized_fields.get('TargetFilename', '')}"
            for o in s1.structured_observations
        )

        t0 = time.monotonic()
        flat_12 = retriever.retrieve_flat_m2_hybrid(q, top_k=12, require_real_dense=True)
        dt_m2a = round(time.monotonic() - t0, 4)

        m3_res = retrieve_with_kg_task02(retriever=retriever, query_text=q, st2_t02=s2, kg_nodes_by_id=kg_nodes_by_id, flat_top_k=12, max_kg_expand=4, require_real_dense=True)
        k_kg = len(m3_res["kg_discovered"])

        t1 = time.monotonic()
        flat_12_plus_k = retriever.retrieve_flat_m2_hybrid(q, top_k=12 + k_kg, require_real_dense=True)
        dt_m2b = round(time.monotonic() - t1, 4)

        fus_m2a = fuse_v2_research(st1_out=s1, flat_results=flat_12, max_reference_guidance=12)
        fus_m3 = fuse_v2_research(st1_out=s1, flat_results=m3_res["flat_results"], kg_results=m3_res["kg_discovered"], graph_paths=m3_res["graph_paths"], max_reference_guidance=12 + k_kg)
        fus_m2b = fuse_v2_research(st1_out=s1, flat_results=flat_12_plus_k, max_reference_guidance=12 + k_kg)

        assert [r["evidence_id"] for r in fus_m3["reference_guidance"][:12]] == [r["evidence_id"] for r in fus_m2a["reference_guidance"]]
        assert len(fus_m3["reference_guidance"]) == len(fus_m2b["reference_guidance"]) == 12 + k_kg

        for cfg_name, fus_obj, ret_sec in (
            ("M2_A", fus_m2a, dt_m2a),
            ("M3", fus_m3, m3_res["elapsed_seconds"]),
            ("M2_B", fus_m2b, dt_m2b),
        ):
            gb = build_task02_candidates(
                logsource_category=ticket["logsource_category"],
                detection_objective=ticket["description"],
                observed_records=fus_obj["observed_facts"],
                reference_records=fus_obj["reference_guidance"],
            )
            amaps = build_alias_maps(gb, fus_obj)
            c_aliases = list(amaps["candidate_alias_to_id"].keys())
            g_aliases = list(amaps["graph_alias_to_item"].keys())
            schema_dict = build_task03_response_schema(c_aliases, g_aliases)
            user_prompt = build_task03_user_prompt(ticket=ticket, s1_out=s1, fus=fus_obj, gb=gb, alias_maps=amaps)
            req_payload = build_ollama_chat_payload(user_prompt, schema_dict)
            req_bytes = (json.dumps(req_payload, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
            req_sha = _sha256_bytes(req_bytes)
            budget = _check_context_budget_nonfatal(user_prompt, schema_dict)
            attrs = attribute_task02_predicates(
                gsel_bundle=gb,
                reference_records=fus_obj["reference_guidance"],
                graph_paths=m3_res["graph_paths"] if cfg_name == "M3" else [],
            )
            contexts.append({
                "case_id": cid,
                "case_role": "CONTROL_CASE" if cid in CONTROL_CASES else "POSITIVE_CASE",
                "config": cfg_name,
                "ticket": ticket,
                "s1": s1,
                "s2": s2,
                "m3_res": m3_res,
                "k_kg": k_kg,
                "fus": fus_obj,
                "gb": gb,
                "amaps": amaps,
                "attrs": attrs,
                "retrieval_seconds": ret_sec,
                "request_bytes": req_bytes,
                "request_sha256": req_sha,
                "budget": budget,
                "abstention_enforced_by_schema": len(c_aliases) == 0,
            })
    return contexts


def _load_valid_historical_responses() -> Dict[str, Path]:
    """Return map of request_sha256 -> frozen historical response path if config & digest match."""
    if not HIST_MANIFEST_PATH.exists():
        return {}
    hm = json.loads(HIST_MANIFEST_PATH.read_text(encoding="utf-8"))
    if hm.get("runtime_config") != RUNTIME_CONFIG:
        return {}
    valid: Dict[str, Path] = {}
    for c in hm.get("cells", []):
        rsha = c.get("request_payload_sha256")
        rp = HIST_RESP_DIR / f"{rsha}.json"
        if rsha and rp.exists():
            rec = json.loads(rp.read_text(encoding="utf-8"))
            if rec.get("transport_status") == "OK" and rec.get("content"):
                valid[rsha] = rp
    return valid


def run_preflight() -> Dict[str, Any]:
    assert GATE5_FREEZE_ZIP.exists() and _sha256_file(GATE5_FREEZE_ZIP) == GATE5_FREEZE_SHA256, "Gate 5 integrity failed!"
    BENCH_DIR.mkdir(parents=True, exist_ok=True)
    REQ_DIR.mkdir(parents=True, exist_ok=True)

    hist_map = _load_valid_historical_responses()
    contexts = _build_all_48_contexts()
    seen_batch: Dict[str, str] = {}
    cells_meta: List[Dict[str, Any]] = []
    new_live_cnt = 0
    reused_hist_cnt = 0
    reused_batch_cnt = 0
    budget_blockers: List[str] = []

    for c in contexts:
        rsha = c["request_sha256"]
        cell_key = f"{c['case_id']}__{c['config']}"
        (REQ_DIR / f"{rsha}.json").write_bytes(c["request_bytes"])

        if rsha in seen_batch:
            origin_plan = f"REUSED_IDENTICAL_BATCH_RESPONSE:{seen_batch[rsha]}"
            reused_batch_cnt += 1
        elif rsha in hist_map:
            origin_plan = "REUSED_HISTORICAL_RESPONSE"
            seen_batch[rsha] = cell_key
            reused_hist_cnt += 1
        else:
            origin_plan = "NEW_LIVE_REQUEST"
            seen_batch[rsha] = cell_key
            new_live_cnt += 1

        if not c["budget"]["budget_safe"]:
            budget_blockers.append(f"{cell_key}: {c['budget']['blocker']}")

        cells_meta.append({
            "case_id": c["case_id"],
            "case_role": c["case_role"],
            "config": c["config"],
            "planned_origin": origin_plan,
            "request_payload_sha256": rsha,
            "flat_count": 12 if c["config"] != "M2_B" else 12 + c["k_kg"],
            "kg_admitted_count": c["k_kg"] if c["config"] == "M3" else 0,
            "total_ref_count": len(c["fus"]["reference_guidance"]),
            "candidate_records": len(c["gb"].behavioral_hypotheses),
            "unique_predicates": count_unique_normalized_predicates(c["gb"].behavioral_hypotheses),
            "graph_only_predicates": sum(1 for a in c["attrs"] if a["attribution_class"] == "GRAPH_ONLY"),
            "abstention_enforced_by_schema": c["abstention_enforced_by_schema"],
            "budget": c["budget"],
            "retrieval_seconds": c["retrieval_seconds"],
        })

    assert new_live_cnt <= MAX_NEW_LIVE_REQUESTS, f"Planned new requests {new_live_cnt} > {MAX_NEW_LIVE_REQUESTS}"

    manifest = {
        "task": "TASK03C_FULL_BENCHMARK_EXECUTION_MANIFEST",
        "scope_designation": "BROADER_BENCHMARK_EVALUATION_NOT_INDEPENDENT_HELD_OUT",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "llm_inference_executed": 0,
        "runtime_config": RUNTIME_CONFIG,
        "total_cells": len(cells_meta),
        "positive_cases": 15,
        "control_cases": 1,
        "planned_new_live_requests": new_live_cnt,
        "planned_reused_historical": reused_hist_cnt,
        "planned_reused_identical_batch": reused_batch_cnt,
        "context_budget_blockers": budget_blockers,
        "input_hashes": _collect_all_hashes(),
        "cells": cells_meta,
    }
    MANIFEST_PATH.write_bytes((json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    manifest_sha = _sha256_file(MANIFEST_PATH)

    repro = {
        "task": "TASK03C_REPRODUCIBILITY_MANIFEST",
        "execution_manifest_sha256": manifest_sha,
        "gate5_freeze_sha256": GATE5_FREEZE_SHA256,
        "pinned_model": RUNTIME_CONFIG["model"],
        "pinned_model_digest": RUNTIME_CONFIG["pinned_model_digest"],
        "input_hashes": manifest["input_hashes"],
    }
    REPRO_PATH.write_bytes((json.dumps(repro, indent=2) + "\n").encode("utf-8"))

    md_lines = [
        "# SIGMAGEN — TASK 03C PREFLIGHT REPORT",
        "",
        f"- **Manifest SHA-256:** `{manifest_sha}`",
        f"- **Scope:** 16 SIED V1 cases (15 positive + 1 control `syn_08_insufficient_evidence_ctrl`) × 3 configs (`M2_A`, `M3`, `M2_B`) = **48 cells** (Broader Benchmark Evaluation).",
        f"- **Planned New Live Requests:** **{new_live_cnt}** (<= {MAX_NEW_LIVE_REQUESTS})",
        f"- **Planned Reused Historical Responses (Task 03):** **{reused_hist_cnt}**",
        f"- **Planned Reused Identical Batch Responses:** **{reused_batch_cnt}**",
        f"- **Context Budget Blockers:** {len(budget_blockers)}" + (f" (`{budget_blockers}`)" if budget_blockers else " (None — all 48 cells fit `num_ctx=16384`, `num_predict=6144`)"),
        "",
        "## Per-Case Preflight Summary",
        "",
        "| Case ID | Role | Config | Planned Origin | Refs (F/K/T) | Cands (Uniq) | `GRAPH_ONLY` | Abstain Schema | Buffered In Tok |",
        "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | ---: |",
    ]
    for cm in cells_meta:
        md_lines.append(
            f"| `{cm['case_id']}` | {cm['case_role']} | `{cm['config']}` | {cm['planned_origin']} | "
            f"{cm['flat_count']}/{cm['kg_admitted_count']}/{cm['total_ref_count']} | {cm['candidate_records']} ({cm['unique_predicates']}) | "
            f"{cm['graph_only_predicates']} | `{cm['abstention_enforced_by_schema']}` | {cm['budget']['buffered_input_tokens_1_15x']:,} |"
        )
    PREFLIGHT_MD_PATH.write_text("\n".join(md_lines) + "\n", encoding="utf-8", newline="\n")
    return manifest


def _evaluate_cell_downstream(ctx_item: Dict[str, Any], resp_rec: Dict[str, Any], origin_label: str) -> Dict[str, Any]:
    cid = ctx_item["case_id"]
    cfg = ctx_item["config"]
    cell_key = f"{cid}__{cfg}"
    ticket = ctx_item["ticket"]
    fus = ctx_item["fus"]
    gb = ctx_item["gb"]
    amaps = ctx_item["amaps"]
    attrs = ctx_item["attrs"]
    ls_cat = ticket["logsource_category"]

    res: Dict[str, Any] = {
        "case_id": cid,
        "case_role": ctx_item["case_role"],
        "config": cfg,
        "response_origin": origin_label,
        "request_sha256": ctx_item["request_sha256"],
        "overall_status": "FAILED",
        "failure_category": None,
        "decision_valid": False,
        "abstained": False,
        "objective_screening_status": "NOT_RUN",
        "narrative_audit_status": "NOT_RUN",
        "c0_v2_accepted": False,
        "canonicalization_status": "NOT_RUN",
        "validator_status": "NOT_RUN",
        "compilation_status": "NOT_RUN",
        "pysigma_status": "NOT_RUN",
        "orig_predicate_count": 0,
        "orig_branch_count": 0,
        "canonical_predicate_count": 0,
        "canonical_branch_count": 0,
        "selected_predicates": [],
        "graph_provenance": {"graph_supported_selected_count": 0, "graph_supported_compiled_count": 0},
        "llm_cited_graph_evidence_ids": [],
        "prompt_eval_tokens": resp_rec.get("prompt_eval_count"),
        "output_tokens": resp_rec.get("eval_count"),
        "done_reason": resp_rec.get("done_reason"),
        "retrieval_seconds": ctx_item["retrieval_seconds"],
        "inference_latency_seconds": resp_rec.get("inference_latency_seconds"),
        "errors": [],
    }

    if resp_rec.get("transport_status") != "OK":
        res["overall_status"] = str(resp_rec.get("transport_status") or "TRANSPORT_ERROR")
        res["failure_category"] = res["overall_status"]
        res["errors"] = [str(resp_rec.get("error") or res["overall_status"])]
        return {"cell": res, "replay": None}

    dec = validate_and_resolve_task03_decision(content_str=resp_rec["content"], alias_maps=amaps)
    parsed_or_raw = dec["parsed"].model_dump() if dec.get("parsed") else dec.get("raw_obj")
    if isinstance(parsed_or_raw, dict):
        narr = audit_narrative_claims(llm_decision=parsed_or_raw, observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
        res["narrative_audit_status"] = "AUDITED"
        res["narrative_audit"] = narr

    if not dec["ok"]:
        res["overall_status"] = str(dec["failure_category"] or "SCHEMA_VALIDATION_FAILED")
        res["failure_category"] = res["overall_status"]
        res["errors"] = dec["errors"]
        return {"cell": res, "replay": None}

    res["decision_valid"] = True
    parsed: Task03LLMDecision = dec["parsed"]
    res["llm_cited_graph_evidence_ids"] = dec["resolved_graph_evidence_ids"]

    if parsed.abstain:
        res["abstained"] = True
        res["overall_status"] = "ABSTAINED"
        res["compilation_status"] = "ABSTAINED"
        return {"cell": res, "replay": None}

    cand_by_id = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    origin_by_ref = {str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT") for r in fus["reference_guidance"]}
    attr_by_canon = {a["canonical_predicate_identity"]: a["attribution_class"] for a in attrs}
    sel_preds = []
    for cid_sel in dec["resolved_candidate_ids"]:
        h = cand_by_id[cid_sel]
        ckey = f"{h.logsource_category}:{h.field}:{h.operator}:{h.value.lower()}"
        sel_preds.append({
            "candidate_id": cid_sel,
            "observation_id": h.observed_source_ref,
            "field": h.field,
            "operator": h.operator,
            "value": h.value,
            "reference_knowledge_id": h.reference_knowledge_id,
            "retrieval_origin": origin_by_ref.get(h.reference_knowledge_id, "FLAT"),
            "support_strength": h.support_strength,
            "attribution_class": attr_by_canon.get(ckey, "FLAT_ONLY"),
        })
    res["selected_predicates"] = sel_preds

    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id=f"task03c_{ticket['case_id']}",
        title=ticket["title"],
        detection_objective=parsed.detection_objective,
        logsource_category=ls_cat,
        selected_candidate_ids=dec["resolved_candidate_ids"],
        condition=dec["serialized_condition"],
        gsel_bundle=gb,
    )
    if mat["status"] != "MATERIALIZED" or not mat.get("spec_dict"):
        res["overall_status"] = "MATERIALIZATION_FAILED"
        res["failure_category"] = "MATERIALIZATION_FAILED"
        res["errors"] = mat.get("errors") or ["Materialization failed."]
        return {"cell": res, "replay": None}

    spec_dict = mat["spec_dict"]
    res["orig_predicate_count"] = len(spec_dict.get("selection_conditions") or [])
    res["orig_branch_count"] = len(_ast_to_dnf(parse_condition(spec_dict["condition"])))

    c0_res = verify_gsel_v2_spec_with_c0_v2(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gb)
    res["c0_v2_accepted"] = bool(c0_res.get("c0_accepted"))
    if not res["c0_v2_accepted"]:
        res["overall_status"] = "C0_V2_REJECTED"
        res["failure_category"] = "C0_V2_REJECTED"
        res["errors"] = [str(v) for v in (c0_res.get("c0_violations") or [])]
        return {"cell": res, "replay": None}

    recon = reconcile_structured_required_claims(
        detection_objective=parsed.detection_objective,
        required_detection_claims=parsed.required_detection_claims,
        contextual_notes=parsed.contextual_notes,
        alias_maps=amaps,
        gsel_bundle=gb,
        selection_conditions=spec_dict.get("selection_conditions") or [],
        condition=spec_dict.get("condition") or "",
        logsource_category=ls_cat,
    )
    res["objective_screening_status"] = recon["status"]
    res["claim_reconciliation"] = recon
    if recon["status"] == "PENDING_REVIEW":
        res["overall_status"] = "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
        res["failure_category"] = "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
        res["errors"] = recon["unresolved_required_claims"]
        return {"cell": res, "replay": None}

    allowed_fields = sorted(ALLOWED_LOGSOURCE_FIELDS.get(ls_cat, set()))
    ev_items: List[ContextEvidenceItem] = []
    for obs in fus["observed_facts"]:
        nf = obs.get("normalized_fields") or {}
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=obs["evidence_id"],
                evidence_role="observation",
                evidence_type="observation",
                source="structured_telemetry",
                normalized_value=str(nf.get("CommandLine") or nf.get("QueryName") or nf.get("Image") or ""),
                raw_value=json.dumps(nf, ensure_ascii=False)[:480],
                context=f"logsource={obs.get('logsource_category')}",
            )
        )
    for r in fus["reference_guidance"]:
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=r["evidence_id"],
                evidence_role="reference_knowledge",
                evidence_type=r["record_kind"],
                source=r.get("source") or "shared_catalog_v2",
                normalized_value=str(r.get("canonical_text") or "")[:480],
                raw_value=str(r.get("canonical_text") or "")[:480],
                context=f"origin={r.get('retrieval_origin')}",
                candidate_origin="GRAPH_DISCOVERED" if r.get("retrieval_origin") == "GRAPH_DISCOVERED" else "FLAT",
            )
        )
    val_ctx = DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id=ticket["case_id"], title=ticket["title"], description=ticket["description"], source="alert_replay"),
        evidence_bundle_summary={"evidence_bundle_id": f"task03c-{ticket['case_id']}"},
        evidence_items=ev_items,
        detection_context={
            "required_log_sources": [ls_cat],
            "platforms": [ticket.get("platform", "windows")],
            "required_fields": allowed_fields,
            "category_allowed_fields": {ls_cat: allowed_fields},
        },
    )

    canon_res = canonicalize_verified_dnf_spec(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gb, validator_context=val_ctx)
    res["canonicalization_status"] = canon_res.get("status", "FAILED")
    final_spec_dict = canon_res.get("canonical_spec_dict")
    if not canon_res.get("equivalence_verified") or not canon_res.get("revalidated") or not final_spec_dict:
        res["overall_status"] = "CANONICALIZATION_FAILED"
        res["failure_category"] = "CANONICALIZATION_FAILED"
        res["errors"] = ["CANONICALIZATION_EQUIVALENCE_OR_REVALIDATION_FAILED"]
        return {"cell": res, "replay": None}

    res["canonical_predicate_count"] = len(final_spec_dict.get("selection_conditions") or [])
    res["canonical_branch_count"] = len(_ast_to_dnf(parse_condition(final_spec_dict["condition"])))

    spec_obj = DetectionSpecification.model_validate(final_spec_dict)
    v_st, val_msgs, val_conf, _ = DetectionSpecValidator().validate_detailed(spec_obj, val_ctx)
    spec_obj.validation_status = v_st
    spec_obj.validation_messages = val_msgs
    spec_obj.validated_confidence = val_conf
    res["validator_status"] = str(v_st.value)
    if v_st != ValidationStatus.VERIFIED:
        res["overall_status"] = "VALIDATOR_NOT_VERIFIED"
        res["failure_category"] = "VALIDATOR_NOT_VERIFIED"
        res["errors"] = list(val_msgs)
        return {"cell": res, "replay": None}

    comp = DeterministicSigmaCompiler().compile(spec_obj, val_ctx)
    res["compilation_status"] = str(comp.status.value)
    if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
        res["overall_status"] = "SIGMA_COMPILATION_FAILED"
        res["failure_category"] = "SIGMA_COMPILATION_FAILED"
        res["errors"] = [e.message for e in comp.errors]
        return {"cell": res, "replay": None}

    pysig = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
    ps_valid = len(pysig.errors) == 0
    res["pysigma_status"] = "VALID" if ps_valid else "INVALID"
    if not ps_valid:
        res["overall_status"] = "PYSIGMA_INVALID"
        res["failure_category"] = "PYSIGMA_INVALID"
        res["errors"] = list(pysig.errors)
        return {"cell": res, "replay": None}

    SPEC_DIR.mkdir(parents=True, exist_ok=True)
    YAML_DIR.mkdir(parents=True, exist_ok=True)
    (SPEC_DIR / f"{cell_key}.json").write_text(json.dumps(final_spec_dict, indent=2), encoding="utf-8", newline="\n")
    (YAML_DIR / f"{cell_key}.yml").write_text(comp.yaml_rule, encoding="utf-8", newline="\n")

    res["graph_provenance"] = verify_selected_graph_provenance(
        selected_predicates=sel_preds,
        compiled_selection_conditions=final_spec_dict.get("selection_conditions") or [],
        reference_records=fus["reference_guidance"],
    )
    res["overall_status"] = "SUCCEEDED"
    replay_res = replay_task03_rule(case_id=cid, spec_dict=final_spec_dict, include_benign_robustness=True)
    return {"cell": res, "replay": replay_res}


def _aggregate_and_write_outputs(contexts: List[Dict[str, Any]], completed_records: List[Dict[str, Any]]) -> None:
    gt = json.loads(BAL_GT_PATH.read_text(encoding="utf-8"))
    gt_pos_by_case = {
        c["case_id"]: sum(1 for e in c["events"] if str(e.get("final_label") or "").upper() == "ATTACK")
        for c in gt["cases"]
    }

    case_rows: List[Dict[str, Any]] = []
    kg_rows: List[Dict[str, Any]] = []
    fail_rows: List[Dict[str, Any]] = []
    benign_rows: List[Dict[str, Any]] = []
    replay_doc: Dict[str, Any] = {}

    for c, rec in zip(contexts, completed_records):
        cell = rec["cell"]
        rep = rec.get("replay")
        cell_key = f"{c['case_id']}__{c['config']}"
        if rep is not None:
            replay_doc[cell_key] = rep

        sied_cm = rep["sied_v1_metrics"]["confusion_matrix"] if rep else None
        sied_m = rep["sied_v1_metrics"]["metrics"] if rep else None
        sied_acc = rep["sied_v1_metrics"]["accounting"] if rep else None
        ben_m = rep["benign_robustness_metrics"] if rep else None
        ben_cm = ben_m["confusion_matrix"] if ben_m else None
        gp = cell["graph_provenance"]

        case_rows.append({
            "case_id": c["case_id"],
            "case_role": c["case_role"],
            "config": c["config"],
            "response_origin": cell["response_origin"],
            "request_sha256": cell["request_sha256"],
            "candidate_records": len(c["gb"].behavioral_hypotheses),
            "decision_valid": cell["decision_valid"],
            "abstained": cell["abstained"],
            "overall_status": cell["overall_status"],
            "failure_category": cell.get("failure_category") or "NONE",
            "objective_screening_status": cell["objective_screening_status"],
            "narrative_audit_status": cell["narrative_audit_status"],
            "c0_v2_accepted": cell["c0_v2_accepted"],
            "canonicalization_status": cell["canonicalization_status"],
            "validator_status": cell["validator_status"],
            "compilation_status": cell["compilation_status"],
            "pysigma_status": cell["pysigma_status"],
            "orig_pred_branch": f"{cell['orig_predicate_count']}/{cell['orig_branch_count']}",
            "canon_pred_branch": f"{cell['canonical_predicate_count']}/{cell['canonical_branch_count']}",
            "tp": sied_cm["tp"] if sied_cm else "N/A",
            "fp": sied_cm["fp"] if sied_cm else "N/A",
            "tn": sied_cm["tn"] if sied_cm else "N/A",
            "fn": sied_cm["fn"] if sied_cm else "N/A",
            "precision": round(sied_m["precision"], 4) if (sied_m and sied_m.get("precision") is not None) else "N/A",
            "recall": round(sied_m["recall"], 4) if (sied_m and sied_m.get("recall") is not None) else "N/A",
            "f1": round(sied_m["f1"], 4) if (sied_m and sied_m.get("f1") is not None) else "N/A",
            "fpr": round(sied_m["fpr"], 4) if (sied_m and sied_m.get("fpr") is not None) else "N/A",
            "exact_repeat_recall": rep["sied_v1_metrics"]["exact_repeat_recall"] if rep else "N/A",
            "unseen_variant_recall": rep["sied_v1_metrics"]["unseen_variant_recall"] if rep else "N/A",
            "unknown_events": sied_acc["unknown_label_events"] if sied_acc else "N/A",
            "skipped_events": sied_acc["skipped_events"] if sied_acc else "N/A",
            "prompt_eval_tokens": cell["prompt_eval_tokens"],
            "output_tokens": cell["output_tokens"],
            "done_reason": cell["done_reason"],
            "retrieval_seconds": cell["retrieval_seconds"],
            "inference_latency_seconds": cell["inference_latency_seconds"],
        })

        kg_rows.append({
            "case_id": c["case_id"],
            "config": c["config"],
            "flat_count": 12 if c["config"] != "M2_B" else 12 + c["k_kg"],
            "graph_discovered_compatible_analytics": c["k_kg"] if c["config"] == "M3" else 0,
            "graph_only_candidates": sum(1 for a in c["attrs"] if a["attribution_class"] == "GRAPH_ONLY"),
            "both_candidates": sum(1 for a in c["attrs"] if a["attribution_class"] == "BOTH"),
            "graph_evidence_cited_count": len(cell.get("llm_cited_graph_evidence_ids") or []),
            "graph_supported_selected": gp["graph_supported_selected_count"],
            "graph_supported_compiled": gp["graph_supported_compiled_count"],
            "overall_status": cell["overall_status"],
        })

        if cell["overall_status"] != "SUCCEEDED":
            fail_rows.append({
                "case_id": c["case_id"],
                "case_role": c["case_role"],
                "config": c["config"],
                "overall_status": cell["overall_status"],
                "failure_category": cell.get("failure_category") or cell["overall_status"],
                "errors": "; ".join(str(e) for e in (cell.get("errors") or []))[:300],
            })

        if ben_m:
            fp_events = [tr["event_id"] for tr in rep["benign_robustness_traces"] if tr["status"] == "MATCH"]
            benign_rows.append({
                "case_id": c["case_id"],
                "config": c["config"],
                "overall_status": cell["overall_status"],
                "benign_evaluated": ben_m["evaluated_events"],
                "benign_fp": ben_cm["fp"],
                "benign_tn": ben_cm["tn"],
                "fp_event_ids": "; ".join(fp_events),
                "matching_predicates": "; ".join(f"{p['field']} {p['operator']} {p['value']}" for p in cell["selected_predicates"]),
            })

    # Aggregate per configuration
    agg_rows: List[Dict[str, Any]] = []
    total_pos_events = sum(gt_pos_by_case[cid] for cid in ALL_16_CASES if cid not in CONTROL_CASES)
    for cfg in CONFIGS:
        cfg_cells = [r for r in completed_records if r["cell"]["config"] == cfg]
        pos_cells = [r for r in cfg_cells if r["cell"]["case_role"] == "POSITIVE_CASE"]
        ctrl_cells = [r for r in cfg_cells if r["cell"]["case_role"] == "CONTROL_CASE"]
        pos_succ = [r for r in pos_cells if r["cell"]["overall_status"] == "SUCCEEDED"]
        tp = sum(r["replay"]["sied_v1_metrics"]["confusion_matrix"]["tp"] for r in pos_succ)
        fp = sum(r["replay"]["sied_v1_metrics"]["confusion_matrix"]["fp"] for r in pos_succ)
        tn = sum(r["replay"]["sied_v1_metrics"]["confusion_matrix"]["tn"] for r in pos_succ)
        fn = sum(r["replay"]["sied_v1_metrics"]["confusion_matrix"]["fn"] for r in pos_succ)
        prec = round(tp / (tp + fp), 4) if (tp + fp) else "N/A"
        rec_cond = round(tp / (tp + fn), 4) if (tp + fn) else "N/A"
        f1 = round(2 * tp / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else "N/A"
        fpr = round(fp / (fp + tn), 4) if (fp + tn) else "N/A"
        new_live_inf_sec = round(sum(float(r["cell"]["inference_latency_seconds"] or 0.0) for r in cfg_cells if r["cell"]["response_origin"] == "NEW_LIVE_REQUEST"), 3)
        agg_rows.append({
            "config": cfg,
            "positive_cases_total": len(pos_cells),
            "positive_cases_compiled_valid": len(pos_succ),
            "positive_coverage_pct": round(100.0 * len(pos_succ) / len(pos_cells), 2) if pos_cells else 0.0,
            "reaches_80pct_target_12_of_15": len(pos_succ) >= 12,
            "all_16_compiled_valid": sum(1 for r in cfg_cells if r["cell"]["overall_status"] == "SUCCEEDED"),
            "syn08_control_status": ctrl_cells[0]["cell"]["overall_status"] if ctrl_cells else "N/A",
            "abstentions": sum(1 for r in pos_cells if r["cell"]["overall_status"] == "ABSTAINED"),
            "verification_rejections": sum(1 for r in pos_cells if r["cell"]["overall_status"] in ("C0_V2_REJECTED", "OBJECTIVE_CONSISTENCY_PENDING_REVIEW", "CANONICALIZATION_FAILED", "VALIDATOR_NOT_VERIFIED")),
            "compilation_failures": sum(1 for r in pos_cells if r["cell"]["overall_status"] in ("SIGMA_COMPILATION_FAILED", "PYSIGMA_INVALID")),
            "inference_failures": sum(1 for r in pos_cells if r["cell"]["overall_status"] in ("TIMEOUT", "TRANSPORT_ERROR", "INVALID_JSON", "SCHEMA_VALIDATION_FAILED", "CONTEXT_BUDGET_EXCEEDED")),
            "cond_tp": tp,
            "cond_fp": fp,
            "cond_tn": tn,
            "cond_fn": fn,
            "cond_precision": prec,
            "cond_recall": rec_cond,
            "cond_f1": f1,
            "cond_fpr": fpr,
            "end_to_end_pos_events_total": total_pos_events,
            "end_to_end_tp": tp,
            "end_to_end_pos_recall": round(tp / total_pos_events, 4) if total_pos_events else 0.0,
            "new_live_requests": sum(1 for r in cfg_cells if r["cell"]["response_origin"] == "NEW_LIVE_REQUEST"),
            "new_live_inference_seconds": new_live_inf_sec,
        })

    for fname, rows in (
        ("TASK03C_CASE_LEVEL_RESULTS.csv", case_rows),
        ("TASK03C_AGGREGATE_METRICS.csv", agg_rows),
        ("TASK03C_KG_CONTRIBUTION_MATRIX.csv", kg_rows),
        ("TASK03C_FAILURE_ANALYSIS.csv", fail_rows if fail_rows else [{"case_id": "NONE", "case_role": "N/A", "config": "N/A", "overall_status": "ALL_SUCCEEDED", "failure_category": "NONE", "errors": ""}]),
        ("TASK03C_BENIGN_ROBUSTNESS_RESULTS.csv", benign_rows if benign_rows else [{"case_id": "NONE", "config": "N/A", "overall_status": "NONE", "benign_evaluated": 0, "benign_fp": "N/A", "benign_tn": "N/A", "fp_event_ids": "", "matching_predicates": ""}]),
    ):
        with (BENCH_DIR / fname).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    (BENCH_DIR / "TASK03C_EVENT_LEVEL_REPLAY.json").write_text(json.dumps(replay_doc, indent=2), encoding="utf-8", newline="\n")
    (BENCH_DIR / "TASK03C_LIVE_RESULTS.json").write_text(json.dumps({"manifest_sha256": _sha256_file(MANIFEST_PATH), "cells": [r["cell"] for r in completed_records]}, indent=2, default=str), encoding="utf-8", newline="\n")

    # Write final benchmark report & thesis handoff
    rep_lines = [
        "# SIGMAGEN — TASK 03C FULL SIED V1 BENCHMARK REPORT",
        "",
        "## 1. Executive Summary",
        "",
        f"- **Scope:** 16 SIED V1 cases (15 positive + `syn_08_insufficient_evidence_ctrl` control) × 3 configurations (`M2_A`, `M3`, `M2_B`) = **48 cells** (**broader benchmark evaluation**, not independent held-out).",
        f"- **Model:** `{RUNTIME_CONFIG['model']}` (digest `{RUNTIME_CONFIG['pinned_model_digest']}`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`).",
        "",
        "## 2. Aggregate Comparison (`M2_A` vs `M3` vs `M2_B`)",
        "",
        "| Config | Pos Compiled | Pos Coverage | >= 80% (12/15) | SYN08 Control | Cond TP/FP/TN/FN | Cond P / R / F1 | E2E Pos Recall | New Live Reqs | New Inf (s) |",
        "| :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | ---: | ---: |",
    ]
    for a in agg_rows:
        rep_lines.append(
            f"| `{a['config']}` | {a['positive_cases_compiled_valid']}/15 | {a['positive_coverage_pct']}% | `{a['reaches_80pct_target_12_of_15']}` | "
            f"`{a['syn08_control_status']}` | {a['cond_tp']}/{a['cond_fp']}/{a['cond_tn']}/{a['cond_fn']} | "
            f"{a['cond_precision']} / {a['cond_recall']} / {a['cond_f1']} | {a['end_to_end_pos_recall']} ({a['end_to_end_tp']}/{a['end_to_end_pos_events_total']}) | "
            f"{a['new_live_requests']} | {a['new_live_inference_seconds']} |"
        )
    rep_lines.extend([
        "",
        "## 3. Artifacts",
        "",
        "- `TASK03C_CASE_LEVEL_RESULTS.csv`, `TASK03C_AGGREGATE_METRICS.csv`, `TASK03C_KG_CONTRIBUTION_MATRIX.csv`, `TASK03C_FAILURE_ANALYSIS.csv`, `TASK03C_BENIGN_ROBUSTNESS_RESULTS.csv`, `TASK03C_EVENT_LEVEL_REPLAY.json`, `TASK03C_LIVE_RESULTS.json`.",
        "",
        "**Status:** `TASK03C_FULL_BENCHMARK_RESULTS_READY`",
    ])
    (BENCH_DIR / "TASK03C_FINAL_BENCHMARK_REPORT.md").write_text("\n".join(rep_lines) + "\n", encoding="utf-8", newline="\n")
    (BENCH_DIR / "TASK03C_THESIS_HANDOFF.md").write_text("\n".join(rep_lines) + "\n", encoding="utf-8", newline="\n")


def execute_benchmark(expected_manifest_sha256: str) -> None:
    if not MANIFEST_PATH.exists():
        raise SystemExit("BLOCKED: TASK03C_EXECUTION_MANIFEST.json missing. Run --mode preflight first.")
    actual_sha = _sha256_file(MANIFEST_PATH)
    if actual_sha != expected_manifest_sha256:
        raise SystemExit(f"BLOCKED: Manifest SHA-256 mismatch: {actual_sha} != {expected_manifest_sha256}")

    frozen = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if frozen.get("input_hashes") != _collect_all_hashes():
        raise SystemExit("BLOCKED: Input file hashes changed since manifest freeze.")

    verify_ollama_model_digest(
        tags_endpoint=RUNTIME_CONFIG["tags_endpoint"],
        model=RUNTIME_CONFIG["model"],
        pinned_digest=RUNTIME_CONFIG["pinned_model_digest"],
    )

    RESP_DIR.mkdir(parents=True, exist_ok=True)
    CKPT_DIR.mkdir(parents=True, exist_ok=True)
    TRACE_DIR.mkdir(parents=True, exist_ok=True)

    hist_map = _load_valid_historical_responses()
    contexts = _build_all_48_contexts()
    for c, fc in zip(contexts, frozen["cells"]):
        assert c["request_sha256"] == fc["request_payload_sha256"], f"Payload drift on {c['case_id']}:{c['config']}"

    seen_batch: Dict[str, str] = {}
    completed_records: List[Dict[str, Any]] = []
    t_start = time.monotonic()

    for idx, c in enumerate(contexts, start=1):
        cid, cfg, rsha = c["case_id"], c["config"], c["request_sha256"]
        cell_key = f"{cid}__{cfg}"
        ckpt_file = CKPT_DIR / f"{cell_key}.json"
        resp_file = RESP_DIR / f"{rsha}.json"

        if ckpt_file.exists():
            rec = json.loads(ckpt_file.read_text(encoding="utf-8"))
            if rec["cell"]["request_sha256"] == rsha:
                completed_records.append(rec)
                seen_batch.setdefault(rsha, cell_key)
                continue

        if not c["budget"]["budget_safe"]:
            resp_rec = {"transport_status": "CONTEXT_BUDGET_EXCEEDED", "error": c["budget"]["blocker"]}
            origin_label = "CONTEXT_BUDGET_EXCEEDED"
        elif rsha in seen_batch:
            resp_rec = json.loads(resp_file.read_text(encoding="utf-8"))
            origin_label = f"REUSED_IDENTICAL_BATCH_RESPONSE:{seen_batch[rsha]}"
        elif resp_file.exists():
            resp_rec = json.loads(resp_file.read_text(encoding="utf-8"))
            origin_label = "NEW_LIVE_REQUEST"
            seen_batch[rsha] = cell_key
        elif rsha in hist_map:
            resp_rec = json.loads(hist_map[rsha].read_text(encoding="utf-8"))
            resp_file.write_text(json.dumps(resp_rec, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
            origin_label = "REUSED_HISTORICAL_RESPONSE"
            seen_batch[rsha] = cell_key
        else:
            print(f"[TASK03C {idx}/48] Calling Ollama for {cell_key} (sha={rsha[:12]})...", flush=True)
            resp_rec = _call_ollama_once(c["request_bytes"])
            resp_file.write_text(json.dumps(resp_rec, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
            origin_label = "NEW_LIVE_REQUEST"
            seen_batch[rsha] = cell_key

        out = _evaluate_cell_downstream(c, resp_rec, origin_label)
        ckpt_file.write_text(json.dumps(out, indent=2, default=str), encoding="utf-8", newline="\n")
        (TRACE_DIR / f"{cell_key}_trace.json").write_text(json.dumps({"response": resp_rec, "result": out["cell"]}, indent=2, default=str), encoding="utf-8", newline="\n")
        completed_records.append(out)

        PROGRESS_PATH.write_text(
            json.dumps({
                "completed_cells": len(completed_records),
                "total_cells": len(contexts),
                "last_completed_cell": cell_key,
                "last_status": out["cell"]["overall_status"],
                "elapsed_seconds": round(time.monotonic() - t_start, 1),
                "updated_utc": datetime.now(timezone.utc).isoformat(),
            }, indent=2),
            encoding="utf-8",
            newline="\n",
        )

    _aggregate_and_write_outputs(contexts, completed_records)
    print("TASK03C_FULL_BENCHMARK_RESULTS_READY", "cells=" + str(len(completed_records)))


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 03C Full SIED V1 Benchmark Runner")
    parser.add_argument("--mode", choices=["preflight", "execute"], default="preflight")
    parser.add_argument("--authorize-live-task03c", action="store_true")
    parser.add_argument("--expected-manifest-sha256", default="")
    args = parser.parse_args()

    if args.mode == "execute":
        if not args.authorize_live_task03c or not args.expected_manifest_sha256:
            raise SystemExit("LIVE EXECUTION BLOCKED: --authorize-live-task03c and --expected-manifest-sha256 required.")
        execute_benchmark(args.expected_manifest_sha256)
        return

    manifest = run_preflight()
    print(
        "TASK03C_PREFLIGHT_OK",
        "manifest_sha256=" + _sha256_file(MANIFEST_PATH),
        "new_live_requests=" + str(manifest["planned_new_live_requests"]),
        "reused_historical=" + str(manifest["planned_reused_historical"]),
        "reused_batch=" + str(manifest["planned_reused_identical_batch"]),
    )


if __name__ == "__main__":
    main()
