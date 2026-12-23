"""Task 03 Offline Contract Reconciliation Runner (Zero LLM Calls).

Reprocesses all 9 Task 03 cells from the frozen live responses in
docs/research_refinement/task03_live_run/responses/ using the isolated
reconcile_structured_required_claims adapter, without calling Ollama or
modifying any original Task 03 live artifacts.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, List

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.gsel_v2 import ALLOWED_LOGSOURCE_FIELDS, materialize_gsel_v2_candidates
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
from scripts.run_task03_experiment import (
    FINAL_MANIFEST_PATH,
    OUT_DIR,
    RESPONSES_DIR,
    Task03LLMDecision,
    _build_pipeline_contexts,
    _sha256_file,
    replay_task03_rule,
    validate_and_resolve_task03_decision,
)

RECON_DIR = OUT_DIR / "task03_reconciliation"
COMPILED_DIR = RECON_DIR / "compiled"
ORIG_RESULTS_PATH = OUT_DIR / "TASK03_LIVE_RESULTS.json"


def _reprocess_cell(ctx_item: Dict[str, Any], orig_cell: Dict[str, Any], resp_rec: Dict[str, Any]) -> Dict[str, Any]:
    ticket = ctx_item["ticket"]
    s1_out = ctx_item["s1"]
    fus = ctx_item["fus"]
    gb = ctx_item["gb"]
    amaps = ctx_item["amaps"]
    attrs = ctx_item["attrs"]
    ls_cat = ticket["logsource_category"]

    trace: Dict[str, Any] = {
        "case_id": ctx_item["case_id"],
        "config": ctx_item["config"],
        "response_origin": orig_cell["response_origin"],
        "request_sha256": ctx_item["request_sha256"],
        "original_live_overall_status": orig_cell["pipeline_result"]["overall_status"],
        "original_objective_screening_status": orig_cell["pipeline_result"]["objective_screening_status"],
        "reconciled_overall_status": "FAILED",
        "decision_valid": False,
        "abstained": False,
        "original_required_claims": [],
        "resolved_required_claims": [],
        "reconciled_objective_screening_status": "NOT_RUN",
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
        "graph_provenance": None,
        "errors": [],
    }

    dec = validate_and_resolve_task03_decision(content_str=resp_rec["content"], alias_maps=amaps)
    parsed_or_raw = dec["parsed"].model_dump() if dec.get("parsed") else dec.get("raw_obj")
    if isinstance(parsed_or_raw, dict):
        narr = audit_narrative_claims(
            llm_decision=parsed_or_raw,
            observed_records=fus["observed_facts"],
            reference_records=fus["reference_guidance"],
        )
        trace["narrative_audit_status"] = "AUDITED"
        trace["narrative_audit"] = narr

    if not dec["ok"]:
        trace["reconciled_overall_status"] = str(dec["failure_category"] or "SCHEMA_VALIDATION_FAILED")
        trace["errors"] = dec["errors"]
        return {"trace": trace, "replay": None}

    trace["decision_valid"] = True
    parsed: Task03LLMDecision = dec["parsed"]
    trace["original_required_claims"] = list(parsed.required_detection_claims)
    trace["original_contextual_notes"] = list(parsed.contextual_notes)
    trace["llm_cited_graph_evidence_ids"] = dec["resolved_graph_evidence_ids"]

    if parsed.abstain:
        trace["abstained"] = True
        trace["reconciled_overall_status"] = "ABSTAINED"
        trace["compilation_status"] = "ABSTAINED"
        return {"trace": trace, "replay": None}

    cand_by_id = {h.candidate_id: h for h in gb.behavioral_hypotheses}
    origin_by_ref = {str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT") for r in fus["reference_guidance"]}
    attr_by_canon = {a["canonical_predicate_identity"]: a["attribution_class"] for a in attrs}
    sel_preds: List[Dict[str, Any]] = []
    for cid in dec["resolved_candidate_ids"]:
        h = cand_by_id[cid]
        ckey = f"{h.logsource_category}:{h.field}:{h.operator}:{h.value.lower()}"
        sel_preds.append({
            "candidate_id": cid,
            "observation_id": h.observed_source_ref,
            "field": h.field,
            "operator": h.operator,
            "value": h.value,
            "reference_knowledge_id": h.reference_knowledge_id,
            "retrieval_origin": origin_by_ref.get(h.reference_knowledge_id, "FLAT"),
            "support_strength": h.support_strength,
            "attribution_class": attr_by_canon.get(ckey, "FLAT_ONLY"),
        })
    trace["selected_predicates"] = sel_preds

    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id=f"task03_recon_{ticket['case_id']}",
        title=ticket["title"],
        detection_objective=parsed.detection_objective,
        logsource_category=ls_cat,
        selected_candidate_ids=dec["resolved_candidate_ids"],
        condition=dec["serialized_condition"],
        gsel_bundle=gb,
    )
    if mat["status"] != "MATERIALIZED" or not mat.get("spec_dict"):
        trace["reconciled_overall_status"] = "MATERIALIZATION_FAILED"
        trace["errors"] = mat.get("errors") or ["Materialization failed."]
        return {"trace": trace, "replay": None}

    spec_dict = mat["spec_dict"]
    trace["orig_predicate_count"] = len(spec_dict.get("selection_conditions") or [])
    trace["orig_branch_count"] = len(_ast_to_dnf(parse_condition(spec_dict["condition"])))

    c0_res = verify_gsel_v2_spec_with_c0_v2(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gb)
    trace["c0_v2_accepted"] = bool(c0_res.get("c0_accepted"))
    trace["c0_v2_result"] = c0_res
    if not trace["c0_v2_accepted"]:
        trace["reconciled_overall_status"] = "C0_V2_REJECTED"
        trace["errors"] = [str(v) for v in (c0_res.get("c0_violations") or [])]
        return {"trace": trace, "replay": None}

    recon = reconcile_structured_required_claims(
        detection_objective=parsed.detection_objective,
        required_detection_claims=parsed.required_detection_claims,
        contextual_notes=parsed.contextual_notes,
        alias_maps=amaps,
        gsel_bundle=gb,
        selection_conditions=spec_dict.get("selection_conditions") or [],
        condition=spec_dict.get("condition") or "",
    )
    trace["reconciled_objective_screening_status"] = recon["status"]
    trace["claim_reconciliation"] = recon
    trace["resolved_required_claims"] = [r["typed_claim"] for r in recon["resolved_alias_claims"]]
    if recon["status"] == "PENDING_REVIEW":
        trace["reconciled_overall_status"] = "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
        trace["errors"] = recon["unresolved_required_claims"]
        return {"trace": trace, "replay": None}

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
        evidence_bundle_summary={"evidence_bundle_id": f"task03-recon-{ticket['case_id']}"},
        evidence_items=ev_items,
        detection_context={
            "required_log_sources": [ls_cat],
            "platforms": [ticket.get("platform", "windows")],
            "required_fields": allowed_fields,
            "category_allowed_fields": {ls_cat: allowed_fields},
        },
    )

    canon_res = canonicalize_verified_dnf_spec(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gb, validator_context=val_ctx)
    trace["canonicalization_status"] = canon_res.get("status", "FAILED")
    trace["canonicalization"] = {k: v for k, v in canon_res.items() if k != "canonical_spec_dict"}
    final_spec_dict = canon_res.get("canonical_spec_dict")
    if not canon_res.get("equivalence_verified") or not canon_res.get("revalidated") or not final_spec_dict:
        trace["reconciled_overall_status"] = "CANONICALIZATION_FAILED"
        trace["errors"] = ["CANONICALIZATION_EQUIVALENCE_OR_REVALIDATION_FAILED"]
        return {"trace": trace, "replay": None}

    trace["canonical_predicate_count"] = len(final_spec_dict.get("selection_conditions") or [])
    trace["canonical_branch_count"] = len(_ast_to_dnf(parse_condition(final_spec_dict["condition"])))

    spec_obj = DetectionSpecification.model_validate(final_spec_dict)
    v_st, val_msgs, val_conf, _ = DetectionSpecValidator().validate_detailed(spec_obj, val_ctx)
    spec_obj.validation_status = v_st
    spec_obj.validation_messages = val_msgs
    spec_obj.validated_confidence = val_conf
    trace["validator_status"] = str(v_st.value)
    if v_st != ValidationStatus.VERIFIED:
        trace["reconciled_overall_status"] = "VALIDATOR_NOT_VERIFIED"
        trace["errors"] = list(val_msgs)
        return {"trace": trace, "replay": None}

    comp = DeterministicSigmaCompiler().compile(spec_obj, val_ctx)
    trace["compilation_status"] = str(comp.status.value)
    if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
        trace["reconciled_overall_status"] = "SIGMA_COMPILATION_FAILED"
        trace["errors"] = [e.message for e in comp.errors]
        return {"trace": trace, "replay": None}

    pysig = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
    ps_valid = len(pysig.errors) == 0
    trace["pysigma_status"] = "VALID" if ps_valid else "INVALID"
    if not ps_valid:
        trace["reconciled_overall_status"] = "PYSIGMA_INVALID"
        trace["errors"] = list(pysig.errors)
        return {"trace": trace, "replay": None}

    cell_key = f"{ctx_item['case_id']}__{ctx_item['config']}"
    COMPILED_DIR.mkdir(parents=True, exist_ok=True)
    (COMPILED_DIR / f"{cell_key}.json").write_text(json.dumps(final_spec_dict, indent=2), encoding="utf-8", newline="\n")
    (COMPILED_DIR / f"{cell_key}.yml").write_text(comp.yaml_rule, encoding="utf-8", newline="\n")

    trace["graph_provenance"] = verify_selected_graph_provenance(
        selected_predicates=sel_preds,
        compiled_selection_conditions=final_spec_dict.get("selection_conditions") or [],
        reference_records=fus["reference_guidance"],
    )
    trace["reconciled_overall_status"] = "SUCCEEDED"

    replay_res = replay_task03_rule(case_id=ctx_item["case_id"], spec_dict=final_spec_dict, include_benign_robustness=True)
    return {"trace": trace, "replay": replay_res}


def main() -> None:
    RECON_DIR.mkdir(parents=True, exist_ok=True)
    orig_doc = json.loads(ORIG_RESULTS_PATH.read_text(encoding="utf-8"))
    orig_by_key = {f"{c['case_id']}__{c['config']}": c for c in orig_doc["cells"]}
    contexts = _build_pipeline_contexts()

    csv_rows: List[Dict[str, Any]] = []
    traces_out: List[Dict[str, Any]] = []
    replay_out: Dict[str, Any] = {}

    for c in contexts:
        cell_key = f"{c['case_id']}__{c['config']}"
        orig_cell = orig_by_key[cell_key]
        resp_rec = json.loads((RESPONSES_DIR / f"{c['request_sha256']}.json").read_text(encoding="utf-8"))
        out = _reprocess_cell(c, orig_cell, resp_rec)
        tr = out["trace"]
        rep = out["replay"]
        traces_out.append(tr)
        if rep is not None:
            replay_out[cell_key] = rep

        gp = tr.get("graph_provenance") or {"graph_supported_selected_count": 0, "graph_supported_compiled_count": 0}
        sied_cm = rep["sied_v1_metrics"]["confusion_matrix"] if rep else None
        sied_m = rep["sied_v1_metrics"]["metrics"] if rep else None
        ben_cm = rep["benign_robustness_metrics"]["confusion_matrix"] if (rep and rep.get("benign_robustness_metrics")) else None

        csv_rows.append({
            "case_id": c["case_id"],
            "config": c["config"],
            "response_origin": tr["response_origin"],
            "original_live_overall_status": tr["original_live_overall_status"],
            "original_objective_screening": tr["original_objective_screening_status"],
            "original_required_claims": "; ".join(tr["original_required_claims"]),
            "resolved_required_claims": "; ".join(tr["resolved_required_claims"]),
            "reconciled_objective_screening": tr["reconciled_objective_screening_status"],
            "reconciled_overall_status": tr["reconciled_overall_status"],
            "c0_v2_accepted": tr["c0_v2_accepted"],
            "canonicalization_status": tr["canonicalization_status"],
            "validator_status": tr["validator_status"],
            "compilation_status": tr["compilation_status"],
            "pysigma_status": tr["pysigma_status"],
            "orig_pred_branch": f"{tr['orig_predicate_count']}/{tr['orig_branch_count']}",
            "canon_pred_branch": f"{tr['canonical_predicate_count']}/{tr['canonical_branch_count']}",
            "graph_supported_selected": gp["graph_supported_selected_count"],
            "graph_supported_compiled": gp["graph_supported_compiled_count"],
            "sied_tp": sied_cm["tp"] if sied_cm else "N/A",
            "sied_fp": sied_cm["fp"] if sied_cm else "N/A",
            "sied_tn": sied_cm["tn"] if sied_cm else "N/A",
            "sied_fn": sied_cm["fn"] if sied_cm else "N/A",
            "sied_precision": round(sied_m["precision"], 4) if (sied_m and sied_m.get("precision") is not None) else "N/A",
            "sied_recall": round(sied_m["recall"], 4) if (sied_m and sied_m.get("recall") is not None) else "N/A",
            "exact_repeat_recall": rep["sied_v1_metrics"]["exact_repeat_recall"] if rep else "N/A",
            "unseen_variant_recall": rep["sied_v1_metrics"]["unseen_variant_recall"] if rep else "N/A",
            "benign_fp": ben_cm["fp"] if ben_cm else "N/A",
            "benign_tn": ben_cm["tn"] if ben_cm else "N/A",
        })

    with (RECON_DIR / "TASK03_OFFLINE_REPROCESSED_RESULTS.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(csv_rows[0].keys()))
        w.writeheader()
        w.writerows(csv_rows)

    (RECON_DIR / "TASK03_OFFLINE_VERIFICATION_TRACES.json").write_text(
        json.dumps({"manifest_sha256": _sha256_file(FINAL_MANIFEST_PATH), "cells": traces_out}, indent=2, default=str),
        encoding="utf-8",
        newline="\n",
    )
    (RECON_DIR / "TASK03_OFFLINE_EVENT_REPLAY.json").write_text(json.dumps(replay_out, indent=2), encoding="utf-8", newline="\n")
    print("TASK03_RECON_OK", json.dumps(csv_rows, indent=2))


if __name__ == "__main__":
    main()
