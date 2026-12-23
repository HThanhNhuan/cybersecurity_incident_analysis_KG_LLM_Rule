"""Task 01 Offline Before/After Evaluation on Frozen V3/Gate 4 Decisions (Zero LLM Inference)."""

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
from backend.detection_spec.gsel_v2 import ALLOWED_LOGSOURCE_FIELDS, build_gsel_v2_behavioral_bundle
from backend.detection_spec.task01_semantic_refinement import (
    audit_narrative_claims,
    audit_objective_predicate_consistency,
    build_verification_scope_report,
    canonicalize_verified_dnf_spec,
)
from backend.rule_evaluation.app44d_metrics_adapter import aggregate_replay_traces
from backend.rule_execution.app44d_pipeline import replay_events
from backend.rule_execution.execution_models import (
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2, fuse_v2_research
from backend.tickets.enrichment.st2_v2 import enrich_st2_v2
from backend.tickets.st1_v2 import ingest_st1_v2

ROOT = Path(r"c:\CT502H\thesis-cti")
CASES_DIR = ROOT / "datasets/sigmagen_sied_v1/cases"
BAL_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_balanced_eval"
KG_DIR = ROOT / "outputs/kg_v2_runtime"
GATE2_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case"
CAT_PATH = GATE2_DIR / "shared_detection_catalog_v2_gate2.json"
G3_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live_v3"
G4_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate4_three_case_live"
G3_LIVE = G3_DIR / "live_run/GATE3_V3_LIVE_RESULTS.json"
G4_LIVE = G4_DIR / "live_run/GATE4_CONSOLIDATED_RESULTS.json"
OUT_DIR = ROOT / "docs/research_refinement"
RULES_DIR = OUT_DIR / "compiled_rules"


class _EvalEvent:
    def __init__(self, event_id: str, label: str, case_id: str, fields: Dict[str, Any]):
        self.benchmark_event_id = event_id
        self.ground_truth_label = label
        self.target_case_ids = [case_id]
        self.normalized_fields = fields


def _logsource_getter(ev: _EvalEvent) -> Dict[str, Any]:
    return {"category": ev.normalized_fields.get("logsource_category", "unknown"), "product": ev.normalized_fields.get("platform", "windows")}


def _build_ctx(cid: str, ticket: Dict[str, Any], fus: Dict[str, Any], eb_id: str) -> DetectionGenerationContext:
    ls_cat = ticket["logsource_category"]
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
                context=f"logsource={obs.get('logsource_category')} fields={list(nf.keys())}",
                candidate_origin="OBSERVED",
            )
        )
    for ref in fus["reference_guidance"]:
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=ref["evidence_id"],
                evidence_role="reference_knowledge",
                evidence_type=ref["record_kind"],
                source=ref.get("source") or "shared_catalog_v2",
                normalized_value=str(ref.get("canonical_text") or "")[:480],
                raw_value=str(ref.get("canonical_text") or "")[:480],
                context=f"origin={ref.get('retrieval_origin')}",
                candidate_origin="GRAPH_DISCOVERED" if ref.get("retrieval_origin") == "GRAPH_DISCOVERED" else "FLAT",
            )
        )
    return DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id=cid, title=ticket["title"], description=ticket["description"], source="alert_replay"),
        evidence_bundle_summary={"evidence_bundle_id": eb_id},
        evidence_items=ev_items,
        detection_context={
            "required_log_sources": [ls_cat],
            "platforms": [ticket.get("platform", "windows")],
            "required_fields": allowed_fields,
            "category_allowed_fields": {ls_cat: allowed_fields},
        },
    )


def _compare_event_level_replay(before_traces: List[Dict[str, Any]], after_traces: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compare replay outcomes by event_id, ground_truth_label, match status, and execution reason."""
    b_map = {t["event_id"]: (t.get("ground_truth_label"), t.get("status"), t.get("reason")) for t in (before_traces or [])}
    a_map = {t["event_id"]: (t.get("ground_truth_label"), t.get("status"), t.get("reason")) for t in (after_traces or [])}
    diffs = []
    for eid in sorted(set(b_map.keys()) | set(a_map.keys())):
        if b_map.get(eid) != a_map.get(eid):
            diffs.append({"event_id": eid, "before": b_map.get(eid), "after": a_map.get(eid)})
    return {"equivalent": len(diffs) == 0 and bool(b_map), "event_count": len(a_map), "diffs": diffs}


def _verify_explicit_provenance_preservation(orig_spec: Dict[str, Any], canon_res: Dict[str, Any]) -> Dict[str, Any]:
    """Explicitly compare original and canonical evidence lineage and branch witnesses."""
    cspec = canon_res.get("canonical_spec_dict")
    if not cspec:
        return {"preserved": False, "reason": "NO_CANONICAL_SPEC"}
    orig_eids = {eid for s in orig_spec.get("selection_conditions", []) for eid in s.get("evidence_ids", [])}
    canon_eids = set(cspec.get("evidence_ids") or [])
    missing_eids = sorted(orig_eids - canon_eids)

    orig_sids = {s["selection_id"] for s in orig_spec.get("selection_conditions", [])}
    mapped_sids = {sid for p in (canon_res.get("predicate_provenance_map") or {}).values() for sid in p.get("original_selection_ids", [])}
    missing_sids = sorted(orig_sids - mapped_sids)

    orig_branches = len((canon_res.get("c0_original") or {}).get("branch_traces") or [])
    witnesses = [w for bp in (canon_res.get("branch_provenance_map") or []) for w in bp.get("original_branch_witnesses", [])]
    preserved = (not missing_eids) and (not missing_sids) and (len(witnesses) == orig_branches)
    return {
        "preserved": preserved,
        "missing_evidence_ids": missing_eids,
        "missing_selection_ids": missing_sids,
        "original_branch_count": orig_branches,
        "witness_count": len(witnesses),
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    g3_data = json.loads(G3_LIVE.read_text(encoding="utf-8"))
    g4_data = json.loads(G4_LIVE.read_text(encoding="utf-8"))["new_live_results"]
    g2_lineage = json.loads((GATE2_DIR / "GATE2_FULL_LINEAGE.json").read_text(encoding="utf-8"))
    approved_gt = json.loads((BAL_DIR / "SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json").read_text(encoding="utf-8"))
    gt_by_case = {c["case_id"]: {e["event_uid"]: e["final_label"] for e in c["events"]} for c in approved_gt["cases"]}

    retriever = SharedDetectionRetrieverV2(CAT_PATH, KG_DIR / "runtime_edges.jsonl")
    rows: List[Dict[str, Any]] = []
    traces: Dict[str, Any] = {}

    for cid in ("pub_05_splunk_schtasks", "syn_01_certutil_decode", "syn_06_dns_dga_beacon"):
        cdir = CASES_DIR / cid
        ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
        gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
        raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])

        s1 = ingest_st1_v2(ticket_id=cid, title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
        s2_m3 = enrich_st2_v2(s1, canonical_entities_path=ROOT / "outputs/canonical_entities.json", kg_nodes_path=KG_DIR / "runtime_nodes.jsonl", kg_edges_path=KG_DIR / "runtime_edges.jsonl")
        q = f"{ticket['title']} {ticket['description']} " + " ".join(
            f"{o.normalized_fields.get('Image', '')} {o.normalized_fields.get('CommandLine', '')} {o.normalized_fields.get('QueryName', '')}"
            for o in s1.structured_observations
        )
        flat_m2 = retriever.retrieve_flat_m2_hybrid(q, top_k=12, require_real_dense=True)
        flat_m3, kg_m3, paths_m3 = retriever.retrieve_with_kg_m3(q, s2_m3, top_k=8, max_kg_expand=4, use_hybrid_rrf=True, require_real_dense=True)

        eval_lines = [json.loads(l) for l in (cdir / "evaluation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        eval_evs = [_EvalEvent(e["event_uid"], gt_by_case[cid][e["event_uid"]], cid, e) for e in eval_lines]

        for arm, fus in (
            ("M2", fuse_v2_research(st1_out=s1, flat_results=flat_m2, max_reference_guidance=12)),
            ("M3", fuse_v2_research(st1_out=s1, flat_results=flat_m3, kg_results=kg_m3, graph_paths=paths_m3, max_reference_guidance=12)),
        ):
            orig = g3_data[arm] if cid == "pub_05_splunk_schtasks" else g4_data[f"{cid}__{arm}"]
            dec = orig["llm_decision"]

            # Verify reconstructed context against frozen Gate 2 retrieval IDs
            frozen_ret_ids = [r["evidence_id"] for r in g2_lineage[cid]["arms"][arm]["retrieval"]]
            reconstructed_ret_ids = [r["evidence_id"] for r in fus["reference_guidance"]]
            context_parity = (frozen_ret_ids == reconstructed_ret_ids)
            context_diff = {"frozen_only": sorted(set(frozen_ret_ids) - set(reconstructed_ret_ids)), "reconstructed_only": sorted(set(reconstructed_ret_ids) - set(frozen_ret_ids))}

            narr_audit = audit_narrative_claims(llm_decision=dec, observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
            gb = build_gsel_v2_behavioral_bundle(
                logsource_category=ticket["logsource_category"],
                detection_objective=ticket["description"],
                observed_records=fus["observed_facts"],
                reference_records=fus["reference_guidance"],
            )

            # Initialize refined execution status independently (never inherit SUCCEEDED)
            if orig["status"] == "EMPTY_REGISTRY_ABSTENTION":
                after_status = "EMPTY_REGISTRY_ABSTENTION"
                obj_audit = {"status": "NOT_RUN", "objective_logic_consistent": "N/A", "unsupported_required_claims": []}
                canon_res = {"status": "NOT_RUN"}
                prov_check = {"preserved": "N/A"}
                replay_cmp = {"equivalent": "N/A", "diffs": []}
                after_traces = None
                after_cm = None
                yaml_path = None
                orig_preds = canon_preds = orig_branches = canon_branches = 0
            else:
                after_status = "NOT_EVALUATED"
                spec_dict = orig["materialization"]["spec_dict"]
                orig_preds = len(spec_dict["selection_conditions"])
                obj_audit = audit_objective_predicate_consistency(
                    detection_objective=spec_dict["detection_objective"],
                    selection_conditions=spec_dict["selection_conditions"],
                    condition=spec_dict["condition"],
                )
                obj_audit["verification_method"] = "TYPED_INDICATOR_COVERAGE_SCREENING"
                ctx = _build_ctx(cid, ticket, fus, spec_dict["evidence_bundle_id"])
                canon_res = canonicalize_verified_dnf_spec(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gb, validator_context=ctx)
                orig_branches = canon_res.get("original_branch_count", 0)
                canon_preds = canon_res.get("canonical_predicate_count", 0)
                canon_branches = canon_res.get("canonical_branch_count", 0)
                prov_check = _verify_explicit_provenance_preservation(spec_dict, canon_res) if canon_res.get("canonical_spec_dict") else {"preserved": False}
                after_traces = None
                after_cm = None
                replay_cmp = {"equivalent": "N/A", "diffs": []}
                yaml_path = None

                if obj_audit["blocks_compilation"]:
                    after_status = "BLOCKED_OBJECTIVE_OVERCLAIM_PENDING_REVIEW"
                elif not canon_res.get("revalidated") or not canon_res.get("canonical_spec_dict"):
                    after_status = f"CANONICALIZATION_OR_VALIDATION_FAILED:{canon_res.get('status')}"
                elif not prov_check["preserved"]:
                    after_status = "PROVENANCE_PRESERVATION_FAILED"
                else:
                    cspec = canon_res["canonical_spec_dict"]
                    spec_obj = DetectionSpecification.model_validate(cspec)
                    spec_obj.validation_status = ValidationStatus.VERIFIED
                    comp = DeterministicSigmaCompiler().compile(spec_obj, ctx)
                    if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
                        after_status = f"SIGMA_COMPILATION_FAILED:{comp.status.value}"
                    else:
                        ps = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
                        if len(ps.errors) > 0:
                            after_status = "PYSIGMA_FAILED"
                        else:
                            yp = RULES_DIR / f"TASK01_{cid}_{arm}_CANONICAL.yml"
                            yp.write_text(comp.yaml_rule, encoding="utf-8", newline="\n")
                            yaml_path = str(yp.relative_to(ROOT)).replace("\\", "/")
                            preds = [ExecutablePredicate(selection_id=s["selection_id"], field=s["field"], operator=PredicateOperator(s["operator"]), expected_value=s["value"], evidence_ids=list(s["evidence_ids"])) for s in cspec["selection_conditions"]]
                            er = ExecutableRule(rule_id=f"t01-{cid}-{arm}", case_id=cid, title=spec_obj.title, logsource=cspec["log_source"], predicates=preds, condition=ExecutableCondition(condition_raw=cspec["condition"], ast_node=parse_condition(cspec["condition"]), required_selection_ids=[p.selection_id for p in preds]))
                            after_traces = replay_events(er, eval_evs, _logsource_getter)
                            after_cm = aggregate_replay_traces(after_traces)["confusion_matrix"]
                            replay_cmp = _compare_event_level_replay((orig.get("diagnostic_replay") or {}).get("traces") or [], after_traces)
                            after_status = "SUCCEEDED_CANONICALIZED"

            scope = build_verification_scope_report(c0_res=orig.get("c0_v2"), obj_audit=obj_audit if orig["status"] != "EMPTY_REGISTRY_ABSTENTION" else None, narr_audit=narr_audit, canon_res=canon_res if orig["status"] != "EMPTY_REGISTRY_ABSTENTION" else None)

            rows.append({
                "case_id": cid,
                "arm": arm,
                "before_status": orig["status"],
                "after_status": after_status,
                "context_parity_verified": context_parity,
                "objective_logic_mismatch": "N/A" if obj_audit["status"] == "NOT_RUN" else (not obj_audit["objective_logic_consistent"]),
                "unsupported_required_claims": "|".join(obj_audit.get("unsupported_required_claims", [])),
                "unverified_narrative_items": narr_audit["unverified_count"],
                "contradicted_narrative_items": narr_audit["contradicted_count"],
                "orig_predicates": orig_preds,
                "canon_predicates": canon_preds,
                "orig_branches": orig_branches,
                "canon_branches": canon_branches,
                "provenance_preserved": prov_check["preserved"],
                "event_level_replay_equivalent": replay_cmp["equivalent"],
                "compiled_yaml": yaml_path or "NOT_COMPILED",
            })
            traces[f"{cid}__{arm}"] = {
                "before_status": orig["status"],
                "after_status": after_status,
                "context_parity_verified": context_parity,
                "context_diff": context_diff,
                "objective_audit": obj_audit,
                "narrative_audit": narr_audit,
                "canonicalization": canon_res,
                "explicit_provenance_check": prov_check,
                "before_replay_traces": (orig.get("diagnostic_replay") or {}).get("traces"),
                "after_replay_traces": after_traces,
                "after_replay_cm": after_cm,
                "event_level_replay_comparison": replay_cmp,
                "compiled_yaml": yaml_path,
                "verification_scope": scope,
            }

    with (OUT_DIR / "TASK01_OFFLINE_COMPARISON.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    (OUT_DIR / "TASK01_VERIFICATION_TRACES.json").write_text(json.dumps(traces, indent=2), encoding="utf-8", newline="\n")
    print("TASK01_CLOSURE_EVAL_OK", json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
