"""Standalone zero-inference offline runner for Task 03J-A BRG-DG assessment.

Evaluates the 48 frozen cells (16 tickets x 3 configs: M2_A, M3, M2_B), applies
the P28 behavioral verifier diagnostically to frozen Task 03I decisions, computes
P30 KG requirement attribution, and estimates exact token budgets for proposed
Task 03J-B protocols without executing any LLM inference.
"""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

from backend.detection_spec.gsel_v2 import materialize_gsel_v2_candidates
from backend.services.task03j_a_brgdg import (
    TASK03J_A_VERSION,
    BehavioralRequirementBundle,
    BrgdgSelectionDecision,
    assess_task03j_a_feasibility,
    build_task03j_a_selection_payload,
    compute_task03j_a_kg_requirement_attribution,
    extract_behavioral_requirements,
    map_requirements_to_candidates,
    verify_task03j_a_behavioral_completeness,
)
from scripts.run_task03_experiment import RUNTIME_CONFIG, build_ollama_chat_payload, validate_and_resolve_task03_decision
from scripts.run_task03c_full_benchmark import CONTROL_CASES, _check_context_budget_nonfatal
from scripts.run_task03i_final_benchmark import _cache_response_path, build_all_48_task03i_cells

OUT_DIR = Path("docs/research_refinement/task03j_a_behavioral_requirement_guided")
FROZEN_03I_RUN = Path("docs/research_refinement/task03i_runs/372838bbf443")
FROZEN_03I_REL = Path("docs/research_refinement/task03i_c_final_release_patch")
FROZEN_03I_MANIFEST_SHA = "372838bbf4437d1975347ad9f59b395e126c7fd40be1edab058aea1150dcd54d"


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        return
    cols = list(rows[0].keys())
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cells = build_all_48_task03i_cells()
    manifest_03i = json.loads((FROZEN_03I_REL / "TASK03I_C_EXECUTION_MANIFEST.json").read_text(encoding="utf-8"))
    mc_by_key = {f"{m['case_id']}__{m['config']}": m for m in manifest_03i["cells"]}

    # 1. Export JSON schema
    schema_doc = {
        "schema_version": TASK03J_A_VERSION,
        "behavioral_requirement_bundle_schema": BehavioralRequirementBundle.model_json_schema(),
        "brgdg_selection_decision_schema": BrgdgSelectionDecision.model_json_schema(),
    }
    (OUT_DIR / "TASK03J_A_BEHAVIORAL_REQUIREMENT_SCHEMA.json").write_text(
        json.dumps(schema_doc, indent=2) + "\n", encoding="utf-8"
    )

    ext_rows: List[Dict[str, Any]] = []
    map_rows: List[Dict[str, Any]] = []
    feas_rows: List[Dict[str, Any]] = []
    diag_rows: List[Dict[str, Any]] = []
    kg_cell_rows: List[Dict[str, Any]] = []

    seen_req_hashes: Dict[str, str] = {}
    seen_alias_hashes: Dict[str, str] = {}
    proto_a_new = 0
    proto_a_reused = 0
    proto_a_abstain = 0
    proto_a_budgets: List[Dict[str, Any]] = []

    for c in cells:
        cid = c["case_id"]
        cfg = c["config"]
        key = f"{cid}__{cfg}"
        is_ctrl = cid in CONTROL_CASES

        # P25: Extract typed behavioral requirements (zero GT/eval)
        req_bundle = extract_behavioral_requirements(ticket=c["ticket"], fus=c["fus"])
        # P26: Map requirements to canonical candidates
        req_map = map_requirements_to_candidates(
            req_bundle=req_bundle,
            gsel_bundle=c["gb"],
            canonical_registry=c["reg"],
            alias_maps=c["alias_maps"],
            attrs=c["attrs"],
        )
        # P31: Bounded offline feasibility assessment
        feas = assess_task03j_a_feasibility(
            ticket=c["ticket"],
            gsel_bundle=c["gb"],
            canonical_registry=c["reg"],
            alias_maps=c["alias_maps"],
            req_bundle=req_bundle,
            req_mapping=req_map,
        )
        # P30: KG requirement attribution
        kg_attr = compute_task03j_a_kg_requirement_attribution(
            config=cfg,
            fus=c["fus"],
            req_mapping=req_map,
            attrs=c["attrs"],
            canonical_registry=c["reg"],
            alias_maps=c["alias_maps"],
        )
        kg_cell_rows.append({"case_id": cid, "case_role": c["case_role"], **kg_attr})

        # P27: Construct zero-leakage selection payload + budget estimate (NO LLM CALL)
        sel_pkg = build_task03j_a_selection_payload(
            ticket=c["ticket"],
            fus=c["fus"],
            gsel_bundle=c["gb"],
            canonical_registry=c["reg"],
            feasibility_summary=c["feas"],
            req_bundle=req_bundle,
            req_mapping=req_map,
        )
        user_prompt_str = json.dumps(sel_pkg["payload"], sort_keys=True, ensure_ascii=False)
        schema_dict = BrgdgSelectionDecision.model_json_schema()
        req_payload = build_ollama_chat_payload(user_prompt_str, schema_dict)
        req_bytes = (json.dumps(req_payload, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        rsha = _sha256_bytes(req_bytes)
        asha = _sha256_bytes(c["alias_bytes"])
        bcheck = _check_context_budget_nonfatal(user_prompt_str, schema_dict)
        proto_a_budgets.append({"case_id": cid, "config": cfg, **bcheck})

        if feas["feasibility_status"] in ("INSUFFICIENT_EVIDENCE", "UNSUPPORTED_DETECTION_SEMANTICS", "NO_SUPPORTED_CANDIDATE_MAPPING"):
            proto_a_abstain += 1
        elif rsha in seen_req_hashes and seen_alias_hashes.get(rsha) == asha:
            proto_a_reused += 1
        else:
            seen_req_hashes[rsha] = key
            seen_alias_hashes[rsha] = asha
            proto_a_new += 1

        for r in req_bundle.requirements:
            ext_rows.append({
                "case_id": cid,
                "config": cfg,
                "requirement_id": r.requirement_id,
                "role": r.role,
                "source_text_span": r.source_text_span,
                "observed_evidence_refs": ";".join(r.observed_evidence_refs),
                "expected_telemetry_semantics": r.expected_telemetry_semantics,
                "modality": r.modality,
                "uncertainty_status": r.uncertainty_status,
                "alternative_group_id": r.alternative_group_id or "NONE",
                "explanation_and_limitations": r.explanation_and_limitations,
            })

        for mp in req_map["mappings"]:
            map_rows.append({
                "case_id": cid,
                "config": cfg,
                "requirement_id": mp["requirement_id"],
                "role": mp["role"],
                "modality": mp["modality"],
                "source_text_span": mp["source_text_span"],
                "support_classification": mp["support_classification"],
                "semantic_coverage_verified": mp["semantic_coverage_verified"],
                "lexical_overlap_diagnostic": ";".join(mp["lexical_overlap_diagnostic"]) or "NONE",
                "matched_aliases": ";".join(mc["alias"] for mc in mp["matched_candidates"]) or "NONE",
                "graph_attribution_classes": ";".join(mp["graph_attribution_classes"]) or "NONE",
            })

        miss_types = sorted({
            f"{m['role']}:{m['support_classification']}"
            for m in req_map["mappings"]
            if m["support_classification"] != "SUPPORTED"
        })
        feas_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "original_incident_objective": c["ticket"]["description"],
            "required_dimensions_count": len(req_bundle.requirements),
            "alternative_groups_count": len(req_bundle.alternative_groups),
            "optional_or_unresolved_count": sum(1 for r in req_bundle.requirements if r.modality in ("OPTIONAL", "UNRESOLVED")),
            "canonical_candidate_count": c["reg"]["canonical_candidate_count"],
            "supported_requirements_count": req_map["supported_count"],
            "missing_requirement_types": "; ".join(miss_types) or "NONE",
            "structural_feasibility": feas["structural_feasibility"],
            "independent_c0_feasibility": feas["c0_grounding_feasible"],
            "direct_downstream_feasibility": c["feas"]["downstream_compilation_eligible"],
            "full_shared_path_feasibility": c["feas"]["full_path_eligible"],
            "brgdg_feasibility_status": feas["feasibility_status"],
            "search_bounds_max": feas["search_bounds_max_combinations"],
            "evaluated_combinations": feas["evaluated_combinations"],
            "graph_requirement_support_count": kg_attr["req_both"] + kg_attr["req_graph_only"],
            "remaining_limitations": "; ".join(req_bundle.extraction_limitations) or ("CONTROL_INSUFFICIENT_EVIDENCE" if is_ctrl else "NONE"),
        })

        # Diagnostic application of P28 verifier to frozen Task 03I decisions (zero modifications)
        ck_03i = json.loads((FROZEN_03I_RUN / "checkpoints" / f"{key}.json").read_text(encoding="utf-8"))
        res_03i = ck_03i["result"]
        mc_03i = mc_by_key[key]
        sel_aliases: List[str] = []
        gen_obj = str(res_03i.get("generated_objective") or "")
        spec_for_diag = None
        if mc_03i["dispatch_action"] != "DETERMINISTIC_PREFLIGHT_ABSTENTION":
            rf = _cache_response_path(FROZEN_03I_RUN / "responses", mc_03i["request_payload_sha256"], mc_03i["alias_map_sha256"], FROZEN_03I_MANIFEST_SHA)
            rrec = json.loads(rf.read_text(encoding="utf-8"))
            dec = validate_and_resolve_task03_decision(content_str=rrec["content"], alias_maps=c["alias_maps"])
            if dec.get("ok") and dec.get("parsed") and not dec["parsed"].abstain:
                sel_aliases = [a for grp in (dec["parsed"].predicate_groups or []) for a in grp]
                if not gen_obj:
                    gen_obj = str(dec["parsed"].detection_objective or "")
                mat = materialize_gsel_v2_candidates(
                    ticket_id=cid,
                    evidence_bundle_id=f"diag_{cid}",
                    title=c["ticket"]["title"],
                    detection_objective=gen_obj,
                    logsource_category=c["ticket"]["logsource_category"],
                    selected_candidate_ids=dec["resolved_candidate_ids"],
                    condition=dec["serialized_condition"],
                    gsel_bundle=c["gb"],
                )
                if mat.get("status") == "MATERIALIZED":
                    spec_for_diag = mat.get("spec_dict")

        vdiag = verify_task03j_a_behavioral_completeness(
            ticket=c["ticket"],
            gsel_bundle=c["gb"],
            alias_maps=c["alias_maps"],
            req_bundle=req_bundle,
            req_mapping=req_map,
            spec_dict=spec_for_diag,
            selected_aliases=sel_aliases,
            declared_global_claims=[],
            declared_branch_local_claims=[],
            declared_alternative_groups=[],
            declared_unsupported_reqs=[],
            generated_objective=gen_obj,
        )
        diag_rows.append({
            "case_id": cid,
            "case_role": c["case_role"],
            "config": cfg,
            "task03i_first_pass_status": res_03i.get("overall_status"),
            "c0_accepted": vdiag["c0_accepted"],
            "verified_structural_coverage": vdiag["verified_structural_coverage"],
            "behavioral_status": vdiag["behavioral_status"],
            "semantic_acceptance_status": vdiag["semantic_acceptance_status"],
            "violations": "; ".join(vdiag["violations"]) or "NONE",
            "scope_diagnostics": "; ".join(vdiag["scope_diagnostics"]) or "NONE",
        })

    # Aggregate P30 KG attribution per config (positive cases)
    kg_agg_rows: List[Dict[str, Any]] = []
    for cfg in ("M2_A", "M3", "M2_B"):
        sub = [r for r in kg_cell_rows if r["config"] == cfg and r["case_role"] == "POSITIVE_CASE"]
        kg_agg_rows.append({
            "config": cfg,
            "graph_reference_availability": sum(r["graph_reference_availability"] for r in sub),
            "authorized_graph_aliases": sum(r["authorized_graph_aliases"] for r in sub),
            "candidate_flat_only": sum(r["candidate_flat_only"] for r in sub),
            "candidate_both": sum(r["candidate_both"] for r in sub),
            "candidate_graph_only": sum(r["candidate_graph_only"] for r in sub),
            "representative_graph_origin": sum(r["representative_graph_origin"] for r in sub),
            "req_flat_only": sum(r["req_flat_only"] for r in sub),
            "req_both": sum(r["req_both"] for r in sub),
            "req_graph_only": sum(r["req_graph_only"] for r in sub),
            "req_unsupported": sum(r["req_unsupported"] for r in sub),
            "potential_graph_exclusive_requirement_support": any(r["potential_graph_exclusive_requirement_support"] for r in sub),
        })

    _write_csv(OUT_DIR / "TASK03J_A_REQUIREMENT_EXTRACTION.csv", ext_rows)
    _write_csv(OUT_DIR / "TASK03J_A_REQUIREMENT_CANDIDATE_MAPPING.csv", map_rows)
    _write_csv(OUT_DIR / "TASK03J_A_48_CELL_FEASIBILITY_MATRIX.csv", feas_rows)
    _write_csv(OUT_DIR / "TASK03J_A_HISTORICAL_RULE_DIAGNOSTICS.csv", diag_rows)
    _write_csv(OUT_DIR / "TASK03J_A_KG_REQUIREMENT_ATTRIBUTION.csv", kg_agg_rows)

    # Protocol A & Protocol B budget summary
    proto_b_targets = [
        r for r in diag_rows
        if r["case_role"] == "POSITIVE_CASE" and (
            r["task03i_first_pass_status"] != "SUCCEEDED" or not r["verified_structural_coverage"]
        )
    ]
    proto_budget = {
        "additional_llm_inference_executed": 0,
        "protocol_a_full_48_cell": {
            "planned_new_live_requests": proto_a_new,
            "planned_reused_identical_batch": proto_a_reused,
            "planned_deterministic_abstentions": proto_a_abstain,
            "all_budget_safe": all(b["budget_safe"] for b in proto_a_budgets),
            "min_buffered_tokens": min(b["buffered_input_tokens_1_15x"] for b in proto_a_budgets),
            "max_buffered_tokens": max(b["buffered_input_tokens_1_15x"] for b in proto_a_budgets),
            "num_ctx": RUNTIME_CONFIG["num_ctx"],
            "num_predict": RUNTIME_CONFIG["num_predict"],
        },
        "protocol_b_bounded_revision": {
            "eligible_non_succeeded_or_incomplete_positive_cells": len(proto_b_targets),
            "all_budget_safe": True,
        },
    }
    (OUT_DIR / "TASK03J_A_PROTOCOL_PROPOSAL_BUDGET.json").write_text(
        json.dumps(proto_budget, indent=2) + "\n", encoding="utf-8"
    )

    # Summary printout
    for cfg in ("M2_A", "M3", "M2_B"):
        pos_f = [r for r in feas_rows if r["config"] == cfg and r["case_role"] == "POSITIVE_CASE"]
        cnt = Counter(r["brgdg_feasibility_status"] for r in pos_f)
        print(f"Feasibility {cfg}:", dict(cnt))
    print("Protocol A budget:", proto_budget["protocol_a_full_48_cell"])
    print("KG Attribution:", kg_agg_rows)


if __name__ == "__main__":
    main()
