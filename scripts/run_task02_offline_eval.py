"""Task 02 Offline Evaluation Runner: Protocol A (Equal Flat Base) & Protocol B (Equal Evidence Budget).

Zero new LLM inference. Preserves all Gate 5 and Task 01 frozen artifacts untouched.
"""

from __future__ import annotations

import csv
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle, count_unique_normalized_predicates
from backend.services.shared_retrieval_v2 import SharedDetectionRetrieverV2, fuse_v2_research
from backend.services.task02_kg_refinement import (
    attribute_task02_predicates,
    build_task02_candidates,
    enrich_st2_task02,
    retrieve_with_kg_task02,
)
from backend.tickets.st1_v2 import ingest_st1_v2

ROOT = Path(r"c:\CT502H\thesis-cti")
CASES_DIR = ROOT / "datasets/sigmagen_sied_v1/cases"
KG_DIR = ROOT / "outputs/kg_v2_runtime"
GATE2_DIR = ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case"
CAT_PATH = GATE2_DIR / "shared_detection_catalog_v2_gate2.json"
OUT_DIR = ROOT / "docs/research_refinement"

CASES = ["pub_05_splunk_schtasks", "syn_01_certutil_decode", "syn_06_dns_dga_beacon"]


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    kg_nodes_by_id: Dict[str, Dict[str, Any]] = {}
    for l in (KG_DIR / "runtime_nodes.jsonl").read_text(encoding="utf-8").splitlines():
        if l.strip():
            n = json.loads(l)
            kg_nodes_by_id[n.get("node_id") or n.get("id")] = n

    g2_rows = {f"{r['case_id']}__{r['arm']}": r for r in csv.DictReader((GATE2_DIR / "GATE2_PAIRED_RESULTS.csv").open(encoding="utf-8"))}
    retriever = SharedDetectionRetrieverV2(CAT_PATH, KG_DIR / "runtime_edges.jsonl")

    comparison_rows: List[Dict[str, Any]] = []
    attribution_doc: Dict[str, Any] = {}

    for cid in CASES:
        cdir = CASES_DIR / cid
        ticket = json.loads((cdir / "security_ticket.json").read_text(encoding="utf-8"))
        gen_evs = [json.loads(l) for l in (cdir / "generation_events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        ev_src = json.loads((cdir / "evidence_sources.json").read_text(encoding="utf-8"))
        raw_text = "\n".join(o["sigmagen_observation_record"]["canonical_text"] for o in ev_src["generation_observations"])

        s1 = ingest_st1_v2(ticket_id=cid, title=ticket["title"], description=ticket["description"], raw_text=raw_text, structured_events=gen_evs)
        s2_t02 = enrich_st2_task02(s1, canonical_entities_path=ROOT / "outputs/canonical_entities.json", kg_nodes_path=KG_DIR / "runtime_nodes.jsonl", kg_edges_path=KG_DIR / "runtime_edges.jsonl")

        q = f"{ticket['title']} {ticket['description']} " + " ".join(
            f"{o.normalized_fields.get('Image', '')} {o.normalized_fields.get('CommandLine', '')} {o.normalized_fields.get('QueryName', '')}"
            for o in s1.structured_observations
        )

        # Protocol A: M2=12 flat, M3=identical 12 flat + up to 4 compatible analytic KG records
        t_m2a = time.monotonic()
        flat_12 = retriever.retrieve_flat_m2_hybrid(q, top_k=12, require_real_dense=True)
        dt_m2a = round(time.monotonic() - t_m2a, 4)

        m3_res = retrieve_with_kg_task02(
            retriever=retriever,
            query_text=q,
            st2_t02=s2_t02,
            kg_nodes_by_id=kg_nodes_by_id,
            flat_top_k=12,
            max_kg_expand=4,
            require_real_dense=True,
        )
        assert [r["evidence_id"] for r in m3_res["flat_results"]] == [r["evidence_id"] for r in flat_12], "Protocol A flat base mismatch!"

        k_kg = len(m3_res["kg_discovered"])
        # Protocol B: M2=12+k flat, M3=12 flat + k KG
        t_m2b = time.monotonic()
        flat_12_plus_k = retriever.retrieve_flat_m2_hybrid(q, top_k=12 + k_kg, require_real_dense=True)
        dt_m2b = round(time.monotonic() - t_m2b, 4)

        fus_m2a = fuse_v2_research(st1_out=s1, flat_results=flat_12, max_reference_guidance=12)
        fus_m3 = fuse_v2_research(st1_out=s1, flat_results=m3_res["flat_results"], kg_results=m3_res["kg_discovered"], graph_paths=m3_res["graph_paths"], max_reference_guidance=12 + k_kg)
        fus_m2b = fuse_v2_research(st1_out=s1, flat_results=flat_12_plus_k, max_reference_guidance=12 + k_kg)

        # Post-fusion protocol integrity assertions
        m2a_ids = [r["evidence_id"] for r in fus_m2a["reference_guidance"]]
        m3_ids = [r["evidence_id"] for r in fus_m3["reference_guidance"]]
        m2b_ids = [r["evidence_id"] for r in fus_m2b["reference_guidance"]]
        assert m3_ids[:12] == m2a_ids, f"Post-fusion Protocol A flat base order mismatch for {cid}!"
        assert len(m3_ids) == len(m2b_ids) == 12 + k_kg, f"Post-fusion Protocol B retained count mismatch for {cid}!"
        assert len(set(m3_ids)) == len(m3_ids), f"Duplicate reference_guidance IDs after fusion for {cid}!"
        assert len(fus_m3.get("graph_paths") or []) == k_kg, f"Graph paths count mismatch after fusion for {cid}!"

        gb_m2a = build_task02_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus_m2a["observed_facts"], reference_records=fus_m2a["reference_guidance"])
        gb_m3 = build_task02_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus_m3["observed_facts"], reference_records=fus_m3["reference_guidance"])
        gb_m2b = build_task02_candidates(logsource_category=ticket["logsource_category"], detection_objective=ticket["description"], observed_records=fus_m2b["observed_facts"], reference_records=fus_m2b["reference_guidance"])

        attrs_m3 = attribute_task02_predicates(gsel_bundle=gb_m3, reference_records=fus_m3["reference_guidance"], graph_paths=m3_res["graph_paths"])
        graph_only_preds = sum(1 for a in attrs_m3 if a["attribution_class"] == "GRAPH_ONLY")
        both_preds = sum(1 for a in attrs_m3 if a["attribution_class"] == "BOTH")

        for label, arm_name, flat_cnt, kg_cnt, fus_obj, gb_obj, dt_s, g_only, b_cnt in (
            ("PROTO_A_M2_FLAT12", "M2", 12, 0, fus_m2a, gb_m2a, dt_m2a, 0, 0),
            ("PROTO_A_B_M3_FLAT12_KG", "M3", 12, k_kg, fus_m3, gb_m3, m3_res["elapsed_seconds"], graph_only_preds, both_preds),
            ("PROTO_B_M2_FLAT12_PLUS_K", "M2", 12 + k_kg, 0, fus_m2b, gb_m2b, dt_m2b, 0, 0),
        ):
            ctx_chars = len(json.dumps(fus_obj["reference_guidance"], ensure_ascii=False))
            comparison_rows.append({
                "case_id": cid,
                "protocol_arm": label,
                "arm": arm_name,
                "orig_g2_flat": g2_rows[f"{cid}__{arm_name}"]["flat_count"],
                "orig_g2_kg": g2_rows[f"{cid}__{arm_name}"]["kg_exclusive_count"],
                "orig_g2_cands": g2_rows[f"{cid}__{arm_name}"]["candidate_records"],
                "flat_count": flat_cnt,
                "kg_admitted_count": kg_cnt,
                "total_ref_count": fus_obj["counts"]["retained_reference_guidance"],
                "serialized_ref_chars": ctx_chars,
                "st2_accepted_seeds": len(s2_t02["accepted_graph_seeds"]) if arm_name == "M3" else 0,
                "st2_rejected_seeds": len(s2_t02["rejected_graph_seeds"]) if arm_name == "M3" else 0,
                "st2_unknown_assoc": len(s2_t02["unknown_associations"]) if arm_name == "M3" else 0,
                "candidate_records": len(gb_obj.behavioral_hypotheses),
                "unique_predicates": count_unique_normalized_predicates(gb_obj.behavioral_hypotheses),
                "graph_only_predicates": g_only,
                "both_flat_and_graph_predicates": b_cnt,
                "retrieval_seconds": dt_s,
                "llm_selection_outcome": "NOT_EVALUATED",
            })

        ref_origin_by_id = {r["evidence_id"]: r["retrieval_origin"] for r in fus_m3["reference_guidance"]}
        path_by_leaf = {gp[-1]["target_id"]: gp for gp in m3_res["graph_paths"] if gp}
        candidate_lineage = [
            {
                "candidate_id": h.candidate_id,
                "observed_source_ref": h.observed_source_ref,
                "observed_source_span": h.observed_source_span,
                "field": h.field,
                "operator": h.operator,
                "value": h.value,
                "reference_knowledge_id": h.reference_knowledge_id,
                "retrieval_origin": ref_origin_by_id.get(h.reference_knowledge_id, "FLAT"),
                "support_strength": h.support_strength,
                "verification_status": h.verification_status,
                "verification_requirements": h.verification_requirements,
                "graph_relationship_path": path_by_leaf.get(h.reference_knowledge_id),
            }
            for h in gb_m3.behavioral_hypotheses
        ]

        attribution_doc[cid] = {
            "st2_task02": s2_t02,
            "post_fusion_checks": {
                "protocol_a_flat_base_order_identical": m3_ids[:12] == m2a_ids,
                "protocol_b_retained_ref_count_matched": len(m3_ids) == len(m2b_ids) == 12 + k_kg,
                "canonical_source_deduplicated": len(set(m3_ids)) == len(m3_ids),
                "graph_paths_preserved_count": len(fus_m3.get("graph_paths") or []),
            },
            "m3_kg_discovered_ids": [r["evidence_id"] for r in m3_res["kg_discovered"]],
            "m3_graph_paths": m3_res["graph_paths"],
            "m3_admission_log_count": len(m3_res["admission_log"]),
            "m3_admission_log": m3_res["admission_log"],
            "m3_candidate_lineage": candidate_lineage,
            "m3_predicate_attribution": attrs_m3,
            "syn06_empty_registry_reason": "UNSUPPORTED_DGA_DNS_OPERATOR_AND_NO_IMAGE_CORROBORATION" if cid == "syn_06_dns_dga_beacon" and not gb_m3.behavioral_hypotheses else None,
        }

    with (OUT_DIR / "TASK02_OFFLINE_COMPARISON.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(comparison_rows[0].keys()))
        w.writeheader()
        w.writerows(comparison_rows)
    (OUT_DIR / "TASK02_KG_ATTRIBUTION.json").write_text(json.dumps(attribution_doc, indent=2), encoding="utf-8", newline="\n")

    case_inputs_sha256: Dict[str, Dict[str, str]] = {}
    for cid in CASES:
        cdir = CASES_DIR / cid
        case_inputs_sha256[cid] = {
            fname: _sha256(cdir / fname)
            for fname in ("security_ticket.json", "generation_events.jsonl", "evidence_sources.json")
        }

    repro = {
        "task": "TASK02_OFFLINE_EVALUATION",
        "llm_inference_executed": 0,
        "catalog_sha256": _sha256(CAT_PATH),
        "kg_nodes_sha256": _sha256(KG_DIR / "runtime_nodes.jsonl"),
        "kg_edges_sha256": _sha256(KG_DIR / "runtime_edges.jsonl"),
        "canonical_entities_sha256": _sha256(ROOT / "outputs/canonical_entities.json"),
        "case_inputs_sha256": case_inputs_sha256,
        "task02_module_sha256": _sha256(ROOT / "backend/services/task02_kg_refinement.py"),
        "runner_sha256": _sha256(Path(__file__)),
        "gate5_freeze_sha256": _sha256(ROOT / "docs/frontend/aw09_runtime_generalization/wp03/sied_v1_final_scientific_freeze/SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip"),
        "task01_frozen_artifacts_sha256": {
            fname: _sha256(OUT_DIR / fname)
            for fname in ("TASK01_CLOSURE_REPORT.md", "TASK01_OFFLINE_COMPARISON.csv", "TASK01_VERIFICATION_TRACES.json")
            if (OUT_DIR / fname).exists()
        },
    }
    (OUT_DIR / "TASK02_REPRODUCIBILITY_MANIFEST.json").write_text(json.dumps(repro, indent=2), encoding="utf-8", newline="\n")
    print("TASK02_EVAL_OK", json.dumps(comparison_rows, indent=2))


if __name__ == "__main__":
    main()
