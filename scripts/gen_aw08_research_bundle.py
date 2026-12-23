#!/usr/bin/env python3
"""
scripts/gen_aw08_research_bundle.py

Deterministic TypeScript Evidence Bundle Generator for AW-08 C03 Production Frontend.
Generates strictly typed frontend/src/data/aw08ResearchEvidence.generated.ts
from read-only AW-08 C01 audited registry/manifests and authoritative outputs/.

Modes:
  default:       Writes frontend/src/data/aw08ResearchEvidence.generated.ts
  --verify-only: Recomputes bundle in-memory and verifies byte-for-byte parity
                 with the on-disk generated TypeScript file. Zero writes.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_DATA_PATH = (
    REPO_ROOT
    / "docs"
    / "frontend"
    / "aw08_research_dashboard_design"
    / "prototype"
    / "AW_08_V03"
    / "build_data.py"
)
OUT_TS_PATH = REPO_ROOT / "frontend" / "src" / "data" / "aw08ResearchEvidence.generated.ts"


def _load_v03_extractor() -> Any:
    spec = importlib.util.spec_from_file_location("aw08_v03_build_data", BUILD_DATA_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load source extractor: {BUILD_DATA_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _compute_ret_micro_metrics(mod: Any) -> dict[str, dict[str, Any]]:
    ret = mod.read_json("outputs/retrieval_v1_1/retrieval_holdout_evaluation_metrics.json")
    ann = mod.read_json("outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json")
    gt_by_q = {
        q["query_id"]: set((q.get("manual_review") or {}).get("target_evidence_ids") or q.get("target_evidence_ids") or [])
        for q in ann.get("queries", [])
    }
    micro_out: dict[str, dict[str, Any]] = {}
    for key, ab in ret.get("ablations", {}).items():
        queries = ab.get("queries", [])
        hits10 = sum(int(q.get("hits_top_10", 0)) for q in queries)
        gt_total = sum(int(q.get("ground_truth_count", len(gt_by_q.get(q["query_id"], set())))) for q in queries)
        micro_r10 = round(hits10 / gt_total, 4) if gt_total > 0 else None
        micro_out[key] = {
            "micro_hits_top_10": hits10,
            "micro_ground_truth_total": gt_total,
            "micro_r_at_10": micro_r10,
        }
    return micro_out


def build_bundle() -> dict[str, Any]:
    mod = _load_v03_extractor()
    c01_dir = Path(mod.C01_DIR)
    reg = json.loads((c01_dir / "AW08_C01_GENERATED_SCIENTIFIC_REGISTRY.json").read_text(encoding="utf-8"))
    obs_manifest = json.loads((c01_dir / "AW08_C01_OBSERVED_ARTIFACT_MANIFEST.json").read_text(encoding="utf-8"))

    detail_records: dict[str, Any] = {}
    experiments_out: list[dict[str, Any]] = []
    all_observations: list[dict[str, Any]] = []
    verification_by_exp: list[dict[str, Any]] = []
    lifecycle_counts: Counter[str] = Counter()
    type_counts: Counter[str] = Counter()

    rq_namespaces = mod.build_research_question_namespaces()
    exp_rq_links: dict[str, list[str]] = {}
    exp_role_map: dict[str, str] = {}
    for rq in rq_namespaces.get("thesis_candidate_rqs", []):
        roles = rq.get("evidence_roles") or {}
        for role_key, role_label in (
            ("primary_experiment_ids", "PRIMARY_EVIDENCE"),
            ("supporting_experiment_ids", "SUPPORTING_EVIDENCE"),
            ("deferred_experiment_ids", "DEFERRED_EXPERIMENT"),
        ):
            for eid in roles.get(role_key, []):
                exp_rq_links.setdefault(eid, []).append(rq["rq_id"])
                exp_role_map.setdefault(eid, role_label)

    for e in reg["experiments"]:
        qid = e["qualified_id"]
        route = mod.EXPERIMENT_ROUTING[qid]
        v_counts = Counter(o["claim_verification_status"] for o in e.get("observations", []))
        lifecycle_counts[e["execution_lifecycle"]] += 1
        type_counts[e["experiment_type"]] += 1

        obs_ids = []
        for o in e.get("observations", []):
            obs_ids.append(o["observation_id"])
            all_observations.append({
                "observation_id": o["observation_id"],
                "qualified_id": qid,
                "historical_id": o["historical_id"],
                "home_tab": route["home_tab"],
                "description": o["description"],
                "formatted_display": o["formatted_display"],
                "recorded_value": o["recorded_value"],
                "recalculated_value": o["recalculated_value"],
                "recalculation": o.get("recalculation"),
                "claim_verification_status": o["claim_verification_status"],
                "claim_extraction_status": o["claim_extraction_status"],
                "metric_eligibility": o["metric_eligibility"],
                "ground_truth_availability": o["ground_truth_availability"],
                "artifact_integrity_status": o["artifact_integrity_status"],
                "interpretation_boundary": o["interpretation_boundary"],
                "validation_notes": o.get("validation_notes", ""),
                "source_artifact_path": o["source_artifact_path"],
                "source_locator": o["source_locator"],
                "source_artifact_sha256_observed": o["source_artifact_sha256_observed"],
                "numerator": o.get("numerator"),
                "denominator": o.get("denominator"),
            })

        experiments_out.append({
            "qualified_id": qid,
            "historical_id": e["historical_id"],
            "title": e["title"],
            "experiment_type": e["experiment_type"],
            "execution_lifecycle": e["execution_lifecycle"],
            "ground_truth_availability": e["ground_truth_availability"],
            "metric_eligibility": e["metric_eligibility"],
            "reproducibility_status": e["reproducibility_status"],
            "evidence_reconstruction_status": e.get("evidence_reconstruction_status"),
            "experimental_reproduction_status": e.get("experimental_reproduction_status"),
            "artifact_integrity_status": e["artifact_integrity_status"],
            "provider_attribution": e["provider_attribution"],
            "dataset_scope": e["dataset_scope"],
            "hypothesis_provenance": e["hypothesis_provenance"],
            "interpretation_boundaries": e["interpretation_boundaries"],
            "artifact_paths": e["artifact_paths"],
            "claim_verification_summary": e["claim_verification_summary"],
            "verification_counts": dict(v_counts),
            "observation_count": len(obs_ids),
            "observation_ids": obs_ids,
            "home_tab": route["home_tab"],
            "group": route["group"],
            "thesis_rq_links": exp_rq_links.get(qid, []),
            "evidence_role": exp_role_map.get(qid),
        })

        verification_by_exp.append({
            "qualified_id": qid,
            "home_tab": route["home_tab"],
            "total": len(obs_ids),
            "recalc_confirmed": v_counts.get("RECALCULATION_CONFIRMED", 0),
            "derived_counts": v_counts.get("DERIVED_FROM_SOURCE_COUNTS", 0),
            "recorded_only": v_counts.get("RECORDED_ONLY", 0),
            "not_recorded": v_counts.get("NOT_RECORDED", 0),
            "discrepant": v_counts.get("RECALCULATION_DISCREPANT", 0),
        })

    computed_verif_counts = dict(Counter(o["claim_verification_status"] for o in all_observations))
    computed_artifact_counts = dict(Counter(a["verification_status"] for a in obs_manifest["artifacts"]))

    obs_lookup = {o["observation_id"]: o for o in all_observations}
    unresolved_group_map = {
        "CTI-ANNOTATOR-COUNT": ("Annotation & Human Adjudication", "CTI Extraction Annotator Count & Inter-Annotator Agreement"),
        "ER-ANALYST-COUNT": ("Annotation & Human Adjudication", "Entity Resolution Manual Adjudication Analyst Count"),
        "RET-EMBEDDING-MODEL": ("Retrieval & KG Provenance", "Retrieval Dense Embedding Model Identifier in Report"),
        "KG4A-GRAPH-VERSION-IN-REPORT": ("Retrieval & KG Provenance", "KG-4A Runtime Graph Version Identifier in Report"),
        "GRD-INJECTION-PROCEDURE": ("LLM Grounding & Provider Metadata", "Controlled Grounding Injection Procedure Spec"),
        "STAB-REQUESTED-VS-RUNTIME-MODEL": ("LLM Grounding & Provider Metadata", "External Pilot Requested vs Established Runtime Model"),
        "STAB-CLOUD-PROVIDER-LOGSOURCE-MENTIONS": ("LLM Grounding & Provider Metadata", "Cloud Provider Log Source Mentions in Stability Trials"),
        "SMOKE-TOKEN-BUDGET": ("Ablation & Cohort Scope", "Smoke Harness Explicit Token Budget"),
        "SMOKE-PROMPT-FINGERPRINTS": ("Ablation & Cohort Scope", "Smoke Harness Serialized Prompt Fingerprints"),
        "SMOKE-RULE-OUTPUT-COMPARISON": ("Ablation & Cohort Scope", "Smoke Harness Compiled Rule Output Comparison"),
        "APP44B-CLAIMED-RUNS": ("Ablation & Cohort Scope", "APP-4.4B Paired Run Count vs Snapshot DB Discrepancy (20 vs 71)"),
        "APP44B-CONTROLLED-MODEL-ID-IN-REPORT": ("LLM Grounding & Provider Metadata", "APP-4.4B Controlled Model Identifier Mention in Readiness Report"),
        "PROSP-UNSEEN-OR-HELDOUT-CLAIM": ("Deferred Protocol & Scope", "Prospective Preflight Unseen/Holdout Evidence Claim"),
    }
    unresolved_details = []
    for oid in reg["extraction_summary"].get("unresolved_observation_ids", []):
        o = obs_lookup.get(oid, {})
        grp, htitle = unresolved_group_map.get(oid, ("Other Unresolved", oid))
        unresolved_details.append({
            "observation_id": oid,
            "human_title": htitle,
            "group": grp,
            "qualified_id": o.get("qualified_id", "UNKNOWN"),
            "home_tab": o.get("home_tab", "tab06"),
            "verification_status": o.get("claim_verification_status", "NOT_RECORDED"),
            "description": o.get("description", ""),
        })

    cti_detail = mod.build_cti_detail(detail_records)
    er_detail = mod.build_er_detail(detail_records)
    kg_detail = mod.build_kg_detail(detail_records)
    ret_ablation_detail = mod.build_ret_ablation_detail(reg["cohort_reconciliation_app44b"])
    llm_detail = mod.build_llm_detail(detail_records)
    rule_engineering_detail = mod.build_rule_engineering_detail(reg, detail_records)

    # Enrich EXP-RET-01 with micro recall and explicit reconciliation context (C03 A2 preservation)
    micro_map = _compute_ret_micro_metrics(mod)
    for row in ret_ablation_detail.get("ret_ablations", []):
        m = micro_map.get(row["key"], {})
        row["micro_hits_top_10"] = m.get("micro_hits_top_10", 0)
        row["micro_ground_truth_total"] = m.get("micro_ground_truth_total", 35)
        row["micro_r_at_10"] = m.get("micro_r_at_10")

    ret_ablation_detail["holdout_source_sha256"] = mod.sha256_file("outputs/retrieval_v1_1/retrieval_holdout_evaluation_metrics.json")
    ret_ablation_detail["previously_reviewed_discrepancies"] = [
        {"metric": "BM25 MRR", "reviewed_value": 0.7250, "repo_macro_value": 0.7422, "repo_micro_value": None, "status": "PARTIAL"},
        {"metric": "BM25 nDCG@10", "reviewed_value": 0.6510, "repo_macro_value": 0.7197, "repo_micro_value": None, "status": "PARTIAL"},
        {"metric": "BM25 Recall@10", "reviewed_value": 0.6200, "repo_macro_value": 0.7500, "repo_micro_value": 0.5714, "status": "PARTIAL"},
        {"metric": "Dense Recall@10", "reviewed_value": 0.5400, "repo_macro_value": 0.6167, "repo_micro_value": 0.5429, "status": "PARTIAL"},
    ]

    # Attach canonical AW-07 EvaluationData input & summed confusion counts for RuleEngineeringTab reuse of evaluateGroundTruthGate
    r5_cases = rule_engineering_detail["rule5"]["cases"]
    r5_micro = rule_engineering_detail["rule5"]["micro"]
    sum_tp = sum(int(c["tp"]) for c in r5_cases)
    sum_fp = sum(int(c["fp"]) for c in r5_cases)
    sum_tn = sum(int(c["tn"]) for c in r5_cases)
    sum_fn = sum(int(c["fn"]) for c in r5_cases)
    micro_f1 = round((2 * sum_tp) / (2 * sum_tp + sum_fp + sum_fn), 6) if (2 * sum_tp + sum_fp + sum_fn) > 0 else 0.0
    r5_micro["tp"] = sum_tp
    r5_micro["fp"] = sum_fp
    r5_micro["tn"] = sum_tn
    r5_micro["fn"] = sum_fn
    r5_micro["f1"] = micro_f1
    rule_engineering_detail["rule5"]["canonical_gate_input"] = {
        "id": "EXP-RULE-5-POOLED",
        "evaluation_status": "PARTIALLY_EVALUATED",
        "ground_truth_status": "AVAILABLE",
        "benchmark_type": "CONTROLLED_RULE5_15_EVENT",
        "leakage_status": "UNRESOLVED",
        "dataset_name": "outputs/rule_evaluation/benchmark/labeled_events.jsonl (15 events; Cases 01-03)",
        "tp": sum_tp,
        "fp": sum_fp,
        "tn": sum_tn,
        "fn": sum_fn,
        "precision": r5_micro["precision"],
        "recall": r5_micro["recall"],
        "f1_score": micro_f1,
        "false_positive_rate": r5_micro["fpr"],
    }

    reg_sha = hashlib.sha256((c01_dir / "AW08_C01_GENERATED_SCIENTIFIC_REGISTRY.json").read_bytes()).hexdigest()
    man_sha = hashlib.sha256((c01_dir / "AW08_C01_OBSERVED_ARTIFACT_MANIFEST.json").read_bytes()).hexdigest()

    return {
        "meta": {
            "system_name": "SigmaGen — Grounded CTI Detection Engineering Demonstrator",
            "thesis_title": "Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện",
            "milestone": "AW-08 C03 Production Research Dashboard (TR-03A Manuscript RQ Alignment Applied; Scientific Bounds Preserved)",
            "generated_at": reg["generated_at"],
            "registry_generated_at": reg["generated_at"],
            "registry_sha256": reg_sha,
            "observed_manifest_sha256": man_sha,
            "total_experiments": len(experiments_out),
            "total_observations": len(all_observations),
            "database_invariant": reg["database_invariant"],
            "ground_truth_gate_parity": reg["ground_truth_gate_parity"],
            "extraction_summary": {
                **reg["extraction_summary"],
                "computed_verification_counts": computed_verif_counts,
            },
            "artifact_manifest_summary": {
                **reg["artifact_manifest_summary"],
                "computed_status_counts": computed_artifact_counts,
            },
        },
        "overview_reconciliation": {
            "total_registry_entries": len(experiments_out),
            "historical_complete": lifecycle_counts.get("HISTORICAL_RECORDED", 0),
            "partially_evaluated": lifecycle_counts.get("PARTIALLY_EVALUATED", 0),
            "incomplete_pilots": lifecycle_counts.get("INCOMPLETE_EXECUTION", 0),
            "deferred_protocols": lifecycle_counts.get("DEFERRED", 0),
            "lifecycle_counts": dict(lifecycle_counts),
            "experiment_type_counts": dict(type_counts),
        },
        "research_question_namespaces": rq_namespaces,
        "experiments": experiments_out,
        "observations": all_observations,
        "detail_records": list(detail_records.values()),
        "cti_detail": cti_detail,
        "er_detail": er_detail,
        "kg_detail": kg_detail,
        "ret_ablation_detail": ret_ablation_detail,
        "llm_detail": llm_detail,
        "rule_engineering_detail": rule_engineering_detail,
        "evidence_detail": {
            "extraction_summary": {
                **reg["extraction_summary"],
                "computed_verification_counts": computed_verif_counts,
            },
            "unresolved_details": unresolved_details,
            "verification_by_experiment": verification_by_exp,
            "artifact_manifest_summary": {
                **reg["artifact_manifest_summary"],
                "computed_status_counts": computed_artifact_counts,
            },
            "artifacts": obs_manifest["artifacts"],
            "database_invariant": reg["database_invariant"],
            "ground_truth_gate_parity": reg["ground_truth_gate_parity"],
        },
    }


def render_ts(bundle: dict[str, Any]) -> str:
    body = json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True)
    header = (
        "/**\n"
        " * AUTO-GENERATED BY scripts/gen_aw08_research_bundle.py\n"
        " * STRICTLY DETERMINISTIC — ZERO WALL-CLOCK TIMESTAMPS\n"
        " * SOURCE REGISTRY: docs/frontend/aw08_research_dashboard_design/acceptance_hardening/AW08_C01_GENERATED_SCIENTIFIC_REGISTRY.json\n"
        f" * REGISTRY SHA256: {bundle['meta']['registry_sha256']}\n"
        f" * MANIFEST SHA256: {bundle['meta']['observed_manifest_sha256']}\n"
        " *\n"
        " * DO NOT EDIT MANUALLY. REGENERATE WITH:\n"
        " *   python scripts/gen_aw08_research_bundle.py\n"
        " */\n\n"
        "import type { Aw08ResearchBundle } from '@/types/aw08Research';\n\n"
        f"export const aw08ResearchEvidence: Aw08ResearchBundle = {body};\n"
    )
    return header


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate or verify AW-08 C03 TypeScript evidence bundle.")
    parser.add_argument("--verify-only", action="store_true", help="Verify on-disk TS snapshot matches deterministic build.")
    args = parser.parse_args()

    bundle = build_bundle()
    ts_text = render_ts(bundle)

    if args.verify_only:
        if not OUT_TS_PATH.exists():
            sys.stderr.write(f"[FATAL] Missing generated snapshot: {OUT_TS_PATH}\n")
            return 1
        on_disk = OUT_TS_PATH.read_text(encoding="utf-8")
        if on_disk != ts_text:
            sys.stderr.write("[FATAL] AW-08 C03 generated TS bundle differs from source C01 artifacts.\n")
            return 1
        print(
            f"[VERIFIED] AW-08 C03 bundle matches deterministic source extraction "
            f"(exps={bundle['meta']['total_experiments']}, obs={bundle['meta']['total_observations']}, "
            f"details={len(bundle['detail_records'])}, artifacts={len(bundle['evidence_detail']['artifacts'])})."
        )
        return 0

    OUT_TS_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_TS_PATH.write_text(ts_text, encoding="utf-8")
    print(
        f"Wrote {OUT_TS_PATH} ({OUT_TS_PATH.stat().st_size:,} bytes) | "
        f"Exps={bundle['meta']['total_experiments']}, Obs={bundle['meta']['total_observations']}, "
        f"Details={len(bundle['detail_records'])}, Artifacts={len(bundle['evidence_detail']['artifacts'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
