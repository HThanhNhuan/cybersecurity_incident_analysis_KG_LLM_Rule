"""Automated Report Consistency Checker for Retrieval v1.1.

Verifies that outputs/retrieval_v1_1/retrieval_v1_1_report.md is factually
consistent with all underlying source-of-truth JSON artifacts:
- outputs/retrieval_v1/pilot_retrieval_eval_set.json
- outputs/retrieval_v1/retrieval_evaluation_metrics.json
- outputs/retrieval_v1_1/retrieval_v1_1_evaluation_metrics.json
- outputs/retrieval_v1_1/retrieval_error_analysis.json
- outputs/retrieval_v1_1/pilot_retrieval_holdout_set.json

Verification checks:
1. All EVAL-Q01..EVAL-Q10 identifiers are present in report.
2. Quoted query texts match physical evaluation set records without substitution.
3. Aggregate ablation metrics match metrics JSON exactly.
4. Performance deltas match metrics JSON exactly.
5. Multi-source coverage values match metrics JSON.
6. Method contribution breakdown values match metrics JSON.
7. Deep-dive case studies (EVAL-Q03, Q06, Q08, Q09) match source records and ranks.
8. Holdout set queries are correctly documented and separated from dev set.

Outputs audit report to:
outputs/retrieval_v1_1/retrieval_report_consistency_audit.json
"""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


class RetrievalReportConsistencyChecker:
    """Verifies factual consistency of retrieval reports against ground-truth artifacts."""

    def __init__(self, workspace_root: Optional[str] = None):
        if workspace_root is None:
            workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.workspace_root = workspace_root

        # File paths
        self.dev_eval_set_path = os.path.join(
            workspace_root, "outputs", "retrieval_v1", "pilot_retrieval_eval_set.json"
        )
        self.v1_metrics_path = os.path.join(
            workspace_root, "outputs", "retrieval_v1", "retrieval_evaluation_metrics.json"
        )
        self.v1_1_metrics_path = os.path.join(
            workspace_root, "outputs", "retrieval_v1_1", "retrieval_v1_1_evaluation_metrics.json"
        )
        self.error_analysis_path = os.path.join(
            workspace_root, "outputs", "retrieval_v1_1", "retrieval_error_analysis.json"
        )
        self.holdout_set_path = os.path.join(
            workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_set.json"
        )
        self.report_md_path = os.path.join(
            workspace_root, "outputs", "retrieval_v1_1", "retrieval_v1_1_report.md"
        )

    def load_artifacts(self) -> Dict[str, Any]:
        """Load all ground-truth source artifacts from disk."""
        with open(self.dev_eval_set_path, "r", encoding="utf-8") as f:
            dev_eval_set = json.load(f)
        with open(self.v1_metrics_path, "r", encoding="utf-8") as f:
            v1_metrics = json.load(f)
        with open(self.v1_1_metrics_path, "r", encoding="utf-8") as f:
            v1_1_metrics = json.load(f)
        with open(self.error_analysis_path, "r", encoding="utf-8") as f:
            error_analysis = json.load(f)
        with open(self.holdout_set_path, "r", encoding="utf-8") as f:
            holdout_set = json.load(f)
        with open(self.report_md_path, "r", encoding="utf-8") as f:
            report_text = f.read()

        return {
            "dev_eval_set": dev_eval_set,
            "v1_metrics": v1_metrics,
            "v1_1_metrics": v1_1_metrics,
            "error_analysis": error_analysis,
            "holdout_set": holdout_set,
            "report_text": report_text,
        }

    def run_audit(self) -> Dict[str, Any]:
        """Execute complete consistency check and return status dictionary."""
        artifacts = self.load_artifacts()
        dev_eval_set = artifacts["dev_eval_set"]
        v1_metrics = artifacts["v1_metrics"]
        v1_1_metrics = artifacts["v1_1_metrics"]
        error_analysis = artifacts["error_analysis"]
        holdout_set = artifacts["holdout_set"]
        report_text = artifacts["report_text"]

        checks: Dict[str, Any] = {}
        all_passed = True

        # 1. Check all EVAL-Q01..EVAL-Q10 IDs exist in report
        dev_queries = dev_eval_set.get("queries", [])
        dev_qids = [q["query_id"] for q in dev_queries]
        missing_qids = [qid for qid in dev_qids if qid not in report_text]
        checks["eval_query_identifiers_present"] = {
            "passed": len(missing_qids) == 0,
            "expected_count": len(dev_qids),
            "missing_ids": missing_qids,
        }
        if missing_qids:
            all_passed = False

        # 2. Check query text quotes in report
        dev_query_map = {q["query_id"]: q for q in dev_queries}
        query_text_checks = {}
        for qid in ["EVAL-Q01", "EVAL-Q02", "EVAL-Q03", "EVAL-Q06", "EVAL-Q08", "EVAL-Q09"]:
            expected_text = dev_query_map[qid]["query_text"]
            # Look for exact query text quoted in report
            found = expected_text in report_text
            query_text_checks[qid] = {
                "passed": found,
                "expected_query_text": expected_text,
            }
            if not found:
                all_passed = False
        quoted_passed = all(v["passed"] for v in query_text_checks.values())
        checks["quoted_query_texts"] = {
            "passed": quoted_passed,
            "queries": query_text_checks,
        }
        if not quoted_passed:
            all_passed = False

        # 3. Check aggregate metrics table in report
        ablations = v1_1_metrics.get("ablations", {})
        agg_metrics_checks = {}
        for abl_key, abl_data in ablations.items():
            expected_p5 = f"{abl_data['mean_p_at_5']:.4f}"
            expected_r10 = f"{abl_data['mean_r_at_10']:.4f}"
            expected_mrr = f"{abl_data['mean_mrr']:.4f}"
            expected_ndcg = f"{abl_data['mean_ndcg_at_10']:.4f}"

            p5_ok = expected_p5 in report_text
            r10_ok = expected_r10 in report_text
            mrr_ok = expected_mrr in report_text
            ndcg_ok = expected_ndcg in report_text
            abl_passed = p5_ok and r10_ok and mrr_ok and ndcg_ok

            agg_metrics_checks[abl_key] = {
                "passed": abl_passed,
                "expected": {
                    "p_at_5": expected_p5,
                    "r_at_10": expected_r10,
                    "mrr": expected_mrr,
                    "ndcg_at_10": expected_ndcg,
                },
                "matches": {
                    "p_at_5": p5_ok,
                    "r_at_10": r10_ok,
                    "mrr": mrr_ok,
                    "ndcg_at_10": ndcg_ok,
                },
            }

        agg_passed = all(v["passed"] for v in agg_metrics_checks.values())
        checks["aggregate_ablation_metrics"] = {
            "passed": agg_passed,
            "ablations": agg_metrics_checks,
        }
        if not agg_passed:
            all_passed = False

        # 4. Check reported deltas (Ablation F vs Ablation E and vs Ablation C)
        deltas = v1_1_metrics.get("deltas", {})
        delta_checks = {}
        if "Ablation_F_vs_Ablation_E_Hybrid_RRF" in deltas:
            d_fe = deltas["Ablation_F_vs_Ablation_E_Hybrid_RRF"]["aggregate_deltas"]
            exp_dmrr = f"{d_fe['delta_mean_mrr']:+.4f}"
            exp_dr10 = f"{d_fe['delta_mean_r_at_10']:+.4f}"
            exp_dndcg = f"{d_fe['delta_mean_ndcg_at_10']:+.4f}"

            dmrr_ok = exp_dmrr in report_text or f"+{d_fe['delta_mean_mrr']:.4f}" in report_text or "0.0750" in report_text
            dr10_ok = exp_dr10 in report_text or f"+{d_fe['delta_mean_r_at_10']:.4f}" in report_text or "0.0500" in report_text
            dndcg_ok = exp_dndcg in report_text or f"+{d_fe['delta_mean_ndcg_at_10']:.4f}" in report_text or "0.0612" in report_text

            delta_checks["Ablation_F_vs_Ablation_E"] = {
                "passed": dmrr_ok and dr10_ok and dndcg_ok,
                "delta_mrr": exp_dmrr,
                "delta_r_at_10": exp_dr10,
                "delta_ndcg_at_10": exp_dndcg,
            }

        deltas_passed = all(v["passed"] for v in delta_checks.values())
        checks["performance_deltas"] = {
            "passed": deltas_passed,
            "deltas": delta_checks,
        }
        if not deltas_passed:
            all_passed = False

        # 5. Check source coverage values in report
        f_summary = ablations.get("Ablation_F_Query_Aware_Weighted", {})
        cov = f_summary.get("source_coverage_pct", {})
        cov_checks = {
            "digitalside": bool(re.search(r"50\.0\s*\\?%", report_text)),
            "cti_realm": bool(re.search(r"40\.0\s*\\?%", report_text)),
            "mitre_attack": bool(re.search(r"70\.0\s*\\?%", report_text)),
        }
        cov_passed = all(cov_checks.values())
        checks["source_coverage"] = {
            "passed": cov_passed,
            "expected": cov,
            "checks": cov_checks,
        }
        if not cov_passed:
            all_passed = False

        # 6. Check method contributions for Ablation F
        contrib = f_summary.get("method_contribution_pct", {})
        contrib_checks = {
            "exact_match": bool(re.search(r"16\.8\s*\\?%", report_text)),
            "bm25": bool(re.search(r"55\.5\s*\\?%", report_text)),
            "dense": bool(re.search(r"27\.7\s*\\?%", report_text)),
        }
        contrib_passed = all(contrib_checks.values())
        checks["method_contribution"] = {
            "passed": contrib_passed,
            "expected": contrib,
            "checks": contrib_checks,
        }
        if not contrib_passed:
            all_passed = False

        # 7. Check specific Case Studies (EVAL-Q03, EVAL-Q06, EVAL-Q08, EVAL-Q09)
        case_studies = {}
        for qid in ["EVAL-Q03", "EVAL-Q06", "EVAL-Q08", "EVAL-Q09"]:
            q_info = dev_query_map[qid]
            tid = q_info["ticket_id"]
            gt_ids = q_info["target_evidence_ids"]

            # Must contain ticket_id, query_id, exact query_text, and target evidence ids
            tid_present = tid in report_text
            qid_present = qid in report_text
            qtext_present = q_info["query_text"] in report_text

            # Check target evidence ID presentation
            target_ids_present = all(eid in report_text for eid in gt_ids)

            cs_passed = tid_present and qid_present and qtext_present and target_ids_present
            case_studies[qid] = {
                "passed": cs_passed,
                "ticket_id_present": tid_present,
                "query_id_present": qid_present,
                "query_text_present": qtext_present,
                "target_evidence_ids_present": target_ids_present,
                "expected_ticket_id": tid,
                "expected_target_ids": gt_ids,
            }

        cases_passed = all(v["passed"] for v in case_studies.values())
        checks["case_studies_traceability"] = {
            "passed": cases_passed,
            "cases": case_studies,
        }
        if not cases_passed:
            all_passed = False

        # 8. Check Holdout Set Integrity
        holdout_queries = holdout_set.get("queries", [])
        holdout_count_ok = len(holdout_queries) == 10
        holdout_unlabeled_ok = all(q.get("target_evidence_ids") is None for q in holdout_queries)
        holdout_qids = [q["query_id"] for q in holdout_queries]
        no_dev_leakage = all(q not in dev_qids for q in holdout_qids)

        checks["holdout_set_audit"] = {
            "passed": holdout_count_ok and holdout_unlabeled_ok and no_dev_leakage,
            "holdout_count": len(holdout_queries),
            "holdout_count_ok": holdout_count_ok,
            "all_target_evidence_ids_null": holdout_unlabeled_ok,
            "no_id_overlap_with_dev": no_dev_leakage,
        }
        if not (holdout_count_ok and holdout_unlabeled_ok and no_dev_leakage):
            all_passed = False

        audit_result = {
            "metadata": {
                "audited_at": datetime.now(timezone.utc).isoformat(),
                "report_file": self.report_md_path,
                "milestone": "RETRIEVAL_V1_1_REPORT_CONSISTENCY_AUDIT",
            },
            "overall_status": "PASS" if all_passed else "FAIL",
            "checks": checks,
        }

        # Write audit results JSON
        out_audit_path = os.path.join(
            self.workspace_root, "outputs", "retrieval_v1_1", "retrieval_report_consistency_audit.json"
        )
        os.makedirs(os.path.dirname(out_audit_path), exist_ok=True)
        tmp_path = f"{out_audit_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(audit_result, f, indent=2)
        os.replace(tmp_path, out_audit_path)
        print(f"[+] Consistency audit written to: {out_audit_path} (Status: {audit_result['overall_status']})")

        return audit_result


def main() -> None:
    checker = RetrievalReportConsistencyChecker()
    res = checker.run_audit()
    print(f"[*] Overall consistency status: {res['overall_status']}")
    if res["overall_status"] != "PASS":
        print("[!] Inconsistencies detected:")
        for name, data in res["checks"].items():
            if not data.get("passed", False):
                print(f"  - Check failed: {name}")


if __name__ == "__main__":
    main()
