"""Retrieval Holdout Consistency Checker.

Verifies structural and semantic integrity of the 10-query holdout benchmark
and its adjudicated annotations:
1. HOLDOUT-Q06:
   - APT28 correctly mapped to G0007
   - Does NOT contain G0020 (Equation)
   - expected_attack_ids == ["G0007"]
2. HOLDOUT-Q08:
   - Source scenario remains aks_002
   - Contains AKSAudit
   - Grounded in certificate approval / certificatesigningrequests semantics
   - Does NOT contain ungrounded "serviceaccount token access" phrase
   - expected_attack_ids == ["T1552"]
3. Uniqueness:
   - All query IDs unique
   - All ticket IDs unique
4. Adjudication Targets:
   - Valid adjudicated queries have >= 1 target evidence ID
   - Invalid adjudicated queries may have 0 target evidence IDs
5. Catalog Evidence Reference Integrity:
   - No target evidence ID references records absent from unified catalog
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

# Ensure workspace root is in sys.path
_repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _repo_root not in sys.path:
    sys.path.insert(0, _repo_root)

from backend.services.evidence_catalog_service import EvidenceCatalogService


class RetrievalHoldoutConsistencyChecker:
    """Verifies holdout benchmark definitions and adjudication integrity."""

    def __init__(
        self,
        workspace_root: Optional[str] = None,
        holdout_path: Optional[str] = None,
        annotated_path: Optional[str] = None,
    ) -> None:
        if workspace_root is None:
            workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.workspace_root = workspace_root

        if holdout_path is None:
            holdout_path = os.path.join(
                self.workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_set.json"
            )
        self.holdout_path = holdout_path

        if annotated_path is None:
            annotated_path = os.path.join(
                self.workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_annotated.json"
            )
        self.annotated_path = annotated_path

    def run_check(self, save_artifact: bool = True) -> Dict[str, Any]:
        """Execute complete consistency check and return status dictionary."""
        if not os.path.exists(self.holdout_path):
            raise FileNotFoundError(f"Holdout file not found: {self.holdout_path}")

        with open(self.holdout_path, "r", encoding="utf-8") as f:
            holdout_doc = json.load(f)

        queries = holdout_doc.get("queries", [])
        q_map = {q["query_id"]: q for q in queries}

        checks: Dict[str, Any] = {}
        all_passed = True

        # 1. Check Q06 Mapping
        q06 = q_map.get("HOLDOUT-Q06", {})
        q06_text = q06.get("query_text", "")
        q06_attack = q06.get("expected_attack_ids", [])
        
        q06_has_apt28 = "apt28" in q06_text.lower()
        q06_has_g0007 = "g0007" in q06_text.lower()
        q06_no_g0020 = "g0020" not in q06_text.lower()
        q06_attack_ok = q06_attack == ["G0007"]

        q06_passed = q06_has_apt28 and q06_has_g0007 and q06_no_g0020 and q06_attack_ok
        checks["holdout_q06_apt28_mapping"] = {
            "passed": q06_passed,
            "contains_apt28": q06_has_apt28,
            "contains_g0007": q06_has_g0007,
            "excludes_g0020": q06_no_g0020,
            "expected_attack_ids_ok": q06_attack_ok,
            "query_text": q06_text,
            "expected_attack_ids": q06_attack,
        }
        if not q06_passed:
            all_passed = False

        # 2. Check Q08 Scenario Semantics
        q08 = q_map.get("HOLDOUT-Q08", {})
        q08_text = q08.get("query_text", "")
        q08_text_lower = q08_text.lower()
        q08_attack = q08.get("expected_attack_ids", [])

        q08_scenario_ok = "aks_002" in q08_text_lower or "aks_002" in q08.get("tags", [])
        q08_has_aksaudit = "aksaudit" in q08_text_lower
        q08_cert_approval_ok = (
            "certificate approval" in q08_text_lower
            or ("certificate" in q08_text_lower and "approval" in q08_text_lower)
            or "certificatesigningrequests" in q08_text_lower
        )
        q08_no_serviceaccount = "serviceaccount token access" not in q08_text_lower
        q08_attack_ok = q08_attack == ["T1552"]

        q08_passed = (
            q08_scenario_ok
            and q08_has_aksaudit
            and q08_cert_approval_ok
            and q08_no_serviceaccount
            and q08_attack_ok
        )
        checks["holdout_q08_scenario_semantics"] = {
            "passed": q08_passed,
            "scenario_is_aks_002": q08_scenario_ok,
            "contains_aksaudit": q08_has_aksaudit,
            "has_certificate_approval_semantics": q08_cert_approval_ok,
            "excludes_serviceaccount_token_access": q08_no_serviceaccount,
            "expected_attack_ids_ok": q08_attack_ok,
            "query_text": q08_text,
            "expected_attack_ids": q08_attack,
        }
        if not q08_passed:
            all_passed = False

        # 3. Check Identifier Uniqueness
        qids = [q["query_id"] for q in queries]
        tids = [q.get("ticket_id") for q in queries]
        unique_qids = len(set(qids)) == len(qids) and len(qids) > 0
        unique_tids = len(set(tids)) == len(tids) and len(tids) > 0

        uniqueness_passed = unique_qids and unique_tids
        checks["identifier_uniqueness"] = {
            "passed": uniqueness_passed,
            "all_query_ids_unique": unique_qids,
            "all_ticket_ids_unique": unique_tids,
            "total_queries": len(queries),
        }
        if not uniqueness_passed:
            all_passed = False

        # 4. Check Adjudication Decisions and Target IDs (if annotated file exists)
        target_ids_used: Set[str] = set()
        adjudication_validity_passed = True
        adjudicated_queries_status: Dict[str, Any] = {}

        if os.path.exists(self.annotated_path):
            with open(self.annotated_path, "r", encoding="utf-8") as f:
                annotated_doc = json.load(f)

            for q in annotated_doc.get("queries", []):
                qid = q["query_id"]
                mr = q.get("manual_review")
                if not mr:
                    continue

                q_valid = mr.get("query_valid")
                targets = mr.get("target_evidence_ids", [])
                for tid in targets:
                    target_ids_used.add(tid)

                q_check_ok = True
                if q_valid is True and len(targets) == 0:
                    q_check_ok = False
                    adjudication_validity_passed = False
                elif q_valid is False and len(targets) > 0:
                    # Invalid queries should typically have 0 targets
                    pass

                adjudicated_queries_status[qid] = {
                    "query_valid": q_valid,
                    "target_count": len(targets),
                    "check_passed": q_check_ok,
                }
        else:
            adjudicated_queries_status = {"status": "unadjudicated_or_file_missing"}

        checks["adjudication_target_validity"] = {
            "passed": adjudication_validity_passed,
            "queries": adjudicated_queries_status,
        }
        if not adjudication_validity_passed:
            all_passed = False

        # 5. Check Catalog Reference Integrity
        catalog_svc = EvidenceCatalogService(workspace_root=self.workspace_root)
        catalog_records = catalog_svc.load_evidence_records(use_cache=True)
        catalog_ids = {r.evidence_id for r in catalog_records}

        missing_from_catalog = [tid for tid in target_ids_used if tid not in catalog_ids]
        catalog_passed = len(missing_from_catalog) == 0

        checks["catalog_evidence_references"] = {
            "passed": catalog_passed,
            "total_adjudicated_targets_checked": len(target_ids_used),
            "missing_evidence_ids": missing_from_catalog,
        }
        if not catalog_passed:
            all_passed = False

        result = {
            "metadata": {
                "audited_at": datetime.now(timezone.utc).isoformat(),
                "holdout_file": os.path.relpath(self.holdout_path, self.workspace_root).replace("\\", "/"),
                "annotated_file": os.path.relpath(self.annotated_path, self.workspace_root).replace("\\", "/"),
                "milestone": "RETRIEVAL_HOLDOUT_CONSISTENCY_AUDIT",
            },
            "overall_status": "PASS" if all_passed else "FAIL",
            "checks": checks,
        }

        if save_artifact:
            out_audit_path = os.path.join(
                self.workspace_root, "outputs", "retrieval_v1_1", "retrieval_holdout_consistency_audit.json"
            )
            os.makedirs(os.path.dirname(out_audit_path), exist_ok=True)
            tmp_path = f"{out_audit_path}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
            os.replace(tmp_path, out_audit_path)
            print(f"[+] Holdout consistency audit written to: {out_audit_path} (Status: {result['overall_status']})")

        return result


def main() -> None:
    checker = RetrievalHoldoutConsistencyChecker()
    res = checker.run_check()
    print(f"[*] Overall Holdout Consistency Status: {res['overall_status']}")
    if res["overall_status"] != "PASS":
        sys.exit(1)


if __name__ == "__main__":
    main()
