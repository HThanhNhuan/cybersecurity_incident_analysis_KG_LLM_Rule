"""E3-04-R2 Read-Only Isolation, Feasibility & Invariance Reporter (ZERO code edits, ZERO LLM calls)."""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[3]
OUT_DIR = Path(__file__).resolve().parent
REQ_DIR = ROOT / "docs/research_refinement/task03j_e2_execution_closure/requests"
LOSS_CSV = ROOT / "docs/research_finalization/final02_semantic_review/FINAL02_BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv"
R1_LEDGER_CSV = ROOT / "docs/research_extension/e3_04_mech01_r1/E3_04_R1_REQUIREMENT_RECOVERY_LEDGER.csv"

PROTECTED_TARGETS: Dict[str, str] = {
    "backend/detection_spec/gsel_v2.py": "23e3c993d071ffd6ac8969a142d9ccfe10436cc167b01f38396a988205dd6b30",
    "backend/services/task03j_e_brgdg.py": "ad092e010fdb74539a50f8a74d7371997d08e5a9385707de14c04f0ebd0a907a",
    "backend/services/task03e_recovery.py": "43c0f07063bae1ee0e095726fe1b0ecb675e6532cdd2a58ed58d59cf0b238155",
    "backend/services/task03j_e2_brgdg.py": "9f2049ed79a2e0bda69bba20311569f1133c6315f6dced0fbe6417e5f75dfd83",
    "backend/rule_generation/sigma_compiler.py": "15299650c8e4daf7dd0042ea53fbc3b319039111c016d84aa0c353d865b187ab",
    "backend/application/e2_methodology/e2_adapter.py": "52efb5412be30d93c227c713f4d1dec14b5ea260ebb19e56e5faf84f92407c79",
    "backend/application/e2_methodology/e2_pipeline.py": "8c49ba25e410a7f47d4efaf63911db49e0ac8071d13cbb215158472c19b8f66b",
    "docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json": "e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127",
    "datasets/sigmagen_sied_v1/SIED_V1_MANIFEST.json": "1ac8b413f98e1c002bd4646e0e69963342df113cf4d9d25d2ea38fb1f69fd225",
    "data/app_ollama_smoke.db": "b5df85f1c22efe6c907d4dd706e01ad71b8642f8081b68ac9282c7cdeacaf1d5",
    "data/app_final07c_verify.db": "14d42a913c64a8dddc9ada6208de049ce98e0bef96eb05b4ef4183da4f34f230",
    "backend/rule_execution/app44d_mde_mapping.py": "b19948273b4b84a56513b7ac3256c33b278df5fdb5788b1b18a4fdd08fa481ed",
}

# Explicit per-case key tokens for the 10 historical missing qualifiers (for read-only evidence lookup)
QUALIFIER_TOKENS: Dict[str, List[str]] = {
    "pub_01_otrf_bitsadmin_download": ["https://", "temp", ".ps1"],
    "pub_02_otrf_netsh_firewall": ["add", "allow", "450"],
    "pub_03_otrf_esentutl_sam_copy": ["/vss", "sam"],
    "pub_05_splunk_schtasks": ["/tr", "/sc", "weber0.js"],
    "pub_06_otrf_registry_run_key": ["hklm", "updater"],
    "pub_08_splunk_rundll32_temp_dll": ["appdata\\local\\temp"],
    "syn_02_mshta_remote_hta": ["http://", "https://"],
    "syn_03_regsvr32_squiblydoo": ["scrobj.dll", "/i:", ".sct"],
    "syn_04_lsass_procdump": ["procdump64.exe"],
    "syn_07_startup_folder_drop": ["wscript.exe"],
}


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _run_git(args: List[str]) -> str:
    return subprocess.run(["git"] + args, cwd=str(ROOT), capture_output=True, text=True).stdout.strip()


def _write_csv(path: Path, fieldnames: List[str], rows: List[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})


def main() -> None:
    pre_hashes = {rel: (_sha256(ROOT / rel) if (ROOT / rel).is_file() else "MISSING") for rel in PROTECTED_TARGETS}
    git_head = _run_git(["rev-parse", "HEAD"])
    git_branch = _run_git(["branch", "--show-current"])
    git_worktrees = _run_git(["worktree", "list"]).splitlines()
    git_status_full = _run_git(["status", "--short"]).splitlines()

    # Load R1 ledger
    r1_by_case: Dict[str, Dict[str, str]] = {}
    with R1_LEDGER_CSV.open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            r1_by_case[row["case_id"]] = row

    # Inspect 10 historical M3 qualifiers read-only
    feas_rows: List[Dict[str, Any]] = []
    with LOSS_CSV.open("r", encoding="utf-8") as f:
        m3_loss = [r for r in csv.DictReader(f) if r.get("config") == "M3"]

    for r in m3_loss:
        cid = r["case_id"]
        mq = r["missing_qualifier"]
        toks = QUALIFIER_TOKENS.get(cid, [])
        msg = json.loads(json.loads((REQ_DIR / f"{cid}__M3.json").read_text(encoding="utf-8"))["messages"][1]["content"])
        obs = msg.get("observed_facts", [])
        refs = msg.get("reference_guidance", [])
        cands = msg.get("candidate_registry", [])
        hints = msg.get("deterministic_requirement_hints", [])
        r1_row = r1_by_case.get(cid, {})

        obs_text = " ".join(json.dumps(o.get("normalized_fields", {})) for o in obs).lower()
        flat_refs = [x for x in refs if x.get("retrieval_origin") == "FLAT_SHARED_BM25_DENSE_RRF"]
        kg_refs = [x for x in refs if x.get("retrieval_origin") == "GRAPH_DISCOVERED"]
        flat_text = " ".join(str(x.get("supporting_span") or "") for x in flat_refs).lower()
        kg_text = " ".join(str(x.get("supporting_span") or "") for x in kg_refs).lower()
        cand_text = " ".join(str(c.get("value") or "") for c in cands).lower()
        hint_text = " ".join(str(h.get("source_text_span") or "") for h in hints).lower()

        obs_has = any(t in obs_text for t in toks)
        hint_has = any(t in hint_text for t in toks)
        cand_has = any(t in cand_text for t in toks)
        flat_has = any(t in flat_text for t in toks)
        kg_has = any(t in kg_text for t in toks)

        if not obs_has:
            blocker = "OBSERVATION_UNAVAILABLE"
            mech02_plaus = "NO_MISSING_OBSERVATION"
        elif not hint_has and not flat_has and not kg_has:
            blocker = "EVIDENCE_SUPPORT_GAP"
            mech02_plaus = "PLAUSIBLE_IF_CORPUS_HAS_EVIDENCE"
        elif (flat_has or kg_has) and not cand_has:
            blocker = "CANDIDATE_CONSTRUCTION_GAP"
            mech02_plaus = "PLAUSIBLE_BEHAVIOR_AWARE_GROUNDING"
        elif not hint_has:
            blocker = "EXTRACTION_GAP"
            mech02_plaus = "NO_EXTRACTION_OR_REPRESENTATION_GAP"
        else:
            blocker = "SELECTOR_OR_VERIFIER_GAP"
            mech02_plaus = "NO_SELECTOR_OR_VERIFIER_GAP"

        feas_rows.append({
            "case_id": cid,
            "source_obligation": mq,
            "core_or_optional": "CORE_MANDATORY",
            "authorized_telemetry_exists": str(obs_has),
            "inventory_recognizes": r1_row.get("inventory_status", "UNKNOWN"),
            "mech01_r1_extracts_req": str(hint_has),
            "relation_representable": "PARTIAL_OR_ATOMIC_IN_R1",
            "compatible_candidate_exists": str(cand_has),
            "flat_evidence_lexical_match": str(flat_has),
            "kg_evidence_lexical_match": str(kg_has),
            "r1_verification_status": r1_row.get("verification_status", "UNKNOWN"),
            "earliest_demonstrable_blocker": blocker,
            "mech02_plausibility": mech02_plaus,
        })

    _write_csv(
        OUT_DIR / "E3_04_R2_TEN_QUALIFIER_FEASIBILITY.csv",
        [
            "case_id", "source_obligation", "core_or_optional", "authorized_telemetry_exists",
            "inventory_recognizes", "mech01_r1_extracts_req", "relation_representable",
            "compatible_candidate_exists", "flat_evidence_lexical_match", "kg_evidence_lexical_match",
            "r1_verification_status", "earliest_demonstrable_blocker", "mech02_plausibility",
        ],
        feas_rows,
    )

    # Read-only re-run of existing R1 suite (0 edits made in R2 due to isolation blocker)
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/unit/test_e3_04_r1_mech01.py", "-v"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    test_rows: List[Dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        if "::test_" in line and (" PASSED" in line or " FAILED" in line):
            parts = line.strip().split()
            test_rows.append({
                "test_id": parts[0].split("::")[-1],
                "suite": "tests/unit/test_e3_04_r1_mech01.py (pre-R2 existing)",
                "status": "PASSED" if "PASSED" in parts else "FAILED",
                "llm_calls": 0,
            })
    test_rows.append({
        "test_id": "r2_new_correctness_edits_and_counterexamples",
        "suite": "E3-04-R2 code edits",
        "status": "NOT_EXECUTED_BLOCKED_BY_ISOLATION",
        "llm_calls": 0,
    })
    _write_csv(
        OUT_DIR / "E3_04_R2_TEST_RESULTS.csv",
        ["test_id", "suite", "status", "llm_calls"],
        test_rows,
    )

    post_hashes = {rel: (_sha256(ROOT / rel) if (ROOT / rel).is_file() else "MISSING") for rel in PROTECTED_TARGETS}
    inv_rows = [
        {
            "artifact_path": rel,
            "expected_sha256": exp,
            "pre_exec_sha256": pre_hashes[rel],
            "post_exec_sha256": post_hashes[rel],
            "pre_post_match": (pre_hashes[rel] == exp and post_hashes[rel] == exp),
        }
        for rel, exp in PROTECTED_TARGETS.items()
    ]
    inv_report = {
        "milestone": "E3-04-R2",
        "isolation_status": "BLOCKED_DIRTY_WORKING_TREE_UNTRACKED_E2_DEPS",
        "git_head": git_head,
        "git_branch": git_branch,
        "git_worktree_list": git_worktrees,
        "git_status_dirty_count": len(git_status_full),
        "all_protected_pre_post_match": all(r["pre_post_match"] for r in inv_rows),
        "llm_inference_calls": 0,
        "protected_artifacts": inv_rows,
    }
    (OUT_DIR / "E3_04_R2_INVARIANCE_REPORT.json").write_text(json.dumps(inv_report, indent=2), encoding="utf-8")
    print(f"R2 read-only report done: protected={inv_report['all_protected_pre_post_match']}, qualifiers={len(feas_rows)}, dirty_files={len(git_status_full)}")


if __name__ == "__main__":
    main()
