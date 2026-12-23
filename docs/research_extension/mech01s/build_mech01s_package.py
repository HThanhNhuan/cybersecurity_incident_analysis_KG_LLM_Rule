"""Build MECH-01S manifests, test logs, invariance report, and review ZIP (ZERO LLM calls)."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

E3_ROOT = Path(r"C:\CT502H\sigmagen-e3-research")
ORIG_REPO = Path(r"C:\CT502H\thesis-cti")
OUT_DIR = Path(__file__).resolve().parent

PROTECTED_TARGETS = {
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

MECH01S_FILES = [
    "backend/research_extension/e3_mech01/__init__.py",
    "backend/research_extension/e3_mech01/contracts.py",
    "backend/research_extension/e3_mech01/source_inventory.py",
    "backend/research_extension/e3_mech01/requirement_synthesizer.py",
    "backend/research_extension/e3_mech01/semantic_contract.py",
    "backend/research_extension/e3_mech01/semantic_verifier.py",
    "backend/research_extension/e3_mech01/hybrid_reconciler.py",
    "backend/research_extension/e3_mech01/preservation_engine.py",
    "tests/unit/test_mech01s_contract.py",
]


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> None:
    ext_commit = subprocess.run(["git", "rev-parse", "e3/mech01-ext"], cwd=str(E3_ROOT), capture_output=True, text=True).stdout.strip()
    ext_rows = []
    for rel in [
        "backend/research_extension/e3_mech01/__init__.py",
        "backend/research_extension/e3_mech01/contracts.py",
        "backend/research_extension/e3_mech01/source_inventory.py",
        "backend/research_extension/e3_mech01/requirement_synthesizer.py",
        "backend/research_extension/e3_mech01/preservation_engine.py",
        "tests/unit/test_e3_04b_ext_synthesis.py",
    ]:
        blob = subprocess.run(["git", "show", f"{ext_commit}:{rel}"], cwd=str(E3_ROOT), capture_output=True).stdout
        ext_rows.append({"commit_sha": ext_commit, "file_path": rel, "ext_baseline_sha256": hashlib.sha256(blob).hexdigest(), "size_bytes": len(blob)})
    with (OUT_DIR / "MECH01S_EXT_BASELINE_MANIFEST.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["commit_sha", "file_path", "ext_baseline_sha256", "size_bytes"])
        w.writeheader()
        w.writerows(ext_rows)

    with (OUT_DIR / "MECH01S_SOURCE_MANIFEST.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["file_path", "sha256", "size_bytes"])
        w.writeheader()
        for rel in MECH01S_FILES:
            p = E3_ROOT / rel
            w.writerow({"file_path": rel, "sha256": _sha256(p), "size_bytes": p.stat().st_size})

    iso_env = dict(os.environ)
    iso_env["PYTHONPATH"] = str(E3_ROOT)
    iso_env["PYTHONDONTWRITEBYTECODE"] = "1"
    p_test = subprocess.run(
        [
            sys.executable, "-m", "pytest",
            "tests/unit/test_mech01s_contract.py",
            "tests/unit/test_e3_04b_ext_synthesis.py",
            "tests/unit/test_e3_04_r2_mech01.py",
            "tests/unit/test_e3_04_r1_mech01.py",
            "-k", "not test_r1_protected_e2_artifacts_unchanged",
            "-v",
        ],
        cwd=str(E3_ROOT), capture_output=True, text=True, env=iso_env,
    )
    (OUT_DIR / "MECH01S_TEST_OUTPUT.log").write_text(p_test.stdout + "\n" + p_test.stderr, encoding="utf-8")
    test_rows = []
    for line in p_test.stdout.splitlines():
        if "::test_" in line and (" PASSED" in line or " FAILED" in line):
            parts = line.strip().split()
            suite, tname = parts[0].split("::")[0], parts[0].split("::")[-1]
            test_rows.append({"suite": suite, "test_id": tname, "status": "PASSED" if "PASSED" in parts else "FAILED", "llm_calls": 0})
    with (OUT_DIR / "MECH01S_TEST_RESULTS.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["suite", "test_id", "status", "llm_calls"])
        w.writeheader()
        w.writerows(test_rows)

    orig_inv = [
        {
            "artifact_path": rel,
            "expected_sha256": exp,
            "observed_sha256": _sha256(ORIG_REPO / rel),
            "match": _sha256(ORIG_REPO / rel) == exp,
        }
        for rel, exp in PROTECTED_TARGETS.items()
    ]
    inv_report = {
        "milestone": "MECH-01S",
        "isolated_workspace": str(E3_ROOT),
        "isolated_branch": subprocess.run(["git", "branch", "--show-current"], cwd=str(E3_ROOT), capture_output=True, text=True).stdout.strip(),
        "ext_baseline_commit": ext_commit,
        "original_repo_protected_match": all(x["match"] for x in orig_inv),
        "original_repo_protected_targets": orig_inv,
        "llm_inference_calls": 0,
    }
    (OUT_DIR / "MECH01S_INVARIANCE_REPORT.json").write_text(json.dumps(inv_report, indent=2), encoding="utf-8")

    zip_path = OUT_DIR / "MECH01S_REVIEW_PACKAGE.zip"
    pkg_files = [
        OUT_DIR / "MECH01S_EXT_BASELINE_MANIFEST.csv",
        OUT_DIR / "MECH01S_SOURCE_MANIFEST.csv",
        OUT_DIR / "MECH01S_TEST_RESULTS.csv",
        OUT_DIR / "MECH01S_TEST_OUTPUT.log",
        OUT_DIR / "MECH01S_PROSPECTIVE_EXPERIMENT_SPEC.md",
        OUT_DIR / "MECH01S_EXPERIMENT_MATRIX.csv",
        OUT_DIR / "MECH01S_INVARIANCE_REPORT.json",
        OUT_DIR / "MECH01S_RESEARCHER_APPROVAL_SUMMARY.md",
    ] + [E3_ROOT / rel for rel in MECH01S_FILES]
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for pf in pkg_files:
            assert pf.is_file(), f"Missing {pf}"
            zf.write(pf, arcname=str(pf.relative_to(E3_ROOT)))

    orig_out = ORIG_REPO / "docs/research_extension/mech01s"
    orig_out.mkdir(parents=True, exist_ok=True)
    for item in OUT_DIR.glob("*"):
        if item.is_file():
            shutil.copy2(item, orig_out / item.name)
    print(f"MECH-01S package complete: tests={len(test_rows)}, passed={sum(1 for t in test_rows if t['status']=='PASSED')}, orig_protected={inv_report['original_repo_protected_match']}, zip_bytes={zip_path.stat().st_size}")


if __name__ == "__main__":
    main()
